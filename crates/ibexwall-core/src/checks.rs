// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: GPL-3.0-or-later

//! Running checks and storing what they report. Different plugins are checked
//! side by side, so a slow one delays only itself; the checks of one plugin
//! take turns, so an older answer never replaces a newer one.

use std::collections::BTreeMap;
use std::sync::Arc;

use ibexwall_proto::CheckReport;
use ibexwall_sys::Clock;
use tokio::sync::{Mutex, Semaphore};

use crate::Core;

/// How many plugin processes are asked to check at once.
const CONCURRENT_CHECKS: usize = 8;

pub(crate) struct Turns {
    per_plugin: BTreeMap<String, Mutex<()>>,
    slots: Semaphore,
}

impl Turns {
    pub(crate) fn new<'a>(plugins: impl Iterator<Item = &'a str>) -> Self {
        Self {
            per_plugin: plugins.map(|id| (id.to_string(), Mutex::new(()))).collect(),
            slots: Semaphore::new(CONCURRENT_CHECKS),
        }
    }
}

pub(crate) enum Checked {
    Stored(CheckReport),
    /// Disabled or unknown: nothing to check.
    Skipped,
    /// The plugin did not answer with a report.
    Failed(anyhow::Error),
    /// The state could not be read or written.
    State(anyhow::Error),
}

impl Core {
    async fn check_and_store(&self, plugin: &str) -> Checked {
        let Some(turn) = self.check_turns.per_plugin.get(plugin) else {
            return Checked::Skipped;
        };
        let _turn = turn.lock().await;
        match self.state.plugin_enabled(plugin) {
            Ok(true) => {}
            Ok(false) => return Checked::Skipped,
            Err(error) => return Checked::State(error),
        }
        let report = {
            let _slot = self.check_turns.slots.acquire().await;
            self.plugins.check(plugin, serde_json::Value::Null).await
        };
        let report = match report {
            Ok(report) => report,
            Err(error) => return Checked::Failed(error),
        };
        let checked_at = ibexwall_sys::RealClock.rfc3339_now();
        match self.state.replace_check_run(plugin, &report, &checked_at) {
            Ok(()) => Checked::Stored(report),
            Err(error) => Checked::State(error),
        }
    }

    /// Checks `plugins` side by side; the answers come in the order given.
    pub(crate) async fn check_each(
        self: &Arc<Self>,
        plugins: Vec<String>,
    ) -> Vec<(String, Checked)> {
        let running: Vec<_> = plugins
            .into_iter()
            .map(|id| {
                let (core, plugin) = (Arc::clone(self), id.clone());
                (
                    id,
                    tokio::spawn(async move { core.check_and_store(&plugin).await }),
                )
            })
            .collect();
        let mut answers = Vec::with_capacity(running.len());
        for (id, task) in running {
            let answer = task.await.unwrap_or_else(|error| {
                Checked::Failed(anyhow::anyhow!("the check task failed: {error}"))
            });
            answers.push((id, answer));
        }
        answers
    }
}
