// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: GPL-3.0-or-later

//! systemd unit control. The real implementation shells out to
//! `systemctl` with fixed argv (never a shell, never interpolation).

use crate::deadline::{OutputWithin as _, PLUGIN, QUICK, SERVICE};
use std::collections::BTreeMap;

use std::process::Command;
use std::sync::Mutex;

use ibexwall_proto::UnitAction;
use serde::{Deserialize, Serialize};

use crate::log::OpLog;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Enabled {
    Enabled,
    Disabled,
    Masked,
    Static,
    NotFound,
}

/// Unit state needed for snapshots and inverse operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnitSnapshot {
    pub enabled: Enabled,
    pub active: bool,
}

impl Default for UnitSnapshot {
    fn default() -> Self {
        Self {
            enabled: Enabled::NotFound,
            active: false,
        }
    }
}

pub trait Systemd: Send + Sync {
    fn snapshot(&self, unit: &str) -> anyhow::Result<UnitSnapshot>;
    fn apply(&self, unit: &str, action: UnitAction, now: bool) -> anyhow::Result<()>;
    /// True while a unit is on its way up, as a oneshot job is for as long as
    /// it runs: `snapshot` does not count it as active.
    fn starting(&self, _unit: &str) -> bool {
        false
    }
    /// Clears a unit's failed state and start counter. A rollback is a
    /// deliberate start: restarts made by the changes it undoes must not
    /// count against the start limit meant to catch a crash loop.
    fn reset_failed(&self, _unit: &str) {}
    /// Blocks until the boot has finished, successfully or not.
    fn wait_for_boot(&self) {}
    /// Runs the executor helper for one transaction in a transient unit
    /// (ADR-0026): `ReadWritePaths` limited to `dirs`, hardened like the
    /// daemon, and the call blocks until the unit finishes.
    fn run_transient_executor(
        &self,
        unit: &str,
        exec_args: &[String],
        dirs: &[String],
    ) -> anyhow::Result<()>;
}

/// Real systemd control via `systemctl`. Disabled under a sandbox root:
/// unit operations would affect the dev host.
#[derive(Debug, Clone)]
pub struct RealSystemd {
    enabled: bool,
}

impl Default for RealSystemd {
    fn default() -> Self {
        Self {
            enabled: ibexwall_proto::names::root() == std::path::Path::new("/"),
        }
    }
}

impl RealSystemd {
    /// For a bundle bound to `root`: only the real `/` may reach systemd.
    /// `new` asks the environment instead, which a test that passes its
    /// sandbox root explicitly does not set.
    pub fn under(root: &std::path::Path) -> Self {
        Self {
            enabled: root == std::path::Path::new("/"),
        }
    }

    pub fn new() -> Self {
        Self::default()
    }
}

/// Maps the text of `systemctl is-enabled` (documented in systemctl(1)) to
/// a state. An empty answer or `not-found` means the unit does not exist.
fn classify_enabled(text: &str) -> anyhow::Result<Enabled> {
    match text.trim() {
        "enabled" | "enabled-runtime" => Ok(Enabled::Enabled),
        // A linked unit file is not enabled: disabling it is the inverse.
        "disabled" | "linked" | "linked-runtime" => Ok(Enabled::Disabled),
        "masked" | "masked-runtime" => Ok(Enabled::Masked),
        "static" | "alias" | "indirect" | "generated" | "transient" => Ok(Enabled::Static),
        "" | "not-found" => Ok(Enabled::NotFound),
        other => anyhow::bail!("unexpected is-enabled output: {other}"),
    }
}

/// The arguments of the `systemctl` call that carries out one unit action.
fn action_arguments(unit: &str, action: UnitAction, now: bool) -> Vec<&str> {
    let mut args = match action {
        UnitAction::Start => vec!["start"],
        UnitAction::StartDetached => vec!["start", "--no-block"],
        UnitAction::Stop => vec!["stop"],
        UnitAction::Restart => vec!["restart"],
        UnitAction::Enable => vec!["enable"],
        UnitAction::Disable => vec!["disable"],
        UnitAction::Mask => vec!["mask"],
        UnitAction::Unmask => vec!["unmask"],
    };
    if now && matches!(action, UnitAction::Enable | UnitAction::Disable) {
        args.push("--now");
    }
    args.push(unit);
    args
}

fn systemctl(args: &[&str]) -> anyhow::Result<String> {
    let output = Command::new("systemctl")
        .args(args)
        .output_within(SERVICE)?;
    if !output.status.success() {
        anyhow::bail!(
            "systemctl {} failed ({}): {}",
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

impl Systemd for RealSystemd {
    fn wait_for_boot(&self) {
        if self.enabled {
            // It exits non-zero after a degraded boot, which is over too, and
            // any other failure only means the checks run a little early.
            let _ = Command::new("systemctl")
                .args(["is-system-running", "--wait", "--quiet"])
                .output_within(PLUGIN);
        }
    }

    fn run_transient_executor(
        &self,
        unit: &str,
        exec_args: &[String],
        dirs: &[String],
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.enabled,
            "transient units are disabled under IBEXWALL_ROOT"
        );
        // systemd-run is the CLI front-end of StartTransientUnit: fixed
        // argv, no shell. --wait propagates the helper's exit status. The
        // caller names the unit (`apply`/`rollback`): a rollback follows its
        // apply immediately and garbage collection of the finished unit is
        // asynchronous, so the two must not share a name.
        let unit_name = unit;
        let mut command = Command::new("systemd-run");
        command
            .arg("--unit")
            .arg(unit)
            .arg("--collect")
            .arg("--wait")
            .arg("--property")
            .arg("Type=oneshot")
            .arg("--property")
            .arg("NoNewPrivileges=yes")
            .arg("--property")
            .arg("ProtectSystem=strict")
            .arg("--property")
            .arg("ProtectHome=yes")
            .arg("--property")
            .arg("PrivateTmp=yes")
            .arg("--property")
            .arg("SystemCallFilter=@system-service")
            .arg("--property")
            .arg("RestrictAddressFamilies=AF_UNIX AF_NETLINK");
        for dir in dirs {
            command
                .arg("--property")
                .arg(format!("ReadWritePaths={dir}"));
        }
        // Read the result of the run so the core can report details.
        command.arg("--").arg("/usr/bin/ibexwall-exec");
        for arg in exec_args {
            command.arg(arg);
        }
        let output = command.output_within(PLUGIN)?;
        if !output.status.success() {
            anyhow::bail!(
                "executor unit {unit_name} failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(())
    }

    fn snapshot(&self, unit: &str) -> anyhow::Result<UnitSnapshot> {
        anyhow::ensure!(
            self.enabled,
            "systemd control is disabled under IBEXWALL_ROOT"
        );
        // `is-enabled` prints the state but exits non-zero for every state
        // that is not "enabled" (a disabled unit exits 1), so the exit
        // status says nothing; only the text does.
        let output = Command::new("systemctl")
            .args(["is-enabled", unit])
            .output_within(QUICK)?;
        let enabled = classify_enabled(&String::from_utf8_lossy(&output.stdout))?;
        let active = systemctl(&["is-active", "--quiet", unit])
            .map(|_| true)
            .unwrap_or(false);
        Ok(UnitSnapshot { enabled, active })
    }

    fn apply(&self, unit: &str, action: UnitAction, now: bool) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.enabled,
            "systemd control is disabled under IBEXWALL_ROOT"
        );
        // Unit files and drop-ins written by a transaction (or put back by
        // its rollback) are only seen after a reload; without one a
        // restart would run the old definition.
        if !matches!(action, UnitAction::Stop) {
            systemctl(&["daemon-reload"])?;
        }
        systemctl(&action_arguments(unit, action, now))?;
        Ok(())
    }

    fn starting(&self, unit: &str) -> bool {
        // It exits non-zero for every state but "active"; the text says which.
        self.enabled
            && Command::new("systemctl")
                .args(["is-active", unit])
                .output_within(QUICK)
                .is_ok_and(|out| String::from_utf8_lossy(&out.stdout).trim() == "activating")
    }

    fn reset_failed(&self, unit: &str) {
        if self.enabled {
            // Nothing to clear is not an error.
            let _ = systemctl(&["reset-failed", unit]);
        }
    }
}

#[derive(Debug, Default)]
pub struct FakeSystemd {
    units: Mutex<BTreeMap<String, UnitSnapshot>>,
    gone: Mutex<std::collections::BTreeSet<String>>,
    starting: Mutex<std::collections::BTreeSet<String>>,
    pub log: OpLog,
}

impl FakeSystemd {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn seed(&self, unit: &str, snapshot: UnitSnapshot) {
        self.units
            .lock()
            .expect("lock poisoned")
            .insert(unit.into(), snapshot);
    }

    /// Removes `unit` from the machine: systemd refuses any action on it.
    pub fn uninstall(&self, unit: &str) {
        self.seed(
            unit,
            UnitSnapshot {
                enabled: Enabled::NotFound,
                active: false,
            },
        );
        self.gone.lock().expect("lock poisoned").insert(unit.into());
    }

    pub fn get(&self, unit: &str) -> UnitSnapshot {
        self.units
            .lock()
            .expect("lock poisoned")
            .get(unit)
            .copied()
            .unwrap_or_default()
    }
}

impl Systemd for FakeSystemd {
    fn run_transient_executor(
        &self,
        unit: &str,
        _exec_args: &[String],
        _dirs: &[String],
    ) -> anyhow::Result<()> {
        self.log.push(format!("transient-exec {unit}"));
        Ok(())
    }

    fn snapshot(&self, unit: &str) -> anyhow::Result<UnitSnapshot> {
        Ok(self.get(unit))
    }

    fn reset_failed(&self, unit: &str) {
        self.log.push(format!("reset-failed {unit}"));
    }

    fn starting(&self, unit: &str) -> bool {
        self.starting.lock().expect("lock poisoned").contains(unit)
    }

    fn apply(&self, unit: &str, action: UnitAction, now: bool) -> anyhow::Result<()> {
        self.log.push(format!("{action:?} {unit} now={now}"));
        let mut units = self.units.lock().expect("lock poisoned");
        anyhow::ensure!(
            !self.gone.lock().expect("lock poisoned").contains(unit),
            "Unit {unit} not found."
        );
        let snapshot = units.entry(unit.into()).or_default();
        match action {
            UnitAction::Start => snapshot.active = true,
            UnitAction::StartDetached => {
                let mut starting = self.starting.lock().expect("lock poisoned");
                starting.insert(unit.into());
            }
            UnitAction::Stop => {
                snapshot.active = false;
                self.starting.lock().expect("lock poisoned").remove(unit);
            }
            UnitAction::Restart => snapshot.active = true,
            UnitAction::Enable => {
                snapshot.enabled = Enabled::Enabled;
                if now {
                    snapshot.active = true;
                }
            }
            UnitAction::Disable => {
                snapshot.enabled = Enabled::Disabled;
                if now {
                    snapshot.active = false;
                }
            }
            UnitAction::Mask => snapshot.enabled = Enabled::Masked,
            UnitAction::Unmask => snapshot.enabled = Enabled::Disabled,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    /// A bundle bound to a sandbox root must never reach the machine's
    /// systemd, whatever the environment says: the real `/` is the only root
    /// that may. Only the constructor is called here, nothing is run.
    #[test]
    fn only_the_real_root_may_reach_systemd() {
        let sandbox = RealSystemd::under(std::path::Path::new("/tmp/ibx-sandbox"));
        let error = sandbox
            .apply("ibexwall-test.service", UnitAction::Stop, true)
            .unwrap_err();
        assert!(error.to_string().contains("disabled"), "{error}");
        assert!(RealSystemd::under(std::path::Path::new("/")).enabled);
    }

    use super::*;

    #[test]
    fn a_detached_start_does_not_wait_for_the_job() {
        assert_eq!(
            action_arguments("x.service", UnitAction::StartDetached, true),
            ["start", "--no-block", "x.service"]
        );
        assert_eq!(
            action_arguments("x.service", UnitAction::Start, true),
            ["start", "x.service"]
        );
        assert_eq!(
            action_arguments("x.timer", UnitAction::Enable, true),
            ["enable", "--now", "x.timer"]
        );
    }

    #[test]
    fn is_enabled_text_maps_to_states_including_the_non_zero_exit_ones() {
        for (text, expected) in [
            ("enabled\n", Enabled::Enabled),
            ("enabled-runtime\n", Enabled::Enabled),
            ("disabled\n", Enabled::Disabled),
            ("linked\n", Enabled::Disabled),
            ("masked\n", Enabled::Masked),
            ("static\n", Enabled::Static),
            ("indirect\n", Enabled::Static),
            ("not-found\n", Enabled::NotFound),
            ("", Enabled::NotFound),
        ] {
            assert_eq!(classify_enabled(text).unwrap(), expected, "{text:?}");
        }
        assert!(classify_enabled("surprise").is_err());
    }

    #[test]
    fn fake_systemd_tracks_state_and_logs() {
        let fake = FakeSystemd::new();
        fake.seed(
            "chronyd.service",
            UnitSnapshot {
                enabled: Enabled::Enabled,
                active: false,
            },
        );
        fake.apply("chronyd.service", UnitAction::Start, false)
            .unwrap();
        assert!(fake.snapshot("chronyd.service").unwrap().active);
        fake.apply("chronyd.service", UnitAction::Disable, true)
            .unwrap();
        let snapshot = fake.snapshot("chronyd.service").unwrap();
        assert_eq!(snapshot.enabled, Enabled::Disabled);
        assert!(!snapshot.active);
        assert_eq!(fake.log.len(), 2);
    }

    #[test]
    fn unknown_unit_defaults_to_not_found() {
        let fake = FakeSystemd::new();
        let snapshot = fake.snapshot("nope.service").unwrap();
        assert_eq!(snapshot.enabled, Enabled::NotFound);
        assert!(!snapshot.active);
    }
}
