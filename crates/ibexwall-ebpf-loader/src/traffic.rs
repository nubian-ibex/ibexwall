// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: GPL-3.0-or-later

//! Reads the per socket byte counters the cgroup programs keep (ADR-0053)
//! and turns them into what happened since the last read. The programs only
//! add; what a socket sent between two reads is the difference.

use std::collections::HashMap;

use anyhow::{Context, Result};
use aya::maps::{MapData, PerCpuHashMap};
use ibexwall_net_common::FLOWS_MAP;

/// How often the counters are read. Sockets that open and close inside one
/// interval stay in the map (it is an LRU) until it fills.
pub const INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

/// Entries per line to the core, so one line stays small.
const PER_LINE: usize = 512;

/// `[sent, received]` as the kernel keeps them.
type Totals = [u64; 2];

/// What the core has been told, and what the last read found: the part of the
/// harvest that does not touch the kernel, so it can be tested.
#[derive(Default)]
struct Ledger {
    /// What the core has been told about.
    seen: HashMap<u64, Totals>,
    /// What the last read found; a socket becomes `seen` once its change is
    /// delivered.
    latest: HashMap<u64, Totals>,
}

type Change = (u64, u64, u64);

impl Ledger {
    /// What every socket moved since the last delivery. Until a change is
    /// marked delivered it is reported again, so a core that is away loses
    /// none.
    fn plan(&mut self, now: HashMap<u64, Totals>) -> Vec<Change> {
        let changes = deltas(&self.seen, &now);
        self.latest = now;
        changes
    }

    /// The core has these: only their sockets move on. A chunk that failed
    /// stays unseen, so the next plan carries it, and nothing of a chunk
    /// that went is sent twice.
    fn delivered(&mut self, chunk: &[Change]) {
        for (cookie, _, _) in chunk {
            if let Some(total) = self.latest.get(cookie) {
                self.seen.insert(*cookie, *total);
            }
        }
    }

    /// After a full delivery: a socket that left the map is forgotten.
    fn settle(&mut self) {
        let latest = &self.latest;
        self.seen.retain(|cookie, _| latest.contains_key(cookie));
    }
}

pub struct Harvest {
    map: PerCpuHashMap<MapData, u64, Totals>,
    ledger: Ledger,
}

impl Harvest {
    pub fn take(ebpf: &mut aya::Ebpf) -> Result<Self> {
        let map = ebpf
            .take_map(FLOWS_MAP)
            .with_context(|| format!("map {FLOWS_MAP} not found"))?;
        Ok(Self {
            map: PerCpuHashMap::try_from(map)?,
            ledger: Ledger::default(),
        })
    }

    /// Reads the counters and sends each chunk of what changed through
    /// `send`, which says whether the line left. Stops at the first chunk
    /// that did not.
    pub fn send_changes(&mut self, send: &mut dyn FnMut(&str) -> bool) -> Result<()> {
        let mut now = HashMap::new();
        for entry in self.map.iter() {
            let (cookie, cpus) = entry?;
            let mut total = [0u64; 2];
            for cpu in cpus.iter() {
                total[0] = total[0].saturating_add(cpu[0]);
                total[1] = total[1].saturating_add(cpu[1]);
            }
            now.insert(cookie, total);
        }
        let changes = self.ledger.plan(now);
        if deliver(&mut self.ledger, &changes, send) {
            self.ledger.settle();
        }
        Ok(())
    }
}

/// Sends the changes chunk by chunk; true when every chunk went.
fn deliver(ledger: &mut Ledger, changes: &[Change], send: &mut dyn FnMut(&str) -> bool) -> bool {
    for chunk in changes.chunks(PER_LINE) {
        let line = serde_json::json!({ "traffic": chunk }).to_string();
        if !send(&line) {
            return false;
        }
        ledger.delivered(chunk);
    }
    true
}

/// The differences between `now` and what was seen. A socket that left the
/// map is forgotten, and a counter that went down (the entry was evicted and
/// made again) starts over.
fn deltas(seen: &HashMap<u64, Totals>, now: &HashMap<u64, Totals>) -> Vec<(u64, u64, u64)> {
    let mut out = Vec::new();
    for (cookie, total) in now {
        let before = seen.get(cookie).copied().unwrap_or([0, 0]);
        let sent = if total[0] >= before[0] {
            total[0] - before[0]
        } else {
            total[0]
        };
        let received = if total[1] >= before[1] {
            total[1] - before[1]
        } else {
            total[1]
        };
        if sent != 0 || received != 0 {
            out.push((*cookie, sent, received));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(entries: &[(u64, u64, u64)]) -> HashMap<u64, Totals> {
        entries.iter().map(|(c, tx, rx)| (*c, [*tx, *rx])).collect()
    }

    #[test]
    fn a_read_gives_what_moved_since_the_last() {
        let mut ledger = Ledger::default();
        let mut step = |now: &[(u64, u64, u64)]| {
            let mut changes = ledger.plan(map(now));
            changes.sort_unstable();
            ledger.delivered(&changes);
            ledger.settle();
            changes
        };
        assert_eq!(step(&[(1, 100, 50), (2, 0, 0)]), vec![(1, 100, 50)]);
        assert_eq!(
            step(&[(1, 130, 50), (2, 7, 0), (3, 1, 1)]),
            vec![(1, 30, 0), (2, 7, 0), (3, 1, 1)]
        );
        assert!(step(&[(1, 130, 50), (2, 7, 0), (3, 1, 1)]).is_empty());
    }

    #[test]
    fn bytes_not_delivered_are_reported_again() {
        let mut ledger = Ledger::default();
        let first = ledger.plan(map(&[(1, 100, 0)]));
        ledger.delivered(&first);
        // 30 more arrive but nobody takes them: the next read carries both.
        assert_eq!(ledger.plan(map(&[(1, 130, 0)])), vec![(1, 30, 0)]);
        assert_eq!(ledger.plan(map(&[(1, 150, 0)])), vec![(1, 50, 0)]);
    }

    #[test]
    fn a_failed_second_chunk_does_not_send_the_first_again() {
        let mut ledger = Ledger::default();
        let now: Vec<_> = (0..PER_LINE as u64 + 3).map(|i| (i, 10, 0)).collect();
        let changes = ledger.plan(map(&now));
        let mut sent = 0;
        // The first chunk goes, the second does not.
        let went = deliver(&mut ledger, &changes, &mut |_| {
            sent += 1;
            sent == 1
        });
        assert!(!went);
        // Next read: only the sockets of the failed chunk are still owed.
        let again = ledger.plan(map(&now));
        assert_eq!(again.len(), changes.len() - PER_LINE);
        let mut lines = Vec::new();
        assert!(deliver(&mut ledger, &again, &mut |l| {
            lines.push(l.to_string());
            true
        }));
        assert_eq!(lines.len(), 1);
    }

    #[test]
    fn a_socket_that_left_and_came_back_starts_over() {
        let mut ledger = Ledger::default();
        let mut step = |now: &[(u64, u64, u64)]| {
            let changes = ledger.plan(map(now));
            ledger.delivered(&changes);
            ledger.settle();
            changes
        };
        step(&[(1, 1000, 1000)]);
        // Evicted, then made again with the same cookie: smaller totals.
        assert_eq!(step(&[(1, 40, 10)]), vec![(1, 40, 10)]);
        // Gone for a read, then back: counted from zero, not from before.
        step(&[]);
        assert_eq!(step(&[(1, 5, 0)]), vec![(1, 5, 0)]);
    }

    #[test]
    fn lines_are_split_and_carry_the_cookie_first() {
        let mut ledger = Ledger::default();
        let now: Vec<_> = (0..PER_LINE as u64 + 1).map(|i| (i, 1, 2)).collect();
        let changes = ledger.plan(map(&now));
        let mut lines = Vec::new();
        deliver(&mut ledger, &changes, &mut |l| {
            lines.push(l.to_string());
            true
        });
        assert_eq!(lines.len(), 2);
        assert!(
            lines[0].starts_with(r#"{"traffic":[["#),
            "{}",
            &lines[0][..30]
        );
        assert!(lines[1].contains("]]}"));
    }
}
