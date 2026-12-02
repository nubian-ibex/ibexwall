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

pub struct Harvest {
    map: PerCpuHashMap<MapData, u64, Totals>,
    /// What the core has been told about.
    seen: HashMap<u64, Totals>,
    /// What the last read found, to become `seen` once it is delivered.
    latest: HashMap<u64, Totals>,
}

impl Harvest {
    pub fn take(ebpf: &mut aya::Ebpf) -> Result<Self> {
        let map = ebpf
            .take_map(FLOWS_MAP)
            .with_context(|| format!("map {FLOWS_MAP} not found"))?;
        Ok(Self {
            map: PerCpuHashMap::try_from(map)?,
            seen: HashMap::new(),
            latest: HashMap::new(),
        })
    }

    /// What every socket moved since the last delivery, as `(cookie, sent,
    /// received)`; sockets that moved nothing are left out. Call
    /// [`Self::delivered`] once the core has it: until then the same bytes
    /// are reported again, so a core that is away loses none.
    pub fn read(&mut self) -> Result<Vec<(u64, u64, u64)>> {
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
        let changes = deltas(&self.seen, &now);
        self.latest = now;
        Ok(changes)
    }

    pub fn delivered(&mut self) {
        self.seen = std::mem::take(&mut self.latest);
    }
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

/// The lines the core reads: `{"traffic":[[cookie,sent,received],...]}`.
pub fn lines(changes: &[(u64, u64, u64)]) -> Vec<String> {
    changes
        .chunks(PER_LINE)
        .map(|chunk| serde_json::json!({ "traffic": chunk }).to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(entries: &[(u64, u64, u64)]) -> HashMap<u64, Totals> {
        entries.iter().map(|(c, tx, rx)| (*c, [*tx, *rx])).collect()
    }

    /// One read and its delivery, as the loop does them.
    fn step(seen: &mut HashMap<u64, Totals>, now: &[(u64, u64, u64)]) -> Vec<(u64, u64, u64)> {
        let now = map(now);
        let mut out = deltas(seen, &now);
        out.sort_unstable();
        *seen = now;
        out
    }

    #[test]
    fn a_read_gives_what_moved_since_the_last() {
        let mut seen = HashMap::new();
        assert_eq!(
            step(&mut seen, &[(1, 100, 50), (2, 0, 0)]),
            vec![(1, 100, 50)]
        );
        assert_eq!(
            step(&mut seen, &[(1, 130, 50), (2, 7, 0), (3, 1, 1)]),
            vec![(1, 30, 0), (2, 7, 0), (3, 1, 1)]
        );
        assert!(step(&mut seen, &[(1, 130, 50), (2, 7, 0), (3, 1, 1)]).is_empty());
    }

    #[test]
    fn bytes_not_delivered_are_reported_again() {
        let mut seen = HashMap::new();
        step(&mut seen, &[(1, 100, 0)]);
        // The next read finds 30 more but is not delivered: nothing is
        // marked seen, so the read after it carries both.
        assert_eq!(deltas(&seen, &map(&[(1, 130, 0)])), vec![(1, 30, 0)]);
        assert_eq!(deltas(&seen, &map(&[(1, 150, 0)])), vec![(1, 50, 0)]);
    }

    #[test]
    fn a_socket_that_left_and_came_back_starts_over() {
        let mut seen = HashMap::new();
        step(&mut seen, &[(1, 1000, 1000)]);
        // Evicted, then made again with the same cookie: smaller totals.
        assert_eq!(step(&mut seen, &[(1, 40, 10)]), vec![(1, 40, 10)]);
        // Gone for a read, then back: counted from zero, not from before.
        step(&mut seen, &[]);
        assert_eq!(step(&mut seen, &[(1, 5, 0)]), vec![(1, 5, 0)]);
    }

    #[test]
    fn lines_are_split_and_carry_the_cookie_first() {
        let changes: Vec<_> = (0..PER_LINE as u64 + 1).map(|i| (i, 1, 2)).collect();
        let out = lines(&changes);
        assert_eq!(out.len(), 2);
        assert!(
            out[0].starts_with(r#"{"traffic":[[0,1,2],"#),
            "{}",
            &out[0][..40]
        );
        assert_eq!(out[1], r#"{"traffic":[[512,1,2]]}"#);
    }
}
