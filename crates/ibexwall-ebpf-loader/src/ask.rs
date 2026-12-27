// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: GPL-3.0-or-later

//! Ask mode (ADR-0035): the first packet of a flow from an app in Ask mode
//! waits in the NFQUEUE until the user answers through the core. The
//! bookkeeping is the `Broker` (pure, tested); the rest is the queue loop.
//!
//! Everything fails open: a flow nobody knows is accepted, a flow nobody
//! answered is released with the configured fallback after the timeout,
//! and with no listener at all the kernel's `bypass` accepts.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

/// What happens to a held flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Block,
}

impl Decision {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "allow" => Some(Self::Allow),
            "block" => Some(Self::Block),
            _ => None,
        }
    }
}

/// A packet to release and the mark it carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    pub packet: u32,
    pub mark: u32,
}

/// What the broker says about a packet that just arrived.
#[derive(Debug, PartialEq, Eq)]
pub enum Arrival {
    /// First packet of a flow: ask the user.
    New,
    /// The flow is already waiting (a retransmission): hold it too.
    Waiting,
    /// The flow was answered a moment ago: release at once.
    Answered(Decision),
}

enum Flow {
    Pending { held: Vec<Held>, since: Instant },
    Answered { decision: Decision, at: Instant },
}

/// How long an answered flow is remembered, for late retransmissions.
const REMEMBER: Duration = Duration::from_secs(60);

/// The process behind a flow: the eBPF hook recorded it under the flow's id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Who {
    pub pid: u32,
    pub cgroup_id: u64,
}

/// A flow is its id and the process that drew it: the id alone is 16 random
/// bits, and an answer remembered under it would reach any other process
/// that draws the same one.
type Key = (u16, Who);

pub struct Broker {
    flows: Mutex<HashMap<Key, Flow>>,
    settings: Mutex<(Duration, Decision)>,
}

impl Broker {
    pub fn new(timeout: Duration, fallback: Decision) -> Self {
        Self {
            flows: Mutex::new(HashMap::new()),
            settings: Mutex::new((timeout, fallback)),
        }
    }

    /// The core pushes these with every policy.
    pub fn configure(&self, timeout: Duration, fallback: Decision) {
        *self.settings.lock().expect("lock poisoned") = (timeout, fallback);
    }

    pub fn arrive(&self, id: u16, who: Who, held: Held, now: Instant) -> Arrival {
        let mut flows = self.flows.lock().expect("lock poisoned");
        flows.retain(|_, flow| match flow {
            Flow::Answered { at, .. } => now.duration_since(*at) < REMEMBER,
            Flow::Pending { .. } => true,
        });
        let key = (id, who);
        match flows.get_mut(&key) {
            Some(Flow::Pending { held: list, .. }) => {
                list.push(held);
                Arrival::Waiting
            }
            Some(Flow::Answered { decision, .. }) => Arrival::Answered(*decision),
            None => {
                flows.insert(
                    key,
                    Flow::Pending {
                        held: vec![held],
                        since: now,
                    },
                );
                Arrival::New
            }
        }
    }

    /// The user's answer: the packets to release (empty when the flow is
    /// not waiting, e.g. it already timed out).
    /// shortcut: the answer names the id only, so two flows that wait at once
    /// under the same id are both released by it; upgrade by carrying the pid
    /// and cgroup in the answer line.
    pub fn answer(&self, id: u16, decision: Decision, now: Instant) -> Vec<Held> {
        let mut flows = self.flows.lock().expect("lock poisoned");
        let waiting: Vec<Key> = flows
            .iter()
            .filter(|(key, flow)| key.0 == id && matches!(flow, Flow::Pending { .. }))
            .map(|(key, _)| *key)
            .collect();
        let mut released = Vec::new();
        for key in waiting {
            if let Some(Flow::Pending { held, .. }) =
                flows.insert(key, Flow::Answered { decision, at: now })
            {
                released.extend(held);
            }
        }
        released
    }

    /// Flows nobody answered in time get the fallback.
    pub fn expire(&self, now: Instant) -> Vec<(Decision, Vec<Held>)> {
        let (timeout, fallback) = *self.settings.lock().expect("lock poisoned");
        let mut flows = self.flows.lock().expect("lock poisoned");
        let due: Vec<Key> = flows
            .iter()
            .filter(|(_, flow)| {
                matches!(flow, Flow::Pending { since, .. } if now.duration_since(*since) >= timeout)
            })
            .map(|(key, _)| *key)
            .collect();
        let mut out = Vec::new();
        for key in due {
            if let Some(Flow::Pending { held, .. }) = flows.insert(
                key,
                Flow::Answered {
                    decision: fallback,
                    at: now,
                },
            ) {
                out.push((fallback, held));
            }
        }
        out
    }
}

/// The queue and the broker, shared with the thread that reads answers.
pub struct Ask {
    queue: ibexwall_nfq::Queue,
    broker: Broker,
    /// What a full queue should do: accept the overflow when the fallback
    /// is allow, drop it when it is block (ADR-0047). Applied by the thread
    /// that reads the queue.
    fail_open: std::sync::atomic::AtomicBool,
}

fn refused_mark(mark: u32) -> u32 {
    (mark & 0xff00_0000) | ibexwall_net_common::REFUSED_MARK_VALUE | (mark & 0xffff)
}

impl Ask {
    fn release(&self, decision: Decision, held: &[Held]) {
        for packet in held {
            let mark = (decision == Decision::Block).then(|| refused_mark(packet.mark));
            let _ = self
                .queue
                .verdict(packet.packet, ibexwall_nfq::Verdict::Accept, mark);
        }
    }

    /// An answer from the user (through the core).
    pub fn answer(&self, id: u16, decision: Decision) {
        let held = self.broker.answer(id, decision, Instant::now());
        self.release(decision, &held);
    }

    pub fn configure(&self, timeout: Duration, fallback: Decision) {
        self.broker.configure(timeout, fallback);
        self.fail_open.store(
            fallback == Decision::Allow,
            std::sync::atomic::Ordering::SeqCst,
        );
    }
}

/// A flow as the eBPF hook recorded it.
pub struct Flow4 {
    pub pid: u32,
    pub cgroup_id: u64,
}

/// Binds the queue and serves it on a thread of its own. `ask_user` is
/// called once per new flow with its pid, cgroup id, id and destination;
/// the answer comes back through [`Ask::answer`].
pub fn start(
    flows: aya::maps::HashMap<aya::maps::MapData, u32, [u8; ibexwall_net_common::ASK_FLOW_LEN]>,
    ask_user: impl Fn(u16, Flow4, Option<ibexwall_nfq::Destination>) + Send + 'static,
) -> Result<Arc<Ask>> {
    // The default fallback is allow, so a full queue starts fail-open.
    let queue = ibexwall_nfq::Queue::open(ibexwall_net_common::ASK_QUEUE, true)
        .context("binding the Ask queue (needs CAP_NET_ADMIN)")?;
    let ask = Arc::new(Ask {
        queue,
        broker: Broker::new(Duration::from_secs(30), Decision::Allow),
        fail_open: std::sync::atomic::AtomicBool::new(true),
    });
    eprintln!(
        "ibexwall-ebpf-loader: Ask queue {} bound",
        ibexwall_net_common::ASK_QUEUE
    );
    let serving = Arc::clone(&ask);
    std::thread::spawn(move || {
        let mut fail_open = true;
        loop {
            let wanted = serving.fail_open.load(std::sync::atomic::Ordering::SeqCst);
            if wanted != fail_open {
                eprintln!("ibexwall-ebpf-loader: ask queue fail_open -> {wanted}");
                match serving.queue.set_fail_open(wanted) {
                    Ok(()) => fail_open = wanted,
                    Err(error) => eprintln!(
                        "ibexwall-ebpf-loader: changing what a full Ask queue does failed: {error}"
                    ),
                }
            }
            let packets = match serving.queue.recv(Duration::from_millis(250)) {
                Ok(packets) => packets,
                // Only an error that cannot heal gets here (the nfq crate
                // rides out EINTR and ENOBUFS). Without this thread the
                // queue fails open silently, so end the process loudly and
                // let systemd restart it.
                Err(error) => {
                    eprintln!("ibexwall-ebpf-loader: ask queue failed, exiting: {error}");
                    std::process::exit(1);
                }
            };
            for packet in packets {
                let id = (packet.mark & 0xffff) as u16;
                let Some(flow) = flows.get(&u32::from(id), 0).ok() else {
                    // Unknown: the network stays open.
                    let _ = serving
                        .queue
                        .verdict(packet.id, ibexwall_nfq::Verdict::Accept, None);
                    continue;
                };
                let held = Held {
                    packet: packet.id,
                    mark: packet.mark,
                };
                let who = Flow4 {
                    pid: u32::from_le_bytes(flow[..4].try_into().expect("four bytes")),
                    cgroup_id: u64::from_le_bytes(flow[4..12].try_into().expect("eight bytes")),
                };
                let owner = Who {
                    pid: who.pid,
                    cgroup_id: who.cgroup_id,
                };
                match serving.broker.arrive(id, owner, held, Instant::now()) {
                    Arrival::New => ask_user(id, who, packet.destination()),
                    Arrival::Waiting => {}
                    Arrival::Answered(decision) => serving.release(decision, &[held]),
                }
            }
            for (decision, held) in serving.broker.expire(Instant::now()) {
                serving.release(decision, &held);
            }
        }
    });
    Ok(ask)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WHO: Who = Who {
        pid: 100,
        cgroup_id: 1,
    };

    fn held(packet: u32) -> Held {
        Held {
            packet,
            mark: 0x0001_0007,
        }
    }

    #[test]
    fn the_first_packet_asks_and_a_retransmission_waits_with_it() {
        let broker = Broker::new(Duration::from_secs(30), Decision::Allow);
        let now = Instant::now();
        assert_eq!(broker.arrive(7, WHO, held(1), now), Arrival::New);
        assert_eq!(broker.arrive(7, WHO, held(2), now), Arrival::Waiting);
        let released = broker.answer(7, Decision::Block, now);
        assert_eq!(released, vec![held(1), held(2)]);
        // A late retransmission gets the same answer at once.
        assert_eq!(
            broker.arrive(7, WHO, held(3), now),
            Arrival::Answered(Decision::Block)
        );
    }

    #[test]
    fn flows_are_independent() {
        let broker = Broker::new(Duration::from_secs(30), Decision::Allow);
        let now = Instant::now();
        assert_eq!(broker.arrive(1, WHO, held(1), now), Arrival::New);
        assert_eq!(broker.arrive(2, WHO, held(2), now), Arrival::New);
        assert_eq!(broker.answer(2, Decision::Allow, now), vec![held(2)]);
        assert_eq!(broker.answer(1, Decision::Block, now), vec![held(1)]);
    }

    #[test]
    fn an_answer_for_nothing_waiting_releases_nothing() {
        let broker = Broker::new(Duration::from_secs(30), Decision::Allow);
        let now = Instant::now();
        assert!(broker.answer(9, Decision::Block, now).is_empty());
        broker.arrive(9, WHO, held(1), now);
        assert_eq!(broker.answer(9, Decision::Allow, now).len(), 1);
        // Answering twice does not release twice.
        assert!(broker.answer(9, Decision::Block, now).is_empty());
    }

    #[test]
    fn an_unanswered_flow_gets_the_fallback_after_the_timeout() {
        let broker = Broker::new(Duration::from_secs(10), Decision::Block);
        let start = Instant::now();
        broker.arrive(5, WHO, held(1), start);
        assert!(broker.expire(start + Duration::from_secs(9)).is_empty());
        let due = broker.expire(start + Duration::from_secs(10));
        assert_eq!(due, vec![(Decision::Block, vec![held(1)])]);
        // Only once.
        assert!(broker.expire(start + Duration::from_secs(11)).is_empty());
        // A late answer from the user changes nothing.
        assert!(broker.answer(5, Decision::Allow, start).is_empty());
    }

    #[test]
    fn the_core_can_change_the_timeout_and_fallback() {
        let broker = Broker::new(Duration::from_secs(60), Decision::Allow);
        let start = Instant::now();
        broker.arrive(5, WHO, held(1), start);
        broker.configure(Duration::from_secs(1), Decision::Block);
        let due = broker.expire(start + Duration::from_secs(1));
        assert_eq!(due[0].0, Decision::Block);
    }

    #[test]
    fn answered_flows_are_forgotten_after_a_while() {
        let broker = Broker::new(Duration::from_secs(30), Decision::Allow);
        let start = Instant::now();
        broker.arrive(5, WHO, held(1), start);
        broker.answer(5, Decision::Allow, start);
        // The same id again, long after: a new flow, asked again.
        assert_eq!(
            broker.arrive(5, WHO, held(2), start + REMEMBER + Duration::from_secs(1)),
            Arrival::New
        );
    }

    /// The id is 16 random bits, so two processes can draw the same one. What
    /// one was answered is not what the other is told, and while one waits the
    /// other is a question of its own.
    #[test]
    fn a_flow_that_draws_an_answered_id_is_asked_again() {
        let broker = Broker::new(Duration::from_secs(30), Decision::Allow);
        let now = Instant::now();
        let other = Who {
            pid: 200,
            cgroup_id: 2,
        };
        assert_eq!(broker.arrive(5, WHO, held(1), now), Arrival::New);
        broker.answer(5, Decision::Block, now);
        // The same process retransmitting is answered at once.
        assert_eq!(
            broker.arrive(5, WHO, held(2), now),
            Arrival::Answered(Decision::Block)
        );
        // Another process with the same id is not.
        assert_eq!(broker.arrive(5, other, held(3), now), Arrival::New);
        // Nor is the same pid in another cgroup.
        let moved = Who {
            cgroup_id: 3,
            ..WHO
        };
        assert_eq!(broker.arrive(5, moved, held(4), now), Arrival::New);
    }

    #[test]
    fn two_flows_with_one_id_wait_as_two_questions() {
        let broker = Broker::new(Duration::from_secs(30), Decision::Allow);
        let now = Instant::now();
        let other = Who {
            pid: 200,
            cgroup_id: 2,
        };
        assert_eq!(broker.arrive(5, WHO, held(1), now), Arrival::New);
        assert_eq!(broker.arrive(5, other, held(2), now), Arrival::New);
        // Each flow's retransmissions still wait with it.
        assert_eq!(broker.arrive(5, other, held(3), now), Arrival::Waiting);
    }

    #[test]
    fn decisions_parse_only_known_words() {
        assert_eq!(Decision::parse("allow"), Some(Decision::Allow));
        assert_eq!(Decision::parse("block"), Some(Decision::Block));
        assert_eq!(Decision::parse("deny"), None);
        assert_eq!(refused_mark(0xab01_0007), 0xab02_0007);
    }
}
