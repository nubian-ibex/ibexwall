// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: GPL-2.0-only OR MIT

//! The connect monitor: one eBPF program per address family at the
//! cgroup/connect hooks. Monitor only: it records and always allows.

#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext as _,
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_probe_read_kernel, bpf_probe_read_kernel_str_bytes,
    },
    macros::{cgroup_skb, cgroup_sock_addr, map, raw_tracepoint, tracepoint},
    maps::{HashMap, LruHashMap, LruPerCpuHashMap, RingBuf},
    programs::{RawTracePointContext, SkBuffContext, SockAddrContext, TracePointContext},
};
use ibexwall_net_common::{ConnectEvent, EVENT_LEN, EXE_LEN, verdict};

// The map name is "IBEXWALL_CONNECTS" in the macro below (it needs a
// literal) and EVENTS_MAP on the loader side; keep them in sync.

#[map(name = "IBEXWALL_CONNECTS")]
static mut EVENTS: RingBuf = RingBuf::with_byte_size(1 << 20, 0);

/// pid to the path it was executed with. A plain table: an LRU one lost the
/// entry of a program that had been quiet while others exec'd, and a blocked
/// program then connected under the default. An entry is made at exec,
/// copied to the child at fork and dropped when its task exits, so a pid the
/// kernel reuses starts clean. The size is the room for every live task.
#[map(name = "IBEXWALL_EXES")]
static mut EXES: HashMap<u32, [u8; EXE_LEN]> = HashMap::with_max_entries(65536, 0);

/// Bytes per socket, `[sent, received]` per CPU, keyed by the socket cookie
/// (ADR-0053). LRU: a socket that went quiet ages out without a close hook;
/// the loader reads the totals every few seconds, before that happens.
#[map(name = "IBEXWALL_FLOWS")]
static mut FLOWS: LruPerCpuHashMap<u64, [u64; 2]> = LruPerCpuHashMap::with_max_entries(16384, 0);

/// Starts counting the socket the hook is looking at, and says whether it
/// is a new one. Loopback is not network traffic. Never fails the call.
fn track(ctx: &SockAddrContext, family: u8, cookie: u64) -> bool {
    let addr = unsafe { &*ctx.sock_addr };
    let loopback = if family == 4 {
        addr.user_ip4.to_ne_bytes()[0] == 127
    } else {
        addr.user_ip6[..3] == [0, 0, 0] && addr.user_ip6[3] == 1u32.to_be()
    };
    if loopback {
        return false;
    }
    let flows = unsafe { &*core::ptr::addr_of!(FLOWS) };
    // BPF_NOEXIST: a socket that connects or sends again keeps its counters.
    flows.insert(&cookie, &[0, 0], 1).is_ok()
}

fn cookie_of(ctx: &SockAddrContext) -> u64 {
    // SAFETY: the helper reads the socket behind the context.
    unsafe { aya_ebpf::helpers::generated::bpf_get_socket_cookie(ctx.sock_addr.cast()) }
}

/// Adds the packet's length to its socket's counter, if the socket is
/// tracked. Always lets the packet through.
fn count(ctx: &SkBuffContext, direction: usize) -> i32 {
    // SAFETY: the helper reads the socket behind the buffer.
    let cookie = unsafe { aya_ebpf::helpers::generated::bpf_get_socket_cookie(ctx.as_ptr()) };
    let flows = unsafe { &*core::ptr::addr_of!(FLOWS) };
    if let Some(value) = flows.get_ptr_mut(&cookie) {
        // SAFETY: the pointer is this CPU's slot, valid for the program.
        unsafe { (*value)[direction] += u64::from(ctx.len()) };
    }
    1
}

#[cgroup_skb(egress)]
pub fn ibexwall_egress(ctx: SkBuffContext) -> i32 {
    count(&ctx, 0)
}

#[cgroup_skb(ingress)]
pub fn ibexwall_ingress(ctx: SkBuffContext) -> i32 {
    count(&ctx, 1)
}

/// Offset of `linux_binprm.filename`, which the loader reads from the
/// running kernel's BTF before it attaches `ibexwall_exec_raw`.
#[map(name = "IBEXWALL_BPRM_FILENAME")]
static mut BPRM_FILENAME: aya_ebpf::maps::Array<u32> =
    aya_ebpf::maps::Array::with_max_entries(1, 0);

/// Exe rules as a fixed array: the hook walks it (no map iteration in
/// eBPF) and compares the path the exec tracepoint recorded for this pid.
/// This closes the first-connect race a pid-keyed map would have.
#[map(name = "IBEXWALL_EXE_RULES")]
static mut EXE_RULES: aya_ebpf::maps::Array<[u8; ibexwall_net_common::EXE_RULE_LEN]> =
    aya_ebpf::maps::Array::with_max_entries(EXE_RULES_MAX_U32, 0);

/// The array bound, as the hook's loop needs it.
const EXE_RULES_MAX_U32: u32 = ibexwall_net_common::EXE_RULES_MAX as u32;

/// What one slot of the rules array says about a path.
enum Slot {
    /// Rules are packed from slot 0: a free slot ends the walk.
    Free,
    Miss,
    Hit(u8),
}

/// Checks the rule in `slot` against `path` in place: no copy of the rule
/// on the 512-byte stack.
fn exe_rule_slot(slot: u32, path: &[u8]) -> Slot {
    // SAFETY: static map access; the reference lives for the program.
    let rules = unsafe { &*core::ptr::addr_of!(EXE_RULES) };
    let Some(bytes) = rules.get(slot) else {
        return Slot::Free;
    };
    if bytes[1] == 0 {
        return Slot::Free;
    }
    match ibexwall_net_common::ExeRule::verdict_if_wire_matches(bytes.as_slice(), path) {
        Some(verdict) => Slot::Hit(verdict),
        None => Slot::Miss,
    }
}

/// The verdict for this call: the cgroup's rule, else the first exe rule
/// whose prefix matches the path the exec tracepoint recorded for this
/// pid, else the default. An absent entry is allow (fail open).
fn verdict_for(pid: u32, cgroup_id: u64) -> u8 {
    // SAFETY: static map access; the key is a value we just built.
    let cgroups = unsafe { &*core::ptr::addr_of!(CGROUP_POLICY) };
    // SAFETY: map lookup with an owned key.
    if let Some(rule) = unsafe { cgroups.get(&cgroup_id) } {
        return *rule;
    }
    // SAFETY: static map access.
    let exes = unsafe { &*core::ptr::addr_of!(EXES) };
    // SAFETY: map lookup with an owned key.
    if let Some(path) = unsafe { exes.get(&pid) } {
        for slot in 0..EXE_RULES_MAX_U32 {
            match exe_rule_slot(slot, path.as_slice()) {
                Slot::Free => break,
                Slot::Hit(found) => return found,
                Slot::Miss => {}
            }
        }
    }
    // SAFETY: static map access.
    let defaults = unsafe { &*core::ptr::addr_of!(DEFAULTS) };
    defaults.get(0).copied().unwrap_or(verdict::ALLOW)
}

/// Verdict per cgroup id (Flatpak scopes, containers, services): stable
/// for the life of the cgroup, so no race at process start.
#[map(name = "IBEXWALL_CGROUP_POLICY")]
static mut CGROUP_POLICY: LruHashMap<u64, u8> = LruHashMap::with_max_entries(4096, 0);

/// The profile default, one entry: allow unless a profile says otherwise.
#[map(name = "IBEXWALL_DEFAULTS")]
static mut DEFAULTS: aya_ebpf::maps::Array<u8> =
    aya_ebpf::maps::Array::with_max_entries(1, 0);

/// Offset of the `__data_loc` filename in `sched_process_exec`, after the
/// 8-byte common header (stable: see the tracepoint's `format` file).
const EXEC_FILENAME_AT: usize = 8;

#[tracepoint]
pub fn ibexwall_exec(ctx: TracePointContext) -> u32 {
    let _ = remember_exec(&ctx);
    0
}

fn remember_exec(ctx: &TracePointContext) -> Result<(), i32> {
    // SAFETY: reads the u32 __data_loc word the kernel placed at a fixed
    // offset of the tracepoint record.
    let data_loc: u32 = unsafe { ctx.read_at(EXEC_FILENAME_AT) }?;
    // The low 16 bits are the string's offset from the record start.
    let offset = (data_loc & 0xffff) as usize;
    // SAFETY: the offset is bounded by the 16-bit mask.
    remember(unsafe { (ctx.as_ptr() as *const u8).add(offset) })
}

/// The same record from the raw tracepoint, which attaches through `bpf()`
/// and so works where the kernel refuses `perf_event_open` (ADR-0052).
/// Its arguments are the task, the old pid and the `linux_binprm`.
#[raw_tracepoint(tracepoint = "sched_process_exec")]
pub fn ibexwall_exec_raw(ctx: RawTracePointContext) -> i32 {
    let _ = remember_exec_raw(&ctx);
    0
}

fn remember_exec_raw(ctx: &RawTracePointContext) -> Result<(), i32> {
    // SAFETY: static map access.
    let offsets = unsafe { &*core::ptr::addr_of!(BPRM_FILENAME) };
    let offset = *offsets.get(0).ok_or(0)? as usize;
    let binprm: *const u8 = ctx.arg(2);
    // SAFETY: a helper-checked read of the pointer at the offset the loader
    // took from this kernel's own BTF.
    let filename =
        unsafe { bpf_probe_read_kernel(binprm.wrapping_add(offset).cast::<*const u8>()) }?;
    remember(filename)
}

/// The task that exits takes its entry with it. The key is the thread id:
/// for a thread that is not the group's leader it is an entry `inherit`
/// made for it, and for the leader it is the process's own.
/// shortcut: a leader that exits while its threads run drops the process's
/// entry early (the default then applies); upgrade with a group-dead check.
fn forget_exit() {
    let tid = bpf_get_current_pid_tgid() as u32;
    // SAFETY: static map access.
    let exes = unsafe { &*core::ptr::addr_of!(EXES) };
    let _ = exes.remove(&tid);
}

#[tracepoint]
pub fn ibexwall_exit(_ctx: TracePointContext) -> u32 {
    forget_exit();
    0
}

/// The same hook through `bpf()`, for the kernels that refuse the classic
/// one (ADR-0052). It needs nothing from the record: the task is current.
#[raw_tracepoint(tracepoint = "sched_process_exit")]
pub fn ibexwall_exit_raw(_ctx: RawTracePointContext) -> i32 {
    forget_exit();
    0
}

/// The child starts as its parent's program: a process that forks without
/// exec'ing (a worker pool, a subshell) is the same program until it execs.
/// The parent is the current task; a thread gets an entry too, which its
/// exit removes.
fn inherit(child: u32) {
    let parent = (bpf_get_current_pid_tgid() >> 32) as u32;
    // SAFETY: static map access.
    let exes = unsafe { &*core::ptr::addr_of!(EXES) };
    // SAFETY: map lookup with an owned key; the value is copied out before
    // the map is written.
    let Some(path) = (unsafe { exes.get(&parent) }).copied() else {
        return;
    };
    let _ = exes.insert(&child, &path, 0);
}

/// Offset of `child_pid` in the `sched_process_fork` record, after the
/// 8-byte header, the parent's 16-byte comm and its pid, and the child's
/// 16-byte comm (stable: see the tracepoint's `format` file).
const FORK_CHILD_AT: usize = 44;

#[tracepoint]
pub fn ibexwall_fork(ctx: TracePointContext) -> u32 {
    // SAFETY: reads a u32 at a fixed offset of the tracepoint record.
    if let Ok(child) = unsafe { ctx.read_at::<u32>(FORK_CHILD_AT) } {
        inherit(child);
    }
    0
}

/// Offset of `task_struct.pid`, read by the loader from the running
/// kernel's BTF like the one for `linux_binprm.filename`.
#[map(name = "IBEXWALL_TASK_PID")]
static mut TASK_PID: aya_ebpf::maps::Array<u32> = aya_ebpf::maps::Array::with_max_entries(1, 0);

/// The raw tracepoint's arguments are the parent task and the child task.
#[raw_tracepoint(tracepoint = "sched_process_fork")]
pub fn ibexwall_fork_raw(ctx: RawTracePointContext) -> i32 {
    let _ = fork_raw(&ctx);
    0
}

fn fork_raw(ctx: &RawTracePointContext) -> Result<(), i32> {
    // SAFETY: static map access.
    let offsets = unsafe { &*core::ptr::addr_of!(TASK_PID) };
    let offset = *offsets.get(0).ok_or(0)? as usize;
    let child: *const u8 = ctx.arg(1);
    // SAFETY: a helper-checked read at the offset taken from this kernel's BTF.
    let pid: u32 = unsafe { bpf_probe_read_kernel(child.wrapping_add(offset).cast::<u32>()) }?;
    inherit(pid);
    Ok(())
}

/// Stores the NUL terminated path at `filename` for the current process.
fn remember(filename: *const u8) -> Result<(), i32> {
    let mut path = [0u8; EXE_LEN];
    // SAFETY: the read is checked by the helper; the destination is our
    // stack buffer.
    unsafe { bpf_probe_read_kernel_str_bytes(filename, &mut path) }?;
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let exes = unsafe { &*core::ptr::addr_of!(EXES) };
    exes.insert(&pid, &path, 0)
}

/// A cgroup/connect program lets the call proceed when it returns 1 and
/// fails it with EPERM when it returns 0. This monitor only observes, so
/// it returns 1 on every path, including when recording fails.
const ALLOW: i32 = 1;

#[cgroup_sock_addr(connect4)]
pub fn ibexwall_connect4(ctx: SockAddrContext) -> i32 {
    decide(&ctx, 4)
}

#[cgroup_sock_addr(connect6)]
pub fn ibexwall_connect6(ctx: SockAddrContext) -> i32 {
    decide(&ctx, 6)
}

/// UDP without connect() (DNS, QUIC) goes through sendmsg: the same
/// verdict, no event per datagram (that would flood the ring buffer).
#[cgroup_sock_addr(sendmsg4)]
pub fn ibexwall_sendmsg4(ctx: SockAddrContext) -> i32 {
    decide_only(&ctx, 4)
}

#[cgroup_sock_addr(sendmsg6)]
pub fn ibexwall_sendmsg6(ctx: SockAddrContext) -> i32 {
    decide_only(&ctx, 6)
}

/// Flow id to the process that made it, for the Ask queue: the packet
/// carries only the mark, and the mark carries the id. The size is the
/// whole 16-bit id space, so a held flow's entry is never evicted: an
/// eviction made the queue verdict its packet "unknown" and accept it
/// unasked (the flood test found ~2% of 5000 leaking this way).
/// shortcut: two flows can still draw the same id (birthday over 65536);
/// an answer then releases both, and the fallback decides for both.
/// Upgrade: derive the id from the flow tuple instead of prandom.
#[map(name = "IBEXWALL_ASK_FLOWS")]
static mut ASK_FLOWS: LruHashMap<u32, [u8; ibexwall_net_common::ASK_FLOW_LEN]> =
    LruHashMap::with_max_entries(65536, 0);

const SOL_SOCKET: i32 = 1;
const SO_MARK: i32 = 36;

/// Marks the socket so nftables queues its first packet, and records who
/// it is. Best effort: a failure leaves the connection unmarked, which
/// means allowed (fail open).
fn mark_for_ask(ctx: &SockAddrContext, pid: u32, cgroup_id: u64) {
    use ibexwall_net_common::{ASK_MARK_VALUE};
    let sock = ctx.sock_addr as *mut core::ffi::c_void;
    let mut current: u32 = 0;
    // SAFETY: helper calls with a stack buffer of the stated length.
    unsafe {
        aya_ebpf::helpers::generated::bpf_getsockopt(
            sock,
            SOL_SOCKET,
            SO_MARK,
            &mut current as *mut u32 as *mut core::ffi::c_void,
            4,
        );
    }
    // A socket that already carries a mark of its own belongs to something
    // that routes by it (a VPN client's bypass, a container runtime). The
    // rewrite below would replace it, and the socket keeps the new one for
    // life, so its traffic would go the wrong way: it is not asked.
    // shortcut: such a program is never asked, whatever its mode says.
    if current & 0x00ff_ffff != 0 {
        return;
    }
    // SAFETY: plain helper call.
    let id = unsafe { aya_ebpf::helpers::generated::bpf_get_prandom_u32() } & 0xffff;
    let mut flow = [0u8; ibexwall_net_common::ASK_FLOW_LEN];
    flow[..4].copy_from_slice(&pid.to_le_bytes());
    flow[4..].copy_from_slice(&cgroup_id.to_le_bytes());
    // SAFETY: static map access with owned key and value.
    let flows = unsafe { &*core::ptr::addr_of!(ASK_FLOWS) };
    if flows.insert(&id, &flow, 0).is_err() {
        return;
    }
    let mut marked: u32 = (current & 0xff00_0000) | ASK_MARK_VALUE | id;
    // SAFETY: helper call with a stack buffer of the stated length.
    unsafe {
        aya_ebpf::helpers::generated::bpf_setsockopt(
            sock,
            SOL_SOCKET,
            SO_MARK,
            &mut marked as *mut u32 as *mut core::ffi::c_void,
            4,
        );
    }
}

fn decide_only(ctx: &SockAddrContext, family: u8) -> i32 {
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    if verdict_for(pid, cgroup_id) == verdict::BLOCK {
        return 0;
    }
    // A datagram socket that never connects is first seen here: one event,
    // so the loader can tell whose bytes the counters hold.
    let cookie = cookie_of(ctx);
    if track(ctx, family, cookie) {
        let _ = record(ctx, family, cookie);
    }
    ALLOW
}

/// Observes, then decides: a block verdict fails the call (0); everything
/// else, including a recording failure, lets it through (1). Ask is not a
/// verdict the connect hook can act on alone; until the queue lands it
/// behaves like allow.
fn decide(ctx: &SockAddrContext, family: u8) -> i32 {
    let cookie = cookie_of(ctx);
    let _ = record(ctx, family, cookie);
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    match verdict_for(pid, cgroup_id) {
        verdict::BLOCK => return 0,
        verdict::ASK => mark_for_ask(ctx, pid, cgroup_id),
        _ => {}
    }
    track(ctx, family, cookie);
    ALLOW
}

/// Raw kernel-side fields, exactly as the hook provides them: the IP and
/// port byte orders are converted in userspace, in one place.
fn record(ctx: &SockAddrContext, family: u8, cookie: u64) -> Result<(), i32> {
    let addr = unsafe { &*ctx.sock_addr };
    // The address fields hold the sockaddr's own bytes in memory; on the
    // little-endian BPF target to_ne_bytes reproduces them exactly (the
    // VM spike checks asymmetric addresses, which catch a byte swap).
    // Each program may only read the fields its attach type allows:
    // connect4 must not touch user_ip6 and connect6 must not touch
    // user_ip4, or the verifier rejects the load. `family` is a constant
    // here, so the other branch compiles away entirely.
    let (ip4, ip6) = if family == 4 {
        (addr.user_ip4.to_ne_bytes(), [0u8; 16])
    } else {
        let mut bytes = [0u8; 16];
        for (word, slot) in addr.user_ip6.iter().zip(bytes.chunks_exact_mut(4)) {
            slot.copy_from_slice(&word.to_ne_bytes());
        }
        ([0, 0, 0, 0], bytes)
    };
    let mut event = ConnectEvent {
        pid: (bpf_get_current_pid_tgid() >> 32) as u32,
        cgroup_id: unsafe { bpf_get_current_cgroup_id() },
        comm: [0; 16],
        family,
        // The sockaddr's 16-bit port sits in the low half of this field
        // in network byte order; from_be swaps it by value.
        port: u16::from_be((addr.user_port & 0xffff) as u16),
        ip4,
        ip6,
        cookie,
        exe: [0; EXE_LEN],
    };
    let pid = event.pid;
    let exes = unsafe { &*core::ptr::addr_of!(EXES) };
    if let Some(path) = exes.get_ptr(&pid) {
        // SAFETY: the pointer comes from the map lookup and is valid for
        // the program's duration; the value is exactly EXE_LEN bytes.
        event.exe = unsafe { *path };
    }
    event.comm = bpf_get_current_comm().unwrap_or([0; 16]);
    // Best effort by design: a full buffer drops the event, never blocks
    // the connection. The event is written straight into the ring's entry,
    // so no second copy of it lives on the 512-byte stack.
    let ring = unsafe { &mut *core::ptr::addr_of_mut!(EVENTS) };
    if let Some(mut entry) = ring.reserve_bytes(EVENT_LEN, 0) {
        event.write_to((&mut *entry).try_into().expect("the entry is EVENT_LEN long"));
        entry.submit(0);
    }
    Ok(())
}

#[cfg(not(target_arch = "bpf"))]
fn main() {}

#[panic_handler]
#[cfg(target_arch = "bpf")]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
