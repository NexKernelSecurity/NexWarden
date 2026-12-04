// SPDX-License-Identifier: GPL-2.0-only OR MIT
// Copyright 2026 NEXKERNEL

//! NexWarden kernel-side programs.
//!
//! * Process tracking: `sched_process_{exec,fork,exit}` maintain `PROCESS_TABLE`.
//! * Network hooks: cgroup `connect4/6`, `sendmsg4/6`, `sock_create` (attached to the
//!   root cgroup), `sock:inet_sock_set_state` for accepted inbound TCP, and
//!   `syscalls:sys_enter_socket` for AF_PACKET.
//! * Decision: [`nexwarden_common::decide`] over `MODE`, `IDENTITY` and the `POLICY` trie.
//!
//! Portability: no kernel struct offsets are compiled in. Tracepoint fields use the
//! stable tracefs layouts (userspace verifies them before attaching) and everything
//! else comes from helpers or the stable `bpf_sock*` context ABI, so one object runs
//! on 5.15+.

#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext as _,
    bindings::{BPF_F_NO_PREALLOC, bpf_sock, bpf_sock_addr},
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_get_current_uid_gid, bpf_ktime_get_ns, bpf_probe_read_kernel_str_bytes,
    },
    macros::{cgroup_sock, cgroup_sock_addr, map, tracepoint},
    maps::{Array, HashMap, LpmTrie, LruHashMap, PerCpuArray, RingBuf, lpm_trie::Key},
    programs::{SockAddrContext, SockContext, TracePointContext},
};
use nexwarden_common::{
    COMM_LEN, Config, ConnectEvent, DEFAULT_RINGBUF_BYTES, Decision, EventHeader, ExecEvent,
    ExitEvent, Flow, ListenerInfo, PATH_LEN, PolicyKey, ProcessInfo, decide, direction, family,
    flags, hook, ipv4_mapped, kind, proto, verdict,
};

// ---------------------------------------------------------------------------------- maps

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(DEFAULT_RINGBUF_BYTES, 0);
#[map]
static DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);
#[map]
static PROCESS_TABLE: LruHashMap<u32, ProcessInfo> = LruHashMap::with_max_entries(65536, 0);
// Not LRU: silently evicting a classification would change verdicts.
#[map]
static IDENTITY: HashMap<u32, u64> = HashMap::with_max_entries(131072, 0);
// Two banks: userspace fills the inactive one, then flips Config::policy_gen, so a
// policy change is atomic for every decision (see docs/ARCHITECTURE.md).
#[map]
static POLICY_0: LpmTrie<PolicyKey, u32> = LpmTrie::with_max_entries(65536, BPF_F_NO_PREALLOC);
#[map]
static POLICY_1: LpmTrie<PolicyKey, u32> = LpmTrie::with_max_entries(65536, BPF_F_NO_PREALLOC);
#[map]
static MODE: Array<Config> = Array::with_max_entries(1, 0);
#[map]
static LISTENERS: LruHashMap<u32, ListenerInfo> = LruHashMap::with_max_entries(16384, 0);
/// Per-CPU scratch for building a ProcessInfo (304 bytes is too much for the stack).
#[map]
static SCRATCH: PerCpuArray<ProcessInfo> = PerCpuArray::with_max_entries(1, 0);

// ---------------------------------------------------------------------- tracefs layouts
// Verified against /sys/kernel/tracing/events/*/format by nexwardend before attaching.

const EXEC_FILENAME_LOC: usize = 8; // __data_loc char[] filename
const FORK_CHILD_COMM: usize = 28;
const FORK_CHILD_PID: usize = 44;
const ISS_OLDSTATE: usize = 16;
const ISS_NEWSTATE: usize = 20;
const ISS_SPORT: usize = 24;
const ISS_DPORT: usize = 26;
const ISS_FAMILY: usize = 28;
const ISS_PROTOCOL: usize = 30;
const ISS_SADDR: usize = 32;
const ISS_DADDR: usize = 36;
const ISS_SADDR_V6: usize = 40;
const ISS_DADDR_V6: usize = 56;
const SOCKET_FAMILY: usize = 16;
const SOCKET_PROTOCOL: usize = 32;

const TCP_ESTABLISHED: i32 = 1;
const TCP_SYN_RECV: i32 = 3;
const TCP_CLOSE: i32 = 7;
const TCP_LISTEN: i32 = 10;
const SOCK_RAW: u32 = 3;
const AF_INET: u16 = 2;
const IPPROTO_TCP: u16 = 6;

// ------------------------------------------------------------------------------ helpers

#[inline(always)]
fn current_tgid() -> u32 {
    (bpf_get_current_pid_tgid() >> 32) as u32
}

#[inline(always)]
fn current_comm() -> [u8; COMM_LEN] {
    bpf_get_current_comm().unwrap_or([0; COMM_LEN])
}

#[inline(always)]
fn count_drop() {
    if let Some(c) = DROPS.get_ptr_mut(0) {
        // SAFETY: per-CPU slot, valid pointer from the map; no concurrent writer on this CPU.
        unsafe { *c += 1 };
    }
}

#[inline(always)]
fn header(kind: u32, tgid: u32) -> EventHeader {
    // SAFETY: helper with no preconditions.
    EventHeader {
        kind,
        tgid,
        ts_ns: unsafe { bpf_ktime_get_ns() },
    }
}

#[inline(always)]
fn config() -> Config {
    MODE.get(0).copied().unwrap_or_default()
}

#[inline(always)]
fn identity_of(tgid: u32) -> Option<u64> {
    // SAFETY: read-only copy out of the map value.
    unsafe { IDENTITY.get(&tgid) }.copied()
}

/// LPM lookup in the bank selected by `generation` (read once per decision, so a decision
/// never mixes banks).
#[inline(always)]
fn policy_lookup(generation: u32) -> impl Fn(u32, &PolicyKey) -> Option<u32> {
    move |prefix_len, key| {
        let k = Key::new(prefix_len, *key);
        if generation % 2 == 0 {
            POLICY_0.get(&k)
        } else {
            POLICY_1.get(&k)
        }
        .copied()
    }
}

/// IPv6 address from four network-order u32 words as laid out in `bpf_sock*`.
#[inline(always)]
fn ip6(w: [u32; 4]) -> [u8; 16] {
    let (a, b, c, d) = (
        w[0].to_ne_bytes(),
        w[1].to_ne_bytes(),
        w[2].to_ne_bytes(),
        w[3].to_ne_bytes(),
    );
    [
        a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3], c[0], c[1], c[2], c[3], d[0], d[1], d[2],
        d[3],
    ]
}

struct NetEvent {
    tgid: u32,
    uid: u32,
    cgroup_id: u64,
    comm: [u8; COMM_LEN],
    hook: u8,
    fam: u8,
    local_port: u16,
    local_addr: [u8; 16],
    flow: Flow,
    decision: Decision,
    mode: u8,
}

#[inline(always)]
fn emit_net(e: &NetEvent) {
    let Some(mut entry) = EVENTS.reserve::<ConnectEvent>(0) else {
        count_drop();
        return;
    };
    entry.write(ConnectEvent {
        hdr: header(kind::CONNECT, e.tgid),
        identity_id: identity_of(e.tgid).unwrap_or(0),
        cgroup_id: e.cgroup_id,
        hook: e.hook,
        direction: e.flow.direction,
        protocol: e.flow.protocol,
        family: e.fam,
        verdict: e.decision.verdict,
        mode: e.mode,
        flags: e.decision.flags,
        local_port: e.local_port,
        remote_port: e.flow.port,
        uid: e.uid,
        local_addr: e.local_addr,
        remote_addr: e.flow.addr,
        comm: e.comm,
    });
    entry.submit(0);
}

// --------------------------------------------------------------------- process tracking

/// Records the new image in `PROCESS_TABLE`, drops any stale identity, emits Exec.
#[tracepoint(category = "sched", name = "sched_process_exec")]
fn nw_exec(ctx: TracePointContext) -> u32 {
    let _ = try_exec(&ctx);
    0
}

fn try_exec(ctx: &TracePointContext) -> Result<(), i64> {
    let tgid = current_tgid();
    let info = SCRATCH.get_ptr_mut(0).ok_or(0)?;
    // SAFETY: valid per-CPU map value pointer; programs on one CPU do not nest here.
    let info = unsafe { &mut *info };
    // SAFETY: read-only copy out of the map value.
    let ppid = unsafe { PROCESS_TABLE.get(&tgid) }.map_or(0, |p| p.ppid);
    let ugid = bpf_get_current_uid_gid();
    info.tgid = tgid;
    info.ppid = ppid;
    info.uid = ugid as u32;
    info.gid = (ugid >> 32) as u32;
    // SAFETY: helper with no preconditions.
    info.cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    info.comm = current_comm();
    info.flags = 0;

    // SAFETY: offset is inside the tracepoint record (layout verified by userspace).
    let loc: u32 = unsafe { ctx.read_at(EXEC_FILENAME_LOC) }.map_err(|e| e as i64)?;
    let off = (loc & 0xffff) as usize;
    // SAFETY: __data_loc offsets point inside the same record; the helper bounds the copy
    // to the destination slice and NUL terminates.
    let src = unsafe { (ctx.as_ptr() as *const u8).add(off) };
    // SAFETY: see above.
    match unsafe { bpf_probe_read_kernel_str_bytes(src, &mut info.filename) } {
        Ok(s) if s.len() >= PATH_LEN - 1 => info.flags |= flags::TRUNCATED,
        Ok(_) => {}
        Err(_) => info.filename[0] = 0,
    }

    let _ = PROCESS_TABLE.insert(&tgid, info, 0);
    // A new binary must be classified again before it gets the old identity's rules.
    let _ = IDENTITY.remove(&tgid);

    let Some(mut entry) = EVENTS.reserve::<ExecEvent>(0) else {
        count_drop();
        return Ok(());
    };
    let p = entry.as_mut_ptr();
    // SAFETY: `p` points to a reserved, exclusively owned ring buffer slot of ExecEvent size.
    unsafe {
        (*p).hdr = header(kind::EXEC, tgid);
        core::ptr::copy_nonoverlapping(info as *const ProcessInfo, &raw mut (*p).info, 1);
    }
    entry.submit(0);
    Ok(())
}

/// Child inherits the parent's entry (and identity: same binary until it execs).
///
/// shortcut: the tracepoint cannot tell threads from processes, so threads get
/// throw-away entries keyed by tid (removed when the thread exits); fine while live
/// threads stay below the map sizes, upgrade to tp_btf + CO-RE when available in aya.
#[tracepoint(category = "sched", name = "sched_process_fork")]
fn nw_fork(ctx: TracePointContext) -> u32 {
    let _ = try_fork(&ctx);
    0
}

fn try_fork(ctx: &TracePointContext) -> Result<(), i64> {
    let parent = current_tgid();
    // SAFETY: offset inside the record (layout verified by userspace).
    let child = unsafe { ctx.read_at::<i32>(FORK_CHILD_PID) }.map_err(|e| e as i64)? as u32;
    if child == parent {
        return Ok(());
    }
    let info = SCRATCH.get_ptr_mut(0).ok_or(0)?;
    // SAFETY: valid per-CPU map value pointer.
    let info = unsafe { &mut *info };
    if let Some(p) = PROCESS_TABLE.get_ptr(&parent) {
        // SAFETY: valid map value pointer of the same type.
        unsafe { core::ptr::copy_nonoverlapping(p, info as *mut ProcessInfo, 1) };
    } else {
        let ugid = bpf_get_current_uid_gid();
        info.uid = ugid as u32;
        info.gid = (ugid >> 32) as u32;
        // SAFETY: helper with no preconditions.
        info.cgroup_id = unsafe { bpf_get_current_cgroup_id() };
        // SAFETY: offset inside the record.
        info.comm = unsafe { ctx.read_at(FORK_CHILD_COMM) }.unwrap_or([0; COMM_LEN]);
        info.filename[0] = 0;
        info.flags = 0;
    }
    info.tgid = child;
    info.ppid = parent;
    let _ = PROCESS_TABLE.insert(&child, info, 0);
    if let Some(id) = identity_of(parent) {
        let _ = IDENTITY.insert(&child, &id, 0);
    }
    Ok(())
}

/// Drops the exiting task's entries; emits Exit for the thread group leader.
#[tracepoint(category = "sched", name = "sched_process_exit")]
fn nw_exit(_ctx: TracePointContext) -> u32 {
    let pid_tgid = bpf_get_current_pid_tgid();
    let tid = pid_tgid as u32;
    let tgid = (pid_tgid >> 32) as u32;
    // Keyed by tid: for the leader this is the process entry, for threads the fork junk.
    let _ = PROCESS_TABLE.remove(&tid);
    let _ = IDENTITY.remove(&tid);
    if tid == tgid {
        match EVENTS.reserve::<ExitEvent>(0) {
            Some(mut entry) => {
                entry.write(ExitEvent {
                    hdr: header(kind::EXIT, tgid),
                    comm: current_comm(),
                });
                entry.submit(0);
            }
            None => count_drop(),
        }
    }
    0
}

// ---------------------------------------------------------------- outbound decision hooks

#[inline(always)]
fn on_sock_addr(
    hook: u8,
    fam: u8,
    protocol: u8,
    port: u16,
    addr: [u8; 16],
    local: ([u8; 16], u16),
) -> i32 {
    let tgid = current_tgid();
    let cfg = config();
    let flow = Flow {
        protocol,
        direction: direction::OUTBOUND,
        port,
        addr,
    };
    let decision = decide(
        &cfg,
        identity_of(tgid),
        &flow,
        true,
        policy_lookup(cfg.policy_gen),
    );
    emit_net(&NetEvent {
        tgid,
        uid: bpf_get_current_uid_gid() as u32,
        // SAFETY: helper with no preconditions.
        cgroup_id: unsafe { bpf_get_current_cgroup_id() },
        comm: current_comm(),
        hook,
        fam,
        local_port: local.1,
        local_addr: local.0,
        flow,
        decision,
        mode: cfg.mode as u8,
    });
    // cgroup sock_addr: 1 = allow, 0 = reject with EPERM.
    i32::from(decision.verdict != verdict::DENY)
}

/// Local address of an already bound socket (zero before the kernel picks one).
#[inline(always)]
fn sk_local(sa: &bpf_sock_addr, v6: bool) -> ([u8; 16], u16) {
    // SAFETY: `sk` is the socket this sock_addr hook runs for (PTR_TO_SOCKET in the verifier).
    let sk: *const bpf_sock = unsafe { sa.__bindgen_anon_1.sk };
    if sk.is_null() {
        return ([0; 16], 0);
    }
    // SAFETY: non-null bpf_sock context pointer; fields are verifier-converted ctx reads.
    unsafe {
        let addr = if v6 {
            ip6((*sk).src_ip6)
        } else {
            ipv4_mapped((*sk).src_ip4.to_ne_bytes())
        };
        (addr, (*sk).src_port as u16)
    }
}

/// `user_port` holds the port in network order in its low 16 bits.
#[inline(always)]
fn user_port(sa: &bpf_sock_addr) -> u16 {
    u16::from_be(sa.user_port as u16)
}

/// Outbound IPv4 connect() (TCP and connected UDP).
#[cgroup_sock_addr(connect4)]
fn nw_connect4(ctx: SockAddrContext) -> i32 {
    // SAFETY: context pointer provided by the kernel for this program type.
    let sa = unsafe { &*ctx.sock_addr };
    let addr = ipv4_mapped(sa.user_ip4.to_ne_bytes());
    on_sock_addr(
        hook::CONNECT4,
        family::INET,
        sa.protocol as u8,
        user_port(sa),
        addr,
        sk_local(sa, false),
    )
}

/// Outbound IPv6 connect() (including IPv4-mapped destinations).
#[cgroup_sock_addr(connect6)]
fn nw_connect6(ctx: SockAddrContext) -> i32 {
    // SAFETY: context pointer provided by the kernel for this program type.
    let sa = unsafe { &*ctx.sock_addr };
    let addr = ip6(sa.user_ip6);
    on_sock_addr(
        hook::CONNECT6,
        family::INET6,
        sa.protocol as u8,
        user_port(sa),
        addr,
        sk_local(sa, true),
    )
}

/// Unconnected UDP sendmsg() over IPv4.
#[cgroup_sock_addr(sendmsg4)]
fn nw_sendmsg4(ctx: SockAddrContext) -> i32 {
    // SAFETY: context pointer provided by the kernel for this program type.
    let sa = unsafe { &*ctx.sock_addr };
    let addr = ipv4_mapped(sa.user_ip4.to_ne_bytes());
    let local = (ipv4_mapped(sa.msg_src_ip4.to_ne_bytes()), 0);
    on_sock_addr(
        hook::SENDMSG4,
        family::INET,
        sa.protocol as u8,
        user_port(sa),
        addr,
        local,
    )
}

/// Unconnected UDP sendmsg() over IPv6.
#[cgroup_sock_addr(sendmsg6)]
fn nw_sendmsg6(ctx: SockAddrContext) -> i32 {
    // SAFETY: context pointer provided by the kernel for this program type.
    let sa = unsafe { &*ctx.sock_addr };
    let addr = ip6(sa.user_ip6);
    let local = (ip6(sa.msg_src_ip6), 0);
    on_sock_addr(
        hook::SENDMSG6,
        family::INET6,
        sa.protocol as u8,
        user_port(sa),
        addr,
        local,
    )
}

// ------------------------------------------------------------------- observe-only hooks

/// A DNS answer (UDP from port 53) being read by a process: reports who read it
/// on which local port, so userspace can scope learned answers to that process.
/// Never changes the datagram's address and never denies.
#[inline(always)]
fn on_recvmsg(sa: &bpf_sock_addr, hook: u8, fam: u8, server: [u8; 16], v6: bool) -> i32 {
    if user_port(sa) != 53 {
        return 1;
    }
    let flow = Flow {
        protocol: proto::UDP,
        direction: direction::NONE,
        port: 53,
        addr: server,
    };
    observe(
        current_tgid(),
        bpf_get_current_uid_gid() as u32,
        // SAFETY: helper with no preconditions.
        unsafe { bpf_get_current_cgroup_id() },
        current_comm(),
        hook,
        fam,
        flow,
        sk_local(sa, v6),
        0,
    );
    1
}

/// UDP recvmsg() with a source address over IPv4.
#[cgroup_sock_addr(recvmsg4)]
fn nw_recvmsg4(ctx: SockAddrContext) -> i32 {
    // SAFETY: context pointer provided by the kernel for this program type.
    let sa = unsafe { &*ctx.sock_addr };
    on_recvmsg(
        sa,
        hook::RECVMSG4,
        family::INET,
        ipv4_mapped(sa.user_ip4.to_ne_bytes()),
        false,
    )
}

/// UDP recvmsg() with a source address over IPv6 (including IPv4-mapped).
#[cgroup_sock_addr(recvmsg6)]
fn nw_recvmsg6(ctx: SockAddrContext) -> i32 {
    // SAFETY: context pointer provided by the kernel for this program type.
    let sa = unsafe { &*ctx.sock_addr };
    on_recvmsg(sa, hook::RECVMSG6, family::INET6, ip6(sa.user_ip6), true)
}

#[inline(always)]
fn observe(
    tgid: u32,
    uid: u32,
    cgroup_id: u64,
    comm: [u8; COMM_LEN],
    hook: u8,
    fam: u8,
    flow: Flow,
    local: ([u8; 16], u16),
    extra: u16,
) {
    let cfg = config();
    let mut decision = if flow.direction == direction::NONE {
        Decision {
            verdict: verdict::ALLOW,
            flags: flags::OBSERVE_ONLY,
        }
    } else {
        decide(
            &cfg,
            identity_of(tgid),
            &flow,
            false,
            policy_lookup(cfg.policy_gen),
        )
    };
    decision.flags |= extra;
    emit_net(&NetEvent {
        tgid,
        uid,
        cgroup_id,
        comm,
        hook,
        fam,
        local_port: local.1,
        local_addr: local.0,
        flow,
        decision,
        mode: cfg.mode as u8,
    });
}

/// AF_INET/AF_INET6 socket creation; flags SOCK_RAW. Never denies.
#[cgroup_sock(sock_create)]
fn nw_sock_create(ctx: SockContext) -> i32 {
    // SAFETY: context pointer provided by the kernel for this program type.
    let sk = unsafe { &*ctx.sock };
    let fam = sk.family as u8;
    let raw = if sk.type_ == SOCK_RAW {
        flags::RAW_SOCKET
    } else {
        0
    };
    let flow = Flow {
        protocol: sk.protocol as u8,
        direction: direction::NONE,
        port: 0,
        addr: [0; 16],
    };
    observe(
        current_tgid(),
        bpf_get_current_uid_gid() as u32,
        // SAFETY: helper with no preconditions.
        unsafe { bpf_get_current_cgroup_id() },
        current_comm(),
        hook::SOCK_CREATE,
        fam,
        flow,
        ([0; 16], 0),
        raw,
    );
    1
}

/// AF_PACKET sockets: `inet_create` is the only caller of the cgroup sock_create
/// hook, so packet sockets are seen at the syscall instead.
#[tracepoint(category = "syscalls", name = "sys_enter_socket")]
fn nw_socket(ctx: TracePointContext) -> u32 {
    // SAFETY: offsets inside the record (layout verified by userspace).
    let fam: u64 = unsafe { ctx.read_at(SOCKET_FAMILY) }.unwrap_or(0);
    if fam != u64::from(family::PACKET) {
        return 0;
    }
    // SAFETY: as above.
    let protocol: u64 = unsafe { ctx.read_at(SOCKET_PROTOCOL) }.unwrap_or(0);
    let flow = Flow {
        protocol: 0,
        direction: direction::NONE,
        port: u16::from_be(protocol as u16), // ethertype, passed in network order
        addr: [0; 16],
    };
    observe(
        current_tgid(),
        bpf_get_current_uid_gid() as u32,
        // SAFETY: helper with no preconditions.
        unsafe { bpf_get_current_cgroup_id() },
        current_comm(),
        hook::PACKET_SOCKET,
        family::PACKET,
        flow,
        ([0; 16], 0),
        flags::RAW_SOCKET,
    );
    0
}

/// TCP state changes: CLOSE->LISTEN records the listener (process context, inside
/// listen()); SYN_RECV->ESTABLISHED (softirq, so `current` is meaningless) reports
/// the accepted connection attributed to that listener.
///
/// shortcut: listeners are keyed by local port only, so SO_REUSEPORT groups and
/// per-address listeners on one port collapse to the last listen(); listeners that
/// predate the agent show up as NO_PROCESS until userspace seeds LISTENERS.
#[tracepoint(category = "sock", name = "inet_sock_set_state")]
fn nw_inet_state(ctx: TracePointContext) -> u32 {
    let _ = try_inet_state(&ctx);
    0
}

fn try_inet_state(ctx: &TracePointContext) -> Result<(), i64> {
    // SAFETY (all reads): offsets inside the record (layout verified by userspace).
    let protocol: u16 = unsafe { ctx.read_at(ISS_PROTOCOL) }.map_err(|e| e as i64)?;
    if protocol != IPPROTO_TCP {
        return Ok(());
    }
    let old: i32 = unsafe { ctx.read_at(ISS_OLDSTATE) }.map_err(|e| e as i64)?;
    let new: i32 = unsafe { ctx.read_at(ISS_NEWSTATE) }.map_err(|e| e as i64)?;
    let sport: u16 = unsafe { ctx.read_at(ISS_SPORT) }.map_err(|e| e as i64)?;
    let key = u32::from(sport);

    if new == TCP_LISTEN {
        let ugid = bpf_get_current_uid_gid();
        let l = ListenerInfo {
            tgid: current_tgid(),
            uid: ugid as u32,
            // SAFETY: helper with no preconditions.
            cgroup_id: unsafe { bpf_get_current_cgroup_id() },
            comm: current_comm(),
        };
        let _ = LISTENERS.insert(&key, &l, 0);
        // SAFETY (reads): offsets inside the record (layout verified by userspace).
        let fam: u16 = unsafe { ctx.read_at(ISS_FAMILY) }.map_err(|e| e as i64)?;
        let local = if fam == AF_INET {
            let s: [u8; 4] = unsafe { ctx.read_at(ISS_SADDR) }.map_err(|e| e as i64)?;
            ipv4_mapped(s)
        } else {
            unsafe { ctx.read_at(ISS_SADDR_V6) }.map_err(|e| e as i64)?
        };
        let flow = Flow {
            protocol: proto::TCP,
            direction: direction::NONE,
            port: 0,
            addr: [0; 16],
        };
        observe(
            l.tgid,
            l.uid,
            l.cgroup_id,
            l.comm,
            hook::LISTEN,
            fam as u8,
            flow,
            (local, sport),
            0,
        );
        return Ok(());
    }
    if old == TCP_LISTEN && new == TCP_CLOSE {
        let _ = LISTENERS.remove(&key);
        return Ok(());
    }
    if !(old == TCP_SYN_RECV && new == TCP_ESTABLISHED) {
        return Ok(());
    }

    let dport: u16 = unsafe { ctx.read_at(ISS_DPORT) }.map_err(|e| e as i64)?;
    let fam: u16 = unsafe { ctx.read_at(ISS_FAMILY) }.map_err(|e| e as i64)?;
    let (local, remote) = if fam == AF_INET {
        let s: [u8; 4] = unsafe { ctx.read_at(ISS_SADDR) }.map_err(|e| e as i64)?;
        let d: [u8; 4] = unsafe { ctx.read_at(ISS_DADDR) }.map_err(|e| e as i64)?;
        (ipv4_mapped(s), ipv4_mapped(d))
    } else {
        let s: [u8; 16] = unsafe { ctx.read_at(ISS_SADDR_V6) }.map_err(|e| e as i64)?;
        let d: [u8; 16] = unsafe { ctx.read_at(ISS_DADDR_V6) }.map_err(|e| e as i64)?;
        (s, d)
    };
    // SAFETY: read-only copy out of the map value.
    let (tgid, uid, cgroup_id, comm, extra) = match unsafe { LISTENERS.get(&key) } {
        Some(l) => (l.tgid, l.uid, l.cgroup_id, l.comm, 0),
        None => (0, 0, 0, [0; COMM_LEN], flags::NO_PROCESS),
    };
    let flow = Flow {
        protocol: proto::TCP,
        direction: direction::INBOUND,
        port: sport,
        addr: remote,
    };
    let mut flow_for_event = flow;
    // The event reports the remote port; policy matches on the local (service) port.
    flow_for_event.port = dport;
    let cfg = config();
    let mut decision = decide(
        &cfg,
        identity_of(tgid),
        &flow,
        false,
        policy_lookup(cfg.policy_gen),
    );
    decision.flags |= extra;
    emit_net(&NetEvent {
        tgid,
        uid,
        cgroup_id,
        comm,
        hook: hook::INET_ACCEPT,
        fam: fam as u8,
        local_port: sport,
        local_addr: local,
        flow: flow_for_event,
        decision,
        mode: cfg.mode as u8,
    });
    Ok(())
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// Kernel license declaration. "Dual MIT/GPL" is GPL-compatible, which unlocks GPL-only helpers.
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
