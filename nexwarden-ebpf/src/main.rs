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

use core::ffi::c_void;

use aya_ebpf::{
    EbpfContext as _,
    bindings::{BPF_F_NO_PREALLOC, bpf_sock, bpf_sock_addr},
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_get_current_uid_gid, bpf_get_socket_cookie, bpf_ktime_get_ns, bpf_probe_read_kernel,
        bpf_probe_read_kernel_str_bytes, bpf_probe_read_user_str_bytes, bpf_skb_load_bytes,
    },
    macros::{cgroup_skb, cgroup_sock, cgroup_sock_addr, lsm, map, tracepoint},
    maps::{Array, HashMap, LpmTrie, LruHashMap, PerCpuArray, RingBuf, lpm_trie::Key},
    programs::{LsmContext, SkBuffContext, SockAddrContext, SockContext, TracePointContext},
};
use nexwarden_common::{
    COMM_LEN, Config, ConnectEvent, DEFAULT_RINGBUF_BYTES, Decision, EventHeader, ExecEvent,
    ExitEvent, Flow, ListenerInfo, MODBUS_FULL_BITS, ModbusAllow, ModbusEvent, ModbusFlow,
    ModbusKey, ModbusSettings, PATH_LEN, PIN_PREFIX_LEN, PolicyKey, ProcessInfo, SecurityEvent,
    decide, direction, family, flags, hook, ipv4_mapped, kind, modbus, protected_key, proto,
    security, verdict,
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
// Modbus/TCP inspection. Settings and allow-lists are banked like POLICY and
// switch with the same policy_gen flip.
#[map]
static MODBUS_SETTINGS: Array<ModbusSettings> = Array::with_max_entries(2, 0);
#[map]
static MODBUS_0: LpmTrie<ModbusKey, ModbusAllow> =
    LpmTrie::with_max_entries(16384, BPF_F_NO_PREALLOC);
#[map]
static MODBUS_1: LpmTrie<ModbusKey, ModbusAllow> =
    LpmTrie::with_max_entries(16384, BPF_F_NO_PREALLOC);
/// Inspected connections by socket cookie (recorded at connect time).
#[map]
static MODBUS_FLOWS: LruHashMap<u64, ModbusFlow> = LruHashMap::with_max_entries(16384, 0);
/// Last report of (cookie, frame kind): keeps repeated polls from flooding events.
#[map]
static MODBUS_SEEN: LruHashMap<[u64; 2], u64> = LruHashMap::with_max_entries(16384, 0);

// ---------------------------------------------------------------------- tracefs layouts
// Verified against /sys/kernel/tracing/events/*/format by nexwardend before attaching.
// The offsets are upstream's. Some kernels (RHEL 9) have a longer common header, so
// every field of a record moves by the same amount: nexwardend checks that and writes
// the shift into the record's `*_SHIFT` global before loading.

/// `sched_process_exec` shift.
#[unsafe(no_mangle)]
static EXEC_SHIFT: u32 = 0;
/// `inet_sock_set_state` shift.
#[unsafe(no_mangle)]
static ISS_SHIFT: u32 = 0;
/// `sys_enter_socket` shift.
#[unsafe(no_mangle)]
static SOCKET_SHIFT: u32 = 0;
/// `sys_enter_ptrace` shift.
#[unsafe(no_mangle)]
static PTRACE_SHIFT: u32 = 0;
/// `sys_enter_process_vm_writev` shift.
#[unsafe(no_mangle)]
static VM_WRITEV_SHIFT: u32 = 0;

/// A load-time shift global.
#[inline(always)]
fn shift(g: &u32) -> usize {
    // SAFETY: plain read of a load-time constant.
    unsafe { core::ptr::read_volatile(g) as usize }
}

const EXEC_FILENAME_LOC: usize = 8; // __data_loc char[] filename
/// `child_pid` in `sched_process_fork`: 44 up to 6.x, 20 once the comms became
/// `__data_loc` strings. nexwardend writes the running kernel's offset before loading.
#[unsafe(no_mangle)]
static FORK_CHILD_PID: u32 = 44;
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
    let loc: u32 =
        unsafe { ctx.read_at(shift(&EXEC_SHIFT) + EXEC_FILENAME_LOC) }.map_err(|e| e as i64)?;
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
    // SAFETY: plain read of a load-time constant.
    let off = unsafe { core::ptr::read_volatile(&FORK_CHILD_PID) } as usize;
    // SAFETY: offset inside the record (located in the format file by userspace).
    let child = unsafe { ctx.read_at::<i32>(off) }.map_err(|e| e as i64)? as u32;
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
        // The child starts with the parent's comm.
        info.comm = bpf_get_current_comm().unwrap_or([0; COMM_LEN]);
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
    let ret = on_sock_addr(
        hook::CONNECT4,
        family::INET,
        sa.protocol as u8,
        user_port(sa),
        addr,
        sk_local(sa, false),
    );
    if ret == 1 {
        track_modbus(&ctx, sa.protocol as u8, user_port(sa));
    }
    ret
}

/// Outbound IPv6 connect() (including IPv4-mapped destinations).
#[cgroup_sock_addr(connect6)]
fn nw_connect6(ctx: SockAddrContext) -> i32 {
    // SAFETY: context pointer provided by the kernel for this program type.
    let sa = unsafe { &*ctx.sock_addr };
    let addr = ip6(sa.user_ip6);
    let ret = on_sock_addr(
        hook::CONNECT6,
        family::INET6,
        sa.protocol as u8,
        user_port(sa),
        addr,
        sk_local(sa, true),
    );
    if ret == 1 {
        track_modbus(&ctx, sa.protocol as u8, user_port(sa));
    }
    ret
}

// ------------------------------------------------------------------ Modbus/TCP

#[inline(always)]
fn modbus_settings(generation: u32) -> ModbusSettings {
    MODBUS_SETTINGS
        .get(generation % 2)
        .copied()
        .unwrap_or_default()
}

/// A permitted TCP connect() to the inspected port: remember who owns the socket,
/// so the cgroup_skb programs can attribute its segments.
#[inline(always)]
fn track_modbus(ctx: &SockAddrContext, protocol: u8, port: u16) {
    let cfg = config();
    let s = modbus_settings(cfg.policy_gen);
    if s.port == 0 || port != s.port || protocol != proto::TCP {
        return;
    }
    let tgid = current_tgid();
    let f = ModbusFlow {
        identity: identity_of(tgid).unwrap_or(0),
        // SAFETY: helper with no preconditions.
        cgroup_id: unsafe { bpf_get_current_cgroup_id() },
        tgid,
        uid: bpf_get_current_uid_gid() as u32,
        next_seq: 0,
        state: 0,
        comm: current_comm(),
    };
    // SAFETY: the context is a valid bpf_sock_addr for this program type.
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let _ = MODBUS_FLOWS.insert(&cookie, &f, 0);
}

/// Ports and payload position of a TCP segment (skb data starts at the IP header
/// in cgroup_skb programs). Addresses stay in the packet: they are copied straight
/// to where they are needed ([`load_addr`]), keeping the stack small.
struct Segment {
    v6: bool,
    sport: u16,
    dport: u16,
    seq: u32,
    payload_off: u32,
    payload_len: u32,
}

/// Network-order integer at `off`.
#[inline(always)]
fn load_be<T: Copy>(ctx: &SkBuffContext, off: u32) -> Option<T> {
    ctx.load::<T>(off as usize).ok()
}

#[inline(always)]
fn parse_tcp(ctx: &SkBuffContext) -> Option<Segment> {
    let first: u8 = load_be(ctx, 0)?;
    let (v6, l3) = match first >> 4 {
        4 => {
            let protocol: u8 = load_be(ctx, 9)?;
            let frag = u16::from_be(load_be(ctx, 6)?);
            if protocol != proto::TCP || frag & 0x3fff != 0 {
                return None; // not TCP, or a fragment
            }
            (false, u32::from(first & 0x0f) * 4)
        }
        6 => {
            let next: u8 = load_be(ctx, 6)?;
            if next != proto::TCP {
                return None; // extension headers are not followed
            }
            (true, 40)
        }
        _ => return None,
    };
    if !(20..=60).contains(&l3) {
        return None;
    }
    let sport = u16::from_be(load_be(ctx, l3)?);
    let dport = u16::from_be(load_be(ctx, l3 + 2)?);
    let seq = u32::from_be(load_be(ctx, l3 + 4)?);
    let doff_byte: u8 = load_be(ctx, l3 + 12)?;
    let doff = u32::from(doff_byte >> 4) * 4;
    let payload_off = l3 + doff;
    let len = ctx.len();
    if doff < 20 || payload_off > len {
        return None;
    }
    Some(Segment {
        v6,
        sport,
        dport,
        seq,
        payload_off,
        payload_len: len - payload_off,
    })
}

/// Copies the segment's source (or, with `dst`, destination) address into `out`
/// (IPv4 as IPv4-mapped) without going through the stack. False if the packet is
/// too short.
///
/// # Safety
/// `skb` is the program's context and `out` points to 16 writable bytes.
#[inline(always)]
unsafe fn load_addr(skb: *mut c_void, v6: bool, dst: bool, out: *mut [u8; 16]) -> bool {
    // SAFETY: `out` is valid for 16 bytes (caller); constant sizes for the helper.
    unsafe {
        if v6 {
            let off = if dst { 24 } else { 8 };
            return bpf_skb_load_bytes(skb, off, out.cast(), 16) == 0;
        }
        (*out) = [0; 16];
        (*out)[10] = 0xff;
        (*out)[11] = 0xff;
        let off = if dst { 16 } else { 12 };
        bpf_skb_load_bytes(skb, off, out.cast::<u8>().add(12).cast(), 4) == 0
    }
}

/// What one ModbusEvent reports besides the connection.
#[derive(Clone, Copy)]
struct Report {
    frame: modbus::Frame,
    /// status | message << 8 | exception << 16
    kind: u32,
    decision: Decision,
    mode: u8,
    egress: bool,
}

/// Emits a ModbusEvent unless the same (connection, unit, function, verdict,
/// status) was reported recently: 60 s for allowed frames, 1 s for violations.
/// Written field by field into the ring buffer (the stack is small).
#[inline(never)]
fn report_modbus(skb: *mut c_void, cookie: u64, f: *const ModbusFlow, seg: &Segment, r: &Report) {
    // SAFETY: helper with no preconditions.
    let now = unsafe { bpf_ktime_get_ns() };
    let key = [
        cookie,
        u64::from(r.frame.unit)
            | (u64::from(r.frame.function) << 8)
            | (u64::from(r.decision.verdict) << 16)
            | (u64::from(r.kind) << 24)
            | (u64::from(r.decision.flags) << 48),
    ];
    let every: u64 = if r.decision.flags & flags::OT_GUARD != 0 {
        1_000_000_000
    } else {
        60_000_000_000
    };
    // SAFETY: read-only copy out of the map value.
    if let Some(last) = unsafe { MODBUS_SEEN.get(&key) }
        && now.wrapping_sub(*last) < every
    {
        return;
    }
    let _ = MODBUS_SEEN.insert(&key, &now, 0);
    let Some(mut entry) = EVENTS.reserve::<ModbusEvent>(0) else {
        count_drop();
        return;
    };
    let p = entry.as_mut_ptr();
    // SAFETY: `p` is a reserved, exclusively owned ring buffer slot of ModbusEvent
    // size; `f` points to a live map value of the right type.
    unsafe {
        (*p).hdr = EventHeader {
            kind: kind::MODBUS,
            tgid: (*f).tgid,
            ts_ns: now,
        };
        (*p).identity_id = (*f).identity;
        (*p).cgroup_id = (*f).cgroup_id;
        (*p).uid = (*f).uid;
        (*p).transaction = r.frame.transaction;
        (*p).length = r.frame.length;
        (*p).unit = r.frame.unit;
        (*p).function = r.frame.function;
        (*p).verdict = r.decision.verdict;
        (*p).mode = r.mode;
        (*p).status = r.kind as u8;
        (*p).message = (r.kind >> 8) as u8;
        (*p).flags = r.decision.flags;
        (*p).exception = (r.kind >> 16) as u8;
        (*p)._pad = [0; 3];
        let (local, remote) = if r.egress {
            (seg.sport, seg.dport)
        } else {
            (seg.dport, seg.sport)
        };
        (*p).local_port = local;
        (*p).remote_port = remote;
        // Local is the source on egress, the destination on ingress. A packet too
        // short for its addresses was rejected by parse_tcp, so these succeed.
        load_addr(skb, seg.v6, !r.egress, &raw mut (*p).local_addr);
        load_addr(skb, seg.v6, r.egress, &raw mut (*p).remote_addr);
        (*p).comm = (*f).comm;
    }
    entry.submit(0);
}

/// Requests from local Modbus clients: every frame's function code is checked
/// against the client identity's allow-list for the server. 1 passes the
/// segment, 0 drops it (enforced guard in enforce mode only). Anything this
/// program cannot parse at the IP/TCP level passes.
#[cgroup_skb(egress)]
fn nw_modbus_out(ctx: SkBuffContext) -> i32 {
    try_modbus_out(&ctx)
}

#[inline(always)]
fn try_modbus_out(ctx: &SkBuffContext) -> i32 {
    let cfg = config();
    let s = modbus_settings(cfg.policy_gen);
    if s.port == 0 {
        return 1;
    }
    // SAFETY: the context is a valid __sk_buff for this program type.
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let Some(fp) = MODBUS_FLOWS.get_ptr_mut(&cookie) else {
        return 1;
    };
    // SAFETY: valid map value pointer; a socket's segments are not sent concurrently
    // (the socket lock is held on transmit), so the entry has one writer.
    let fl = unsafe { &mut *fp };
    if fl.state & modbus::flow::LOST != 0 {
        return 1;
    }
    let Some(seg) = parse_tcp(ctx) else { return 1 };
    if seg.dport != s.port || seg.payload_len == 0 {
        return 1;
    }
    if fl.identity == 0 {
        fl.identity = identity_of(fl.tgid).unwrap_or(0);
    }
    if fl.state & modbus::flow::SYNCED == 0 {
        fl.next_seq = seg.seq;
        fl.state |= modbus::flow::SYNCED;
    }
    let skb = ctx.as_ptr();
    let mut key = Key::new(MODBUS_FULL_BITS, ModbusKey::new(fl.identity, [0; 16]));
    // SAFETY: `skb` is this program's context; the key's address is 16 bytes.
    if !unsafe { load_addr(skb, seg.v6, true, &raw mut key.data.addr) } {
        return 1;
    }
    // A reference into the map: the value is not copied onto the small stack.
    let allow: Option<&ModbusAllow> = if cfg.policy_gen % 2 == 0 {
        MODBUS_0.get(&key)
    } else {
        MODBUS_1.get(&key)
    };
    let known = fl.identity != 0;
    let mut r = Report {
        frame: modbus::Frame {
            transaction: 0,
            length: 0,
            unit: 0,
            function: 0,
        },
        kind: u32::from(modbus::status::OK) | (u32::from(modbus::message::REQUEST) << 8),
        decision: Decision {
            verdict: verdict::ALLOW,
            flags: 0,
        },
        mode: cfg.mode as u8,
        egress: true,
    };
    let walk = match modbus::first_frame(seg.seq, fl.next_seq) {
        Some(first) => modbus::walk(
            seg.payload_len,
            first,
            |off, b| match ctx.load::<[u8; modbus::HEADER_LEN]>((seg.payload_off + off) as usize) {
                Ok(v) => {
                    *b = v;
                    true
                }
                Err(_) => false,
            },
            |f, _| {
                r.frame = *f;
                r.decision = modbus::decide(&cfg, &s, known, allow, Some(f.function));
                report_modbus(skb, cookie, fp, &seg, &r);
                r.decision.verdict != verdict::DENY
            },
        ),
        None => modbus::Walk {
            end: modbus::End::Uninspected,
            next: 0,
        },
    };
    let status = match walk.end {
        modbus::End::Clean => {
            fl.next_seq = seg.seq.wrapping_add(walk.next);
            return 1;
        }
        modbus::End::Denied => return 0,
        modbus::End::Malformed => modbus::status::MALFORMED,
        modbus::End::Uninspected => modbus::status::UNINSPECTED,
    };
    // Something could not be inspected: never on an allow-list.
    let decision = modbus::decide(&cfg, &s, known, allow, None);
    r.frame = modbus::Frame {
        transaction: 0,
        length: 0,
        unit: 0,
        function: 0,
    };
    r.kind = u32::from(status) | (u32::from(modbus::message::REQUEST) << 8);
    r.decision = decision;
    report_modbus(skb, cookie, fp, &seg, &r);
    if decision.verdict == verdict::DENY {
        return 0;
    }
    // Audit: stop inspecting this connection rather than misreading it.
    fl.state |= modbus::flow::LOST;
    1
}

/// Responses to inspected clients: reports exception responses (first frame of
/// each segment). Observe-only.
#[cgroup_skb(ingress)]
fn nw_modbus_in(ctx: SkBuffContext) -> i32 {
    let cfg = config();
    let s = modbus_settings(cfg.policy_gen);
    if s.port == 0 {
        return 1;
    }
    // SAFETY: the context is a valid __sk_buff for this program type.
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let Some(fp) = MODBUS_FLOWS.get_ptr(&cookie) else {
        return 1;
    };
    let Some(seg) = parse_tcp(&ctx) else { return 1 };
    let skb = ctx.as_ptr();
    if seg.sport != s.port || seg.payload_len < 9 {
        return 1;
    }
    let Ok(b) = ctx.load::<[u8; 9]>(seg.payload_off as usize) else {
        return 1;
    };
    let h = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
    let Some(frame) = modbus::parse(&h) else {
        return 1;
    };
    if frame.function & 0x80 == 0 {
        return 1;
    }
    let r = Report {
        frame,
        kind: u32::from(modbus::status::OK)
            | (u32::from(modbus::message::RESPONSE) << 8)
            | (u32::from(b[8]) << 16),
        decision: Decision {
            verdict: verdict::ALLOW,
            flags: flags::OBSERVE_ONLY,
        },
        mode: cfg.mode as u8,
        egress: false,
    };
    report_modbus(skb, cookie, fp, &seg, &r);
    1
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
    let fam: u64 = unsafe { ctx.read_at(shift(&SOCKET_SHIFT) + SOCKET_FAMILY) }.unwrap_or(0);
    if fam != u64::from(family::PACKET) {
        return 0;
    }
    // SAFETY: as above.
    let protocol: u64 = unsafe { ctx.read_at(shift(&SOCKET_SHIFT) + SOCKET_PROTOCOL) }.unwrap_or(0);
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
    let sh = shift(&ISS_SHIFT);
    // SAFETY (all reads): offsets inside the record (layout verified by userspace).
    let protocol: u16 = unsafe { ctx.read_at(sh + ISS_PROTOCOL) }.map_err(|e| e as i64)?;
    if protocol != IPPROTO_TCP {
        return Ok(());
    }
    let old: i32 = unsafe { ctx.read_at(sh + ISS_OLDSTATE) }.map_err(|e| e as i64)?;
    let new: i32 = unsafe { ctx.read_at(sh + ISS_NEWSTATE) }.map_err(|e| e as i64)?;
    let sport: u16 = unsafe { ctx.read_at(sh + ISS_SPORT) }.map_err(|e| e as i64)?;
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
        let fam: u16 = unsafe { ctx.read_at(sh + ISS_FAMILY) }.map_err(|e| e as i64)?;
        let local = if fam == AF_INET {
            let s: [u8; 4] = unsafe { ctx.read_at(sh + ISS_SADDR) }.map_err(|e| e as i64)?;
            ipv4_mapped(s)
        } else {
            unsafe { ctx.read_at(sh + ISS_SADDR_V6) }.map_err(|e| e as i64)?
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

    let dport: u16 = unsafe { ctx.read_at(sh + ISS_DPORT) }.map_err(|e| e as i64)?;
    let fam: u16 = unsafe { ctx.read_at(sh + ISS_FAMILY) }.map_err(|e| e as i64)?;
    let (local, remote) = if fam == AF_INET {
        let s: [u8; 4] = unsafe { ctx.read_at(sh + ISS_SADDR) }.map_err(|e| e as i64)?;
        let d: [u8; 4] = unsafe { ctx.read_at(sh + ISS_DADDR) }.map_err(|e| e as i64)?;
        (ipv4_mapped(s), ipv4_mapped(d))
    } else {
        let s: [u8; 16] = unsafe { ctx.read_at(sh + ISS_SADDR_V6) }.map_err(|e| e as i64)?;
        let d: [u8; 16] = unsafe { ctx.read_at(sh + ISS_DADDR_V6) }.map_err(|e| e as i64)?;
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

// ------------------------------------------------------------------- security events

const PTRACE_REQUEST: usize = 16;
const PTRACE_PID: usize = 24;
const VM_WRITEV_PID: usize = 16;
const EPERM: i32 = 1;

/// Offset of `opcode` in the io_uring submit tracepoint (`io_uring_submit_sqe` on
/// 5.15: 24, `io_uring_submit_req` from 5.19: 32). nexwardend writes the running
/// kernel's offset before loading.
#[unsafe(no_mangle)]
static URING_OPCODE: u32 = 32;
/// The agent's host tgid: the BPF LSM guard lets it open its own objects.
#[unsafe(no_mangle)]
static AGENT_TGID: u32 = 0;
/// The agent's pin directory with a trailing `/`, NUL padded (BPF LSM guard).
#[unsafe(no_mangle)]
static PIN_PREFIX: [u8; PIN_PREFIX_LEN] = [0; PIN_PREFIX_LEN];

/// The agent's own map, program and link ids (`protected_key`), written by userspace.
#[map]
static PROTECTED: HashMap<u64, u8> = HashMap::with_max_entries(128, 0);
/// `tgid << 8 | opcode` of network io_uring operations already reported.
#[map]
static URING_SEEN: LruHashMap<u64, u8> = LruHashMap::with_max_entries(4096, 0);
/// Scratch buffer for the path of a `BPF_OBJ_GET`.
#[map]
static PATH_SCRATCH: PerCpuArray<[u8; PIN_PREFIX_LEN]> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
fn report_security(what: u8, op: u8, target: u32) {
    let tgid = current_tgid();
    let Some(mut entry) = EVENTS.reserve::<SecurityEvent>(0) else {
        count_drop();
        return;
    };
    entry.write(SecurityEvent {
        hdr: header(kind::SECURITY, tgid),
        identity_id: identity_of(tgid).unwrap_or(0),
        target,
        uid: bpf_get_current_uid_gid() as u32,
        what,
        op,
        _pad: [0; 6],
        comm: current_comm(),
    });
    entry.submit(0);
}

/// `ptrace(PTRACE_ATTACH | PTRACE_SEIZE, pid)`: the first step of injecting code into
/// another process. Observe-only.
#[tracepoint(category = "syscalls", name = "sys_enter_ptrace")]
fn nw_ptrace(ctx: TracePointContext) -> u32 {
    // SAFETY: offsets inside the record (layout verified by userspace).
    let request: u64 = unsafe { ctx.read_at(shift(&PTRACE_SHIFT) + PTRACE_REQUEST) }.unwrap_or(0);
    let what = match request {
        security::ptrace::ATTACH => security::PTRACE_ATTACH,
        security::ptrace::SEIZE => security::PTRACE_SEIZE,
        _ => return 0,
    };
    // SAFETY: as above.
    let pid: u64 = unsafe { ctx.read_at(shift(&PTRACE_SHIFT) + PTRACE_PID) }.unwrap_or(0);
    report_security(what, 0, pid as u32);
    0
}

/// `process_vm_writev(pid, ...)`: writes into another process without ptrace.
#[tracepoint(category = "syscalls", name = "sys_enter_process_vm_writev")]
fn nw_vm_writev(ctx: TracePointContext) -> u32 {
    // SAFETY: offset inside the record (layout verified by userspace).
    let pid: u64 = unsafe { ctx.read_at(shift(&VM_WRITEV_SHIFT) + VM_WRITEV_PID) }.unwrap_or(0);
    report_security(security::VM_WRITEV, 0, pid as u32);
    0
}

/// io_uring submissions: reports the first network operation of each opcode per
/// process. (Connect and sendmsg submitted through io_uring still pass the cgroup
/// hooks and are decided there; this makes the io_uring use itself visible.)
#[tracepoint(category = "io_uring", name = "io_uring_submit_req")]
fn nw_io_uring(ctx: TracePointContext) -> u32 {
    // SAFETY: plain read of a load-time constant.
    let off = unsafe { core::ptr::read_volatile(&URING_OPCODE) } as usize;
    // SAFETY: offset inside the record (located in the format file by userspace).
    let Ok(op) = (unsafe { ctx.read_at::<u8>(off) }) else {
        return 0;
    };
    if !security::uring::is_network(op) {
        return 0;
    }
    let key = (u64::from(current_tgid()) << 8) | u64::from(op);
    if URING_SEEN.get_ptr(&key).is_some() {
        return 0;
    }
    let _ = URING_SEEN.insert(&key, &1, 0);
    report_security(security::IO_URING, op, 0);
    0
}

/// BPF LSM `bpf` hook (needs `lsm=...,bpf`): other processes may not open the
/// agent's maps, programs or links, by id or by pin path. Without an fd they can
/// neither read, write, detach nor replace them.
#[lsm(hook = "bpf")]
fn nw_bpf_guard(ctx: LsmContext) -> i32 {
    try_bpf_guard(&ctx).unwrap_or(0)
}

fn try_bpf_guard(ctx: &LsmContext) -> Result<i32, i64> {
    // SAFETY: plain read of a load-time constant.
    let agent = unsafe { core::ptr::read_volatile(&AGENT_TGID) };
    if agent == 0 || current_tgid() == agent {
        return Ok(0);
    }
    // Argument 0 of the hook is `int cmd`, argument 1 the kernel's copy of the UAPI
    // `union bpf_attr`.
    let cmd: i32 = ctx.arg(0);
    let attr: *const u64 = ctx.arg(1);
    use security::bpf_cmd::*;
    let denied = match cmd {
        PROG_GET_FD_BY_ID | MAP_GET_FD_BY_ID | LINK_GET_FD_BY_ID => {
            // SAFETY: the id is the first u32 of the UAPI union for these commands.
            let id = unsafe { bpf_probe_read_kernel(attr.cast::<u32>()) }.map_err(i64::from)?;
            PROTECTED.get_ptr(&protected_key(cmd, id)).is_some()
        }
        OBJ_GET => {
            // SAFETY: `pathname` (a user pointer) is the first u64 of the union.
            let path = unsafe { bpf_probe_read_kernel(attr) }.map_err(i64::from)?;
            let buf = PATH_SCRATCH.get_ptr_mut(0).ok_or(0)?;
            // SAFETY: valid per-CPU map value pointer.
            let buf = unsafe { &mut *buf };
            // SAFETY: bounded read of a user string into our buffer.
            let _ = unsafe { bpf_probe_read_user_str_bytes(path as *const u8, buf) }
                .map_err(i64::from)?;
            pin_prefix_matches(buf)
        }
        _ => false,
    };
    if denied {
        report_security(security::BPF_DENIED, cmd as u8, 0);
        return Ok(-EPERM);
    }
    Ok(0)
}

/// `path` starts with the (non-empty) configured pin prefix.
#[inline(always)]
fn pin_prefix_matches(path: &[u8; PIN_PREFIX_LEN]) -> bool {
    for (i, &c) in path.iter().enumerate() {
        // SAFETY: plain read of a load-time constant; i < PIN_PREFIX_LEN.
        let p = unsafe { core::ptr::read_volatile(&PIN_PREFIX[i]) };
        if p == 0 {
            return i > 0;
        }
        if c != p {
            return false;
        }
    }
    true
}

/// Kernel license declaration. "Dual MIT/GPL" is GPL-compatible, which unlocks GPL-only helpers.
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
