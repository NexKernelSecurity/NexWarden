// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `#[repr(C)]` types shared by the eBPF programs and userspace, plus the
//! kernel's allow/deny decision logic (pure, so it is unit-tested on the host).
//!
//! Builds as `no_std` for the kernel side. The `user` feature implements
//! `aya::Pod` so userspace can read and write the maps.
//!
//! Addresses are always 16 bytes; IPv4 is stored IPv4-mapped (`::ffff:a.b.c.d`)
//! so one policy trie and one event layout cover both families.

#![no_std]

/// Length of a task command name (`TASK_COMM_LEN`).
pub const COMM_LEN: usize = 16;
/// Bytes kept of the exec filename (including the NUL terminator).
pub const PATH_LEN: usize = 256;

/// Map names, shared so userspace and kernel cannot drift.
pub mod maps {
    /// Ring buffer carrying all events.
    pub const EVENTS: &str = "EVENTS";
    /// Per-CPU `u64` counter of events dropped because the ring buffer was full.
    pub const DROPS: &str = "DROPS";
    /// `tgid -> ProcessInfo`.
    pub const PROCESS_TABLE: &str = "PROCESS_TABLE";
    /// `tgid -> identity_id`, written by userspace.
    pub const IDENTITY: &str = "IDENTITY";
    /// LPM trie `PolicyKey -> action`, bank 0 (active when `Config::policy_gen` is even).
    pub const POLICY_0: &str = "POLICY_0";
    /// LPM trie `PolicyKey -> action`, bank 1 (active when `Config::policy_gen` is odd).
    pub const POLICY_1: &str = "POLICY_1";
    /// The bank `generation` selects.
    pub const fn policy_bank(generation: u32) -> &'static str {
        if generation.is_multiple_of(2) {
            POLICY_0
        } else {
            POLICY_1
        }
    }
    /// Single-entry array holding [`Config`](super::Config).
    pub const MODE: &str = "MODE";
    /// `local TCP port -> ListenerInfo`.
    pub const LISTENERS: &str = "LISTENERS";
    /// Two-entry array of [`ModbusSettings`](super::ModbusSettings), one per bank
    /// (index `policy_gen % 2`).
    pub const MODBUS_SETTINGS: &str = "MODBUS_SETTINGS";
    /// LPM trie `ModbusKey -> ModbusAllow`, bank 0 (function-code allow-lists).
    pub const MODBUS_0: &str = "MODBUS_0";
    /// As [`MODBUS_0`], bank 1.
    pub const MODBUS_1: &str = "MODBUS_1";
    /// The Modbus bank `generation` selects.
    pub const fn modbus_bank(generation: u32) -> &'static str {
        if generation.is_multiple_of(2) {
            MODBUS_0
        } else {
            MODBUS_1
        }
    }
    /// LRU `socket cookie -> ModbusFlow`: inspected Modbus/TCP connections.
    pub const MODBUS_FLOWS: &str = "MODBUS_FLOWS";
    /// `object id -> 1`: the agent's own maps, programs and links, which the BPF LSM
    /// guard keeps other processes from opening (keys from [`protected_key`](super::protected_key)).
    pub const PROTECTED: &str = "PROTECTED";
}

/// Default ring buffer size (bytes). Userspace may override at load time.
pub const DEFAULT_RINGBUF_BYTES: u32 = 16 * 1024 * 1024;

/// Operating mode (`Config::mode`).
pub mod mode {
    /// Allow everything; record what policy would decide (baseline learning).
    pub const LEARN: u32 = 0;
    /// Allow everything; record what policy would decide.
    pub const AUDIT: u32 = 1;
    /// Deny connect/sendmsg when policy does not allow it.
    pub const ENFORCE: u32 = 2;
}

/// Policy actions (`POLICY` values and `Config::unknown_action`).
pub mod action {
    /// Allow. Zero, so an unset `Config` fails open.
    pub const ALLOW: u32 = 0;
    /// Deny (only takes effect in enforce mode).
    pub const DENY: u32 = 1;
    /// Allow, but flag the event as matching an audit rule.
    pub const AUDIT: u32 = 2;
}

/// Event kinds (`EventHeader::kind`).
pub mod kind {
    /// [`ExecEvent`](super::ExecEvent).
    pub const EXEC: u32 = 1;
    /// [`ExitEvent`](super::ExitEvent).
    pub const EXIT: u32 = 2;
    /// [`ConnectEvent`](super::ConnectEvent).
    pub const CONNECT: u32 = 3;
    /// [`ModbusEvent`](super::ModbusEvent).
    pub const MODBUS: u32 = 4;
    /// [`SecurityEvent`](super::SecurityEvent).
    pub const SECURITY: u32 = 5;
}

/// What a [`SecurityEvent`] reports.
pub mod security {
    /// `ptrace(PTRACE_ATTACH)`: `target` is the traced pid.
    pub const PTRACE_ATTACH: u8 = 1;
    /// `ptrace(PTRACE_SEIZE)`: `target` is the traced pid.
    pub const PTRACE_SEIZE: u8 = 2;
    /// `process_vm_writev`: writes into `target`'s memory without ptrace.
    pub const VM_WRITEV: u8 = 3;
    /// A network io_uring operation (`op`: the opcode), first one per process and opcode.
    pub const IO_URING: u8 = 4;
    /// The BPF LSM guard refused a `bpf()` command (`op`) on one of the agent's objects.
    pub const BPF_DENIED: u8 = 5;

    /// `ptrace` requests reported.
    pub mod ptrace {
        /// `PTRACE_ATTACH`.
        pub const ATTACH: u64 = 16;
        /// `PTRACE_SEIZE`.
        pub const SEIZE: u64 = 0x4206;
    }

    /// io_uring opcodes that create, connect or send on sockets.
    pub mod uring {
        /// `IORING_OP_SENDMSG`.
        pub const SENDMSG: u8 = 9;
        /// `IORING_OP_ACCEPT`.
        pub const ACCEPT: u8 = 13;
        /// `IORING_OP_CONNECT`.
        pub const CONNECT: u8 = 16;
        /// `IORING_OP_SEND`.
        pub const SEND: u8 = 26;
        /// `IORING_OP_SOCKET` (5.19).
        pub const SOCKET: u8 = 45;
        /// `IORING_OP_SEND_ZC` (6.0).
        pub const SEND_ZC: u8 = 47;
        /// `IORING_OP_SENDMSG_ZC` (6.1).
        pub const SENDMSG_ZC: u8 = 48;

        /// The opcode creates, connects or sends on a socket.
        pub const fn is_network(op: u8) -> bool {
            matches!(
                op,
                SENDMSG | ACCEPT | CONNECT | SEND | SOCKET | SEND_ZC | SENDMSG_ZC
            )
        }
    }

    /// `bpf()` commands the LSM guard checks (UAPI `enum bpf_cmd`).
    pub mod bpf_cmd {
        /// `BPF_OBJ_GET`: open a pinned object by path.
        pub const OBJ_GET: i32 = 7;
        /// `BPF_PROG_GET_FD_BY_ID`.
        pub const PROG_GET_FD_BY_ID: i32 = 13;
        /// `BPF_MAP_GET_FD_BY_ID`.
        pub const MAP_GET_FD_BY_ID: i32 = 14;
        /// `BPF_LINK_GET_FD_BY_ID`.
        pub const LINK_GET_FD_BY_ID: i32 = 30;
    }
}

/// Key of [`maps::PROTECTED`]: the object kind (the `GET_FD_BY_ID` command that
/// opens it) in the high half, its id in the low half.
pub const fn protected_key(cmd: i32, id: u32) -> u64 {
    ((cmd as u64) << 32) | id as u64
}

/// Length of the pin path prefix the LSM guard compares (`BPF_OBJ_GET`).
pub const PIN_PREFIX_LEN: usize = 64;

/// Which hook produced a [`ConnectEvent`].
pub mod hook {
    /// `cgroup/connect4`.
    pub const CONNECT4: u8 = 1;
    /// `cgroup/connect6`.
    pub const CONNECT6: u8 = 2;
    /// `cgroup/sendmsg4` (unconnected UDP).
    pub const SENDMSG4: u8 = 3;
    /// `cgroup/sendmsg6` (unconnected UDP).
    pub const SENDMSG6: u8 = 4;
    /// `cgroup/sock_create` (AF_INET/AF_INET6 socket creation).
    pub const SOCK_CREATE: u8 = 5;
    /// `sock:inet_sock_set_state` SYN_RECV -> ESTABLISHED (inbound accepted TCP).
    pub const INET_ACCEPT: u8 = 6;
    /// `syscalls:sys_enter_socket` for AF_PACKET (cgroup/sock_create never sees it).
    pub const PACKET_SOCKET: u8 = 7;
    /// `cgroup/recvmsg4`: a UDP datagram from port 53 read with its source
    /// address (a DNS answer reaching a process). Observe-only.
    pub const RECVMSG4: u8 = 8;
    /// `cgroup/recvmsg6`, as [`RECVMSG4`].
    pub const RECVMSG6: u8 = 9;
    /// `sock:inet_sock_set_state` CLOSE -> LISTEN: a TCP socket starts listening
    /// (process context, inside listen()). Observe-only; `local_*` is the listen address.
    pub const LISTEN: u8 = 10;
}

/// Traffic direction.
pub mod direction {
    /// Not applicable (socket creation).
    pub const NONE: u8 = 0;
    /// Host initiates.
    pub const OUTBOUND: u8 = 1;
    /// Peer initiates.
    pub const INBOUND: u8 = 2;
}

/// Verdict actually applied.
pub mod verdict {
    /// Traffic allowed.
    pub const ALLOW: u8 = 1;
    /// Traffic denied (`EPERM` to the caller).
    pub const DENY: u8 = 2;
}

/// Bit flags on [`ConnectEvent::flags`].
pub mod flags {
    /// The process has no `IDENTITY` entry; `Config::unknown_action` applied.
    pub const UNKNOWN_IDENTITY: u16 = 1 << 0;
    /// Policy says deny; set even when the mode or hook did not enforce it.
    pub const WOULD_DENY: u16 = 1 << 1;
    /// Matched an audit rule.
    pub const AUDIT_RULE: u16 = 1 << 2;
    /// Identity known but no rule matched (implicit deny).
    pub const NO_RULE: u16 = 1 << 3;
    /// Raw (`SOCK_RAW`) or `AF_PACKET` socket: bypasses connect/sendmsg hooks.
    pub const RAW_SOCKET: u16 = 1 << 4;
    /// The hook can only observe (tracepoint / socket creation), never deny.
    pub const OBSERVE_ONLY: u16 = 1 << 5;
    /// Inbound connection whose listening process is unknown (listen() before load).
    pub const NO_PROCESS: u16 = 1 << 6;
    /// Exec filename was truncated to [`PATH_LEN`](super::PATH_LEN).
    pub const TRUNCATED: u16 = 1 << 7;
    /// Identity known but not covered by the policy: `Config::default_action` applied.
    pub const UNCOVERED: u16 = 1 << 8;
    /// An OT guard decided: the port is guarded and no rule names this process
    /// for it (connect), or the Modbus function is not on its allow-list.
    /// With `WOULD_DENY` the guard is enforced, with `AUDIT_RULE` audit-only.
    pub const OT_GUARD: u16 = 1 << 9;
}

/// Address families as the kernel numbers them.
pub mod family {
    /// `AF_INET`.
    pub const INET: u8 = 2;
    /// `AF_INET6`.
    pub const INET6: u8 = 10;
    /// `AF_PACKET`.
    pub const PACKET: u8 = 17;
}

/// IP protocol numbers used in policy keys and events.
pub mod proto {
    /// Any protocol (policy wildcard).
    pub const ANY: u8 = 0;
    /// ICMP.
    pub const ICMP: u8 = 1;
    /// TCP.
    pub const TCP: u8 = 6;
    /// UDP.
    pub const UDP: u8 = 17;
    /// ICMPv6.
    pub const ICMPV6: u8 = 58;
    /// Reserved: the per-identity "covered by the policy" marker entry.
    pub const MARKER: u8 = 255;
}

/// `MODE[0]`. All-zero is a valid, fail-open default (learn, unknown = allow, bank 0).
///
/// Userspace changes one field per write: a policy switch only bumps `policy_gen`
/// (everything policy-specific, including the default action, lives in the bank),
/// so a decision never sees half of a switch.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// One of [`mode`].
    pub mode: u32,
    /// Action for processes without an `IDENTITY` entry; one of [`action`].
    pub unknown_action: u32,
    /// Policy generation; its parity selects the active bank ([`maps::policy_bank`]).
    /// Userspace fills the inactive bank, then bumps this in one array write.
    pub policy_gen: u32,
}

/// `PROCESS_TABLE` value. Also embedded in [`ExecEvent`].
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProcessInfo {
    /// Thread group id (userspace "pid").
    pub tgid: u32,
    /// Parent tgid; 0 if the parent started before the agent.
    pub ppid: u32,
    /// Real uid.
    pub uid: u32,
    /// Real gid.
    pub gid: u32,
    /// cgroup v2 id.
    pub cgroup_id: u64,
    /// Command name, NUL padded.
    pub comm: [u8; COMM_LEN],
    /// Exec filename, NUL terminated; empty if inherited from an unknown parent.
    pub filename: [u8; PATH_LEN],
    /// [`flags`] bits (only `TRUNCATED` is used here).
    pub flags: u16,
    /// Explicit padding.
    pub _pad: [u8; 6],
}

/// Common prefix of every ring buffer record.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EventHeader {
    /// One of [`kind`].
    pub kind: u32,
    /// Attributed process.
    pub tgid: u32,
    /// `bpf_ktime_get_ns()` (CLOCK_MONOTONIC).
    pub ts_ns: u64,
}

/// Emitted on every successful exec.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ExecEvent {
    /// `kind::EXEC`.
    pub hdr: EventHeader,
    /// The new process table entry.
    pub info: ProcessInfo,
}

/// Emitted when a thread group leader exits.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ExitEvent {
    /// `kind::EXIT`.
    pub hdr: EventHeader,
    /// Command name at exit.
    pub comm: [u8; COMM_LEN],
}

/// One network decision point: connect, sendmsg, socket creation or accepted inbound TCP.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ConnectEvent {
    /// `kind::CONNECT`.
    pub hdr: EventHeader,
    /// `IDENTITY[tgid]`, 0 when unknown.
    pub identity_id: u64,
    /// cgroup v2 id of the attributed process.
    pub cgroup_id: u64,
    /// One of [`hook`].
    pub hook: u8,
    /// One of [`direction`].
    pub direction: u8,
    /// IP protocol (see [`proto`]); 0 for AF_PACKET.
    pub protocol: u8,
    /// One of [`family`].
    pub family: u8,
    /// One of [`verdict`].
    pub verdict: u8,
    /// [`mode`] at decision time (truncated to u8).
    pub mode: u8,
    /// [`flags`] bits.
    pub flags: u16,
    /// Local port (host order); 0 when not yet bound.
    pub local_port: u16,
    /// Remote port (host order). For AF_PACKET: the ethertype (host order).
    pub remote_port: u16,
    /// Real uid of the attributed process.
    pub uid: u32,
    /// Local address (IPv4-mapped for IPv4); zero when not yet bound.
    pub local_addr: [u8; 16],
    /// Remote address (IPv4-mapped for IPv4).
    pub remote_addr: [u8; 16],
    /// Command name of the attributed process.
    pub comm: [u8; COMM_LEN],
}

/// `LISTENERS` value: who called `listen()` on a TCP port.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ListenerInfo {
    /// Listening process.
    pub tgid: u32,
    /// Its uid.
    pub uid: u32,
    /// Its cgroup v2 id.
    pub cgroup_id: u64,
    /// Its command name.
    pub comm: [u8; COMM_LEN],
}

/// Data part of the `POLICY` LPM trie key (follows the kernel's `u32 prefixlen`).
///
/// Byte arrays only, so the key has no padding between `prefixlen` and the data.
/// The first [`POLICY_FIXED_BITS`] bits (identity, protocol, direction, port) are
/// always matched exactly; the remaining bits are the address prefix.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyKey {
    /// identity_id, big endian.
    pub identity: [u8; 8],
    /// IP protocol, or [`proto::ANY`].
    pub protocol: u8,
    /// One of [`direction`] (`OUTBOUND`/`INBOUND`).
    pub direction: u8,
    /// Port, big endian; 0 = any port. Remote port outbound, local port inbound.
    pub port: [u8; 2],
    /// Peer address (IPv4-mapped for IPv4).
    pub addr: [u8; 16],
}

/// Bits of [`PolicyKey`] before the address.
pub const POLICY_FIXED_BITS: u32 = 96;
/// Prefix length of a fully specified lookup key.
pub const POLICY_FULL_BITS: u32 = POLICY_FIXED_BITS + 128;

impl PolicyKey {
    /// Builds a key. For a rule, pass the address prefix length to
    /// [`PolicyKey::prefix_len`]; for a lookup use [`POLICY_FULL_BITS`].
    pub const fn new(
        identity: u64,
        protocol: u8,
        direction: u8,
        port: u16,
        addr: [u8; 16],
    ) -> Self {
        Self {
            identity: identity.to_be_bytes(),
            protocol,
            direction,
            port: port.to_be_bytes(),
            addr,
        }
    }

    /// LPM prefix length for a rule whose address is `addr_prefix` bits of a
    /// 16-byte address (use [`ipv4_prefix`] for IPv4 rules). Clamped to 128.
    pub const fn prefix_len(addr_prefix: u32) -> u32 {
        let p = if addr_prefix > 128 { 128 } else { addr_prefix };
        POLICY_FIXED_BITS + p
    }
}

impl PolicyKey {
    /// The "identity is covered by the policy" marker: matches every address of
    /// `identity` under the reserved [`proto::MARKER`] protocol.
    pub const fn marker(identity: u64) -> (u32, Self) {
        (
            POLICY_FIXED_BITS,
            Self::new(identity, proto::MARKER, 0, 0, [0; 16]),
        )
    }

    /// The bank's default action (for identities the policy does not cover) is
    /// stored as the marker of the reserved identity 0, with the action as value.
    /// No entry: allow (fail open).
    pub const fn default_action() -> (u32, Self) {
        Self::marker(0)
    }

    /// An OT guard on an outbound (protocol, port), stored under the reserved
    /// identity 0 for every address. Its value is `DENY` (enforced guard) or
    /// `AUDIT` (audit-only guard).
    pub const fn guard(protocol: u8, port: u16) -> (u32, Self) {
        (
            POLICY_FIXED_BITS,
            Self::new(0, protocol, direction::OUTBOUND, port, [0; 16]),
        )
    }
}

/// Converts an IPv4 prefix length to the IPv4-mapped IPv6 prefix length.
pub const fn ipv4_prefix(bits: u32) -> u32 {
    96 + if bits > 32 { 32 } else { bits }
}

/// IPv4 octets -> IPv4-mapped IPv6 (`::ffff:a.b.c.d`).
pub const fn ipv4_mapped(v4: [u8; 4]) -> [u8; 16] {
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, v4[0], v4[1], v4[2], v4[3],
    ]
}

/// What a hook observed, in policy terms.
#[derive(Clone, Copy, Debug)]
pub struct Flow {
    /// IP protocol.
    pub protocol: u8,
    /// One of [`direction`].
    pub direction: u8,
    /// Remote port (outbound) or local port (inbound), host order.
    pub port: u16,
    /// Peer address.
    pub addr: [u8; 16],
}

/// Result of [`decide`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    /// One of [`verdict`].
    pub verdict: u8,
    /// [`flags`] bits.
    pub flags: u16,
}

/// The kernel's decision. `lookup(prefix_len, key)` is an LPM trie lookup.
///
/// Rule precedence: exact (protocol, port), then (protocol, any port), then
/// (any protocol, any port); within each the longest address prefix wins.
/// A guarded port ([`PolicyKey::guard`]) is only reachable through the exact
/// (protocol, port) bucket: when it has no entry for the address, the guard
/// decides, whatever broader rules or the default would say, also for unknown
/// processes.
/// A covered identity (one with a [`PolicyKey::marker`] entry) with no matching
/// rule is denied; an identity the policy does not cover gets the bank's default
/// action ([`PolicyKey::default_action`], allow if absent). Denies only take effect when `cfg.mode == ENFORCE` and the
/// hook can enforce.
#[inline(always)]
pub fn decide<F>(
    cfg: &Config,
    identity: Option<u64>,
    flow: &Flow,
    enforceable: bool,
    lookup: F,
) -> Decision
where
    F: Fn(u32, &PolicyKey) -> Option<u32>,
{
    let mut fl = 0u16;
    let guard = || {
        if flow.direction != direction::OUTBOUND || flow.port == 0 {
            return None;
        }
        let (_, g) = PolicyKey::guard(flow.protocol, flow.port);
        lookup(
            POLICY_FULL_BITS,
            &PolicyKey {
                addr: flow.addr,
                ..g
            },
        )
    };
    let act = match identity {
        None => match guard() {
            Some(g) => {
                fl |= flags::UNKNOWN_IDENTITY | flags::OT_GUARD;
                g
            }
            None => {
                fl |= flags::UNKNOWN_IDENTITY;
                cfg.unknown_action
            }
        },
        Some(id) => {
            let exact = PolicyKey::new(id, flow.protocol, flow.direction, flow.port, flow.addr);
            let mut found = lookup(POLICY_FULL_BITS, &exact);
            if found.is_none()
                && let Some(g) = guard()
            {
                fl |= flags::OT_GUARD;
                found = Some(g);
            }
            for (p, port) in [(flow.protocol, 0), (proto::ANY, 0)] {
                if found.is_some() {
                    break;
                }
                let key = PolicyKey::new(id, p, flow.direction, port, flow.addr);
                found = lookup(POLICY_FULL_BITS, &key);
            }
            match found {
                Some(a) => a,
                None => {
                    let (_, marker) = PolicyKey::marker(id);
                    let probe = PolicyKey {
                        addr: flow.addr,
                        ..marker
                    };
                    if lookup(POLICY_FULL_BITS, &probe).is_some() {
                        fl |= flags::NO_RULE;
                        action::DENY
                    } else {
                        fl |= flags::UNCOVERED;
                        let (_, d) = PolicyKey::default_action();
                        let probe = PolicyKey {
                            addr: flow.addr,
                            ..d
                        };
                        lookup(POLICY_FULL_BITS, &probe).unwrap_or(action::ALLOW)
                    }
                }
            }
        }
    };
    if act == action::AUDIT {
        fl |= flags::AUDIT_RULE;
    }
    // Unknown action values fail closed only in enforce; treated as deny-intent.
    let would_deny = act != action::ALLOW && act != action::AUDIT;
    if would_deny {
        fl |= flags::WOULD_DENY;
    }
    if !enforceable {
        fl |= flags::OBSERVE_ONLY;
    }
    let verdict = if would_deny && enforceable && cfg.mode == mode::ENFORCE {
        verdict::DENY
    } else {
        verdict::ALLOW
    };
    Decision { verdict, flags: fl }
}

// ------------------------------------------------------------------------- Modbus/TCP

/// `MODBUS_SETTINGS[policy_gen % 2]`: whether and how Modbus/TCP is inspected
/// under that bank. All-zero (port 0) means no inspection.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModbusSettings {
    /// Server port of inspected connections (502); 0 = inspection off.
    pub port: u16,
    /// Explicit padding.
    pub _pad: u16,
    /// [`modbus::settings`] bits.
    pub flags: u32,
}

/// Data part of the `MODBUS_*` LPM trie key (after the kernel's `u32 prefixlen`):
/// identity, then the server address prefix.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModbusKey {
    /// identity_id, big endian (always matched in full).
    pub identity: [u8; 8],
    /// Server address (IPv4-mapped for IPv4).
    pub addr: [u8; 16],
}

impl ModbusKey {
    /// Key of `identity` and `addr`; the rule prefix length is
    /// `64 + address bits` (lookups use [`MODBUS_FULL_BITS`]).
    pub const fn new(identity: u64, addr: [u8; 16]) -> Self {
        Self {
            identity: identity.to_be_bytes(),
            addr,
        }
    }
}

/// Prefix length of a fully specified [`ModbusKey`] lookup.
pub const MODBUS_FULL_BITS: u32 = 64 + 128;

/// `MODBUS_*` value: the function codes an identity may send to a server prefix.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModbusAllow {
    /// Bit `fc` set: function code `fc` allowed (bit `fc % 8` of byte `fc / 8`).
    pub functions: [u8; 32],
}

impl ModbusAllow {
    /// Nothing allowed.
    pub const NONE: Self = Self { functions: [0; 32] };

    /// Whether function code `fc` is allowed (exception bit masked off).
    pub const fn allows(&self, fc: u8) -> bool {
        let fc = fc & 0x7f;
        self.functions[(fc / 8) as usize] & (1 << (fc % 8)) != 0
    }

    /// Adds function code `fc` (1..=127).
    pub const fn with(mut self, fc: u8) -> Self {
        let fc = fc & 0x7f;
        self.functions[(fc / 8) as usize] |= 1 << (fc % 8);
        self
    }
}

/// `MODBUS_FLOWS` value: an inspected connection, recorded by connect4/6.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ModbusFlow {
    /// Identity at connect time (0 = not classified yet; looked up again later).
    pub identity: u64,
    /// cgroup v2 id of the connecting process.
    pub cgroup_id: u64,
    /// Connecting process.
    pub tgid: u32,
    /// Its uid.
    pub uid: u32,
    /// TCP sequence number where the next request frame starts (valid with
    /// [`modbus::flow::SYNCED`]).
    pub next_seq: u32,
    /// [`modbus::flow`] bits.
    pub state: u32,
    /// Command name of the connecting process.
    pub comm: [u8; COMM_LEN],
}

/// One Modbus/TCP frame (or a frame that could not be inspected) on an inspected
/// connection.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ModbusEvent {
    /// `kind::MODBUS`.
    pub hdr: EventHeader,
    /// Identity of the client process, 0 when unknown.
    pub identity_id: u64,
    /// Its cgroup v2 id.
    pub cgroup_id: u64,
    /// Its uid.
    pub uid: u32,
    /// MBAP transaction id.
    pub transaction: u16,
    /// MBAP length field (unit id + PDU bytes).
    pub length: u16,
    /// MBAP unit id.
    pub unit: u8,
    /// Function code (bit 7 set: exception response).
    pub function: u8,
    /// One of [`verdict`].
    pub verdict: u8,
    /// [`mode`] at decision time (truncated to u8).
    pub mode: u8,
    /// One of [`modbus::status`].
    pub status: u8,
    /// One of [`modbus::message`].
    pub message: u8,
    /// [`flags`] bits.
    pub flags: u16,
    /// Local (client) port.
    pub local_port: u16,
    /// Remote (server) port.
    pub remote_port: u16,
    /// Exception code of an exception response, else 0.
    pub exception: u8,
    /// Explicit padding.
    pub _pad: [u8; 3],
    /// Local address (IPv4-mapped for IPv4).
    pub local_addr: [u8; 16],
    /// Server address (IPv4-mapped for IPv4).
    pub remote_addr: [u8; 16],
    /// Command name of the client process.
    pub comm: [u8; COMM_LEN],
}

/// A security-relevant action of a process (see [`security`]).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SecurityEvent {
    /// `kind::SECURITY`; `tgid` is the acting process.
    pub hdr: EventHeader,
    /// Identity of the acting process, 0 when unknown.
    pub identity_id: u64,
    /// Target pid (ptrace, process_vm_writev), else 0.
    pub target: u32,
    /// Real uid of the acting process.
    pub uid: u32,
    /// One of [`security`].
    pub what: u8,
    /// io_uring opcode or `bpf()` command (low byte), else 0.
    pub op: u8,
    /// Explicit padding.
    pub _pad: [u8; 6],
    /// Command name of the acting process.
    pub comm: [u8; COMM_LEN],
}

/// Modbus/TCP parsing and decisions, shared by the kernel inspector, the fuzz
/// target and the tests.
///
/// What is inspected: requests a local client sends to the inspected server port
/// over TCP (IPv4 and IPv6 without extension headers), frame by frame from the
/// first payload byte of the connection: the 7-byte MBAP header (transaction,
/// protocol id, length, unit id) and the function code. Data bytes after the
/// function code are not inspected. Responses from the server are parsed
/// (first frame of each segment) only to report exception responses.
pub mod modbus {
    use super::{Config, Decision, ModbusAllow, ModbusSettings, flags, mode, verdict};

    /// The registered Modbus/TCP port.
    pub const PORT: u16 = 502;
    /// MBAP header plus the function code: what has to be in one segment.
    pub const HEADER_LEN: usize = 8;
    /// Largest valid MBAP length field (unit id + 253-byte PDU).
    pub const MAX_LENGTH: u16 = 254;
    /// Frames inspected per segment; more (pipelined) frames are "uninspected".
    pub const MAX_FRAMES: u32 = 8;

    /// [`ModbusSettings::flags`] bits.
    pub mod settings {
        /// Violations are denied (enforce mode only); without it they are flagged.
        pub const ENFORCE: u32 = 1 << 0;
    }

    /// [`ModbusFlow::state`](super::ModbusFlow) bits.
    pub mod flow {
        /// `next_seq` is valid.
        pub const SYNCED: u32 = 1 << 0;
        /// Inspection gave up on this connection (audit only: something could
        /// not be inspected); it is no longer reported or checked.
        pub const LOST: u32 = 1 << 1;
    }

    /// [`ModbusEvent::status`](super::ModbusEvent) values.
    pub mod status {
        /// A well-formed frame; the function code was checked.
        pub const OK: u8 = 0;
        /// Not Modbus/TCP: protocol id not 0, or length out of range.
        pub const MALFORMED: u8 = 1;
        /// Could not be inspected: the header is split across segments, more
        /// than [`MAX_FRAMES`](super::MAX_FRAMES) frames in one segment, or the
        /// stream position was lost.
        pub const UNINSPECTED: u8 = 2;
    }

    /// [`ModbusEvent::message`](super::ModbusEvent) values.
    pub mod message {
        /// Client to server.
        pub const REQUEST: u8 = 1;
        /// Server to client.
        pub const RESPONSE: u8 = 2;
    }

    /// The default allow-list when a rule lists none: reads only (coils 1,
    /// discrete inputs 2, holding registers 3, input registers 4).
    pub const READ_ONLY: ModbusAllow = ModbusAllow::NONE.with(1).with(2).with(3).with(4);

    /// An MBAP header with its function code.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Frame {
        /// Transaction id.
        pub transaction: u16,
        /// Length field: unit id + PDU bytes.
        pub length: u16,
        /// Unit id.
        pub unit: u8,
        /// Function code.
        pub function: u8,
    }

    impl Frame {
        /// Bytes of the whole frame (6 + length).
        pub const fn total_len(&self) -> u32 {
            6 + self.length as u32
        }
    }

    /// Parses the first [`HEADER_LEN`] bytes of a frame. `None` when it is not
    /// Modbus/TCP (protocol id not 0, or a length that cannot hold a function code
    /// or exceeds the maximum PDU).
    pub const fn parse(b: &[u8; HEADER_LEN]) -> Option<Frame> {
        let protocol = u16::from_be_bytes([b[2], b[3]]);
        let length = u16::from_be_bytes([b[4], b[5]]);
        if protocol != 0 || length < 2 || length > MAX_LENGTH {
            return None;
        }
        Some(Frame {
            transaction: u16::from_be_bytes([b[0], b[1]]),
            length,
            unit: b[6],
            function: b[7],
        })
    }

    /// How a segment ended.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum End {
        /// Every frame starting in the segment was inspected and allowed (or
        /// only flagged).
        Clean,
        /// The visitor denied a frame.
        Denied,
        /// A frame header was not Modbus/TCP.
        Malformed,
        /// A frame header crosses the end of the segment, or too many frames.
        Uninspected,
    }

    /// Result of [`walk`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Walk {
        /// How it ended.
        pub end: End,
        /// Offset (from the first payload byte) of the next frame start; may be
        /// past the segment end. With `Denied`/`Malformed`/`Uninspected`: the
        /// start of the frame that stopped the walk.
        pub next: u32,
    }

    /// Walks the request frames of one TCP segment of `len` payload bytes whose
    /// first frame starts at `first`. `load(off, buf)` reads [`HEADER_LEN`] bytes
    /// at payload offset `off` (false if it cannot); `visit(frame, off)` returns
    /// whether to go on (false: deny). At most [`MAX_FRAMES`] frames.
    #[inline(always)]
    pub fn walk<L, V>(len: u32, first: u32, mut load: L, mut visit: V) -> Walk
    where
        L: FnMut(u32, &mut [u8; HEADER_LEN]) -> bool,
        V: FnMut(&Frame, u32) -> bool,
    {
        let mut off = first;
        for _ in 0..MAX_FRAMES {
            if off >= len {
                return Walk {
                    end: End::Clean,
                    next: off,
                };
            }
            let mut b = [0u8; HEADER_LEN];
            if len - off < HEADER_LEN as u32 || !load(off, &mut b) {
                return Walk {
                    end: End::Uninspected,
                    next: off,
                };
            }
            let Some(f) = parse(&b) else {
                return Walk {
                    end: End::Malformed,
                    next: off,
                };
            };
            if !visit(&f, off) {
                return Walk {
                    end: End::Denied,
                    next: off,
                };
            }
            off = off.saturating_add(f.total_len());
        }
        Walk {
            end: if off >= len {
                End::Clean
            } else {
                End::Uninspected
            },
            next: off,
        }
    }

    /// Decision for one request frame. `function` is `None` for a frame that could
    /// not be inspected (malformed or uninspected): never on an allow-list.
    /// `allow` is the client identity's allow-list for the server, if any.
    #[inline(always)]
    pub fn decide(
        cfg: &Config,
        s: &ModbusSettings,
        identity_known: bool,
        allow: Option<&ModbusAllow>,
        function: Option<u8>,
    ) -> Decision {
        let mut fl = 0u16;
        if !identity_known {
            fl |= flags::UNKNOWN_IDENTITY;
        }
        let allowed = match (allow, function) {
            (Some(a), Some(fc)) => a.allows(fc),
            (None, _) => {
                fl |= flags::NO_RULE;
                false
            }
            (Some(_), None) => false,
        };
        if allowed {
            return Decision {
                verdict: verdict::ALLOW,
                flags: fl,
            };
        }
        fl |= flags::OT_GUARD;
        if s.flags & settings::ENFORCE == 0 {
            return Decision {
                verdict: verdict::ALLOW,
                flags: fl | flags::AUDIT_RULE,
            };
        }
        Decision {
            verdict: if cfg.mode == mode::ENFORCE {
                verdict::DENY
            } else {
                verdict::ALLOW
            },
            flags: fl | flags::WOULD_DENY,
        }
    }

    /// Where the frames of a segment with sequence number `seq` start, given the
    /// connection's expected next frame start: `Some(offset)` (may be past the
    /// segment: everything in it was inspected before), or `None` if the segment
    /// starts after the expected frame start (stream position lost).
    #[inline(always)]
    pub const fn first_frame(seq: u32, next_seq: u32) -> Option<u32> {
        let d = next_seq.wrapping_sub(seq);
        if d > i32::MAX as u32 { None } else { Some(d) }
    }
}

#[cfg(feature = "user")]
mod pod {
    // SAFETY (all impls): #[repr(C)], Copy, only integer/byte-array fields and explicit
    // padding, so every bit pattern is valid and there are no implicit padding bytes.
    unsafe impl aya::Pod for super::Config {}
    unsafe impl aya::Pod for super::ProcessInfo {}
    unsafe impl aya::Pod for super::ListenerInfo {}
    unsafe impl aya::Pod for super::PolicyKey {}
    unsafe impl aya::Pod for super::ModbusSettings {}
    unsafe impl aya::Pod for super::ModbusKey {}
    unsafe impl aya::Pod for super::ModbusAllow {}
    unsafe impl aya::Pod for super::ModbusFlow {}
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use core::mem::{align_of, offset_of, size_of};
    use std::vec::Vec;

    #[test]
    fn layouts_are_stable() {
        assert_eq!((size_of::<Config>(), align_of::<Config>()), (12, 4));
        assert_eq!(
            (size_of::<EventHeader>(), align_of::<EventHeader>()),
            (16, 8)
        );
        assert_eq!(
            (size_of::<ProcessInfo>(), align_of::<ProcessInfo>()),
            (304, 8)
        );
        assert_eq!(offset_of!(ProcessInfo, filename), 40);
        assert_eq!(offset_of!(ProcessInfo, flags), 296);
        assert_eq!(size_of::<ExecEvent>(), 320);
        assert_eq!(size_of::<ExitEvent>(), 32);
        assert_eq!(
            (size_of::<ConnectEvent>(), align_of::<ConnectEvent>()),
            (96, 8)
        );
        assert_eq!(offset_of!(ConnectEvent, hook), 32);
        assert_eq!(offset_of!(ConnectEvent, local_port), 40);
        assert_eq!(offset_of!(ConnectEvent, local_addr), 48);
        assert_eq!(offset_of!(ConnectEvent, comm), 80);
        assert_eq!(
            (size_of::<ListenerInfo>(), align_of::<ListenerInfo>()),
            (32, 8)
        );
        // LPM keys need the data right after the u32 prefixlen: alignment 1, no padding.
        assert_eq!((size_of::<PolicyKey>(), align_of::<PolicyKey>()), (28, 1));
        assert_eq!(POLICY_FIXED_BITS as usize, offset_of!(PolicyKey, addr) * 8);
        assert_eq!(
            (size_of::<ModbusSettings>(), align_of::<ModbusSettings>()),
            (8, 4)
        );
        assert_eq!((size_of::<ModbusKey>(), align_of::<ModbusKey>()), (24, 1));
        assert_eq!(MODBUS_FULL_BITS as usize, size_of::<ModbusKey>() * 8);
        assert_eq!(size_of::<ModbusAllow>(), 32);
        assert_eq!((size_of::<ModbusFlow>(), align_of::<ModbusFlow>()), (48, 8));
        assert_eq!(offset_of!(ModbusFlow, comm), 32);
        assert_eq!(
            (size_of::<ModbusEvent>(), align_of::<ModbusEvent>()),
            (104, 8)
        );
        assert_eq!(offset_of!(ModbusEvent, unit), 40);
        assert_eq!(offset_of!(ModbusEvent, flags), 46);
        assert_eq!(offset_of!(ModbusEvent, local_port), 48);
        assert_eq!(offset_of!(ModbusEvent, local_addr), 56);
        assert_eq!(offset_of!(ModbusEvent, comm), 88);
        assert_eq!(
            (size_of::<SecurityEvent>(), align_of::<SecurityEvent>()),
            (56, 8)
        );
        assert_eq!(offset_of!(SecurityEvent, target), 24);
        assert_eq!(offset_of!(SecurityEvent, what), 32);
        assert_eq!(offset_of!(SecurityEvent, comm), 40);
        assert_eq!(
            protected_key(security::bpf_cmd::MAP_GET_FD_BY_ID, 7),
            (14 << 32) | 7
        );
        assert!(security::uring::is_network(security::uring::CONNECT));
        assert!(!security::uring::is_network(22)); // IORING_OP_READ
    }

    // ------------------------------------------------------------------ guards

    fn guard(proto: u8, port: u16, a: u32) -> (u32, PolicyKey, u32) {
        let (len, k) = PolicyKey::guard(proto, port);
        (len, k, a)
    }

    #[test]
    fn guarded_ports_need_an_exact_port_rule() {
        let any = ipv4_mapped([0, 0, 0, 0]);
        let rules = [
            // 42 may reach 1.1.1.0/24 on 502; it also has a broad any-port rule.
            rule(
                42,
                proto::TCP,
                502,
                ipv4_mapped([1, 1, 1, 0]),
                24,
                action::ALLOW,
            ),
            rule(42, proto::ANY, 0, any, 0, action::ALLOW),
            marker(42),
            guard(proto::TCP, 502, action::DENY),
        ];
        let l = lpm(&rules);
        let d = decide(&ENFORCE, Some(42), &flow(502, ONE), true, &l);
        assert_eq!((d.verdict, d.flags), (verdict::ALLOW, 0));
        // Outside the /24: the broad rule does not open a guarded port.
        let d = decide(&ENFORCE, Some(42), &flow(502, NINE), true, &l);
        assert_eq!(
            (d.verdict, d.flags),
            (verdict::DENY, flags::OT_GUARD | flags::WOULD_DENY)
        );
        // Unknown and uncovered processes are guarded too.
        let d = decide(&ENFORCE, None, &flow(502, ONE), true, &l);
        assert_eq!(
            (d.verdict, d.flags),
            (
                verdict::DENY,
                flags::UNKNOWN_IDENTITY | flags::OT_GUARD | flags::WOULD_DENY
            )
        );
        let d = decide(&ENFORCE, Some(7), &flow(502, ONE), true, &l);
        assert_eq!(d.verdict, verdict::DENY);
        // Other ports are untouched; inbound traffic is not guarded.
        assert_eq!(
            decide(&ENFORCE, Some(7), &flow(443, ONE), true, &l).flags,
            flags::UNCOVERED
        );
        let inbound = Flow {
            direction: direction::INBOUND,
            ..flow(502, ONE)
        };
        assert_eq!(
            decide(&ENFORCE, Some(7), &inbound, true, &l).flags & flags::OT_GUARD,
            0
        );
    }

    #[test]
    fn audit_guards_only_flag() {
        let rules = [guard(proto::TCP, 502, action::AUDIT)];
        let d = decide(&ENFORCE, Some(7), &flow(502, ONE), true, lpm(&rules));
        assert_eq!(
            (d.verdict, d.flags),
            (verdict::ALLOW, flags::OT_GUARD | flags::AUDIT_RULE)
        );
    }

    // ------------------------------------------------------------------ modbus

    fn frame(tid: u16, unit: u8, fc: u8, data: &[u8]) -> Vec<u8> {
        let len = (2 + data.len()) as u16;
        let mut v = tid.to_be_bytes().to_vec();
        v.extend_from_slice(&[0, 0]);
        v.extend_from_slice(&len.to_be_bytes());
        v.extend_from_slice(&[unit, fc]);
        v.extend_from_slice(data);
        v
    }

    fn walk_all(seg: &[u8], first: u32, deny: &[u8]) -> (modbus::Walk, Vec<modbus::Frame>) {
        let mut seen = Vec::new();
        let w = modbus::walk(
            seg.len() as u32,
            first,
            |off, b| {
                let off = off as usize;
                match seg.get(off..off + modbus::HEADER_LEN) {
                    Some(s) => {
                        b.copy_from_slice(s);
                        true
                    }
                    None => false,
                }
            },
            |f, _| {
                seen.push(*f);
                !deny.contains(&f.function)
            },
        );
        (w, seen)
    }

    #[test]
    fn mbap_header_is_parsed_and_validated() {
        let f = frame(0x1234, 17, 3, &[0, 0, 0, 10]);
        let b: [u8; 8] = f[..8].try_into().unwrap();
        assert_eq!(
            modbus::parse(&b),
            Some(modbus::Frame {
                transaction: 0x1234,
                length: 6,
                unit: 17,
                function: 3
            })
        );
        let mut bad = b;
        bad[3] = 1; // protocol id 1
        assert_eq!(modbus::parse(&bad), None);
        let mut short = b;
        short[5] = 1; // length 1: no room for the function code
        assert_eq!(modbus::parse(&short), None);
        let mut long = b;
        long[4] = 1; // length 262 > 254
        assert_eq!(modbus::parse(&long), None);
    }

    #[test]
    fn segments_are_walked_frame_by_frame() {
        let mut seg = frame(1, 1, 3, &[0, 0, 0, 1]);
        seg.extend(frame(2, 1, 6, &[0, 1, 0, 1]));
        let (w, seen) = walk_all(&seg, 0, &[]);
        assert_eq!((w.end, w.next, seen.len()), (modbus::End::Clean, 24, 2));
        // The write is denied: the walk stops at its frame.
        let (w, _) = walk_all(&seg, 0, &[6]);
        assert_eq!((w.end, w.next), (modbus::End::Denied, 12));
        // A segment that starts with the tail of an earlier frame.
        let (w, seen) = walk_all(&seg, 12, &[]);
        assert_eq!((w.end, seen.len()), (modbus::End::Clean, 1));
        // A header split across segments cannot be inspected.
        let (w, _) = walk_all(&seg[..17], 0, &[]);
        assert_eq!((w.end, w.next), (modbus::End::Uninspected, 12));
        // A frame longer than the segment: the next one starts in a later segment.
        let big = frame(3, 1, 16, &[0; 100]);
        let (w, _) = walk_all(&big[..50], 0, &[]);
        assert_eq!((w.end, w.next), (modbus::End::Clean, 108));
        // Not Modbus.
        let (w, _) = walk_all(b"GET / HTTP/1.1\r\n", 0, &[]);
        assert_eq!(w.end, modbus::End::Malformed);
        // Pipelining beyond MAX_FRAMES.
        let many: Vec<u8> = (0..9).flat_map(|i| frame(i, 1, 3, &[0, 0, 0, 1])).collect();
        let (w, seen) = walk_all(&many, 0, &[]);
        assert_eq!((w.end, seen.len()), (modbus::End::Uninspected, 8));
    }

    #[test]
    fn stream_position_from_sequence_numbers() {
        assert_eq!(modbus::first_frame(1000, 1000), Some(0));
        assert_eq!(modbus::first_frame(1000, 1012), Some(12));
        assert_eq!(modbus::first_frame(u32::MAX - 1, 3), Some(5)); // wraps
        assert_eq!(modbus::first_frame(1012, 1000), None); // started after the frame
    }

    #[test]
    fn function_codes_are_checked_against_the_allow_list() {
        let read = modbus::READ_ONLY;
        assert!(read.allows(3) && read.allows(0x83) && !read.allows(6) && !read.allows(8));
        let enforce = ModbusSettings {
            port: 502,
            _pad: 0,
            flags: modbus::settings::ENFORCE,
        };
        let d = modbus::decide(&ENFORCE, &enforce, true, Some(&read), Some(3));
        assert_eq!((d.verdict, d.flags), (verdict::ALLOW, 0));
        let d = modbus::decide(&ENFORCE, &enforce, true, Some(&read), Some(6));
        assert_eq!(
            (d.verdict, d.flags),
            (verdict::DENY, flags::OT_GUARD | flags::WOULD_DENY)
        );
        // Uninspectable frames are never allowed; no allow-list at all says so.
        let d = modbus::decide(&ENFORCE, &enforce, false, None, None);
        assert_eq!(d.verdict, verdict::DENY);
        assert_eq!(
            d.flags,
            flags::UNKNOWN_IDENTITY | flags::NO_RULE | flags::OT_GUARD | flags::WOULD_DENY
        );
        // Audit-only guard, or not in enforce mode: flagged, never denied.
        let audit = ModbusSettings {
            flags: 0,
            ..enforce
        };
        let d = modbus::decide(&ENFORCE, &audit, true, Some(&read), Some(16));
        assert_eq!(
            (d.verdict, d.flags),
            (verdict::ALLOW, flags::OT_GUARD | flags::AUDIT_RULE)
        );
        let learn = Config {
            mode: mode::AUDIT,
            ..ENFORCE
        };
        let d = modbus::decide(&learn, &enforce, true, Some(&read), Some(16));
        assert_eq!(d.verdict, verdict::ALLOW);
        assert!(d.flags & flags::WOULD_DENY != 0);
    }

    #[test]
    fn ipv4_mapping() {
        assert_eq!(ipv4_mapped([1, 1, 1, 1])[10..], [0xff, 0xff, 1, 1, 1, 1]);
        assert_eq!(ipv4_prefix(24), 120);
        assert_eq!(PolicyKey::prefix_len(ipv4_prefix(24)), 216);
        assert_eq!(PolicyKey::prefix_len(999), POLICY_FULL_BITS);
    }

    /// Minimal LPM trie: (prefix_len, key, action), longest matching prefix wins.
    fn lpm(rules: &[(u32, PolicyKey, u32)]) -> impl Fn(u32, &PolicyKey) -> Option<u32> + '_ {
        move |_, k| {
            let kb = as_bits(k);
            rules
                .iter()
                .filter(|(len, r, _)| {
                    let rb = as_bits(r);
                    (0..*len as usize).all(|i| bit(&rb, i) == bit(&kb, i))
                })
                .max_by_key(|(len, _, _)| *len)
                .map(|(_, _, a)| *a)
        }
    }
    fn as_bits(k: &PolicyKey) -> [u8; 28] {
        let mut b = [0u8; 28];
        b[..8].copy_from_slice(&k.identity);
        b[8] = k.protocol;
        b[9] = k.direction;
        b[10..12].copy_from_slice(&k.port);
        b[12..].copy_from_slice(&k.addr);
        b
    }
    fn bit(b: &[u8; 28], i: usize) -> bool {
        b[i / 8] & (0x80 >> (i % 8)) != 0
    }

    const ONE: [u8; 16] = ipv4_mapped([1, 1, 1, 1]);
    const NINE: [u8; 16] = ipv4_mapped([9, 9, 9, 9]);
    fn flow(port: u16, addr: [u8; 16]) -> Flow {
        Flow {
            protocol: proto::TCP,
            direction: direction::OUTBOUND,
            port,
            addr,
        }
    }
    fn rule(
        id: u64,
        p: u8,
        port: u16,
        addr: [u8; 16],
        v4bits: u32,
        a: u32,
    ) -> (u32, PolicyKey, u32) {
        let k = PolicyKey::new(id, p, direction::OUTBOUND, port, addr);
        (PolicyKey::prefix_len(ipv4_prefix(v4bits)), k, a)
    }
    const ENFORCE: Config = Config {
        mode: mode::ENFORCE,
        unknown_action: action::ALLOW,
        policy_gen: 0,
    };
    fn marker(id: u64) -> (u32, PolicyKey, u32) {
        let (len, k) = PolicyKey::marker(id);
        (len, k, action::DENY)
    }

    #[test]
    fn unknown_identity_uses_default() {
        let d = decide(&ENFORCE, None, &flow(443, ONE), true, |_, _| None);
        assert_eq!(
            d,
            Decision {
                verdict: verdict::ALLOW,
                flags: flags::UNKNOWN_IDENTITY
            }
        );
        let deny = Config {
            unknown_action: action::DENY,
            ..ENFORCE
        };
        let d = decide(&deny, None, &flow(443, ONE), true, |_, _| None);
        assert_eq!(d.verdict, verdict::DENY);
        assert_eq!(d.flags, flags::UNKNOWN_IDENTITY | flags::WOULD_DENY);
    }

    #[test]
    fn covered_identity_without_matching_rule_is_denied_only_in_enforce() {
        let covered = [marker(42)];
        let l = lpm(&covered);
        let d = decide(&ENFORCE, Some(42), &flow(443, ONE), true, &l);
        assert_eq!(d.verdict, verdict::DENY);
        assert_eq!(d.flags, flags::NO_RULE | flags::WOULD_DENY);
        for m in [mode::LEARN, mode::AUDIT] {
            let cfg = Config { mode: m, ..ENFORCE };
            let d = decide(&cfg, Some(42), &flow(443, ONE), true, &l);
            assert_eq!(d.verdict, verdict::ALLOW);
            assert_ne!(d.flags & flags::WOULD_DENY, 0);
        }
    }

    #[test]
    fn uncovered_identity_gets_the_banks_default_action() {
        // No default entry in the bank: allow (fail open).
        let d = decide(&ENFORCE, Some(42), &flow(443, ONE), true, |_, _| None);
        assert_eq!((d.verdict, d.flags), (verdict::ALLOW, flags::UNCOVERED));
        let (len, k) = PolicyKey::default_action();
        let strict = [(len, k, action::DENY)];
        let d = decide(&ENFORCE, Some(42), &flow(443, ONE), true, lpm(&strict));
        assert_eq!(
            (d.verdict, d.flags),
            (verdict::DENY, flags::UNCOVERED | flags::WOULD_DENY)
        );
        // The marker never matches as a rule: only through the no-match path.
        let covered = [marker(42), (len, k, action::DENY)];
        let d = decide(&ENFORCE, Some(42), &flow(443, ONE), true, lpm(&covered));
        assert!(d.flags & flags::NO_RULE != 0 && d.flags & flags::UNCOVERED == 0);
    }

    #[test]
    fn rules_match_by_prefix_and_specificity() {
        let rules = [
            rule(
                42,
                proto::TCP,
                443,
                ipv4_mapped([1, 1, 1, 0]),
                24,
                action::ALLOW,
            ),
            rule(
                42,
                proto::TCP,
                0,
                ipv4_mapped([0, 0, 0, 0]),
                0,
                action::AUDIT,
            ),
            rule(7, proto::TCP, 443, NINE, 32, action::ALLOW),
            marker(42),
            marker(7),
        ];
        let l = lpm(&rules);
        // exact port + /24 match
        assert_eq!(
            decide(&ENFORCE, Some(42), &flow(443, ONE), true, &l).verdict,
            verdict::ALLOW
        );
        // port 443 but outside /24: falls to (tcp, any port) audit rule
        let d = decide(&ENFORCE, Some(42), &flow(443, NINE), true, &l);
        assert_eq!((d.verdict, d.flags), (verdict::ALLOW, flags::AUDIT_RULE));
        // another identity's rule does not leak
        assert_eq!(
            decide(&ENFORCE, Some(7), &flow(443, ONE), true, &l).verdict,
            verdict::DENY
        );
        // UDP has no rule for 42
        let udp = Flow {
            protocol: proto::UDP,
            ..flow(53, ONE)
        };
        assert_eq!(
            decide(&ENFORCE, Some(42), &udp, true, &l).verdict,
            verdict::DENY
        );
        // inbound rules are separate from outbound
        let inbound = Flow {
            direction: direction::INBOUND,
            ..flow(443, ONE)
        };
        assert_eq!(
            decide(&ENFORCE, Some(42), &inbound, true, &l).verdict,
            verdict::DENY
        );
    }

    #[test]
    fn observe_only_hooks_never_deny() {
        let covered = [marker(42)];
        let d = decide(&ENFORCE, Some(42), &flow(443, ONE), false, lpm(&covered));
        assert_eq!(d.verdict, verdict::ALLOW);
        assert_eq!(
            d.flags,
            flags::NO_RULE | flags::WOULD_DENY | flags::OBSERVE_ONLY
        );
    }
}
