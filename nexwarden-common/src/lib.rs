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
}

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
    let act = match identity {
        None => {
            fl |= flags::UNKNOWN_IDENTITY;
            cfg.unknown_action
        }
        Some(id) => {
            let candidates = [
                (flow.protocol, flow.port),
                (flow.protocol, 0),
                (proto::ANY, 0),
            ];
            let mut found = None;
            for (p, port) in candidates {
                let key = PolicyKey::new(id, p, flow.direction, port, flow.addr);
                if let Some(a) = lookup(POLICY_FULL_BITS, &key) {
                    found = Some(a);
                    break;
                }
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

#[cfg(feature = "user")]
mod pod {
    // SAFETY (all impls): #[repr(C)], Copy, only integer/byte-array fields and explicit
    // padding, so every bit pattern is valid and there are no implicit padding bytes.
    unsafe impl aya::Pod for super::Config {}
    unsafe impl aya::Pod for super::ProcessInfo {}
    unsafe impl aya::Pod for super::ListenerInfo {}
    unsafe impl aya::Pod for super::PolicyKey {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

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
