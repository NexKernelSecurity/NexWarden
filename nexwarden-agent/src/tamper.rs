// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Self-checks (docs/THREAT-MODEL.md, "Tamper resistance").
//!
//! - **Heartbeat:** every `[tamper] check_interval_secs` the agent creates UDP
//!   sockets and sends one datagram to a random loopback port, on IPv4 and IPv6.
//!   That passes `sock_create`, `connect4/6` and `sendmsg4/6`; the pipeline must see
//!   those events come back. A hook that falls silent was detached or replaced.
//! - **Pins:** the pinned maps and links still are the objects the agent pinned
//!   ([`crate::kernel::Kernel::check_pins`]).
//! - **Map contents:** MODE, the active policy bank and IDENTITY hold what the
//!   agent wrote ([`crate::identity::KernelMaps::verify`]).
//!
//! Every failure is logged at error level and raised as a critical `tamper` alert.

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

use nexwarden_common::{ConnectEvent, hook, ipv4_mapped};

/// Hooks the heartbeat passes through, and whether they only count once seen
/// (IPv6: the host may have none; socket creation: only attributable when the
/// agent knows its own host pid).
const HOOKS: [(u8, &str, bool); 5] = [
    (hook::SOCK_CREATE, "sock_create", true),
    (hook::CONNECT4, "connect4", false),
    (hook::SENDMSG4, "sendmsg4", false),
    (hook::CONNECT6, "connect6", true),
    (hook::SENDMSG6, "sendmsg6", true),
];

/// A hook counts as silent after this many intervals without its heartbeat.
const MISSED: u32 = 3;

/// A random port for this run's heartbeat (outside the usual ephemeral range).
pub fn heartbeat_port() -> u16 {
    use std::hash::BuildHasher as _;
    let r = std::collections::hash_map::RandomState::new().hash_one(std::process::id());
    10_000 + (r % 20_000) as u16
}

/// Sends one heartbeat. Nothing listens on the port: the datagrams are dropped
/// (an ICMP port-unreachable on loopback at most). Errors are ignored: a host
/// without IPv6 simply never shows the IPv6 hooks.
pub fn send_heartbeat(port: u16) {
    for (any, dst) in [
        (
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        ),
        (
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        ),
    ] {
        // Unconnected send: sock_create + sendmsg.
        if let Ok(s) = UdpSocket::bind(any) {
            let _ = s.send_to(b"nexwarden heartbeat", dst);
        }
        // UDP connect: connect4/6 (no datagram needed).
        if let Ok(s) = UdpSocket::bind(any) {
            let _ = s.connect(dst);
        }
    }
}

/// Which heartbeat hooks the pipeline has seen, and when.
pub struct Heartbeat {
    port: u16,
    every: Duration,
    started: Instant,
    seen: [Option<Instant>; HOOKS.len()],
}

impl Heartbeat {
    /// Tracks the heartbeat sent to `port` every `every`.
    pub fn new(port: u16, every: Duration) -> Self {
        Self {
            port,
            every,
            started: Instant::now(),
            seen: [None; HOOKS.len()],
        }
    }

    /// Whether `c` is part of the heartbeat (it is then recorded and should not be
    /// processed further). Socket creation has no peer: it counts when `by_agent`.
    pub fn observe(&mut self, c: &ConnectEvent, by_agent: bool, now: Instant) -> bool {
        let to_us = (c.remote_addr == ipv4_mapped([127, 0, 0, 1])
            || c.remote_addr == Ipv6Addr::LOCALHOST.octets())
            && c.remote_port == self.port;
        if !to_us && !(by_agent && c.hook == hook::SOCK_CREATE) {
            return false;
        }
        if let Some(i) = HOOKS.iter().position(|(h, _, _)| *h == c.hook) {
            self.seen[i] = Some(now);
        }
        true
    }

    /// Hooks whose heartbeat stopped. Optional hooks only count once seen; the
    /// others must show up within the first intervals.
    pub fn silent(&self, now: Instant) -> Vec<&'static str> {
        let limit = self.every * MISSED;
        HOOKS
            .iter()
            .zip(&self.seen)
            .filter(|((_, _, optional), seen)| match seen {
                Some(t) => now.duration_since(*t) > limit,
                None => !optional && now.duration_since(self.started) > limit,
            })
            .map(|((_, name, _), _)| *name)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(hook: u8, addr: [u8; 16], port: u16) -> ConnectEvent {
        // SAFETY: plain-old-data record; all-zero is valid.
        let mut c: ConnectEvent = unsafe { std::mem::zeroed() };
        c.hook = hook;
        c.remote_addr = addr;
        c.remote_port = port;
        c
    }

    #[test]
    fn heartbeat_tracks_each_hook() {
        let t0 = Instant::now();
        let mut hb = Heartbeat::new(12345, Duration::from_secs(10));
        let lo4 = ipv4_mapped([127, 0, 0, 1]);
        assert!(hb.observe(&ev(hook::CONNECT4, lo4, 12345), false, t0));
        assert!(
            !hb.observe(&ev(hook::CONNECT4, lo4, 53), false, t0),
            "other port"
        );
        assert!(hb.observe(&ev(hook::SENDMSG4, lo4, 12345), false, t0));
        assert!(
            !hb.observe(&ev(hook::SOCK_CREATE, [0; 16], 0), false, t0),
            "not the agent's"
        );
        assert!(hb.silent(t0).is_empty());
        // 40 s later nothing came: the IPv4 hooks are silent, the never-seen optional ones are not.
        let later = t0 + Duration::from_secs(40);
        assert_eq!(hb.silent(later), ["connect4", "sendmsg4"]);
        hb.observe(
            &ev(hook::CONNECT6, Ipv6Addr::LOCALHOST.octets(), 12345),
            false,
            later,
        );
        hb.observe(&ev(hook::CONNECT4, lo4, 12345), false, later);
        hb.observe(&ev(hook::SENDMSG4, lo4, 12345), false, later);
        assert!(hb.observe(&ev(hook::SOCK_CREATE, [0; 16], 0), true, later));
        assert!(hb.silent(later).is_empty());
        assert_eq!(
            hb.silent(later + Duration::from_secs(31)),
            ["sock_create", "connect4", "sendmsg4", "connect6"]
        );
    }

    #[test]
    fn heartbeat_port_is_in_range() {
        assert!((10_000..30_000).contains(&heartbeat_port()));
    }
}
