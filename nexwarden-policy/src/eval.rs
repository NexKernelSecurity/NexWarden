// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Reference semantics of a policy. The compiler must agree with this exactly
//! (checked by property tests); `policy diff` uses it directly.
//!
//! For a flow from a process with identity `I`:
//! 1. The rules whose selector matches `I` *cover* it. If none does, the
//!    policy's `defaultAction` applies.
//! 2. Otherwise the flow is allowed if any permission of those rules matches it
//!    (`allow` beats `audit`), and denied if none does.
//!
//! Except for guarded ports (OT guards): an outbound flow to a port a guard
//! covers is judged by step 2 only if a permission that lists the port
//! explicitly matches it; otherwise the guard decides (whether or not `I` is
//! covered).

use crate::{
    glob,
    identity::ProcessIdentity,
    load::Policy,
    model::{DefaultAction, Permission, RuleAction, Selector, Target},
    net::{Cidr, Direction},
};

/// A connection as the kernel sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Flow {
    /// Direction.
    pub direction: Direction,
    /// IP protocol number.
    pub protocol: u8,
    /// Remote port outbound, local port inbound (0 for ICMP).
    pub port: u16,
    /// Peer address (16 bytes, IPv4-mapped).
    pub addr: [u8; 16],
}

/// What the policy says about a flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Allowed by a rule.
    Allow,
    /// Allowed by an audit rule only.
    Audit,
    /// Covered by rules, but no permission matches.
    Deny,
    /// Not covered: the default action.
    Default(DefaultAction),
    /// A guarded port no rule names this process for. `enforced`: the guard is
    /// in `enforceGuards` (denied in enforce mode); otherwise only flagged.
    Guard {
        /// The guard is enforced.
        enforced: bool,
    },
}

impl Outcome {
    /// Whether enforce mode would block it.
    pub fn blocks(self) -> bool {
        matches!(
            self,
            Self::Deny | Self::Default(DefaultAction::Deny) | Self::Guard { enforced: true }
        )
    }
}

/// DNS names to the host prefixes they currently resolve to *for an identity*
/// (the agent scopes learned answers to the process that received them).
pub type Resolve<'a> = &'a dyn Fn(&str, &ProcessIdentity) -> Vec<Cidr>;

/// Whether a selector matches an identity.
pub fn selector_matches(s: &Selector, id: &ProcessIdentity) -> bool {
    let g = |pat: &Option<String>, val: Option<&str>| match pat {
        None => true,
        Some(p) => val.is_some_and(|v| glob::matches(p, v)),
    };
    g(&s.exe, Some(&id.exe))
        && s.sha256.as_ref().is_none_or(|h| {
            id.sha256
                .as_ref()
                .is_some_and(|v| v.eq_ignore_ascii_case(h))
        })
        && g(&s.unit, id.unit.as_deref())
        && g(&s.image, id.container_image.as_deref())
        && s.user
            .as_ref()
            .is_none_or(|u| id.user.as_deref() == Some(u.as_str()))
}

/// Whether a permission matches a flow of identity `id`.
pub fn permission_matches(
    p: &Permission,
    f: &Flow,
    id: &ProcessIdentity,
    resolve: Resolve<'_>,
) -> bool {
    p.direction == f.direction
        && p.protocol.matches(f.protocol)
        && match &p.ports {
            None => true,
            Some(r) => r.iter().any(|r| r.contains(f.port)),
        }
        && match &p.target {
            Target::Cidr(c) => c.contains(&f.addr),
            Target::Dns(n) => resolve(n, id).iter().any(|c| c.contains(&f.addr)),
        }
}

/// The Modbus function codes identity `id` may send to server `addr`: the union
/// over every outbound permission of its rules that names the inspected port
/// and matches `addr` (a permission without `modbus` gives
/// [`READ_ONLY`](nexwarden_common::modbus::READ_ONLY)). `None`: no permission
/// at all, or no guard inspects Modbus.
pub fn modbus_functions(
    policy: &Policy,
    id: &ProcessIdentity,
    addr: &[u8; 16],
    resolve: Resolve<'_>,
) -> Option<nexwarden_common::ModbusAllow> {
    let (g, _) = policy.modbus_guard()?;
    let port = g.tcp.first()?.lo;
    let f = Flow {
        direction: Direction::Outbound,
        protocol: nexwarden_common::proto::TCP,
        port,
        addr: *addr,
    };
    policy
        .rules
        .iter()
        .filter(|r| selector_matches(&r.selector, id))
        .flat_map(|r| &r.network)
        .filter(|p| p.names_port(port) && permission_matches(p, &f, id, resolve))
        .map(modbus_allow)
        .reduce(|a, b| union(&a, &b))
}

/// The allow-list of one permission.
pub fn modbus_allow(p: &Permission) -> nexwarden_common::ModbusAllow {
    match &p.modbus {
        None => nexwarden_common::modbus::READ_ONLY,
        Some(m) => m
            .functions
            .iter()
            .fold(nexwarden_common::ModbusAllow::NONE, |a, &f| a.with(f)),
    }
}

/// Union of two allow-lists.
pub fn union(
    a: &nexwarden_common::ModbusAllow,
    b: &nexwarden_common::ModbusAllow,
) -> nexwarden_common::ModbusAllow {
    let mut out = *a;
    for (o, x) in out.functions.iter_mut().zip(b.functions) {
        *o |= x;
    }
    out
}

/// Evaluates a flow.
pub fn evaluate(policy: &Policy, id: &ProcessIdentity, f: &Flow, resolve: Resolve<'_>) -> Outcome {
    if f.direction == Direction::Outbound
        && let Some((_, enforced)) = policy.guard_for(f.protocol, f.port)
    {
        let named = policy
            .rules
            .iter()
            .filter(|r| selector_matches(&r.selector, id))
            .flat_map(|r| &r.network)
            .any(|p| p.names_port(f.port) && permission_matches(p, f, id, resolve));
        if !named {
            return Outcome::Guard { enforced };
        }
    }
    let mut covered = false;
    let mut best: Option<RuleAction> = None;
    for r in policy
        .rules
        .iter()
        .filter(|r| selector_matches(&r.selector, id))
    {
        covered = true;
        if r.network
            .iter()
            .any(|p| permission_matches(p, f, id, resolve))
        {
            best = best.max(Some(r.action));
        }
    }
    match (covered, best) {
        (false, _) => Outcome::Default(policy.default_action),
        (true, Some(RuleAction::Allow)) => Outcome::Allow,
        (true, Some(RuleAction::Audit)) => Outcome::Audit,
        (true, None) => Outcome::Deny,
    }
}
