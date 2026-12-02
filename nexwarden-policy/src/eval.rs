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
}

impl Outcome {
    /// Whether enforce mode would block it.
    pub fn blocks(self) -> bool {
        matches!(self, Self::Deny | Self::Default(DefaultAction::Deny))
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

/// Evaluates a flow.
pub fn evaluate(policy: &Policy, id: &ProcessIdentity, f: &Flow, resolve: Resolve<'_>) -> Outcome {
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
