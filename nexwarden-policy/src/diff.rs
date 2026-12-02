// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `nexwarden policy diff`: what a policy would block, replayed against the
//! traffic observed in the last N days.

use crate::{
    eval::{Flow, Outcome, evaluate},
    load::Policy,
    net::{Cidr, Direction},
    observed::Observed,
};

/// One observed flow and what the policy says about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// Executable of the identity.
    pub exe: String,
    /// User of the identity.
    pub user: Option<String>,
    /// Direction.
    pub direction: Direction,
    /// Protocol number.
    pub protocol: u8,
    /// Peer prefix.
    pub peer: Cidr,
    /// DNS name of the peer, if one was seen.
    pub name: Option<String>,
    /// Port.
    pub port: u16,
    /// Connections in the window.
    pub count: u64,
    /// Last seen (Unix ms).
    pub last_ms: u64,
    /// Policy outcome.
    pub outcome: Outcome,
}

/// Result of a diff.
#[derive(Clone, Debug, Default)]
pub struct Report {
    /// Flows enforce mode would block, most frequent first.
    pub blocked: Vec<Line>,
    /// Flows only an audit rule (or audit default) allows.
    pub audited: Vec<Line>,
    /// Flows allowed.
    pub allowed: u64,
    /// Connections that would be blocked.
    pub blocked_connections: u64,
    /// Flows from identities the export does not know (skipped).
    pub unknown_identity: u64,
}

/// Replays observed flows since `since_ms` against `policy`. DNS rules match every
/// answer observed on the host (the agent scopes them per process, so this can
/// under-report what enforce mode blocks).
pub fn diff(policy: &Policy, obs: &Observed, since_ms: u64) -> Report {
    let resolve = |n: &str, _: &crate::identity::ProcessIdentity| obs.addrs_of(n);
    let mut rep = Report::default();
    for f in obs.flows_since(since_ms) {
        let Some(id) = obs.identity(f.identity) else {
            rep.unknown_identity += 1;
            continue;
        };
        // An aggregated prefix is judged by its first address.
        let flow = Flow {
            direction: f.direction,
            protocol: f.protocol,
            port: f.port,
            addr: f.peer.addr(),
        };
        let outcome = evaluate(policy, &id.identity, &flow, &resolve);
        let line = || Line {
            exe: id.identity.exe.clone(),
            user: id.identity.user.clone(),
            direction: f.direction,
            protocol: f.protocol,
            peer: f.peer,
            name: obs
                .names
                .iter()
                .find(|n| n.addr == f.peer.addr())
                .map(|n| n.name.clone()),
            port: f.port,
            count: f.count,
            last_ms: f.last_ms,
            outcome,
        };
        match outcome {
            o if o.blocks() => {
                rep.blocked_connections += f.count;
                rep.blocked.push(line());
            }
            Outcome::Audit | Outcome::Default(crate::model::DefaultAction::Audit) => {
                rep.audited.push(line())
            }
            _ => rep.allowed += 1,
        }
    }
    rep.blocked
        .sort_by(|a, b| b.count.cmp(&a.count).then(a.exe.cmp(&b.exe)));
    rep
}
