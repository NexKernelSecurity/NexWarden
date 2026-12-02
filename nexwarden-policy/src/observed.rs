// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! What the agent has observed, as exported over its API for `policy generate`
//! and `policy diff`.

use serde::{Deserialize, Serialize};

use crate::{
    identity::ProcessIdentity,
    net::{Cidr, Direction},
};

/// A classified process identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedIdentity {
    /// identity_id.
    pub id: u64,
    /// The identity.
    pub identity: ProcessIdentity,
    /// Built from exec-time data only.
    #[serde(default)]
    pub partial: bool,
    /// First seen (Unix ms).
    pub first_seen_ms: u64,
}

/// Aggregated connections of one identity to one peer prefix and port.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedFlow {
    /// identity_id.
    pub identity: u64,
    /// Direction.
    pub direction: Direction,
    /// IP protocol number.
    pub protocol: u8,
    /// Peer prefix (as aggregated by `flows.ipv4_prefix` / `ipv6_prefix`).
    pub peer: Cidr,
    /// Remote port outbound, local port inbound.
    pub port: u16,
    /// Connections.
    pub count: u64,
    /// First seen (Unix ms).
    pub first_ms: u64,
    /// Last seen (Unix ms).
    pub last_ms: u64,
}

/// A DNS answer seen on the host: `name` resolved to `addr`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedName {
    /// Host address (16 bytes, IPv4-mapped).
    pub addr: [u8; 16],
    /// Name (lowercase, no trailing dot).
    pub name: String,
    /// Last seen (Unix ms).
    pub last_ms: u64,
}

/// Everything `policy generate` and `policy diff` need.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observed {
    /// When the export was made (Unix ms).
    pub now_ms: u64,
    /// Identities.
    pub identities: Vec<ObservedIdentity>,
    /// Flows.
    pub flows: Vec<ObservedFlow>,
    /// DNS answers.
    pub names: Vec<ObservedName>,
}

impl Observed {
    /// Flows last seen at or after `since_ms`.
    pub fn flows_since(&self, since_ms: u64) -> impl Iterator<Item = &ObservedFlow> {
        self.flows.iter().filter(move |f| f.last_ms >= since_ms)
    }

    /// Identity by id.
    pub fn identity(&self, id: u64) -> Option<&ObservedIdentity> {
        self.identities.iter().find(|i| i.id == id)
    }

    /// Host prefixes a name resolved to.
    pub fn addrs_of(&self, name: &str) -> Vec<Cidr> {
        self.names
            .iter()
            .filter(|n| n.name == name)
            .map(|n| Cidr::host(n.addr))
            .collect()
    }
}
