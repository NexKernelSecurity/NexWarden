// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Compiles a policy for a set of known identities into kernel `POLICY` entries.
//!
//! The kernel checks three buckets in order and takes the longest address prefix
//! of the first bucket that has one: (protocol, port), (protocol, any port),
//! (any protocol, any port). The policy instead says "any matching permission
//! allows, `allow` beats `audit`" ([`crate::eval`]). To make the two agree:
//!
//! - each permission becomes *atoms* in exactly the bucket a flow would query
//!   (`any` protocol with ports expands to TCP and UDP; port ranges to ports);
//! - a bucket gets an entry for every atom prefix in it, plus every prefix of an
//!   atom from a *later* bucket that lies inside one of its own prefixes (so the
//!   first-hit lookup still sees what the later, broader-port rule adds there);
//! - every entry's action is the strongest action of all atoms (its bucket and
//!   later ones) whose prefix covers the entry's prefix.
//!
//! Covered identities also get a [`PolicyKey::marker`] entry, so "covered but
//! not permitted" (deny) is told apart from "not covered" (`defaultAction`).

use std::collections::{BTreeMap, BTreeSet};

use nexwarden_common::{
    ModbusAllow, ModbusKey, ModbusSettings, POLICY_FIXED_BITS, PolicyKey, action, modbus, proto,
};

use crate::{
    eval::{Resolve, modbus_allow, selector_matches, union},
    identity::ProcessIdentity,
    load::Policy,
    model::{DefaultAction, Permission, RuleAction, Target},
    net::{Cidr, Protocol},
};

/// Entries per bank the kernel map holds.
pub const MAX_ENTRIES: usize = 65_536;
/// Ports a single permission may expand to.
pub const MAX_PORTS_PER_PERMISSION: u32 = 4096;
/// Entries per Modbus bank the kernel map holds.
pub const MAX_MODBUS_ENTRIES: usize = 16_384;

/// One kernel `POLICY` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Entry {
    /// LPM prefix length (fixed bits + address bits).
    pub prefix_len: u32,
    /// Key.
    pub key: PolicyKeyOrd,
    /// Kernel action (`nexwarden_common::action`).
    pub action: u32,
}

/// [`PolicyKey`] with ordering (for deterministic output).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PolicyKeyOrd {
    /// identity_id.
    pub identity: u64,
    /// Protocol (0 any, 255 marker).
    pub protocol: u8,
    /// Direction.
    pub direction: u8,
    /// Port (0 any).
    pub port: u16,
    /// Address.
    pub addr: [u8; 16],
}

impl PolicyKeyOrd {
    /// The kernel key.
    pub fn key(&self) -> PolicyKey {
        PolicyKey::new(
            self.identity,
            self.protocol,
            self.direction,
            self.port,
            self.addr,
        )
    }
}

/// Compiled policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Compiled {
    /// Entries, sorted.
    pub entries: Vec<Entry>,
    /// The bank's default action (also stored in `entries`).
    pub default_action: u32,
    /// Identities the policy covers.
    pub covered: BTreeSet<u64>,
    /// Modbus inspection settings for this bank (port 0: off).
    pub modbus: ModbusSettings,
    /// Modbus function-code allow-lists (`MODBUS_*` bank entries), sorted.
    pub modbus_entries: Vec<ModbusEntry>,
}

/// One `MODBUS_*` entry: what `identity` may send to servers in `server`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModbusEntry {
    /// Client identity.
    pub identity: u64,
    /// Server prefix.
    pub server: Cidr,
    /// Allowed function codes.
    pub functions: [u8; 32],
}

impl ModbusEntry {
    /// LPM prefix length (64 identity bits + address bits).
    pub fn prefix_len(&self) -> u32 {
        64 + u32::from(self.server.bits())
    }

    /// The kernel key.
    pub fn key(&self) -> ModbusKey {
        ModbusKey::new(self.identity, self.server.addr())
    }

    /// The kernel value.
    pub fn allow(&self) -> ModbusAllow {
        ModbusAllow {
            functions: self.functions,
        }
    }
}

/// Compilation errors.
#[derive(Debug, thiserror::Error)]
pub enum CompileError {
    /// A permission expands to too many ports.
    #[error(
        "rule {rule:?}: a port list expands to {ports} ports (max {MAX_PORTS_PER_PERMISSION}); use protocol-wide rules instead"
    )]
    TooManyPorts {
        /// Rule.
        rule: String,
        /// Ports.
        ports: u32,
    },
    /// The result does not fit in a map bank.
    #[error("policy compiles to {0} kernel entries (max {MAX_ENTRIES})")]
    TooManyEntries(usize),
}

/// Kernel action of a rule action.
fn kernel_action(a: RuleAction) -> u32 {
    match a {
        RuleAction::Allow => action::ALLOW,
        RuleAction::Audit => action::AUDIT,
    }
}

/// Kernel `default_action` of a policy's `defaultAction`.
pub fn kernel_default(a: DefaultAction) -> u32 {
    match a {
        DefaultAction::Allow => action::ALLOW,
        DefaultAction::Audit => action::AUDIT,
        DefaultAction::Deny => action::DENY,
    }
}

/// (protocol, port) bucket of an atom.
type Bucket = (u8, u16);

#[derive(Clone, Copy)]
struct Atom {
    cidr: Cidr,
    action: RuleAction,
}

/// Buckets a flow of `b`'s protocol/port would query after `b`, in order.
fn later(b: Bucket) -> Vec<Bucket> {
    match b {
        (proto::ANY, _) => vec![],
        (_, 0) => vec![(proto::ANY, 0)],
        (p, _) => vec![(p, 0), (proto::ANY, 0)],
    }
}

fn atoms(
    p: &Permission,
    identity: &ProcessIdentity,
    rule: &str,
    act: RuleAction,
    resolve: Resolve<'_>,
    out: &mut BTreeMap<Bucket, Vec<Atom>>,
) -> Result<(), CompileError> {
    let cidrs = match &p.target {
        Target::Cidr(c) => vec![*c],
        Target::Dns(n) => resolve(n, identity),
    };
    let mut buckets: Vec<Bucket> = Vec::new();
    match (&p.ports, p.protocol) {
        (None, Protocol::Any) => buckets.push((proto::ANY, 0)),
        (None, pr) => buckets.push((pr.number(), 0)),
        (Some(ranges), pr) => {
            let total: u32 = ranges.iter().map(|r| r.width()).sum();
            if total > MAX_PORTS_PER_PERMISSION {
                return Err(CompileError::TooManyPorts {
                    rule: rule.into(),
                    ports: total,
                });
            }
            let protos: &[u8] = if pr == Protocol::Any {
                &[proto::TCP, proto::UDP]
            } else {
                &[0]
            };
            for &pn in protos {
                let pn = if pn == 0 { pr.number() } else { pn };
                for r in ranges {
                    buckets.extend((r.lo..=r.hi).map(|port| (pn, port)));
                }
            }
        }
    }
    for b in buckets {
        out.entry(b)
            .or_default()
            .extend(cidrs.iter().map(|&cidr| Atom { cidr, action: act }));
    }
    Ok(())
}

/// Compiles `policy` for `identities` (id, identity).
pub fn compile(
    policy: &Policy,
    identities: &[(u64, ProcessIdentity)],
    resolve: Resolve<'_>,
) -> Result<Compiled, CompileError> {
    let mut out = Compiled {
        default_action: kernel_default(policy.default_action),
        ..Compiled::default()
    };
    let mut entries = BTreeSet::new();
    // Guards: one entry per guarded (protocol, port), any address, identity 0.
    for g in &policy.guards {
        let act = if policy.enforce_guards.contains(&g.name) {
            action::DENY
        } else {
            action::AUDIT
        };
        for (p, ranges) in [(proto::TCP, &g.tcp), (proto::UDP, &g.udp)] {
            for port in ranges.iter().flat_map(|r| r.lo..=r.hi) {
                let (len, k) = PolicyKey::guard(p, port);
                entries.insert(Entry {
                    prefix_len: len,
                    key: PolicyKeyOrd {
                        identity: 0,
                        protocol: k.protocol,
                        direction: k.direction,
                        port,
                        addr: [0; 16],
                    },
                    action: act,
                });
            }
        }
    }
    let modbus_port = policy
        .modbus_guard()
        .and_then(|(g, enforced)| Some((g.tcp.first()?.lo, enforced)));
    if let Some((port, enforced)) = modbus_port {
        out.modbus = ModbusSettings {
            port,
            _pad: 0,
            flags: if enforced {
                modbus::settings::ENFORCE
            } else {
                0
            },
        };
    }
    let mut modbus_entries = BTreeSet::new();
    for (id, identity) in identities {
        let rules: Vec<_> = policy
            .rules
            .iter()
            .filter(|r| selector_matches(&r.selector, identity))
            .collect();
        if rules.is_empty() {
            continue;
        }
        if let Some((port, _)) = modbus_port {
            // Allow-lists per server prefix; an entry gets the union of every
            // permission covering it, so the longest-prefix lookup sees all that
            // match the address (see eval::modbus_functions).
            let mut atoms: Vec<(Cidr, ModbusAllow)> = Vec::new();
            for p in rules.iter().flat_map(|r| &r.network) {
                if p.direction != crate::net::Direction::Outbound
                    || !matches!(p.protocol, Protocol::Tcp | Protocol::Any)
                    || !p.names_port(port)
                {
                    continue;
                }
                let cidrs = match &p.target {
                    Target::Cidr(c) => vec![*c],
                    Target::Dns(n) => resolve(n, identity),
                };
                atoms.extend(cidrs.into_iter().map(|c| (c, modbus_allow(p))));
            }
            let prefixes: BTreeSet<Cidr> = atoms.iter().map(|(c, _)| *c).collect();
            for q in prefixes {
                let allow = atoms
                    .iter()
                    .filter(|(c, _)| c.covers(&q))
                    .map(|(_, a)| *a)
                    .reduce(|a, b| union(&a, &b));
                if let Some(a) = allow {
                    modbus_entries.insert(ModbusEntry {
                        identity: *id,
                        server: q,
                        functions: a.functions,
                    });
                }
            }
        }
        out.covered.insert(*id);
        let (len, m) = PolicyKey::marker(*id);
        entries.insert(Entry {
            prefix_len: len,
            key: PolicyKeyOrd {
                identity: *id,
                protocol: m.protocol,
                direction: 0,
                port: 0,
                addr: [0; 16],
            },
            action: action::DENY,
        });

        for dir in [
            crate::net::Direction::Outbound,
            crate::net::Direction::Inbound,
        ] {
            let mut by_bucket: BTreeMap<Bucket, Vec<Atom>> = BTreeMap::new();
            for r in &rules {
                for p in r.network.iter().filter(|p| p.direction == dir) {
                    atoms(p, identity, &r.name, r.action, resolve, &mut by_bucket)?;
                }
            }
            for (&b, own) in &by_bucket {
                let tail: Vec<&Atom> = later(b)
                    .iter()
                    .filter_map(|l| by_bucket.get(l))
                    .flatten()
                    .collect();
                let mut prefixes: BTreeSet<Cidr> = own.iter().map(|a| a.cidr).collect();
                for t in &tail {
                    if own.iter().any(|o| o.cidr.covers(&t.cidr)) {
                        prefixes.insert(t.cidr);
                    }
                }
                for q in prefixes {
                    let best = own
                        .iter()
                        .chain(tail.iter().copied())
                        .filter(|a| a.cidr.covers(&q))
                        .map(|a| a.action)
                        .max();
                    let Some(best) = best else { continue };
                    entries.insert(Entry {
                        prefix_len: POLICY_FIXED_BITS + u32::from(q.bits()),
                        key: PolicyKeyOrd {
                            identity: *id,
                            protocol: b.0,
                            direction: dir.kernel(),
                            port: b.1,
                            addr: q.addr(),
                        },
                        action: kernel_action(best),
                    });
                }
            }
        }
    }
    // The default action travels with the bank, so switching banks switches it too.
    let (dlen, d) = PolicyKey::default_action();
    entries.insert(Entry {
        prefix_len: dlen,
        key: PolicyKeyOrd {
            identity: 0,
            protocol: d.protocol,
            direction: 0,
            port: 0,
            addr: [0; 16],
        },
        action: out.default_action,
    });
    if entries.len() > MAX_ENTRIES {
        return Err(CompileError::TooManyEntries(entries.len()));
    }
    if modbus_entries.len() > MAX_MODBUS_ENTRIES {
        return Err(CompileError::TooManyEntries(modbus_entries.len()));
    }
    out.entries = entries.into_iter().collect();
    out.modbus_entries = modbus_entries.into_iter().collect();
    Ok(out)
}

/// Kernel Modbus allow-list for (identity, server) as the LPM trie would return
/// it (for tests).
pub fn simulate_modbus(c: &Compiled, identity: u64, server: &[u8; 16]) -> Option<ModbusAllow> {
    c.modbus_entries
        .iter()
        .filter(|e| e.identity == identity && e.server.contains(server))
        .max_by_key(|e| e.server.bits())
        .map(ModbusEntry::allow)
}

/// Kernel decision for a flow against compiled entries, simulating the LPM trie
/// (for tests and `policy diff --kernel`).
pub fn simulate(
    c: &Compiled,
    identity: u64,
    f: &crate::eval::Flow,
    mode: u32,
) -> nexwarden_common::Decision {
    let cfg = nexwarden_common::Config {
        mode,
        unknown_action: action::ALLOW,
        policy_gen: 0,
    };
    let flow = nexwarden_common::Flow {
        protocol: f.protocol,
        direction: f.direction.kernel(),
        port: f.port,
        addr: f.addr,
    };
    nexwarden_common::decide(&cfg, Some(identity), &flow, true, |_, k| lpm(&c.entries, k))
}

fn key_bits(k: &PolicyKey) -> [u8; 28] {
    let mut b = [0u8; 28];
    b[..8].copy_from_slice(&k.identity);
    b[8] = k.protocol;
    b[9] = k.direction;
    b[10..12].copy_from_slice(&k.port);
    b[12..].copy_from_slice(&k.addr);
    b
}

/// Longest-prefix match over entries, bit by bit like the kernel trie.
fn lpm(entries: &[Entry], k: &PolicyKey) -> Option<u32> {
    let kb = key_bits(k);
    let bit = |b: &[u8; 28], i: usize| b[i / 8] & (0x80 >> (i % 8)) != 0;
    entries
        .iter()
        .filter(|e| {
            let eb = key_bits(&e.key.key());
            (0..e.prefix_len as usize).all(|i| bit(&eb, i) == bit(&kb, i))
        })
        .max_by_key(|e| e.prefix_len)
        .map(|e| e.action)
}
