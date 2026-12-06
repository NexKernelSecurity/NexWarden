// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `nexwarden policy generate`: a minimal, readable policy from observed flows.
//!
//! - one rule per identity that used the network, selected by exe, unit, image and
//!   user (sha256 only with `pin_sha256`, so routine upgrades do not break it);
//! - one permission per (direction, protocol, peer), ports merged into ranges;
//!   outbound UDP to an ephemeral port (32768 or above) allows every UDP port
//!   of that peer, since it is a reply to a changing source port;
//! - peers with a known DNS name are written as `dns:`;
//! - other peers are collapsed: when `collapse_hosts` or more hosts of one /24
//!   (IPv4) or /64 (IPv6) share the same ports, the prefix replaces them;
//! - comments carry counts and first/last seen.
//!
//! The YAML is written by hand (comments, stable order) and is parsed back by the
//! tests to make sure it is a valid policy.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    model::DefaultAction,
    net::{Cidr, Direction, PortRange, Protocol},
    observed::Observed,
};

/// Options.
#[derive(Clone, Debug)]
pub struct Options {
    /// `metadata.name`.
    pub name: String,
    /// Only flows last seen at or after this (Unix ms).
    pub since_ms: u64,
    /// Hosts of one /24 (or /64) needed to collapse them into the prefix.
    pub collapse_hosts: usize,
    /// Put `sha256` into selectors.
    pub pin_sha256: bool,
    /// `defaultAction`.
    pub default_action: DefaultAction,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            name: "learned".into(),
            since_ms: 0,
            collapse_hosts: 4,
            pin_sha256: false,
            default_action: DefaultAction::Deny,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Stats {
    count: u64,
    first: u64,
    last: u64,
}

impl Stats {
    fn add(&mut self, count: u64, first: u64, last: u64) {
        self.first = if self.count == 0 {
            first
        } else {
            self.first.min(first)
        };
        self.last = self.last.max(last);
        self.count += count;
    }
}

/// Start of Linux's default `ip_local_port_range`. Outbound UDP to a port at or
/// above it is almost always a server's reply to a client's random source port
/// (systemd-resolved answering on 127.0.0.53, an SNMP agent), which changes with
/// every query, so the permission for that peer covers every UDP port. (Not the
/// range itself: the compiler expands port lists into kernel entries, at most 4096.)
const EPHEMERAL_START: u16 = 32768;

/// One permission being assembled: direction, protocol, peer, ports, stats.
type Perm = (Direction, u8, Peer, BTreeSet<u16>, Stats);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Peer {
    Dns(String),
    Net(Cidr),
}

/// RFC 3339 UTC date-time of Unix milliseconds (no external time crate).
pub fn rfc3339(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let (y, m, d) = civil(days as i64);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to (year, month, day) (Howard Hinnant's algorithm).
fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn q(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

fn ports_yaml(ports: &BTreeSet<u16>) -> String {
    let v: Vec<u16> = ports.iter().copied().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let mut j = i;
        while j + 1 < v.len() && v[j + 1] == v[j] + 1 {
            j += 1;
        }
        if j - i >= 2 {
            out.push(format!("\"{}\"", PortRange { lo: v[i], hi: v[j] }));
        } else {
            out.extend(v[i..=j].iter().map(u16::to_string));
        }
        i = j + 1;
    }
    format!("[{}]", out.join(", "))
}

fn rule_name(
    exe: &str,
    unit: Option<&str>,
    user: Option<&str>,
    used: &mut BTreeSet<String>,
) -> String {
    let base = exe
        .rsplit('/')
        .next()
        .unwrap_or(exe)
        .trim_start_matches("comm:");
    let mut name: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if let Some(u) = unit.and_then(|u| u.strip_suffix(".service"))
        && u != name
    {
        name = format!("{name}-{u}");
    }
    if let Some(u) = user
        && u != "root"
    {
        name = format!("{name}-{u}");
    }
    let mut candidate = name.clone();
    let mut n = 2;
    while !used.insert(candidate.clone()) {
        candidate = format!("{name}-{n}");
        n += 1;
    }
    candidate
}

/// Generates the policy YAML.
pub fn generate(obs: &Observed, o: &Options) -> String {
    let name_of: BTreeMap<[u8; 16], &str> = obs
        .names
        .iter()
        .map(|n| (n.addr, n.name.as_str()))
        .collect();
    // identity -> (direction, protocol, peer) -> port -> stats
    type PortStats = BTreeMap<u16, Stats>;
    let mut per: BTreeMap<u64, BTreeMap<(Direction, u8, Peer), PortStats>> = BTreeMap::new();
    let mut total = Stats::default();
    for f in obs.flows_since(o.since_ms) {
        if Protocol::from_number(f.protocol).is_none()
            || (f.port == 0 && matches!(f.protocol, 6 | 17))
        {
            continue;
        }
        let peer = match name_of.get(&f.peer.addr()) {
            Some(n) if f.peer.bits() == 128 => Peer::Dns((*n).to_owned()),
            _ => Peer::Net(f.peer),
        };
        per.entry(f.identity)
            .or_default()
            .entry((f.direction, f.protocol, peer))
            .or_default()
            .entry(f.port)
            .or_default()
            .add(f.count, f.first_ms, f.last_ms);
        total.add(f.count, f.first_ms, f.last_ms);
    }

    let mut y = String::new();
    y.push_str(&format!(
        "# Generated by `nexwarden policy generate` at {}.\n",
        rfc3339(obs.now_ms)
    ));
    if total.count > 0 {
        y.push_str(&format!(
            "# Learned from {} connections seen between {} and {}.\n",
            total.count,
            rfc3339(total.first),
            rfc3339(total.last)
        ));
    }
    y.push_str("# Review it, check it with `nexwarden policy diff`, and run it in audit mode before enforcing.\n");
    y.push_str("apiVersion: nexwarden/v1\nkind: Policy\nmetadata:\n");
    y.push_str(&format!(
        "  name: {}\n  description: {}\n  author: \"nexwarden policy generate\"\n  created: {}\n",
        q(&o.name),
        q("Learned from observed traffic"),
        q(&rfc3339(obs.now_ms)[..10])
    ));
    let da = match o.default_action {
        DefaultAction::Allow => "allow",
        DefaultAction::Audit => "audit",
        DefaultAction::Deny => "deny",
    };
    y.push_str(&format!("# Processes not selected by any rule below get this action in enforce mode.\ndefaultAction: {da}\nrules:\n"));
    if per.is_empty() {
        y.push_str("  []\n");
        return y.replace("rules:\n  []\n", "rules: []\n");
    }

    let mut used = BTreeSet::new();
    let mut rules: Vec<(String, String)> = Vec::new();
    for (id, groups) in &per {
        let Some(oi) = obs.identity(*id) else {
            continue;
        };
        let ident = &oi.identity;
        let name = rule_name(
            &ident.exe,
            ident.unit.as_deref(),
            ident.user.as_deref(),
            &mut used,
        );
        let mut r = String::new();
        r.push_str(&format!(
            "  # identity {id}{}{}\n",
            ident
                .sha256
                .as_ref()
                .map(|h| format!(", sha256 {h}"))
                .unwrap_or_default(),
            if oi.partial {
                " (partial: seen only via exec-time data)"
            } else {
                ""
            }
        ));
        r.push_str(&format!(
            "  - name: {}\n    selector:\n      exe: {}\n",
            q(&name),
            q(&ident.exe)
        ));
        if o.pin_sha256
            && let Some(h) = &ident.sha256
        {
            r.push_str(&format!("      sha256: {}\n", q(h)));
        }
        for (k, v) in [
            ("unit", &ident.unit),
            ("image", &ident.container_image),
            ("user", &ident.user),
        ] {
            if let Some(v) = v {
                r.push_str(&format!("      {k}: {}\n", q(v)));
            }
        }
        r.push_str("    network:\n");

        // Merge each peer's ports, then collapse hosts that share ports.
        type PortGroup = (Direction, u8, BTreeSet<u16>);
        let mut merged: BTreeMap<PortGroup, Vec<(Peer, Stats)>> = BTreeMap::new();
        for ((dir, proto, peer), ports) in groups {
            let mut s = Stats::default();
            for st in ports.values() {
                s.add(st.count, st.first, st.last);
            }
            let mut set: BTreeSet<u16> = if matches!(*proto, 6 | 17) {
                ports.keys().copied().collect()
            } else {
                BTreeSet::new()
            };
            if *dir == Direction::Outbound
                && *proto == 17
                && set.range(EPHEMERAL_START..).next().is_some()
            {
                set.clear();
            }
            merged
                .entry((*dir, *proto, set))
                .or_default()
                .push((peer.clone(), s));
        }
        let mut perms: Vec<Perm> = Vec::new();
        for ((dir, proto, ports), peers) in merged {
            let mut by_net: BTreeMap<Cidr, Vec<(Cidr, Stats)>> = BTreeMap::new();
            for (peer, s) in peers {
                match peer {
                    Peer::Net(c) if c.bits() == 128 => {
                        let net = c.truncate(if c.is_v4() { 96 + 24 } else { 64 });
                        by_net.entry(net).or_default().push((c, s));
                    }
                    other => perms.push((dir, proto, other, ports.clone(), s)),
                }
            }
            for (net, hosts) in by_net {
                if hosts.len() >= o.collapse_hosts {
                    let mut s = Stats::default();
                    for (_, h) in &hosts {
                        s.add(h.count, h.first, h.last);
                    }
                    perms.push((dir, proto, Peer::Net(net), ports.clone(), s));
                } else {
                    perms.extend(
                        hosts
                            .into_iter()
                            .map(|(c, s)| (dir, proto, Peer::Net(c), ports.clone(), s)),
                    );
                }
            }
        }
        perms.sort_by(|a, b| (a.0, a.1, &a.2, &a.3).cmp(&(b.0, b.1, &b.2, &b.3)));
        for (dir, proto, peer, ports, s) in perms {
            r.push_str(&format!(
                "      # {} connection{}, first {}, last {}\n",
                s.count,
                if s.count == 1 { "" } else { "s" },
                rfc3339(s.first),
                rfc3339(s.last)
            ));
            let dir = if dir == Direction::Inbound {
                "inbound"
            } else {
                "outbound"
            };
            let proto =
                format!("{:?}", Protocol::from_number(proto).unwrap_or_default()).to_lowercase();
            let target = match &peer {
                Peer::Dns(n) => format!("dns: {}", q(n)),
                Peer::Net(c) => format!("cidr: {}", q(&c.to_string())),
            };
            let ports = if ports.is_empty() {
                String::new()
            } else {
                format!(", ports: {}", ports_yaml(&ports))
            };
            r.push_str(&format!(
                "      - {{ direction: {dir}, protocol: {proto}, {target}{ports} }}\n"
            ));
        }
        rules.push((name, r));
    }
    rules.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, r) in rules {
        y.push_str(&r);
    }
    y
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_796_225_000_000), "2026-12-02T15:23:20Z");
        assert_eq!(rfc3339(951_782_400_000), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn port_ranges_are_compact() {
        let s: BTreeSet<u16> = [80, 443, 8000, 8001, 8002, 9000, 9001].into();
        assert_eq!(ports_yaml(&s), "[80, 443, \"8000-8002\", 9000, 9001]");
    }
}
