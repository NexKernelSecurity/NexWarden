// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Lint pass: rules that are probably not what the author meant.

use std::fmt;

use crate::{
    glob,
    load::Policy,
    model::{Permission, Rule, Selector, Target},
    net::{PortRange, Protocol},
};

/// Severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Worth knowing.
    Info,
    /// Probably wrong or too broad.
    Warning,
}

/// One finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// Severity.
    pub level: Level,
    /// Rule it is about.
    pub rule: String,
    /// What and why.
    pub message: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let l = match self.level {
            Level::Info => "info",
            Level::Warning => "warning",
        };
        write!(f, "{l}: rule {:?}: {}", self.rule, self.message)
    }
}

/// Whether every process `narrow` selects is also selected by `broad`.
fn selector_covers(broad: &Selector, narrow: &Selector) -> bool {
    let f = |b: &Option<String>, n: &Option<String>, globbing: bool| match (b, n) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(b), Some(n)) => b == n || (globbing && !glob::is_glob(n) && glob::matches(b, n)),
    };
    f(&broad.exe, &narrow.exe, true)
        && f(&broad.sha256, &narrow.sha256, false)
        && f(&broad.unit, &narrow.unit, true)
        && f(&broad.image, &narrow.image, true)
        && f(&broad.user, &narrow.user, false)
}

/// Whether some process could be selected by both.
fn selectors_overlap(a: &Selector, b: &Selector) -> bool {
    let f = |x: &Option<String>, y: &Option<String>| match (x, y) {
        (Some(x), Some(y)) => x == y || glob::is_glob(x) || glob::is_glob(y),
        _ => true,
    };
    f(&a.exe, &b.exe)
        && f(&a.sha256, &b.sha256)
        && f(&a.unit, &b.unit)
        && f(&a.image, &b.image)
        && f(&a.user, &b.user)
}

fn ports_cover(broad: &Option<Vec<PortRange>>, narrow: &Option<Vec<PortRange>>) -> bool {
    match (broad, narrow) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(b), Some(n)) => n
            .iter()
            .all(|r| (r.lo..=r.hi).all(|p| b.iter().any(|x| x.contains(p)))),
    }
}

fn ports_overlap(a: &Option<Vec<PortRange>>, b: &Option<Vec<PortRange>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a
            .iter()
            .any(|x| b.iter().any(|y| x.lo <= y.hi && y.lo <= x.hi)),
        _ => true,
    }
}

/// Whether `broad` allows at least everything `narrow` does (DNS targets only
/// cover the same name).
fn permission_covers(broad: &Permission, narrow: &Permission) -> bool {
    broad.direction == narrow.direction
        && (broad.protocol == Protocol::Any || broad.protocol == narrow.protocol)
        && ports_cover(&broad.ports, &narrow.ports)
        && match (&broad.target, &narrow.target) {
            (Target::Cidr(b), Target::Cidr(n)) => b.covers(n),
            (Target::Dns(b), Target::Dns(n)) => b == n,
            _ => false,
        }
}

fn permissions_overlap(a: &Permission, b: &Permission) -> bool {
    // A port list matches only TCP and UDP, so `protocol: any` with ports
    // cannot match ICMP/ICMPv6 (a portless protocol); without a port list it
    // can. `permission_matches` and the compiler agree.
    let protocols = a.protocol == b.protocol
        || (a.protocol == Protocol::Any && (b.protocol.has_ports() || a.ports.is_none()))
        || (b.protocol == Protocol::Any && (a.protocol.has_ports() || b.ports.is_none()));
    a.direction == b.direction
        && protocols
        && ports_overlap(&a.ports, &b.ports)
        && match (&a.target, &b.target) {
            (Target::Cidr(x), Target::Cidr(y)) => x.covers(y) || y.covers(x),
            (Target::Dns(x), Target::Dns(y)) => x == y,
            _ => true, // a name may resolve into the prefix
        }
}

/// Runs every lint.
pub fn lint(p: &Policy) -> Vec<Finding> {
    let mut out = Vec::new();
    let warn = |rule: &Rule, message: String| Finding {
        level: Level::Warning,
        rule: rule.name.clone(),
        message,
    };
    for (i, r) in p.rules.iter().enumerate() {
        if r.network.is_empty() {
            out.push(Finding {
                level: Level::Info,
                rule: r.name.clone(),
                message:
                    "allows no traffic: the processes it selects are denied all network access"
                        .into(),
            });
        }
        for (pi, perm) in r.network.iter().enumerate() {
            if let Target::Cidr(c) = &perm.target
                && c.is_any()
            {
                out.push(warn(
                    r,
                    format!(
                        "permission #{} allows any {} address ({c}){}",
                        pi + 1,
                        if c.bits() == 0 {
                            "IPv4 or IPv6"
                        } else {
                            "IPv4"
                        },
                        if perm.ports.is_none() {
                            " on any port"
                        } else {
                            ""
                        }
                    ),
                ));
            }
            // Shadowed: another permission (same rule earlier, or a rule selecting a
            // superset of these processes) already allows all of it, at least as strongly.
            let shadow = p.rules.iter().enumerate().find_map(|(j, other)| {
                if !(selector_covers(&other.selector, &r.selector) && other.action >= r.action) {
                    return None;
                }
                other
                    .network
                    .iter()
                    .enumerate()
                    .find(|&(qi, q)| {
                        (j, qi) != (i, pi)
                            && permission_covers(q, perm)
                            && (q != perm || (j, qi) < (i, pi))
                    })
                    .map(|(qi, _)| (other, qi))
            });
            if let Some((other, qi)) = shadow {
                out.push(warn(
                    r,
                    format!(
                        "permission #{} is shadowed by rule {:?} permission #{} and has no effect",
                        pi + 1,
                        other.name,
                        qi + 1
                    ),
                ));
            }
        }
        // Overlapping: two rules can select the same process and allow overlapping
        // traffic (often an unintended duplicate, or audit hiding under allow).
        for other in p.rules.iter().skip(i + 1) {
            if !selectors_overlap(&r.selector, &other.selector) {
                continue;
            }
            let overlap = r
                .network
                .iter()
                .any(|a| other.network.iter().any(|b| permissions_overlap(a, b)));
            if overlap {
                out.push(Finding { level: Level::Info, rule: r.name.clone(), message: format!("overlaps rule {:?}: both can select the same process and allow overlapping traffic", other.name) });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::load::from_str;

    fn lint_text(rules: &str) -> Vec<String> {
        let p = from_str(&format!("apiVersion: nexwarden/v1\nkind: Policy\nmetadata: {{ name: t }}\ndefaultAction: deny\nrules:\n{rules}"), "t").unwrap();
        lint(&p).iter().map(ToString::to_string).collect()
    }

    #[test]
    fn flags_any_address_allows() {
        let f = lint_text(
            "  - name: a\n    selector: { user: x }\n    network: [ { cidr: 0.0.0.0/0 }, { protocol: tcp, cidr: \"::/0\", ports: [443] } ]\n",
        );
        assert!(
            f.iter()
                .any(|m| m.contains("any IPv4 address (0.0.0.0/0) on any port")),
            "{f:?}"
        );
        assert!(
            f.iter().any(|m| m.contains("any IPv4 or IPv6 address")),
            "{f:?}"
        );
    }

    #[test]
    fn flags_shadowed_permissions() {
        let f = lint_text(
            "  - name: broad\n    selector: { exe: /opt/bin/* }\n    network: [ { protocol: tcp, cidr: 10.0.0.0/8 } ]\n  - name: narrow\n    selector: { exe: /opt/bin/gw, user: scada }\n    network: [ { protocol: tcp, cidr: 10.1.0.0/16, ports: [502] }, { protocol: udp, cidr: 10.1.0.0/16 } ]\n",
        );
        assert!(
            f.iter().any(|m| m.contains(
                "rule \"narrow\": permission #1 is shadowed by rule \"broad\" permission #1"
            )),
            "{f:?}"
        );
        assert!(
            !f.iter().any(|m| m.contains("permission #2 is shadowed")),
            "{f:?}"
        );
        assert!(
            f.iter().any(|m| m.contains("overlaps rule \"narrow\"")),
            "{f:?}"
        );
    }

    #[test]
    fn audit_does_not_shadow_allow_and_disjoint_rules_are_quiet() {
        let f = lint_text(
            "  - name: aud\n    action: audit\n    selector: { user: x }\n    network: [ { cidr: 10.0.0.0/8 } ]\n  - name: al\n    selector: { user: x }\n    network: [ { cidr: 10.1.0.0/16 } ]\n  - name: other\n    selector: { user: y }\n    network: [ { cidr: 10.1.0.0/16 } ]\n",
        );
        assert!(!f.iter().any(|m| m.contains("shadowed")), "{f:?}");
        assert!(
            !f.iter().any(|m| m.contains("overlaps rule \"other\"")),
            "{f:?}"
        );
    }

    #[test]
    fn notes_rules_without_network() {
        let f = lint_text("  - name: offline\n    selector: { exe: /usr/bin/plc-logger }\n");
        assert!(f.iter().any(|m| m.contains("allows no traffic")), "{f:?}");
    }

    #[test]
    fn icmp_does_not_overlap_a_port_list() {
        // `protocol: any` with ports only matches TCP and UDP; ICMP has none.
        let f = lint_text(
            "  - name: any-port\n    selector: { user: x }\n    network: [ { protocol: any, cidr: 10.0.0.0/8, ports: [502] } ]\n  - name: ping\n    selector: { user: x }\n    network: [ { protocol: icmp, cidr: 10.0.0.0/8 } ]\n",
        );
        assert!(!f.iter().any(|m| m.contains("overlaps")), "{f:?}");
    }

    #[test]
    fn bare_any_overlaps_icmp() {
        let f = lint_text(
            "  - name: any\n    selector: { user: x }\n    network: [ { protocol: any, cidr: 10.0.0.0/8 } ]\n  - name: ping\n    selector: { user: x }\n    network: [ { protocol: icmp, cidr: 10.0.0.0/8 } ]\n",
        );
        assert!(f.iter().any(|m| m.contains("overlaps")), "{f:?}");
    }
}
