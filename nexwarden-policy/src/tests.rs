// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Cross-module tests: compiler ≡ reference semantics (proptest), generator golden
//! files and round-trips, diff, schema.

use std::collections::BTreeMap;

use nexwarden_common::{flags, mode, proto, verdict};
use proptest::prelude::*;

use crate::{
    compile::{compile, simulate},
    diff::diff,
    eval::{Flow, Outcome, evaluate},
    generate::{Options, generate},
    identity::ProcessIdentity,
    load::{Policy, from_str},
    model::{DefaultAction, Guard, Metadata, Permission, Rule, RuleAction, Selector, Target},
    net::{Cidr, Direction, PortRange, Protocol, addr16},
    observed::{Observed, ObservedFlow, ObservedIdentity, ObservedName},
};

// ------------------------------------------------------------------ property tests

const PREFIXES: &[&str] = &[
    "0.0.0.0/0",
    "::/0",
    "10.0.0.0/8",
    "10.0.0.0/16",
    "10.0.0.0/24",
    "10.0.1.0/24",
    "10.0.0.1/32",
    "11.0.0.0/8",
    "2001:db8::/32",
    "2001:db8::/64",
    "2001:db8::1/128",
];
const HOSTS: &[&str] = &[
    "10.0.0.1",
    "10.0.0.2",
    "10.0.1.1",
    "10.1.0.1",
    "11.0.0.1",
    "12.0.0.1",
    "2001:db8::1",
    "2001:db8:1::1",
    "fe80::1",
];
const NAMES: &[(&str, &[&str])] = &[
    ("plc.test", &["10.0.0.2"]),
    ("hist.test", &["10.1.0.1", "2001:db8::1"]),
    ("gone.test", &[]),
];

/// Answers depend on the identity, as they do in the agent: /opt/b only learned
/// the first address of each name.
fn resolve(n: &str, id: &ProcessIdentity) -> Vec<Cidr> {
    let take = if id.exe == "/opt/b" { 1 } else { usize::MAX };
    NAMES
        .iter()
        .find(|(k, _)| *k == n)
        .map(|(_, v)| {
            v.iter()
                .take(take)
                .map(|h| Cidr::host(addr16(h.parse().unwrap())))
                .collect()
        })
        .unwrap_or_default()
}

fn identities() -> Vec<(u64, ProcessIdentity)> {
    let mk = |exe: &str, unit: Option<&str>, user: &str| ProcessIdentity {
        exe: exe.into(),
        sha256: Some("aa".repeat(32)),
        unit: unit.map(Into::into),
        container_image: None,
        user: Some(user.into()),
    };
    [
        mk("/opt/a", Some("a.service"), "root"),
        mk("/opt/b", None, "scada"),
        mk("/usr/bin/c", None, "root"),
    ]
    .into_iter()
    .map(|i| (i.id(), i))
    .collect()
}

fn arb_selector() -> impl Strategy<Value = Selector> {
    (
        prop::sample::select(vec![
            None,
            Some("/opt/a"),
            Some("/opt/*"),
            Some("/usr/bin/c"),
            Some("**"),
        ]),
        prop::sample::select(vec![None, Some("root"), Some("scada")]),
    )
        .prop_filter("non-empty", |(e, u)| e.is_some() || u.is_some())
        .prop_map(|(exe, user)| Selector {
            exe: exe.map(Into::into),
            user: user.map(Into::into),
            ..Selector::default()
        })
}

fn arb_permission() -> impl Strategy<Value = Permission> {
    let target = prop_oneof![
        3 => prop::sample::select(PREFIXES.to_vec()).prop_map(|p| Target::Cidr(p.parse().unwrap())),
        1 => prop::sample::select(NAMES.iter().map(|n| n.0).collect::<Vec<_>>()).prop_map(|n| Target::Dns(n.into())),
    ];
    let ports = prop_oneof![2 => Just(None), 3 => prop::collection::vec((1u16..8, 0u16..3), 1..3).prop_map(|v| Some(v.into_iter().map(|(lo, w)| PortRange { lo, hi: lo + w }).collect()))];
    (
        prop::sample::select(vec![Direction::Outbound, Direction::Inbound]),
        prop::sample::select(vec![
            Protocol::Any,
            Protocol::Tcp,
            Protocol::Udp,
            Protocol::Icmp,
        ]),
        target,
        ports,
    )
        .prop_map(|(direction, protocol, target, ports)| {
            let ports = if protocol.has_ports() { ports } else { None };
            Permission {
                direction,
                protocol,
                target,
                ports,
                modbus: None,
            }
        })
}

/// Zero to two guards on disjoint ports among those the flows use.
fn arb_guards() -> impl Strategy<Value = (Vec<Guard>, Vec<String>)> {
    (
        prop::option::of((1u16..4, any::<bool>(), any::<bool>())),
        prop::option::of((6u16..9, any::<bool>())),
    )
        .prop_map(|(a, b)| {
            let mut guards = Vec::new();
            let mut enforced = Vec::new();
            if let Some((lo, udp, enf)) = a {
                guards.push(Guard {
                    name: "g1".into(),
                    description: None,
                    tcp: vec![PortRange { lo, hi: lo + 1 }],
                    udp: if udp {
                        vec![PortRange { lo, hi: lo }]
                    } else {
                        vec![]
                    },
                    inspect: None,
                });
                if enf {
                    enforced.push("g1".into());
                }
            }
            if let Some((lo, enf)) = b {
                guards.push(Guard {
                    name: "g2".into(),
                    description: None,
                    tcp: vec![],
                    udp: vec![PortRange { lo, hi: lo }],
                    inspect: None,
                });
                if enf {
                    enforced.push("g2".into());
                }
            }
            (guards, enforced)
        })
}

fn arb_policy() -> impl Strategy<Value = Policy> {
    let rule = (
        arb_selector(),
        prop::sample::select(vec![RuleAction::Allow, RuleAction::Audit]),
        prop::collection::vec(arb_permission(), 0..4),
    );
    (
        prop::collection::vec(rule, 0..5),
        prop::sample::select(vec![
            DefaultAction::Allow,
            DefaultAction::Audit,
            DefaultAction::Deny,
        ]),
        arb_guards(),
    )
        .prop_map(|(rules, default_action, (guards, enforce_guards))| Policy {
            metadata: Metadata {
                name: "p".into(),
                ..Metadata::default()
            },
            default_action,
            guards,
            enforce_guards,
            rules: rules
                .into_iter()
                .enumerate()
                .map(|(i, (selector, action, network))| Rule {
                    name: format!("r{i}"),
                    description: None,
                    selector,
                    action,
                    network,
                })
                .collect(),
        })
}

fn arb_flow() -> impl Strategy<Value = Flow> {
    (
        prop::sample::select(vec![Direction::Outbound, Direction::Inbound]),
        prop::sample::select(vec![proto::TCP, proto::UDP, proto::ICMP]),
        1u16..11,
        prop::sample::select(HOSTS.to_vec()),
    )
        .prop_map(|(direction, protocol, port, h)| Flow {
            direction,
            protocol,
            port: if protocol == proto::ICMP { 0 } else { port },
            addr: addr16(h.parse().unwrap()),
        })
}

/// What the kernel decision must look like for a reference outcome (enforce mode).
fn expected(o: Outcome) -> (u8, u16) {
    let (a, f) = (flags::AUDIT_RULE, flags::WOULD_DENY);
    match o {
        Outcome::Allow => (verdict::ALLOW, 0),
        Outcome::Audit => (verdict::ALLOW, a),
        Outcome::Deny => (verdict::DENY, flags::NO_RULE | f),
        Outcome::Default(DefaultAction::Allow) => (verdict::ALLOW, flags::UNCOVERED),
        Outcome::Default(DefaultAction::Audit) => (verdict::ALLOW, flags::UNCOVERED | a),
        Outcome::Default(DefaultAction::Deny) => (verdict::DENY, flags::UNCOVERED | f),
        Outcome::Guard { enforced: true } => (verdict::DENY, flags::OT_GUARD | f),
        Outcome::Guard { enforced: false } => (verdict::ALLOW, flags::OT_GUARD | a),
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 10_000, ..ProptestConfig::default() })]

    /// A flow is allowed (and flagged) by the compiled kernel map exactly when the
    /// YAML semantics say so, for every identity, in both directions.
    #[test]
    fn compiled_map_agrees_with_policy(policy in arb_policy(), flows in prop::collection::vec(arb_flow(), 1..12)) {
        let ids = identities();
        let compiled = compile(&policy, &ids, &resolve).unwrap();
        for (id, ident) in &ids {
            for f in &flows {
                let want = evaluate(&policy, ident, f, &resolve);
                let got = simulate(&compiled, *id, f, mode::ENFORCE);
                prop_assert_eq!((got.verdict, got.flags), expected(want), "identity {} flow {:?} outcome {:?}\npolicy {:#?}\nentries {:#?}", ident.exe, f, want, policy, compiled.entries);
            }
        }
    }
}

#[test]
fn narrower_allow_from_a_broader_port_bucket_wins_inside_an_audit_prefix() {
    // (tcp, 443) audit on 10/8, and an any-protocol any-port allow on one host
    // inside it: the kernel stops at the (tcp, 443) bucket, so that bucket needs its
    // own /32 entry carrying "allow".
    let p = from_str(
        "apiVersion: nexwarden/v1
kind: Policy
metadata: { name: t }
defaultAction: deny
rules:
  - name: aud
    action: audit
    selector: { exe: /opt/a }
    network: [ { protocol: tcp, cidr: 10.0.0.0/8, ports: [443] } ]
  - name: al
    selector: { exe: /opt/a }
    network: [ { cidr: 10.0.0.1/32 } ]
",
        "t",
    )
    .unwrap();
    let ids = identities();
    let c = compile(&p, &ids, &resolve).unwrap();
    for (host, want) in [
        ("10.0.0.1", (verdict::ALLOW, 0)),
        ("10.9.9.9", (verdict::ALLOW, flags::AUDIT_RULE)),
    ] {
        let f = Flow {
            direction: Direction::Outbound,
            protocol: proto::TCP,
            port: 443,
            addr: addr16(host.parse().unwrap()),
        };
        let d = simulate(&c, ids[0].0, &f, mode::ENFORCE);
        assert_eq!((d.verdict, d.flags), want, "{host}");
    }
}

#[test]
fn compiler_handles_port_bucket_precedence() {
    // A specific-port audit inside a broader any-port allow: allow must win.
    let p = from_str(
        "apiVersion: nexwarden/v1\nkind: Policy\nmetadata: { name: t }\ndefaultAction: deny\nrules:\n  - name: aud\n    action: audit\n    selector: { exe: /opt/a }\n    network: [ { protocol: tcp, cidr: 10.0.0.1/32, ports: [443] } ]\n  - name: al\n    selector: { exe: /opt/a }\n    network: [ { cidr: 10.0.0.0/8 } ]\n",
        "t",
    )
    .unwrap();
    let ids = identities();
    let c = compile(&p, &ids, &resolve).unwrap();
    let f = Flow {
        direction: Direction::Outbound,
        protocol: proto::TCP,
        port: 443,
        addr: addr16("10.0.0.1".parse().unwrap()),
    };
    let d = simulate(&c, ids[0].0, &f, mode::ENFORCE);
    assert_eq!((d.verdict, d.flags), (verdict::ALLOW, 0));
    assert_eq!(evaluate(&p, &ids[0].1, &f, &resolve), Outcome::Allow);
    // Only /opt/a is covered; the others get the default (deny).
    assert_eq!(c.covered.len(), 1);
    let d = simulate(&c, ids[1].0, &f, mode::ENFORCE);
    assert_eq!(d.flags & flags::UNCOVERED, flags::UNCOVERED);
}

// ---------------------------------------------------------------- generator golden

const DAY: u64 = 86_400_000;
const NOW: u64 = 1_796_225_000_000; // 2026-12-02T15:23:20Z

fn observed() -> Observed {
    let ident = |exe: &str, unit: Option<&str>, user: &str, partial: bool| {
        let identity = ProcessIdentity {
            exe: exe.into(),
            sha256: (!partial).then(|| "ab".repeat(32)),
            unit: unit.map(Into::into),
            container_image: None,
            user: Some(user.into()),
        };
        ObservedIdentity {
            id: identity.id(),
            identity,
            partial,
            first_seen_ms: NOW - 9 * DAY,
        }
    };
    let gw = ident(
        "/opt/scada/bin/modbus-gw",
        Some("modbus-gw.service"),
        "scada",
        false,
    );
    let hist = ident(
        "/usr/sbin/historian",
        Some("historian.service"),
        "root",
        false,
    );
    let curl = ident("/usr/bin/curl", None, "root", true);
    let flow =
        |id: &ObservedIdentity, dir, proto, peer: &str, port, count, days_ago: u64| ObservedFlow {
            identity: id.id,
            direction: dir,
            protocol: proto,
            peer: peer.parse().unwrap(),
            port,
            count,
            first_ms: NOW - days_ago * DAY - 3_600_000,
            last_ms: NOW - days_ago * DAY,
        };
    let mut flows = Vec::new();
    // Six PLCs on one /24 polled over Modbus: collapses to the /24.
    for h in 10u64..16 {
        flows.push(flow(
            &gw,
            Direction::Outbound,
            proto::TCP,
            &format!("10.20.1.{h}"),
            502,
            1000 + h,
            0,
        ));
    }
    // Two hosts elsewhere stay as hosts.
    flows.push(flow(
        &gw,
        Direction::Outbound,
        proto::TCP,
        "10.20.9.7",
        502,
        12,
        1,
    ));
    flows.push(flow(
        &gw,
        Direction::Outbound,
        proto::UDP,
        "10.20.0.1",
        123,
        300,
        0,
    ));
    // Historian: inbound OPC UA from the HMI subnet, outbound to a named server on two ports.
    flows.push(flow(
        &hist,
        Direction::Inbound,
        proto::TCP,
        "10.30.0.5",
        4840,
        77,
        0,
    ));
    for port in [8086, 8087, 8088, 9000] {
        flows.push(flow(
            &hist,
            Direction::Outbound,
            proto::TCP,
            "10.40.0.9",
            port,
            5,
            2,
        ));
    }
    flows.push(flow(
        &hist,
        Direction::Outbound,
        proto::ICMP,
        "10.40.0.9",
        0,
        3,
        2,
    ));
    // A partial (short-lived) curl, and a flow older than the window.
    flows.push(flow(
        &curl,
        Direction::Outbound,
        proto::TCP,
        "2001:db8::5",
        443,
        2,
        0,
    ));
    flows.push(flow(
        &curl,
        Direction::Outbound,
        proto::TCP,
        "198.51.100.7",
        80,
        1,
        40,
    ));
    Observed {
        now_ms: NOW,
        identities: vec![gw, hist, curl],
        flows,
        names: vec![ObservedName {
            addr: addr16("10.40.0.9".parse().unwrap()),
            name: "influx.plant.local".into(),
            last_ms: NOW,
        }],
    }
}

fn golden(name: &str, actual: &str) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, actual).unwrap();
    }
    let want = std::fs::read_to_string(&path).unwrap_or_default();
    assert_eq!(
        actual, want,
        "golden {name} differs (UPDATE_GOLDEN=1 to accept)"
    );
}

#[test]
fn generator_golden() {
    let opts = Options {
        name: "plant-gw".into(),
        since_ms: NOW - 30 * DAY,
        ..Options::default()
    };
    let yaml = generate(&observed(), &opts);
    golden("generated.yaml", &yaml);
    let pinned = generate(
        &observed(),
        &Options {
            pin_sha256: true,
            collapse_hosts: 100,
            ..opts
        },
    );
    golden("generated-pinned.yaml", &pinned);
}

#[test]
fn generated_policy_is_valid_and_allows_what_it_learned() {
    let obs = observed();
    let since = NOW - 30 * DAY;
    let yaml = generate(
        &obs,
        &Options {
            since_ms: since,
            ..Options::default()
        },
    );
    let policy = from_str(&yaml, "generated.yaml").unwrap();
    let rep = diff(&policy, &obs, since);
    assert!(
        rep.blocked.is_empty(),
        "generated policy blocks learned traffic: {:?}",
        rep.blocked
    );
    assert!(rep.allowed > 0);
    // ...and the window matters: the 40-day-old flow is not in it.
    assert!(!yaml.contains("198.51.100.7"));
    // An unexpected flow from a learned identity is blocked.
    let gw = &obs.identities[0];
    let f = Flow {
        direction: Direction::Outbound,
        protocol: proto::TCP,
        port: 22,
        addr: addr16("10.20.1.10".parse().unwrap()),
    };
    assert_eq!(
        evaluate(&policy, &gw.identity, &f, &|n, _| obs.addrs_of(n)),
        Outcome::Deny
    );
}

/// Found on Ubuntu 24.04: systemd-resolved's reply to one query's random source
/// port was learned as that single port, so in enforce mode every later reply
/// was denied and DNS broke host-wide.
#[test]
fn udp_replies_to_ephemeral_ports_allow_any_port_of_the_peer() {
    let identity = ProcessIdentity {
        exe: "/usr/lib/systemd/systemd-resolved".into(),
        sha256: None,
        unit: Some("systemd-resolved.service".into()),
        container_image: None,
        user: Some("systemd-resolve".into()),
    };
    let id = ObservedIdentity {
        id: identity.id(),
        identity,
        partial: false,
        first_seen_ms: NOW - DAY,
    };
    let flow = |peer: &str, port| ObservedFlow {
        identity: id.id,
        direction: Direction::Outbound,
        protocol: proto::UDP,
        peer: peer.parse().unwrap(),
        port,
        count: 1,
        first_ms: NOW - 1000,
        last_ms: NOW,
    };
    let obs = Observed {
        now_ms: NOW,
        flows: vec![flow("127.0.0.1", 58242), flow("10.0.2.3", 53)],
        identities: vec![id.clone()],
        names: vec![],
    };
    let yaml = generate(&obs, &Options::default());
    assert!(
        yaml.contains("protocol: udp, cidr: \"127.0.0.1/32\" }"),
        "{yaml}"
    );
    // The upstream query to port 53 is not widened.
    assert!(
        yaml.contains("cidr: \"10.0.2.3/32\", ports: [53]"),
        "{yaml}"
    );
    let policy = from_str(&yaml, "resolved.yaml").unwrap();
    // The agent must accept it: a range would exceed the compiler's port limit.
    compile(&policy, &[(id.id, id.identity.clone())], &|n, _| {
        obs.addrs_of(n)
    })
    .unwrap();
    let to = |ip: &str, port| Flow {
        direction: Direction::Outbound,
        protocol: proto::UDP,
        port,
        addr: addr16(ip.parse().unwrap()),
    };
    let eval = |f: &Flow| evaluate(&policy, &id.identity, f, &|n, _| obs.addrs_of(n));
    assert_eq!(eval(&to("127.0.0.1", 40662)), Outcome::Allow);
    assert_eq!(eval(&to("10.0.2.3", 40662)), Outcome::Deny);
}

#[test]
fn empty_observation_generates_a_valid_policy() {
    let yaml = generate(
        &Observed {
            now_ms: NOW,
            ..Observed::default()
        },
        &Options::default(),
    );
    assert!(from_str(&yaml, "empty.yaml").unwrap().rules.is_empty());
}

// ---------------------------------------------------------------------- diff, schema

#[test]
fn diff_reports_what_a_stricter_policy_blocks() {
    let obs = observed();
    let p = from_str("apiVersion: nexwarden/v1\nkind: Policy\nmetadata: { name: strict }\ndefaultAction: deny\nrules:\n  - name: gw\n    selector: { exe: /opt/scada/bin/modbus-gw }\n    network: [ { protocol: tcp, cidr: 10.20.1.0/24, ports: [502] } ]\n", "s").unwrap();
    let rep = diff(&p, &obs, NOW - 7 * DAY);
    let blocked: BTreeMap<String, u64> = rep
        .blocked
        .iter()
        .map(|l| (format!("{} {}:{}", l.exe, l.peer, l.port), l.count))
        .collect();
    assert!(blocked.contains_key("/opt/scada/bin/modbus-gw 10.20.9.7/32:502"));
    assert!(blocked.contains_key("/opt/scada/bin/modbus-gw 10.20.0.1/32:123"));
    assert!(
        blocked.contains_key("/usr/sbin/historian 10.30.0.5/32:4840"),
        "{blocked:?}"
    );
    assert_eq!(rep.allowed, 6);
}

#[test]
fn schema_describes_the_format() {
    let s = crate::policy_schema().to_string();
    for needle in [
        "apiVersion",
        "nexwarden/v1",
        "defaultAction",
        "Permission",
        "Cidr",
        "PortRange",
        "\"oneOf\"",
    ] {
        assert!(s.contains(needle), "schema lacks {needle}");
    }
    assert!(crate::rule_pack_schema().to_string().contains("RulePack"));
}

// ------------------------------------------------------------------------ OT guards

const OT_POLICY: &str = "apiVersion: nexwarden/v1
kind: Policy
metadata: { name: ot }
defaultAction: allow
guards:
  - { name: modbus-tcp, tcp: [502], inspect: modbus }
  - { name: bacnet, udp: [47808] }
enforceGuards: [modbus-tcp]
rules:
  - name: hmi
    selector: { exe: /opt/a }
    network:
      - { protocol: tcp, cidr: 10.0.0.0/24, ports: [502] }
      - { protocol: tcp, cidr: 10.0.0.1/32, ports: [502], modbus: { functions: [6, 16] } }
  - name: backup
    selector: { exe: /opt/b }
    network: [ { cidr: 0.0.0.0/0 } ]
";

#[test]
fn guards_only_open_to_rules_that_name_the_port() {
    let p = from_str(OT_POLICY, "t").unwrap();
    let ids = identities();
    let c = compile(&p, &ids, &resolve).unwrap();
    let flow = |port: u16, protocol: u8, host: &str| Flow {
        direction: Direction::Outbound,
        protocol,
        port,
        addr: addr16(host.parse().unwrap()),
    };
    for (who, f, want) in [
        // The HMI on its PLC subnet; elsewhere the guard (enforced) decides.
        (0, flow(502, proto::TCP, "10.0.0.2"), Outcome::Allow),
        (
            0,
            flow(502, proto::TCP, "10.0.1.1"),
            Outcome::Guard { enforced: true },
        ),
        // A broad any-port rule does not open a guarded port; nor does the default.
        (
            1,
            flow(502, proto::TCP, "10.0.0.2"),
            Outcome::Guard { enforced: true },
        ),
        (1, flow(443, proto::TCP, "10.0.0.2"), Outcome::Allow),
        (
            2,
            flow(502, proto::TCP, "10.0.0.2"),
            Outcome::Guard { enforced: true },
        ),
        // BACnet is guarded, but only audited.
        (
            2,
            flow(47808, proto::UDP, "10.0.0.9"),
            Outcome::Guard { enforced: false },
        ),
        (
            2,
            flow(47808, proto::TCP, "10.0.0.9"),
            Outcome::Default(DefaultAction::Allow),
        ),
    ] {
        let (id, ident) = &ids[who];
        assert_eq!(
            evaluate(&p, ident, &f, &resolve),
            want,
            "{} {f:?}",
            ident.exe
        );
        let d = simulate(&c, *id, &f, mode::ENFORCE);
        assert_eq!((d.verdict, d.flags), expected(want), "{} {f:?}", ident.exe);
    }
}

#[test]
fn modbus_allow_lists_compile_per_server_prefix() {
    use crate::{compile::simulate_modbus, eval::modbus_functions};
    let p = from_str(OT_POLICY, "t").unwrap();
    let ids = identities();
    let c = compile(&p, &ids, &resolve).unwrap();
    assert_eq!(
        (c.modbus.port, c.modbus.flags),
        (502, nexwarden_common::modbus::settings::ENFORCE)
    );
    let (hmi, ident) = &ids[0];
    for host in ["10.0.0.1", "10.0.0.2", "10.0.1.1"] {
        let a = addr16(host.parse().unwrap());
        assert_eq!(
            simulate_modbus(&c, *hmi, &a),
            modbus_functions(&p, ident, &a, &resolve),
            "{host}"
        );
    }
    let plc1 = simulate_modbus(&c, *hmi, &addr16("10.0.0.1".parse().unwrap())).unwrap();
    // The /32 adds writes on top of the subnet's default read-only list.
    assert!(plc1.allows(3) && plc1.allows(6) && plc1.allows(16) && !plc1.allows(5));
    let plc2 = simulate_modbus(&c, *hmi, &addr16("10.0.0.2".parse().unwrap())).unwrap();
    assert!(plc2.allows(4) && !plc2.allows(6));
    // No allow-list for processes no rule names for the port.
    assert!(simulate_modbus(&c, ids[1].0, &addr16("10.0.0.2".parse().unwrap())).is_none());
}

#[test]
fn guard_definitions_are_validated() {
    let base =
        "apiVersion: nexwarden/v1\nkind: Policy\nmetadata: { name: t }\ndefaultAction: allow\n";
    for (text, want) in [
        ("guards:\n  - { name: a }\n", "needs tcp or udp"),
        (
            "guards:\n  - { name: a, tcp: [502, 503], inspect: modbus }\n",
            "exactly one tcp port",
        ),
        (
            "guards:\n  - { name: a, tcp: [502] }\n  - { name: b, tcp: [\"500-510\"] }\n",
            "overlaps",
        ),
        (
            "guards:\n  - { name: a, tcp: [502] }\n  - { name: a, tcp: [503] }\n",
            "used twice",
        ),
        (
            "guards:\n  - { name: a, tcp: [502] }\nenforceGuards: [modbus]\n",
            "no included pack",
        ),
        (
            "rules:\n  - name: x\n    selector: { exe: /x }\n    network: [ { protocol: udp, cidr: 10.0.0.0/8, ports: [502], modbus: { functions: [3] } } ]\n",
            "outbound tcp",
        ),
        (
            "rules:\n  - name: x\n    selector: { exe: /x }\n    network: [ { protocol: tcp, cidr: 10.0.0.0/8, ports: [502], modbus: { functions: [0] } } ]\n",
            "out of range",
        ),
    ] {
        let e = from_str(&format!("{base}{text}"), "t.yaml")
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(want) && e.starts_with("t.yaml:"),
            "{text} -> {e}"
        );
    }
}

/// Every shipped OT pack loads, defines one guard, and is audit-only unless the
/// policy enforces it.
#[test]
fn shipped_ot_packs_load() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../policies");
    let packs: Vec<_> = std::fs::read_dir(dir.join("packs/ot"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(packs.len(), 8, "{packs:?}");
    let d = tempfile::tempdir().unwrap();
    for pack in &packs {
        let rel = format!("{}", pack.display());
        let pol = d.path().join("p.yaml");
        std::fs::write(&pol, format!("apiVersion: nexwarden/v1\nkind: Policy\nmetadata: {{ name: t }}\ndefaultAction: allow\ninclude: [{rel:?}]\n")).unwrap();
        let p = crate::load(&pol).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(p.guards.len(), 1, "{rel}");
        assert!(p.enforce_guards.is_empty());
    }
    // The example policies load too.
    for f in std::fs::read_dir(dir.join("examples")).unwrap() {
        let f = f.unwrap().path();
        crate::load(&f).unwrap_or_else(|e| panic!("{e}"));
    }
    // The OT lab's: the HMI may read the PLC and nothing else on Modbus.
    let lab = crate::load(&dir.join("../examples/ot-lab/policy.yaml")).unwrap();
    assert_eq!(lab.enforce_guards, ["modbus-tcp"]);
    assert!(lab.modbus_guard().is_some_and(|(_, enforced)| enforced));
    // examples/policies: every one loads and selects something.
    let mut n = 0;
    for f in std::fs::read_dir(dir.join("../examples/policies")).unwrap() {
        let f = f.unwrap().path();
        if f.extension().is_some_and(|e| e == "yaml") {
            let p = crate::load(&f).unwrap_or_else(|e| panic!("{e}"));
            assert!(!p.rules.is_empty(), "{}", f.display());
            n += 1;
        }
    }
    assert_eq!(n, 4);
}
