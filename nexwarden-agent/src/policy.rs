// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Policy stage of the agent: loads the YAML policy, compiles it for the
//! identities seen so far, and installs it atomically.
//!
//! Atomicity: the kernel has two policy banks and reads `MODE.policy_gen` once per
//! decision to pick one. A rebuild empties the inactive bank, fills it, then bumps
//! `policy_gen` in a single array update; the bank carries its own default
//! action, so that one 4-byte field switches the whole policy. The previously
//! active bank is left alone until the next rebuild empties it, which gives any
//! decision already in flight on the old bank all the time it needs.

use std::{
    collections::BTreeMap,
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use nexwarden_common::action;
use nexwarden_policy::{
    Policy, ProcessIdentity,
    compile::{Compiled, compile},
    eval::selector_matches,
    identity::AGENT_IDENTITY,
    lint::{Level, lint},
    load,
    model::{Permission, Rule, RuleAction, Selector, Target},
    net::{Cidr, Direction, PortRange, Protocol, addr16},
};
use serde::Serialize;
use tracing::{error, info, warn};

use crate::{config::Config, dns, identity::KernelMaps, kernel, versions::Versions};

/// Identities remembered for compilation.
const MAX_KNOWN: usize = 65_536;
/// DNS-driven rebuilds happen at most this often.
const DEBOUNCE: Duration = Duration::from_secs(1);
/// Selector of the agent's own internal rule.
const AGENT_EXE: &str = "internal:nexwardend";

/// What the API reports about the installed policy.
#[derive(Clone, Debug, Default, Serialize)]
pub struct PolicyStatus {
    /// Policy file.
    pub path: String,
    /// Applied version in use (0: the config file's `policy.path`).
    pub version: u64,
    /// `metadata.name` of the installed policy (None: no policy).
    pub name: Option<String>,
    /// `MODE.policy_gen` after the last install.
    pub generation: u32,
    /// Kernel entries installed.
    pub entries: usize,
    /// Identities the policy covers.
    pub covered: usize,
    /// Last load or install error (the previous policy stays installed).
    pub error: Option<String>,
    /// Addresses of policy names resolved by the agent, at the last install.
    pub dns_resolved: usize,
    /// Addresses of policy names learned per identity, at the last install.
    pub dns_learned: usize,
}

/// The policy engine.
pub struct Engine {
    path: PathBuf,
    policy: Option<Policy>,
    known: BTreeMap<u64, ProcessIdentity>,
    cache: dns::Cache,
    names: Arc<Mutex<Vec<String>>>,
    nameservers: Vec<Cidr>,
    min_ttl: u32,
    resolve: bool,
    dirty: bool,
    last_build: Option<Instant>,
    installed: bool,
    versions: Option<Arc<Versions>>,
    /// Shared with the API.
    pub status: Arc<Mutex<PolicyStatus>>,
}

impl Engine {
    /// `names` is shared with the resolver thread (the policy's DNS names).
    pub fn new(cfg: &Config, nameservers: &[IpAddr], names: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            path: cfg.policy.path.clone(),
            policy: None,
            known: BTreeMap::new(),
            cache: dns::Cache::default(),
            names,
            nameservers: nameservers
                .iter()
                .map(|ip| Cidr::host(addr16(*ip)))
                .collect(),
            min_ttl: cfg.dns.min_ttl_secs,
            resolve: cfg.dns.resolve,
            dirty: false,
            last_build: None,
            installed: false,
            versions: None,
            status: Arc::new(Mutex::new(PolicyStatus {
                path: cfg.policy.path.display().to_string(),
                ..PolicyStatus::default()
            })),
        }
    }

    /// Applied versions (`nexwarden policy apply`) take precedence over `policy.path`.
    pub fn with_versions(mut self, v: Arc<Versions>) -> Self {
        self.versions = Some(v);
        self
    }

    fn set_status(&self, f: impl FnOnce(&mut PolicyStatus)) {
        if let Ok(mut s) = self.status.lock() {
            f(&mut s);
        }
    }

    /// (Re)loads the policy file and installs it. A missing file means "no policy";
    /// a broken file is reported and the installed policy stays.
    pub fn load(&mut self, cfg: &Config, maps: &mut dyn KernelMaps) {
        let applied = self
            .versions
            .as_ref()
            .and_then(|v| Some((v.current()?, v.current_path()?)));
        self.path = applied
            .as_ref()
            .map_or_else(|| cfg.policy.path.clone(), |(_, p)| p.clone());
        let (version, source) = (
            applied.map_or(0, |(v, _)| v),
            self.path.display().to_string(),
        );
        self.set_status(|s| {
            s.version = version;
            s.path = source;
        });
        self.min_ttl = cfg.dns.min_ttl_secs;
        self.resolve = cfg.dns.resolve;
        if !self.resolve {
            self.cache.clear_resolved();
        }
        let path = self.path.display().to_string();
        match load::load_signed(&self.path, &cfg.policy.keys()) {
            Ok(p) => {
                for f in lint(&p) {
                    match f.level {
                        Level::Warning => warn!(policy = %path, "{f}"),
                        Level::Info => info!(policy = %path, "{f}"),
                    }
                }
                info!(policy = %path, name = %p.metadata.name, rules = p.rules.len(), "policy loaded");
                self.policy = Some(p);
                self.set_status(|s| s.error = None);
            }
            Err(load::Error::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                if self.policy.take().is_some() {
                    warn!(policy = %path, "policy file removed: uncovered = allow from now on");
                }
                self.set_status(|s| s.error = None);
            }
            Err(e) => {
                error!("policy not loaded, keeping the installed one: {e}");
                self.set_status(|s| s.error = Some(e.to_string()));
                return;
            }
        }
        let names: Vec<String> = self
            .policy
            .iter()
            .flat_map(|p| &p.rules)
            .flat_map(|r| &r.network)
            .filter_map(|n| match &n.target {
                Target::Dns(d) => Some(d.clone()),
                Target::Cidr(_) => None,
            })
            .collect();
        self.cache.track(&names);
        if let Ok(mut shared) = self.names.lock() {
            *shared = if self.resolve { names } else { Vec::new() };
        }
        self.install(maps);
    }

    /// Notes an identity the classifier published. Returns whether the policy
    /// selects it and it is new: the caller must then [`install`](Self::install)
    /// before writing its IDENTITY entry, so it is never briefly "uncovered".
    pub fn observe(&mut self, id: u64, identity: &ProcessIdentity) -> bool {
        if id == AGENT_IDENTITY || self.known.contains_key(&id) || self.known.len() >= MAX_KNOWN {
            return false;
        }
        self.known.insert(id, identity.clone());
        self.policy.as_ref().is_some_and(|p| {
            p.rules
                .iter()
                .any(|r| selector_matches(&r.selector, identity))
        })
    }

    /// The policy grants identity `id` some network access (an allow or audit rule
    /// with permissions selects it).
    pub fn grants_network(&self, id: u64) -> bool {
        let (Some(p), Some(identity)) = (&self.policy, self.known.get(&id)) else {
            return false;
        };
        p.rules
            .iter()
            .any(|r| !r.network.is_empty() && selector_matches(&r.selector, identity))
    }

    /// Name of the policy guard covering (IP protocol, server port), if any.
    pub fn guard_name(&self, protocol: u8, port: u16) -> Option<&str> {
        let (g, _) = self.policy.as_ref()?.guard_for(protocol, port)?;
        Some(g.name.as_str())
    }

    /// Records a DNS answer resolved by the agent (`who` = None) or read by a
    /// process of identity `who`; a new address of a policy name schedules a rebuild.
    pub fn dns(&mut self, a: &dns::Answer, who: Option<u64>, now_ms: u64) {
        if who.is_none() && !self.resolve {
            return; // a resolution still in flight when dns.resolve was turned off
        }
        self.dirty |= self.cache.update(a, who, now_ms, self.min_ttl);
    }

    /// Expires DNS answers and runs a pending (debounced) rebuild.
    pub fn tick(&mut self, maps: &mut dyn KernelMaps, now_ms: u64) {
        self.dirty |= self.cache.expire(now_ms);
        if self.dirty && self.last_build.is_none_or(|t| t.elapsed() >= DEBOUNCE) {
            self.install(maps);
        }
    }

    /// Writes mode and unknown action, keeping the installed policy's fields.
    pub fn set_mode(&self, cfg: &Config, maps: &mut dyn KernelMaps) {
        let k = kernel::kernel_config(cfg);
        let r = maps.config().and_then(|c| {
            maps.set_config(&nexwarden_common::Config {
                mode: k.mode,
                unknown_action: k.unknown_action,
                ..c
            })
        });
        if let Err(e) = r {
            error!("writing MODE failed: {e:#}");
        }
    }

    /// The agent's own rule: DNS to the configured nameservers.
    fn agent_rule(&self) -> Option<Rule> {
        (!self.nameservers.is_empty()).then(|| Rule {
            name: "nexwardend (internal)".into(),
            description: None,
            selector: Selector {
                exe: Some(AGENT_EXE.into()),
                ..Selector::default()
            },
            action: RuleAction::Allow,
            network: self
                .nameservers
                .iter()
                .flat_map(|ns| {
                    [Protocol::Udp, Protocol::Tcp].map(|protocol| Permission {
                        direction: Direction::Outbound,
                        protocol,
                        target: Target::Cidr(*ns),
                        ports: Some(vec![PortRange { lo: 53, hi: 53 }]),
                        modbus: None,
                    })
                })
                .collect(),
        })
    }

    /// Compiles for every known identity and installs into the inactive bank.
    pub fn install(&mut self, maps: &mut dyn KernelMaps) {
        self.dirty = false;
        self.last_build = Some(Instant::now());
        let compiled = match &self.policy {
            None if !self.installed => return, // nothing installed, nothing to undo
            None => Compiled {
                default_action: action::ALLOW,
                ..Compiled::default()
            },
            Some(p) => {
                let mut p = p.clone();
                let mut ids: Vec<(u64, ProcessIdentity)> =
                    self.known.iter().map(|(k, v)| (*k, v.clone())).collect();
                if let Some(r) = self.agent_rule() {
                    p.rules.push(r);
                    ids.push((
                        AGENT_IDENTITY,
                        ProcessIdentity {
                            exe: AGENT_EXE.into(),
                            sha256: None,
                            unit: None,
                            container_image: None,
                            user: None,
                        },
                    ));
                }
                match compile(&p, &ids, &|n, ident| self.cache.resolve(n, ident.id())) {
                    Ok(c) => c,
                    Err(e) => {
                        error!("policy not installed, keeping the previous one: {e}");
                        self.set_status(|s| s.error = Some(e.to_string()));
                        return;
                    }
                }
            }
        };
        match write_bank(&compiled, maps) {
            Ok(generation) => {
                self.installed = self.policy.is_some();
                let name = self.policy.as_ref().map(|p| p.metadata.name.clone());
                let (dns_resolved, dns_learned) = self.cache.counts();
                info!(generation, entries = compiled.entries.len(), covered = compiled.covered.len(), dns_resolved, dns_learned, policy = ?name, "policy installed");
                self.set_status(|s| {
                    s.name = name;
                    s.dns_resolved = dns_resolved;
                    s.dns_learned = dns_learned;
                    s.generation = generation;
                    s.entries = compiled.entries.len();
                    s.covered = compiled.covered.len();
                });
            }
            Err(e) => {
                error!("policy install failed, the previous one stays active: {e:#}");
                self.set_status(|s| s.error = Some(format!("{e:#}")));
            }
        }
    }
}

/// Fills the inactive bank, then flips to it. Returns the new generation.
fn write_bank(c: &Compiled, maps: &mut dyn KernelMaps) -> anyhow::Result<u32> {
    let cfg = maps.config()?;
    let next = cfg.policy_gen.wrapping_add(1);
    maps.clear_policy_bank(next)?;
    for e in &c.entries {
        maps.insert_policy(next, e)?;
    }
    maps.write_modbus_bank(next, &c.modbus, &c.modbus_entries)?;
    maps.set_config(&nexwarden_common::Config {
        policy_gen: next,
        ..cfg
    })?;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use nexwarden_common::{flags, mode, proto, verdict};
    use nexwarden_policy::compile::simulate;

    use super::*;
    use crate::identity::tests::FakeMaps;

    fn ident(exe: &str) -> ProcessIdentity {
        ProcessIdentity {
            exe: exe.into(),
            sha256: Some("ab".repeat(32)),
            unit: None,
            container_image: None,
            user: Some("root".into()),
        }
    }

    fn engine(dir: &std::path::Path, policy: &str) -> (Config, Engine) {
        let mut cfg = Config::default();
        cfg.policy.path = dir.join("policy.yaml");
        std::fs::write(&cfg.policy.path, policy).unwrap();
        let e = Engine::new(
            &cfg,
            &["10.0.0.53".parse().unwrap()],
            Arc::new(Mutex::new(Vec::new())),
        );
        (cfg, e)
    }

    const POLICY: &str = "apiVersion: nexwarden/v1\nkind: Policy\nmetadata: { name: p1 }\ndefaultAction: deny\nrules:\n  - name: gw\n    selector: { exe: /opt/gw }\n    network:\n      - { protocol: tcp, cidr: 10.20.0.0/16, ports: [502] }\n      - { protocol: udp, dns: ntp.plant.local, ports: [123] }\n";

    /// Kernel decision as the fake maps' active bank would give it.
    fn decide(m: &FakeMaps, id: u64, port: u16, p: u8, host: &str) -> (u8, u16) {
        let entries = m
            .active()
            .iter()
            .map(|((len, key), act)| nexwarden_policy::compile::Entry {
                prefix_len: *len,
                key: *key,
                action: *act,
            })
            .collect();
        let c = Compiled {
            entries,
            ..Compiled::default()
        };
        let f = nexwarden_policy::eval::Flow {
            direction: Direction::Outbound,
            protocol: p,
            port,
            addr: addr16(host.parse().unwrap()),
        };
        let d = simulate(&c, id, &f, mode::ENFORCE);
        (d.verdict, d.flags)
    }

    #[test]
    fn installs_atomically_into_the_other_bank() {
        let d = tempfile::tempdir().unwrap();
        let (cfg, mut e) = engine(d.path(), POLICY);
        let mut m = FakeMaps::default();
        e.load(&cfg, &mut m);
        assert_eq!(m.cfg.policy_gen, 1);
        // defaultAction: deny travels in the bank.
        assert_eq!(decide(&m, 999, 443, proto::TCP, "1.1.1.1").0, verdict::DENY);
        // The agent's own DNS rule is always there.
        assert_eq!(
            decide(&m, AGENT_IDENTITY, 53, proto::UDP, "10.0.0.53").0,
            verdict::ALLOW
        );

        // A new identity the policy selects: observe says "rebuild first".
        let gw = ident("/opt/gw");
        assert!(e.observe(gw.id(), &gw));
        assert!(!e.observe(gw.id(), &gw));
        let old_bank = m.active().clone();
        e.install(&mut m);
        assert_eq!(m.cfg.policy_gen, 2);
        assert_eq!(
            m.banks[1], old_bank,
            "the previously active bank is untouched"
        );
        assert_eq!(
            decide(&m, gw.id(), 502, proto::TCP, "10.20.1.1"),
            (verdict::ALLOW, 0)
        );
        assert_eq!(
            decide(&m, gw.id(), 22, proto::TCP, "10.20.1.1").0,
            verdict::DENY
        );
        // Identities the policy does not select get the default action.
        let other = ident("/usr/bin/curl");
        assert!(!e.observe(other.id(), &other));
        assert_eq!(
            decide(&m, other.id(), 443, proto::TCP, "1.1.1.1"),
            (verdict::DENY, flags::UNCOVERED | flags::WOULD_DENY)
        );
    }

    #[test]
    fn dns_answers_extend_the_policy_after_a_debounced_rebuild() {
        let d = tempfile::tempdir().unwrap();
        let (cfg, mut e) = engine(d.path(), POLICY);
        let mut m = FakeMaps::default();
        e.load(&cfg, &mut m);
        assert_eq!(*e.names.lock().unwrap(), vec!["ntp.plant.local".to_owned()]);
        let gw = ident("/opt/gw");
        e.observe(gw.id(), &gw);
        e.install(&mut m);
        assert_eq!(
            decide(&m, gw.id(), 123, proto::UDP, "10.9.9.9").0,
            verdict::DENY
        );
        let ans = dns::Answer {
            name: "ntp.plant.local".into(),
            addrs: vec![addr16("10.9.9.9".parse().unwrap())],
            ttl: 60,
        };
        e.dns(&ans, None, 1_000);
        e.last_build = None; // debounce elapsed
        e.tick(&mut m, 1_000);
        assert_eq!(
            decide(&m, gw.id(), 123, proto::UDP, "10.9.9.9").0,
            verdict::ALLOW
        );
        // After TTL + grace the address is gone again.
        e.last_build = None;
        e.tick(&mut m, 1_000 + 60_000 + 300_001);
        assert_eq!(
            decide(&m, gw.id(), 123, proto::UDP, "10.9.9.9").0,
            verdict::DENY
        );
    }

    #[test]
    fn learned_answers_only_extend_the_identity_that_read_them() {
        let d = tempfile::tempdir().unwrap();
        let (mut cfg, mut e) = engine(d.path(), POLICY);
        cfg.dns.resolve = false;
        let mut m = FakeMaps::default();
        e.load(&cfg, &mut m);
        assert!(
            e.names.lock().unwrap().is_empty(),
            "the agent resolves nothing"
        );
        // Two identities selected by the same rule.
        let gw = ident("/opt/gw");
        let gw2 = ProcessIdentity {
            user: Some("scada".into()),
            ..ident("/opt/gw")
        };
        e.observe(gw.id(), &gw);
        e.observe(gw2.id(), &gw2);
        let ans = dns::Answer {
            name: "ntp.plant.local".into(),
            addrs: vec![addr16("10.9.9.9".parse().unwrap())],
            ttl: 60,
        };
        e.dns(&ans, None, 1_000);
        e.dns(&ans, Some(gw.id()), 1_000);
        e.last_build = None;
        e.tick(&mut m, 1_000);
        assert_eq!(
            decide(&m, gw.id(), 123, proto::UDP, "10.9.9.9").0,
            verdict::ALLOW
        );
        assert_eq!(
            decide(&m, gw2.id(), 123, proto::UDP, "10.9.9.9").0,
            verdict::DENY
        );
        let s = e.status.lock().unwrap().clone();
        assert_eq!((s.dns_resolved, s.dns_learned), (0, 1));
    }

    #[test]
    fn broken_policy_keeps_the_installed_one_and_removal_uninstalls() {
        let d = tempfile::tempdir().unwrap();
        let (cfg, mut e) = engine(d.path(), POLICY);
        let mut m = FakeMaps::default();
        e.load(&cfg, &mut m);
        let generation = m.cfg.policy_gen;
        std::fs::write(&cfg.policy.path, "apiVersion: nexwarden/v1\nkind: Policy\nmetadata: { name: p2 }\ndefaultAction: maybe\n").unwrap();
        e.load(&cfg, &mut m);
        assert_eq!(m.cfg.policy_gen, generation);
        assert!(
            e.status
                .lock()
                .unwrap()
                .error
                .as_deref()
                .is_some_and(|s| s.contains("policy.yaml:4:"))
        );
        std::fs::remove_file(&cfg.policy.path).unwrap();
        e.load(&cfg, &mut m);
        assert_eq!(m.active().len(), 0);
        assert_eq!(
            decide(&m, 999, 443, proto::TCP, "1.1.1.1").0,
            verdict::ALLOW
        );
    }

    #[test]
    fn mode_changes_keep_the_policy_fields() {
        let d = tempfile::tempdir().unwrap();
        let (mut cfg, mut e) = engine(d.path(), POLICY);
        let mut m = FakeMaps::default();
        e.load(&cfg, &mut m);
        cfg.agent.mode = crate::config::Mode::Enforce;
        e.set_mode(&cfg, &mut m);
        assert_eq!((m.cfg.mode, m.cfg.policy_gen), (mode::ENFORCE, 1));
    }
}
