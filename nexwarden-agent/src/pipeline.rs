// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! The event pipeline: Enrich -> Classify -> Evaluate -> Sink.
//!
//! Runs on its own OS thread (enrichment does blocking file I/O and hashing),
//! fed by a bounded channel from the ring buffer reader. The reader never waits on
//! it: when the channel is full the reader drops and counts (see `main.rs`).

use std::{
    io::Write,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc::{Receiver, RecvTimeoutError},
    },
    time::{Duration, Instant},
};

use nexwarden_common::{
    ConnectEvent, ModbusEvent, SecurityEvent, direction, family, flags, hook, modbus, proto,
    security, verdict,
};
use nexwarden_policy::identity::AGENT_IDENTITY;
use serde_json::{Value, json};

use crate::{
    api::Command,
    cache::BoundedMap,
    config::Config,
    detect::{Detector, Facts, Hit},
    dns,
    enrich::{Enricher, ProcessRecord, Snapshot},
    events::{self, Clock, Event},
    export::{Exporter, schema},
    identity::{Classified, Classifier, KernelMaps},
    metrics::Metrics,
    policy::Engine,
    store::{FlowKey, OtKey, Store},
    tamper::Heartbeat,
};

/// Commit when this many records are buffered (or after `FLUSH_EVERY`).
const FLUSH_PENDING: usize = 4096;
const FLUSH_EVERY: Duration = Duration::from_secs(1);
const PRUNE_EVERY: Duration = Duration::from_secs(60);
/// Also prune after this many commits (bursts can outrun the timer).
const PRUNE_COMMITS: u64 = 64;

/// A classified process, cached by tgid until it exits.
struct Entry {
    record: ProcessRecord,
    class: Classified,
}

/// Evaluate stage: the flow a connection counts towards, if any.
pub fn flow_key(cfg: &Config, ev: &ConnectEvent, identity: u64) -> Option<FlowKey> {
    if ev.direction == direction::NONE {
        return None; // socket creation: no peer
    }
    let v4 = ev.remote_addr[..12] == nexwarden_common::ipv4_mapped([0; 4])[..12];
    let prefix_len = if v4 {
        96 + cfg.flows.ipv4_prefix
    } else {
        cfg.flows.ipv6_prefix
    };
    let port = if ev.direction == direction::INBOUND {
        ev.local_port
    } else {
        ev.remote_port
    };
    Some(FlowKey {
        identity,
        direction: ev.direction,
        protocol: ev.protocol,
        prefix_len,
        addr: mask(ev.remote_addr, prefix_len),
        port,
    })
}

fn mask(mut a: [u8; 16], bits: u8) -> [u8; 16] {
    for (i, b) in a.iter_mut().enumerate() {
        let keep = (i32::from(bits) - i as i32 * 8).clamp(0, 8);
        *b &= (0xffu16 << (8 - keep)) as u8;
    }
    a
}

/// Evaluate stage: whether a connection goes into the decision log.
pub fn log_decision(cfg: &Config, ev: &ConnectEvent) -> bool {
    ev.verdict == verdict::DENY
        || ev.flags & (flags::WOULD_DENY | flags::AUDIT_RULE) != 0
        || (cfg.decisions.log_allowed && ev.direction != direction::NONE)
}

/// The pipeline and its state.
pub struct Pipeline<M: KernelMaps> {
    cfg: Arc<Config>,
    enricher: Enricher,
    classifier: Classifier,
    store: Store,
    maps: M,
    clock: Clock,
    metrics: Arc<Metrics>,
    procs: BoundedMap<u32, Arc<Entry>>,
    known_ids: BoundedMap<u64, ()>,
    out: Option<Box<dyn Write + Send>>,
    last_flush: Instant,
    last_prune: Instant,
    commits: u64,
    engine: Engine,
    dns_rx: Option<Receiver<dns::Update>>,
    dns_pair: dns::Pairing,
    commands: Option<Receiver<Command>>,
    live: Option<tokio::sync::broadcast::Sender<Arc<Value>>>,
    /// During the startup scan: publish IDENTITY only after one policy install.
    deferred: Option<Vec<u32>>,
    install_pending: bool,
    exporter: Exporter,
    detector: Detector,
    /// Host name stamped on events.
    host: String,
    /// Random per run: event ids are `<run>-<seq>`.
    run_id: u64,
    seq: u64,
    last_map_usage: Option<Instant>,
    /// The agent's host pid, when known.
    agent_pid: Option<u32>,
    /// Self-checks (see `tamper.rs`): the heartbeat, findings from the main
    /// thread (pins), and when the maps were last verified.
    heartbeat: Option<Heartbeat>,
    tamper_rx: Option<Receiver<String>>,
    last_tamper_check: Instant,
    /// `[limits] events_per_second`: the current second and what it used.
    budget_start: Instant,
    budget_used: u64,
    budget_sampled: u64,
}

impl<M: KernelMaps> Pipeline<M> {
    /// Builds the pipeline; `out` receives JSON event lines when `sink.stdout_events`.
    pub fn new(
        cfg: Arc<Config>,
        enricher: Enricher,
        store: Store,
        maps: M,
        metrics: Arc<Metrics>,
        out: Option<Box<dyn Write + Send>>,
        engine: Engine,
    ) -> Self {
        let entries = cfg.enrich.process_cache_entries;
        Self {
            classifier: Classifier::new(entries, None),
            engine,
            dns_rx: None,
            dns_pair: dns::Pairing::default(),
            commands: None,
            live: None,
            deferred: None,
            install_pending: false,
            exporter: Exporter::default(),
            detector: Detector::new(&cfg.alerts),
            host: crate::export::hostname(&cfg.enrich.host_root),
            run_id: {
                use std::hash::BuildHasher as _;
                std::collections::hash_map::RandomState::new().hash_one(std::process::id())
            },
            seq: 0,
            last_map_usage: None,
            agent_pid: None,
            heartbeat: None,
            tamper_rx: None,
            last_tamper_check: Instant::now(),
            budget_start: Instant::now(),
            budget_used: 0,
            budget_sampled: 0,
            procs: BoundedMap::new(entries),
            known_ids: BoundedMap::new(entries),
            cfg,
            enricher,
            store,
            maps,
            clock: Clock::new(),
            metrics,
            out,
            last_flush: Instant::now(),
            last_prune: Instant::now(),
            commits: 0,
        }
    }

    /// The agent's own host pid: its traffic uses the reserved agent identity.
    pub fn with_agent_pid(mut self, pid: Option<u32>) -> Self {
        self.classifier = Classifier::new(self.cfg.enrich.process_cache_entries, pid);
        self.agent_pid = pid;
        self
    }

    /// Self-checks: the heartbeat the main thread sends, and tamper findings it
    /// makes (pinned objects). Map contents are verified here.
    pub fn with_tamper(mut self, heartbeat: Heartbeat, findings: Receiver<String>) -> Self {
        self.heartbeat = Some(heartbeat);
        self.tamper_rx = Some(findings);
        self
    }

    /// Something tampered with the agent: logged at error level, counted, and
    /// raised as a critical `tamper` alert (suppressed per `key` like any alert).
    fn tamper(&mut self, key: &str, what: String) {
        tracing::error!(check = key, "TAMPERING DETECTED: {what}");
        Metrics::inc(&self.metrics.tamper_detected);
        let now_ms = self.clock.unix_ms(events::monotonic_ns());
        let hit = self
            .detector
            .raise("tamper", "critical", (0, "nexwardend"), key, what, now_ms);
        if let Some(h) = hit {
            self.count_alert(&h, 0);
            let trigger = json!({ "event": "tamper", "time": self.clock.format(events::monotonic_ns()), "check": key });
            let trigger = self.stamp(trigger);
            let a = self.alert_json(&trigger, &h);
            self.publish(&a);
        }
    }

    /// Whether one more routine event goes over `[limits] events_per_second`. It is
    /// then counted (`events_sampled`), not written; each second with such events
    /// ends with a warning, so the loss is never silent.
    fn over_budget(&mut self) -> bool {
        let limit = u64::from(self.cfg.limits.events_per_second);
        if limit == 0 {
            return false;
        }
        if self.budget_start.elapsed() >= Duration::from_secs(1) {
            self.end_budget_second();
        }
        self.budget_used += 1;
        if self.budget_used <= limit {
            return false;
        }
        self.budget_sampled += 1;
        Metrics::inc(&self.metrics.events_sampled);
        true
    }

    fn end_budget_second(&mut self) {
        if self.budget_sampled > 0 {
            tracing::warn!(
                sampled = self.budget_sampled,
                limit = self.cfg.limits.events_per_second,
                "event storm: routine events over [limits] events_per_second were counted, not written (decisions, alerts and security events were all written)"
            );
        }
        self.budget_start = Instant::now();
        self.budget_used = 0;
        self.budget_sampled = 0;
    }

    /// Runs the self-checks that are due.
    fn check_tamper(&mut self) {
        let findings: Vec<String> = self
            .tamper_rx
            .as_ref()
            .map(|rx| rx.try_iter().take(64).collect())
            .unwrap_or_default();
        for f in findings {
            self.tamper("pins", f);
        }
        let every = Duration::from_secs(self.cfg.tamper.check_interval_secs);
        if every.is_zero() || self.last_tamper_check.elapsed() < every {
            return;
        }
        self.last_tamper_check = Instant::now();
        let silent: Vec<&str> = self
            .heartbeat
            .as_ref()
            .map(|h| h.silent(Instant::now()))
            .unwrap_or_default();
        for hook in silent {
            self.tamper(
                hook,
                format!("the {hook} hook stopped reporting the agent's heartbeat: the program was detached or replaced"),
            );
        }
        for p in self.maps.verify() {
            self.tamper("maps", p);
        }
    }

    /// Feeds DNS answers (resolver and sniffer) into the policy engine and store.
    pub fn with_dns(mut self, rx: Receiver<dns::Update>) -> Self {
        self.dns_rx = Some(rx);
        self
    }

    /// Export sinks (see `export::start`).
    pub fn with_export(mut self, exporter: Exporter) -> Self {
        self.exporter = exporter;
        self
    }

    /// API commands, and the live event feed for `nexwarden events --follow`.
    pub fn with_api(
        mut self,
        commands: Receiver<Command>,
        live: tokio::sync::broadcast::Sender<Arc<Value>>,
    ) -> Self {
        self.commands = Some(commands);
        self.live = Some(live);
        self
    }

    fn drain_commands(&mut self) {
        let Some(rx) = &self.commands else { return };
        let cmds: Vec<Command> = rx.try_iter().take(16).collect();
        for c in cmds {
            match c {
                Command::ReloadPolicy(reply) => {
                    self.load_policy();
                    let s = self
                        .engine
                        .status
                        .lock()
                        .map(|s| s.clone())
                        .unwrap_or_default();
                    let _ = reply.send(match s.error {
                        Some(e) => Err(e),
                        None => Ok(s.generation),
                    });
                }
            }
        }
    }

    fn has_subscribers(&self) -> bool {
        self.live.as_ref().is_some_and(|t| t.receiver_count() > 0)
    }

    /// Loads (or reloads) the policy file and installs it.
    pub fn load_policy(&mut self) {
        let cfg = Arc::clone(&self.cfg);
        self.engine.load(&cfg, &mut self.maps);
    }

    /// Applies a reloaded configuration: enrichment knobs, MODE, and the policy
    /// file (re-read on every reload).
    pub fn set_config(&mut self, cfg: Arc<Config>) {
        self.enricher.set_config(&cfg.enrich);
        self.detector.set_config(&cfg.alerts);
        self.engine.set_mode(&cfg, &mut self.maps);
        self.cfg = cfg;
        self.load_policy();
    }

    fn drain_dns(&mut self) {
        let Some(rx) = &self.dns_rx else { return };
        let now_ms = self.clock.unix_ms(events::monotonic_ns());
        let updates: Vec<dns::Update> = rx.try_iter().take(4096).collect();
        for u in updates {
            let (a, who) = match u {
                dns::Update::Resolved(a) => (Some(a), None),
                dns::Update::Observed {
                    answer,
                    server,
                    port,
                } => {
                    for addr in &answer.addrs {
                        self.store.add_name(*addr, &answer.name, now_ms);
                    }
                    // Only answers a known process read extend the policy (for it).
                    match self.dns_pair.answer(now_ms, server, port, answer) {
                        Some((a, id)) => (Some(a), Some(id)),
                        None => (None, None),
                    }
                }
            };
            if let Some(a) = a {
                self.engine.dns(&a, who, now_ms);
            }
        }
        self.engine.tick(&mut self.maps, now_ms);
    }

    /// A process read a DNS answer (kernel `recvmsg` hook): pair it with the
    /// sniffed answer so its addresses count for that process's identity.
    fn dns_read(&mut self, c: &ConnectEvent, entry: Option<&Entry>) {
        let Some(e) = entry.filter(|e| !e.class.partial && !e.class.inferred) else {
            return;
        };
        let now_ms = self.clock.unix_ms(events::monotonic_ns());
        if let Some((a, id)) = self
            .dns_pair
            .read(now_ms, c.remote_addr, c.local_port, e.class.id)
        {
            self.engine.dns(&a, Some(id), now_ms);
        }
    }

    /// Enrich + Classify for one process, cached until it exits.
    fn process(&mut self, tgid: u32, kernel: &Snapshot, after_exec: bool) -> Arc<Entry> {
        if !after_exec && let Some(e) = self.procs.get(&tgid) {
            Metrics::inc(&self.metrics.process_cache_hits);
            return Arc::clone(e);
        }
        Metrics::inc(&self.metrics.process_cache_misses);
        let record = self.enricher.enrich(tgid, kernel);
        if record.partial {
            Metrics::inc(&self.metrics.enrich_partial);
        }
        let class = self.classifier.classify(&record);
        // A newly seen identity the policy selects gets its entries installed before
        // its IDENTITY entry exists, so it is never briefly "uncovered".
        if !class.partial && !class.inferred && self.engine.observe(class.id, &class.identity) {
            if self.deferred.is_some() {
                self.install_pending = true;
            } else {
                self.engine.install(&mut self.maps);
            }
        }
        match self.deferred.as_mut() {
            Some(d) => d.push(tgid),
            None => {
                self.classifier
                    .publish(&record, &class, after_exec, &self.enricher, &mut self.maps)
            }
        }
        if self.known_ids.get(&class.id).is_none() {
            self.known_ids.insert(class.id, ());
            let row = json!({ "identity": &class, "first_seen_ms": self.clock.unix_ms(events::monotonic_ns()) });
            self.store
                .add_identity(class.id, row.to_string().into_bytes());
            Metrics::inc(&self.metrics.identities_new);
        }
        let e = Arc::new(Entry { record, class });
        self.procs.insert(tgid, Arc::clone(&e));
        e
    }

    /// Runs one event through all stages.
    pub fn handle(&mut self, ev: &Event) {
        Metrics::inc(&self.metrics.events_processed);
        let mut alerts = Vec::new();
        let line = match ev {
            Event::Exec(e) => {
                Metrics::inc(&self.metrics.labeled.events[crate::metrics::SLOT_EXEC]);
                let i = &e.info;
                let snap = Snapshot {
                    ppid: i.ppid,
                    uid: i.uid,
                    gid: i.gid,
                    comm: events::cstr(&i.comm),
                    filename: Some(events::cstr(&i.filename)),
                };
                let entry = self.process(e.hdr.tgid, &snap, true);
                ((self.wants_output() || self.exporter.wants("exec", false)) && !self.over_budget())
                    .then(|| {
                        let v = self.exec_json(e.hdr.ts_ns, &entry);
                        self.stamp(v)
                    })
            }
            Event::Exit(e) => {
                Metrics::inc(&self.metrics.labeled.events[crate::metrics::SLOT_EXIT]);
                self.procs.remove(&e.hdr.tgid);
                self.maps.forget(e.hdr.tgid);
                ((self.wants_output() || self.exporter.wants("exit", false))
                    && !self.over_budget())
                .then(|| {
                    let v = json!({ "event": "exit", "time": self.clock.format(e.hdr.ts_ns), "tgid": e.hdr.tgid, "comm": events::comm(&e.comm) });
                    self.stamp(v)
                })
            }
            Event::Connect(c) => {
                Metrics::inc(&self.metrics.labeled.events[crate::metrics::hook_slot(c.hook)]);
                let tgid = c.hdr.tgid;
                let by_agent = self.agent_pid.is_some_and(|p| p == tgid);
                if let Some(hb) = self.heartbeat.as_mut()
                    && hb.observe(c, by_agent, Instant::now())
                {
                    return;
                }
                let entry = (tgid != 0).then(|| {
                    let snap = self.maps.process(tgid).unwrap_or_else(|| Snapshot {
                        comm: events::comm(&c.comm),
                        uid: c.uid,
                        ..Snapshot::default()
                    });
                    self.process(tgid, &snap, false)
                });
                if matches!(c.hook, hook::RECVMSG4 | hook::RECVMSG6) {
                    self.dns_read(c, entry.as_deref());
                }
                // Before evaluate: novelty means "not counted before this event".
                let hits = self.detect(c, entry.as_deref());
                self.evaluate(c, entry.as_deref());
                let decision = c.verdict == verdict::DENY
                    || c.flags & (flags::WOULD_DENY | flags::AUDIT_RULE) != 0;
                let wanted = !hits.is_empty()
                    || (self.wants_output()
                        || self.has_subscribers()
                        || self.exporter.wants("connect", decision))
                        && (decision || !self.over_budget());
                wanted.then(|| {
                    let v = self.connect_json(c, entry.as_deref());
                    let v = self.stamp(v);
                    if let Some(tx) = &self.live {
                        let _ = tx.send(Arc::new(v.clone()));
                    }
                    for h in &hits {
                        alerts.push(self.alert_json(&v, h));
                    }
                    v
                })
            }
            Event::Modbus(m) => {
                Metrics::inc(&self.metrics.labeled.events[crate::metrics::SLOT_MODBUS]);
                let entry = self.procs.get(&m.hdr.tgid).cloned();
                self.modbus(m, entry.as_deref());
                let decision = m.verdict == verdict::DENY
                    || m.flags & (flags::WOULD_DENY | flags::AUDIT_RULE) != 0;
                ((self.wants_output()
                    || self.has_subscribers()
                    || self.exporter.wants("modbus", decision))
                    && (decision || !self.over_budget()))
                .then(|| {
                    let v = self.modbus_json(m, entry.as_deref());
                    let v = self.stamp(v);
                    if let Some(tx) = &self.live {
                        let _ = tx.send(Arc::new(v.clone()));
                    }
                    v
                })
            }
            Event::Security(s) => {
                Metrics::inc(&self.metrics.labeled.events[crate::metrics::SLOT_SECURITY]);
                let hit = self.security(s);
                let v = self.security_json(s);
                let v = self.stamp(v);
                if let Some(tx) = &self.live {
                    let _ = tx.send(Arc::new(v.clone()));
                }
                if let Some(h) = &hit {
                    alerts.push(self.alert_json(&v, h));
                }
                // Always exported: these are rare and security-relevant.
                Some(v)
            }
        };
        if let Some(line) = line {
            self.publish(&line);
        }
        for a in alerts {
            self.publish(&a);
        }
    }

    /// Sink stage for one native event: stdout and the export sinks.
    fn publish(&mut self, v: &Value) {
        if self.wants_output() {
            self.emit(v);
        }
        self.exporter.publish(v);
    }

    /// Adds the fields every exported event has: schema version, id, host.
    fn stamp(&mut self, mut v: Value) -> Value {
        self.seq += 1;
        v["schema_version"] = schema::SCHEMA_VERSION.into();
        v["id"] = format!("{:016x}-{}", self.run_id, self.seq).into();
        v["host"] = self.host.as_str().into();
        v
    }

    /// The built-in detections for one network event.
    fn detect(&mut self, c: &ConnectEvent, entry: Option<&Entry>) -> Vec<Hit> {
        let identity = entry
            .map(|e| e.class.id)
            .filter(|&id| id != 0)
            .unwrap_or(c.identity_id);
        let comm = events::comm(&c.comm);
        let has_peer = c.direction != direction::NONE;
        let mut f = Facts {
            hook: c.hook,
            direction: c.direction,
            flags: c.flags,
            exe: entry.and_then(|e| e.record.exe.as_deref()),
            comm: entry.map_or(comm.as_str(), |e| e.record.comm.as_str()),
            identity,
            remote: has_peer.then(|| std::net::IpAddr::V6(c.remote_addr.into())),
            remote_port: c.remote_port,
            local_port: c.local_port,
            new_flow: false,
            new_listener: false,
            exe_deleted: entry.is_some_and(|e| e.record.exe_deleted),
        };
        let now_ms = self.clock.unix_ms(c.hdr.ts_ns);
        if identity != 0 && identity != AGENT_IDENTITY {
            if self.detector.wants_flow_novelty(&f) {
                f.new_flow =
                    flow_key(&self.cfg, c, identity).is_some_and(|k| !self.store.knows_flow(&k));
            }
            if self.detector.wants_listener_novelty(&f) {
                f.new_listener = self.store.add_listener(identity, c.local_port, now_ms);
            }
        }
        let hits = self.detector.check(&f, now_ms);
        for h in &hits {
            self.count_alert(h, identity);
        }
        hits
    }

    fn count_alert(&self, h: &Hit, identity: u64) {
        Metrics::inc(&self.metrics.alerts_raised);
        if let Ok(mut a) = self.metrics.labeled.alerts.lock() {
            *a.entry(h.rule).or_insert(0) += 1;
        }
        tracing::warn!(
            rule = h.rule,
            severity = h.severity,
            identity = format!("{identity:016x}"),
            "alert: {}",
            h.summary
        );
    }

    /// Identity of a live process: the pipeline's cache, else IDENTITY.
    fn identity_of(&self, tgid: u32) -> u64 {
        self.procs
            .get(&tgid)
            .map(|e| e.class.id)
            .or_else(|| self.maps.identity(tgid))
            .unwrap_or(0)
    }

    /// Detections for a security event (ptrace, process_vm_writev, io_uring, the
    /// BPF LSM guard).
    fn security(&mut self, s: &SecurityEvent) -> Option<Hit> {
        let actor = self.identity_of(s.hdr.tgid);
        let comm = events::comm(&s.comm);
        let action = events::security_action_name(s.what);
        let now_ms = self.clock.unix_ms(s.hdr.ts_ns);
        let hit = match s.what {
            security::PTRACE_ATTACH | security::PTRACE_SEIZE | security::VM_WRITEV => {
                if self.agent_pid.is_some_and(|p| p == s.target) {
                    self.tamper(
                        action,
                        format!("{comm} (pid {}) used {action} on nexwardend", s.hdr.tgid),
                    );
                    return None;
                }
                let target = self.identity_of(s.target);
                (target != 0 && self.engine.grants_network(target))
                    .then(|| {
                        self.detector.raise(
                            "ptrace_network_identity",
                            "high",
                            (actor, &comm),
                            &format!("{target:016x}"),
                            format!(
                                "{comm} (pid {}) used {action} on pid {}, whose identity the policy allows to use the network",
                                s.hdr.tgid, s.target
                            ),
                            now_ms,
                        )
                    })
                    .flatten()
            }
            security::IO_URING => self.detector.raise(
                "io_uring_network",
                "medium",
                (actor, &comm),
                events::io_uring_op_name(s.op),
                format!(
                    "{comm} (pid {}) submitted an io_uring {} operation",
                    s.hdr.tgid,
                    events::io_uring_op_name(s.op)
                ),
                now_ms,
            ),
            security::BPF_DENIED => {
                self.tamper(
                    "bpf_lsm",
                    format!(
                        "{comm} (pid {}) tried {} on a NexWarden object (denied by the BPF LSM guard)",
                        s.hdr.tgid,
                        events::bpf_cmd_name(s.op)
                    ),
                );
                None
            }
            _ => None,
        };
        if let Some(h) = &hit {
            self.count_alert(h, actor);
        }
        hit
    }

    fn security_json(&self, s: &SecurityEvent) -> Value {
        let mut v = json!({
            "event": "security", "time": self.clock.format(s.hdr.ts_ns),
            "action": events::security_action_name(s.what), "tgid": s.hdr.tgid,
            "comm": events::comm(&s.comm), "uid": s.uid, "identity_id": s.identity_id,
        });
        match s.what {
            security::IO_URING => v["op"] = events::io_uring_op_name(s.op).into(),
            security::BPF_DENIED => v["op"] = events::bpf_cmd_name(s.op).into(),
            _ => {
                v["target"] = s.target.into();
                v["target_identity_id"] = self.identity_of(s.target).into();
            }
        }
        v
    }

    /// An alert: the triggering event's fields plus the rule's.
    fn alert_json(&mut self, trigger: &Value, h: &Hit) -> Value {
        let mut a = trigger.clone();
        a["event"] = "alert".into();
        a["trigger"] = trigger["hook"].clone();
        a["trigger_id"] = trigger["id"].clone();
        a["rule"] = h.rule.into();
        a["severity"] = h.severity.into();
        a["summary"] = h.summary.as_str().into();
        if let Some(i) = &h.indicator {
            a["indicator"] = i.as_str().into();
        }
        self.stamp(a)
    }

    /// Evaluate stage, then the store part of the Sink stage.
    fn evaluate(&mut self, c: &ConnectEvent, entry: Option<&Entry>) {
        let identity = entry
            .map(|e| e.class.id)
            .filter(|&id| id != 0)
            .or((c.identity_id != 0).then_some(c.identity_id));
        let at_ms = self.clock.unix_ms(c.hdr.ts_ns);
        if c.direction != direction::NONE && c.family != family::PACKET {
            let inbound = c.direction == direction::INBOUND;
            let port = if inbound { c.local_port } else { c.remote_port };
            let name = self
                .engine
                .guard_name(c.protocol, port)
                .or_else(|| crate::ot::protocol_of(c.protocol, port))
                .map(str::to_owned);
            if let Some(name) = name {
                let key = OtKey {
                    peer: c.remote_addr,
                    protocol: c.protocol,
                    port,
                    direction: c.direction,
                    identity: identity.unwrap_or(0),
                };
                self.store.add_ot(key, &name, None, at_ms);
            }
        }
        match identity.and_then(|id| flow_key(&self.cfg, c, id)) {
            Some(k) => {
                self.store.add_flow(k, at_ms);
                Metrics::inc(&self.metrics.flows_recorded);
            }
            None if c.direction != direction::NONE => {
                Metrics::inc(&self.metrics.flows_unattributed)
            }
            None => {}
        }
        let would = c.flags & flags::WOULD_DENY != 0;
        if c.verdict == verdict::DENY || would {
            let m = &self.metrics;
            Metrics::inc(if would { &m.would_denies } else { &m.denies });
            if let Ok(mut d) = m.labeled.denies.lock() {
                let exe = entry
                    .and_then(|e| e.record.exe.as_deref())
                    .map_or_else(|| events::comm(&c.comm), str::to_owned);
                d.add(
                    identity.unwrap_or(0),
                    &exe,
                    would,
                    self.cfg.metrics.max_identity_labels,
                );
            }
        }
        if log_decision(&self.cfg, c) {
            let rec = json!({
                "time": self.clock.format(c.hdr.ts_ns),
                "tgid": c.hdr.tgid,
                "exe": entry.and_then(|e| e.record.exe.as_deref()),
                "identity_id": identity,
                "kernel_identity_id": c.identity_id,
                "hook": events::hook_name(c.hook),
                "direction": dir_name(c.direction),
                "protocol": events::protocol_name(c.protocol),
                "local": events::endpoint(c.local_addr, c.local_port),
                "remote": events::endpoint(c.remote_addr, c.remote_port),
                "verdict": if c.verdict == verdict::DENY { "deny" } else { "allow" },
                "mode": events::mode_name(u32::from(c.mode)),
                "flags": events::flag_names(c.flags),
            });
            // Keyed by wall-clock time: retention compares keys with a Unix cutoff.
            self.store.add_decision(
                self.clock.unix_ns(c.hdr.ts_ns),
                rec.to_string().into_bytes(),
            );
            Metrics::inc(&self.metrics.decisions_logged);
        }
    }

    /// Evaluate + store for an inspected Modbus frame: the asset inventory, deny
    /// metrics and the decision log.
    fn modbus(&mut self, m: &ModbusEvent, entry: Option<&Entry>) {
        let identity = entry
            .map(|e| e.class.id)
            .filter(|&id| id != 0)
            .unwrap_or(m.identity_id);
        let at_ms = self.clock.unix_ms(m.hdr.ts_ns);
        let name = self
            .engine
            .guard_name(proto::TCP, m.remote_port)
            .unwrap_or("modbus-tcp")
            .to_owned();
        let key = OtKey {
            peer: m.remote_addr,
            protocol: proto::TCP,
            port: m.remote_port,
            direction: direction::OUTBOUND,
            identity,
        };
        let parsed = m.status == modbus::status::OK;
        self.store
            .add_ot(key, &name, parsed.then_some((m.unit, m.function)), at_ms);
        let would = m.flags & flags::WOULD_DENY != 0;
        if m.verdict == verdict::DENY || would {
            Metrics::inc(if m.verdict == verdict::DENY {
                &self.metrics.denies
            } else {
                &self.metrics.would_denies
            });
        }
        if m.verdict == verdict::DENY || m.flags & (flags::WOULD_DENY | flags::AUDIT_RULE) != 0 {
            let mut rec = self.modbus_json(m, entry);
            rec["identity_id"] = identity.into();
            self.store.add_decision(
                self.clock.unix_ns(m.hdr.ts_ns),
                rec.to_string().into_bytes(),
            );
            Metrics::inc(&self.metrics.decisions_logged);
        }
    }

    fn modbus_json(&self, m: &ModbusEvent, e: Option<&Entry>) -> Value {
        let r = e.map(|e| &e.record);
        let mut v = json!({
            "event": "modbus", "time": self.clock.format(m.hdr.ts_ns), "tgid": m.hdr.tgid,
            "comm": events::comm(&m.comm), "exe": r.and_then(|r| r.exe.as_deref()),
            "sha256": r.and_then(|r| r.sha256.as_deref()), "uid": m.uid,
            "user": r.and_then(|r| r.user.as_deref()), "unit": r.and_then(|r| r.unit.as_deref()),
            "container": r.and_then(|r| r.container.as_ref()), "partial": r.is_none_or(|r| r.partial),
            "identity_id": m.identity_id, "identity": e.map(|e| &e.class),
            "direction": "outbound", "protocol": "tcp",
            "local": events::endpoint(m.local_addr, m.local_port),
            "remote": events::endpoint(m.remote_addr, m.remote_port),
            "verdict": if m.verdict == verdict::DENY { "deny" } else { "allow" },
            "mode": events::mode_name(u32::from(m.mode)), "flags": events::flag_names(m.flags),
            "modbus_message": events::modbus_message_name(m.message),
            "modbus_status": events::modbus_status_name(m.status),
        });
        if m.status == modbus::status::OK {
            v["modbus_transaction"] = m.transaction.into();
            v["modbus_length"] = m.length.into();
            v["modbus_unit_id"] = m.unit.into();
            v["modbus_function_code"] = (m.function & 0x7f).into();
            v["modbus_function"] = events::modbus_function_name(m.function).into();
            if m.function & 0x80 != 0 {
                v["modbus_exception"] = m.exception.into();
            }
        }
        v
    }

    fn wants_output(&self) -> bool {
        self.out.is_some() && self.cfg.sink.stdout_events
    }

    fn emit(&mut self, v: &Value) {
        let Some(out) = self.out.as_mut() else { return };
        if writeln!(out, "{v}").is_err() {
            Metrics::inc(&self.metrics.output_errors);
            tracing::warn!("stdout closed; event output disabled");
            self.out = None;
        }
    }

    fn exec_json(&self, ts: u64, e: &Entry) -> Value {
        let r = &e.record;
        json!({
            "event": "exec", "time": self.clock.format(ts), "tgid": r.tgid, "ppid": r.ppid, "comm": r.comm,
            "exe": r.exe, "sha256": r.sha256, "args": r.args, "uid": r.uid, "user": r.user, "gid": r.gid,
            "group": r.group, "unit": r.unit, "container": r.container, "ancestors": r.ancestors,
            "partial": r.partial, "identity_id": e.class.id, "identity": e.class,
        })
    }

    fn connect_json(&self, c: &ConnectEvent, e: Option<&Entry>) -> Value {
        let r = e.map(|e| &e.record);
        // recvmsg events have no direction but do have a peer: the DNS server.
        let has_peer =
            c.direction != direction::NONE || matches!(c.hook, hook::RECVMSG4 | hook::RECVMSG6);
        let mut v = json!({
            "event": "connect", "time": self.clock.format(c.hdr.ts_ns), "hook": events::hook_name(c.hook),
            "tgid": c.hdr.tgid, "ppid": r.map(|r| r.ppid).filter(|&p| p != 0), "comm": events::comm(&c.comm),
            "exe": r.and_then(|r| r.exe.as_deref()), "sha256": r.and_then(|r| r.sha256.as_deref()),
            "uid": c.uid, "user": r.and_then(|r| r.user.as_deref()), "unit": r.and_then(|r| r.unit.as_deref()),
            "container": r.and_then(|r| r.container.as_ref()), "partial": r.is_none_or(|r| r.partial),
            "identity_id": c.identity_id, "identity": e.map(|e| &e.class),
            "direction": dir_name(c.direction), "family": events::family_name(c.family),
            "protocol": if c.family == family::PACKET { "-".into() } else { events::protocol_name(c.protocol) },
            "verdict": if c.verdict == verdict::DENY { "deny" } else { "allow" },
            "mode": events::mode_name(u32::from(c.mode)), "flags": flag_names(c.flags, r),
        });
        if has_peer {
            v["local"] = events::endpoint(c.local_addr, c.local_port).into();
            v["remote"] = events::endpoint(c.remote_addr, c.remote_port).into();
        } else if c.hook == hook::LISTEN {
            v["local"] = events::endpoint(c.local_addr, c.local_port).into();
        }
        if c.family == family::PACKET {
            v["ethertype"] = format!("0x{:04x}", c.remote_port).into();
        }
        v
    }

    /// Classifies processes that were already running (no Exec event for them).
    pub fn startup_scan(&mut self) -> usize {
        let pids = self.enricher.pids();
        self.deferred = Some(Vec::new());
        for &pid in &pids {
            let snap = self.maps.process(pid).unwrap_or_default();
            self.process(pid, &snap, false);
        }
        // One policy install for everything found, then publish the identities.
        if std::mem::take(&mut self.install_pending) {
            self.engine.install(&mut self.maps);
        }
        for tgid in self.deferred.take().unwrap_or_default() {
            if let Some(e) = self.procs.get(&tgid).cloned() {
                self.classifier
                    .publish(&e.record, &e.class, false, &self.enricher, &mut self.maps);
            }
        }
        self.maintain(true);
        pids.len()
    }

    /// Commits and prunes when due (`force`: commit now).
    pub fn maintain(&mut self, force: bool) {
        self.sync_gauges();
        if self.budget_sampled > 0 && self.budget_start.elapsed() >= Duration::from_secs(1) {
            self.end_budget_second();
        }
        self.detector.refresh_intel(false);
        let every = Duration::from_secs(self.cfg.metrics.map_usage_interval_secs);
        if self.cfg.metrics.enabled && self.last_map_usage.is_none_or(|t| t.elapsed() >= every) {
            self.last_map_usage = Some(Instant::now());
            let usage = self.maps.usage();
            if let Ok(mut m) = self.metrics.labeled.maps.lock() {
                *m = usage;
            }
        }
        if force
            || self.store.pending() >= FLUSH_PENDING
            || self.last_flush.elapsed() >= FLUSH_EVERY
        {
            self.last_flush = Instant::now();
            match self.store.flush() {
                Ok(()) => {
                    self.commits += 1;
                    Metrics::inc(&self.metrics.store_commits);
                }
                Err(e) => {
                    Metrics::inc(&self.metrics.store_errors);
                    tracing::error!("store commit failed: {e:#}");
                }
            }
            if self.last_prune.elapsed() >= PRUNE_EVERY
                || self.commits.is_multiple_of(PRUNE_COMMITS)
            {
                self.last_prune = Instant::now();
                let now_ms = self.clock.unix_ms(events::monotonic_ns());
                match self
                    .store
                    .prune(&self.cfg.flows, &self.cfg.decisions, now_ms)
                {
                    Ok(p) => {
                        self.metrics
                            .store_pruned
                            .fetch_add(p.flows + p.decisions, Relaxed);
                    }
                    Err(e) => {
                        Metrics::inc(&self.metrics.store_errors);
                        tracing::error!("store prune failed: {e:#}");
                    }
                }
            }
        }
    }

    fn sync_gauges(&self) {
        let (computed, hits) = self.enricher.hash_stats();
        let s = self.classifier.stats;
        let m = &self.metrics;
        for (g, v) in [
            (&m.hashes_computed, computed),
            (&m.hash_cache_hits, hits),
            (&m.identity_written, s.written),
            (&m.identity_write_errors, s.write_errors),
            (&m.identity_reverted, s.reverted),
        ] {
            Metrics::set(g, v);
        }
    }

    /// Consumes events until the channel closes, then commits. `heartbeat` gets the
    /// monotonic time of every loop iteration (watchdog).
    pub fn run(
        mut self,
        rx: Receiver<Event>,
        cfg_rx: tokio::sync::watch::Receiver<Arc<Config>>,
        heartbeat: Arc<AtomicU64>,
    ) {
        let mut cfg_rx = cfg_rx;
        loop {
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(ev) => {
                    // Never below 0: the reader counts after a successful send.
                    let _ = self
                        .metrics
                        .pipeline_queue
                        .try_update(Relaxed, Relaxed, |n| n.checked_sub(1));
                    self.handle(&ev);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            heartbeat.store(events::monotonic_ns(), Relaxed);
            self.drain_dns();
            self.drain_commands();
            self.check_tamper();
            if cfg_rx.has_changed().unwrap_or(false) {
                let cfg = Arc::clone(&cfg_rx.borrow_and_update());
                self.set_config(cfg);
            }
            self.maintain(false);
        }
        self.maintain(true);
    }
}

/// Kernel flags plus what enrichment found about the binary.
fn flag_names(f: u16, r: Option<&ProcessRecord>) -> Vec<&'static str> {
    let mut names = events::flag_names(f);
    if let Some(exe) = r.filter(|r| r.exe_deleted).and_then(|r| r.exe.as_deref()) {
        names.push(if exe.starts_with("/memfd:") {
            "memfd_exe"
        } else {
            "exe_deleted"
        });
    }
    names
}

fn dir_name(d: u8) -> &'static str {
    match d {
        direction::OUTBOUND => "outbound",
        direction::INBOUND => "inbound",
        _ => "none",
    }
}

#[cfg(test)]
mod tests {
    use nexwarden_common::{
        EventHeader, ExecEvent, ExitEvent, PATH_LEN, ProcessInfo, hook, ipv4_mapped, kind, proto,
    };

    use super::*;
    use crate::{enrich::testfs::FakeHost, identity::tests::FakeMaps};

    fn hdr(kind: u32, tgid: u32) -> EventHeader {
        EventHeader {
            kind,
            tgid,
            ts_ns: events::monotonic_ns(),
        }
    }

    fn comm(s: &str) -> [u8; 16] {
        let mut c = [0u8; 16];
        c[..s.len()].copy_from_slice(s.as_bytes());
        c
    }

    fn exec(tgid: u32, ppid: u32, exe: &str) -> Event {
        let mut filename = [0u8; PATH_LEN];
        filename[..exe.len()].copy_from_slice(exe.as_bytes());
        let name = exe.rsplit('/').next().unwrap_or(exe);
        let info = ProcessInfo {
            tgid,
            ppid,
            uid: 0,
            gid: 0,
            cgroup_id: 1,
            comm: comm(&name[..name.len().min(15)]),
            filename,
            flags: 0,
            _pad: [0; 6],
        };
        Event::Exec(Box::new(ExecEvent {
            hdr: hdr(kind::EXEC, tgid),
            info,
        }))
    }

    fn connect(tgid: u32, remote: [u8; 4], port: u16, fl: u16) -> Event {
        Event::Connect(ConnectEvent {
            hdr: hdr(kind::CONNECT, tgid),
            identity_id: 0,
            cgroup_id: 1,
            hook: hook::CONNECT4,
            direction: direction::OUTBOUND,
            protocol: proto::TCP,
            family: family::INET,
            verdict: verdict::ALLOW,
            mode: 0,
            flags: fl,
            local_port: 0,
            remote_port: port,
            uid: 0,
            local_addr: [0; 16],
            remote_addr: ipv4_mapped(remote),
            comm: comm("client"),
        })
    }

    /// A write-single-coil request to 10.0.0.5:502 the kernel denied.
    fn modbus_write(tgid: u32) -> Event {
        Event::Modbus(ModbusEvent {
            hdr: hdr(kind::MODBUS, tgid),
            identity_id: 0,
            cgroup_id: 1,
            uid: 0,
            transaction: 7,
            length: 6,
            unit: 1,
            function: 5,
            verdict: verdict::DENY,
            mode: nexwarden_common::mode::ENFORCE as u8,
            status: modbus::status::OK,
            message: modbus::message::REQUEST,
            flags: flags::OT_GUARD | flags::WOULD_DENY,
            local_port: 40000,
            remote_port: 502,
            exception: 0,
            _pad: [0; 3],
            local_addr: ipv4_mapped([10, 0, 0, 2]),
            remote_addr: ipv4_mapped([10, 0, 0, 5]),
            comm: comm("x"),
        })
    }

    /// Captures the pipeline's stdout.
    #[derive(Clone, Default)]
    struct SharedBuf(Arc<std::sync::Mutex<Vec<u8>>>);

    impl Write for SharedBuf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl SharedBuf {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    fn sec(tgid: u32, what: u8, target: u32, op: u8) -> Event {
        Event::Security(SecurityEvent {
            hdr: hdr(kind::SECURITY, tgid),
            identity_id: 0,
            target,
            uid: 0,
            what,
            op,
            _pad: [0; 6],
            comm: comm("gdb"),
        })
    }

    fn exit(tgid: u32) -> Event {
        Event::Exit(ExitEvent {
            hdr: hdr(kind::EXIT, tgid),
            comm: comm("client"),
        })
    }

    fn pipeline(
        h: &FakeHost,
        state: &std::path::Path,
        tweak: impl FnOnce(&mut Config),
    ) -> Pipeline<FakeMaps> {
        let mut cfg = Config::default();
        cfg.enrich.host_root = h.root().to_owned();
        cfg.sink.stdout_events = true;
        tweak(&mut cfg);
        let enricher = Enricher::new(&cfg.enrich, true);
        // Small page cache so the soak test reaches steady state well within 1M events.
        let store = Store::open_with_cache(state, 4 * 1024 * 1024).unwrap();
        if cfg.policy.path == crate::config::PolicyCfg::default().path {
            cfg.policy.path = state.join("no-policy.yaml");
        }
        let engine = Engine::new(&cfg, &[], Arc::default());
        Pipeline::new(
            Arc::new(cfg),
            enricher,
            store,
            FakeMaps::default(),
            Arc::new(Metrics::default()),
            None,
            engine,
        )
    }

    #[test]
    fn masks_prefixes() {
        let a = ipv4_mapped([10, 1, 2, 3]);
        assert_eq!(mask(a, 96 + 24), ipv4_mapped([10, 1, 2, 0]));
        assert_eq!(mask(a, 96 + 20), ipv4_mapped([10, 1, 0, 0]));
        assert_eq!(mask(a, 128), a);
        assert_eq!(mask([0xff; 16], 0), [0; 16]);
    }

    #[test]
    fn evaluate_builds_flow_keys_and_selects_decisions() {
        let mut cfg = Config::default();
        cfg.flows.ipv4_prefix = 24;
        let Event::Connect(mut c) = connect(5, [192, 168, 1, 77], 502, 0) else {
            unreachable!()
        };
        let k = flow_key(&cfg, &c, 9).unwrap();
        assert_eq!(
            (k.identity, k.port, k.prefix_len, k.addr),
            (9, 502, 120, ipv4_mapped([192, 168, 1, 0]))
        );
        c.direction = direction::INBOUND;
        c.local_port = 8080;
        assert_eq!(flow_key(&cfg, &c, 9).unwrap().port, 8080);
        c.direction = direction::NONE;
        assert!(flow_key(&cfg, &c, 9).is_none());

        assert!(!log_decision(&cfg, &c));
        c.flags = flags::WOULD_DENY;
        assert!(log_decision(&cfg, &c));
        c.flags = 0;
        c.verdict = verdict::DENY;
        assert!(log_decision(&cfg, &c));
    }

    #[test]
    fn exec_classifies_and_publishes_identity_then_flows_use_it() {
        let h = FakeHost::new();
        h.process(
            42,
            1,
            "modbus-gw",
            "/opt/gw",
            &["modbus-gw"],
            0,
            "0::/system.slice/gw.service\n",
        );
        let d = tempfile::tempdir().unwrap();
        let mut p = pipeline(&h, d.path(), |_| {});
        p.handle(&exec(42, 1, "/opt/gw"));
        let id = p.maps.ids[&42];
        p.handle(&connect(42, [10, 0, 0, 5], 502, flags::WOULD_DENY));
        p.handle(&exit(42));
        p.maintain(true);
        let k = FlowKey {
            identity: id,
            direction: direction::OUTBOUND,
            protocol: proto::TCP,
            prefix_len: 128,
            addr: ipv4_mapped([10, 0, 0, 5]),
            port: 502,
        };
        assert_eq!(p.store.flow(&k).unwrap().map(|s| s.count), Some(1));
        assert_eq!(p.store.counts().unwrap(), (1, 1, 1));
        assert_eq!(p.procs.len(), 0);
    }

    /// Events reach the sinks stamped, alerts fire through the pipeline, and every
    /// field an exported event carries is documented in docs/EVENTS.md.
    #[tokio::test]
    async fn exports_documented_events_and_alerts() {
        let h = FakeHost::new();
        h.process(
            77,
            1,
            "sshd",
            "/usr/sbin/sshd",
            &["sshd", "-D"],
            0,
            "0::/system.slice/ssh.service\n",
        );
        h.process(66, 1, "x", "/tmp/x", &["/tmp/x"], 0, "0::/\n");
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("events.jsonl");
        let mut cfg = Config::default();
        cfg.agent.state_dir = d.path().to_owned();
        cfg.sink.file.push(crate::config::FileSink {
            path: out.clone(),
            events: vec![
                crate::config::EventFilter::Exec,
                crate::config::EventFilter::Exit,
                crate::config::EventFilter::Connect,
                crate::config::EventFilter::Alert,
                crate::config::EventFilter::Modbus,
                crate::config::EventFilter::Security,
            ],
            flush_ms: 1,
            ..Default::default()
        });
        let (exporter, tasks) = crate::export::start(&cfg);
        // FakeHost's exe links point into its own tempdir, itself under /tmp.
        let tmp = format!("{}/tmp/", h.root().display());
        let mut p = pipeline(&h, d.path(), |c| {
            c.sink.stdout_events = false;
            c.alerts.temp_paths = vec![tmp];
        })
        .with_export(exporter);
        p.handle(&exec(77, 1, "/usr/sbin/sshd"));
        p.handle(&connect(77, [203, 0, 113, 7], 4444, flags::WOULD_DENY));
        p.handle(&exec(66, 1, "/tmp/x"));
        p.handle(&connect(66, [10, 0, 0, 5], 502, 0));
        p.handle(&modbus_write(66));
        p.handle(&sec(66, security::IO_URING, 0, security::uring::CONNECT));
        p.handle(&sec(66, security::PTRACE_ATTACH, 77, 0));
        p.handle(&exit(66));
        p.maintain(true);
        // The connect and the inspected write count towards one Modbus asset.
        let assets = p.store.reader().ot_assets(0).unwrap();
        assert_eq!(assets.len(), 1, "{assets:?}");
        let a = &assets[0];
        assert_eq!((a.asset.name.as_str(), a.asset.count), ("modbus-tcp", 2));
        assert_eq!(
            (a.asset.units.len(), a.asset.functions.first()),
            (1, Some(&5))
        );
        drop(p);
        tasks.join(std::time::Duration::from_secs(5)).await;

        let events: Vec<Value> = std::fs::read_to_string(&out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let rules: Vec<&str> = events.iter().filter_map(|e| e["rule"].as_str()).collect();
        assert_eq!(
            rules,
            [
                "server_first_outbound",
                "temp_exe_network",
                "io_uring_network"
            ],
            "{events:#?}"
        );
        let ids: std::collections::HashSet<&str> =
            events.iter().filter_map(|e| e["id"].as_str()).collect();
        assert_eq!(ids.len(), events.len(), "ids are unique");
        let m = events.iter().find(|e| e["event"] == "modbus").unwrap();
        assert_eq!(
            (&m["modbus_function"], &m["modbus_unit_id"], &m["verdict"]),
            (&json!("write_single_coil"), &json!(1), &json!("deny"))
        );
        assert!(
            events
                .iter()
                .all(|e| e["schema_version"] == schema::SCHEMA_VERSION)
        );
        let doc = include_str!("../../docs/EVENTS.md");
        for e in &events {
            for k in e.as_object().unwrap().keys() {
                assert!(
                    doc.contains(&format!("| `{k}` |")),
                    "field {k} is not documented in docs/EVENTS.md"
                );
            }
        }
    }

    #[test]
    fn unknown_processes_are_classified_lazily_on_first_connect() {
        let h = FakeHost::new();
        h.process(
            77,
            1,
            "sshd",
            "/usr/sbin/sshd",
            &["sshd"],
            0,
            "0::/system.slice/ssh.service\n",
        );
        let d = tempfile::tempdir().unwrap();
        let mut p = pipeline(&h, d.path(), |_| {});
        p.handle(&connect(77, [1, 1, 1, 1], 443, 0));
        assert!(p.maps.ids.contains_key(&77));
        // A pre-set kernel identity (operator or fork) is left alone.
        p.maps.ids.insert(78, 4242);
        h.process(78, 1, "sshd", "/usr/sbin/sshd", &["sshd"], 0, "0::/\n");
        p.handle(&connect(78, [1, 1, 1, 1], 443, 0));
        assert_eq!(p.maps.ids[&78], 4242);
    }

    #[test]
    fn security_events_raise_ptrace_and_tamper_alerts() {
        let h = FakeHost::new();
        h.process(
            42,
            1,
            "gw",
            "/opt/gw",
            &["gw"],
            0,
            "0::/
",
        );
        h.process(
            43,
            1,
            "calc",
            "/opt/calc",
            &["calc"],
            0,
            "0::/
",
        );
        let d = tempfile::tempdir().unwrap();
        let exe = h.path("opt/gw").display().to_string();
        let policy = d.path().join("policy.yaml");
        std::fs::write(
            &policy,
            format!(
                "apiVersion: nexwarden/v1
kind: Policy
metadata: {{ name: t }}
defaultAction: allow
rules:
  - name: gw
    selector: {{ exe: {exe:?} }}
    network: [ {{ protocol: tcp, cidr: 10.0.0.0/8, ports: [502] }} ]
"
            ),
        )
        .unwrap();
        let mut p = pipeline(&h, d.path(), |c| {
            c.policy.path = policy.clone();
            c.sink.stdout_events = false;
        })
        .with_agent_pid(Some(500));
        p.load_policy();
        p.handle(&exec(42, 1, "/opt/gw"));
        p.handle(&exec(43, 1, "/opt/calc"));
        // ptrace into a process without network permissions: an event, no alert.
        p.handle(&sec(9, security::PTRACE_ATTACH, 43, 0));
        assert_eq!(p.metrics.alerts_raised.load(Relaxed), 0);
        p.handle(&sec(9, security::PTRACE_ATTACH, 42, 0));
        assert_eq!(p.metrics.alerts_raised.load(Relaxed), 1, "network identity");
        p.handle(&sec(9, security::PTRACE_SEIZE, 42, 0));
        assert_eq!(p.metrics.alerts_raised.load(Relaxed), 1, "suppressed");
        // Anything aimed at the agent, and LSM denials, are tampering.
        p.handle(&sec(9, security::VM_WRITEV, 500, 0));
        p.handle(&sec(9, security::BPF_DENIED, 0, 14));
        assert_eq!(p.metrics.tamper_detected.load(Relaxed), 2);
        assert_eq!(p.metrics.alerts_raised.load(Relaxed), 3);
    }

    #[test]
    fn routine_events_over_the_budget_are_counted_decisions_always_pass() {
        let h = FakeHost::new();
        let d = tempfile::tempdir().unwrap();
        let out = SharedBuf::default();
        let mut p = pipeline(&h, d.path(), |c| c.limits.events_per_second = 2);
        p.out = Some(Box::new(out.clone()));
        for pid in 10..15 {
            p.handle(&exec(pid, 1, "/bin/true"));
        }
        assert_eq!(p.metrics.events_sampled.load(Relaxed), 3);
        p.handle(&connect(10, [10, 0, 0, 1], 22, flags::WOULD_DENY));
        p.handle(&sec(10, security::PTRACE_ATTACH, 11, 0));
        assert_eq!(p.metrics.events_sampled.load(Relaxed), 3, "never sampled");
        let text = out.text();
        let kinds: Vec<&str> = text
            .lines()
            .filter_map(|l| l.split("\"event\":\"").nth(1)?.split('"').next())
            .collect();
        assert_eq!(kinds, ["exec", "exec", "connect", "security"]);
    }

    #[test]
    fn policy_covers_new_identities_before_their_identity_is_published() {
        let h = FakeHost::new();
        h.process(
            42,
            1,
            "modbus-gw",
            "/opt/gw",
            &["modbus-gw"],
            0,
            "0::/system.slice/gw.service\n",
        );
        let d = tempfile::tempdir().unwrap();
        let exe = h.path("opt/gw").display().to_string();
        let policy = d.path().join("policy.yaml");
        std::fs::write(&policy, format!("apiVersion: nexwarden/v1\nkind: Policy\nmetadata: {{ name: t }}\ndefaultAction: deny\nrules:\n  - name: gw\n    selector: {{ exe: {exe:?} }}\n    network: [ {{ protocol: tcp, cidr: 10.0.0.0/8, ports: [502] }} ]\n")).unwrap();
        let mut p = pipeline(&h, d.path(), |c| c.policy.path = policy.clone());
        p.load_policy();
        let generation = p.maps.cfg.policy_gen;
        p.handle(&exec(42, 1, "/opt/gw"));
        let id = p.maps.ids[&42];
        assert!(
            p.maps.cfg.policy_gen > generation,
            "installed again for the new identity"
        );
        let marker = p
            .maps
            .active()
            .keys()
            .any(|(_, k)| k.identity == id && k.protocol == nexwarden_common::proto::MARKER);
        assert!(marker, "the new identity is covered in the active bank");
    }

    #[test]
    fn startup_scan_classifies_running_processes() {
        let h = FakeHost::new();
        for pid in [1, 200, 300] {
            h.process(
                pid,
                0,
                "svc",
                &format!("/bin/svc{pid}"),
                &["svc"],
                0,
                "0::/\n",
            );
        }
        let d = tempfile::tempdir().unwrap();
        let mut p = pipeline(&h, d.path(), |_| {});
        assert_eq!(p.startup_scan(), 3);
        assert_eq!(p.maps.ids.len(), 3);
        assert_eq!(p.store.counts().unwrap().0, 3);
    }

    fn rss_kib() -> u64 {
        let s = std::fs::read_to_string("/proc/self/status").unwrap();
        s.lines()
            .find_map(|l| l.strip_prefix("VmRSS:"))
            .and_then(|v| v.split_whitespace().next()?.parse().ok())
            .unwrap()
    }

    /// Replays synthetic events (execs, connects to 50k distinct peers, exits of live
    /// and already-gone processes): a 1.5M-event warm-up until the bounded caches and
    /// the store's retention churn reach steady state (measured: RSS plateaus at
    /// ~1.3M events and stays flat through 4M), then 1M measured events
    /// (`NW_SOAK_EVENTS` overrides) over which RSS must not grow by more than 2 MiB.
    #[test]
    #[ignore = "soak test: cargo xtask soak"]
    fn soak_one_million_events_memory_flat() {
        let h = FakeHost::new();
        for pid in 1000..1064 {
            h.process(
                pid,
                1,
                "worker",
                &format!("/opt/bin/worker{}", pid % 8),
                &["worker", "--token", "x"],
                0,
                "0::/system.slice/worker.service\n",
            );
        }
        let d = tempfile::tempdir().unwrap();
        let mut p = pipeline(&h, d.path(), |c| {
            c.sink.stdout_events = false;
            c.flows.max_entries = 20_000;
            c.decisions.max_entries = 20_000;
            c.enrich.process_cache_entries = 2048;
            c.enrich.hash_cache_entries = 64;
        });
        let started = Instant::now();
        let mut rss = Vec::new(); // KiB at the start and after every 100k measured events
        const WARMUP: u32 = 1_500_000;
        let n: u32 = std::env::var("NW_SOAK_EVENTS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1_000_000);
        for i in 0..WARMUP + n {
            if i == WARMUP {
                rss.push(rss_kib());
            }
            let tgid = 1000 + (i / 10) % 4000; // 64 live processes, the rest already gone
            let ev = match i % 10 {
                0 => exec(tgid, 1, &format!("/opt/bin/worker{}", tgid % 8)),
                9 => exit(tgid),
                _ => {
                    let peer = i.wrapping_mul(7919) % 50_000;
                    let fl = if i % 3 == 0 { flags::WOULD_DENY } else { 0 };
                    connect(
                        tgid,
                        [10, (peer >> 16) as u8, (peer >> 8) as u8, peer as u8],
                        [443, 502, 53][i as usize % 3],
                        fl,
                    )
                }
            };
            p.handle(&ev);
            p.maintain(false);
            if i >= WARMUP && (i + 1 - WARMUP).is_multiple_of(100_000) {
                rss.push(rss_kib());
            }
        }
        p.maintain(true);
        // Retention runs on a cadence (every 64 commits / 60 s); apply it once more so
        // the limits can be checked exactly.
        let now_ms = p.clock.unix_ms(events::monotonic_ns());
        p.store
            .prune(&p.cfg.flows, &p.cfg.decisions, now_ms)
            .unwrap();
        let (ids, flows, decisions) = p.store.counts().unwrap();
        eprintln!(
            "soak: {WARMUP} warm-up + {n} measured events in {:?}; store ids={ids} flows={flows} decisions={decisions}",
            started.elapsed()
        );
        eprintln!("soak: RSS KiB at start of measurement, then per 100k events: {rss:?}");
        eprintln!("soak: metrics {}", p.metrics.snapshot());
        assert!(
            flows <= 20_000 && decisions <= 20_000,
            "retention not applied"
        );
        assert!(p.procs.len() <= 2048);
        let growth = rss.iter().max().unwrap() - rss[0];
        assert!(
            growth < 2 * 1024,
            "RSS grew {growth} KiB over {n} events after warm-up: {rss:?}"
        );
    }
}
