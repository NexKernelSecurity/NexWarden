// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Control plane: the `nexwarden.v1.Agent` gRPC service (nexwarden-api) on the
//! unix socket `api.socket`, mode 0660, group `nexwarden`.
//!
//! Authorisation uses the caller's peer credentials (SO_PEERCRED): read-only
//! calls need root or membership of the `nexwarden` group (primary or
//! supplementary), mutating calls need root. Every mutating call, allowed or
//! not, is written to the audit log (`audit.rs`).
//!
//! Mutations reach the rest of the agent through narrow paths: a policy apply or
//! rollback switches the version store (`versions.rs`) and asks the pipeline
//! thread to reload; a mode change writes the persisted override and asks the main
//! task for a config reload (the same path as SIGHUP).

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex, mpsc::SyncSender},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::Context as _;
use nexwarden_api::v1::{
    self as pb,
    agent_server::{Agent, AgentServer},
};
use nexwarden_policy::{
    Policy,
    diff::diff,
    lint::lint,
    net::{Direction, Protocol},
    observed::Observed,
};
use serde_json::{Value, json};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio_stream::{Stream, StreamExt as _, wrappers::BroadcastStream};
use tonic::{Request, Response, Status, transport::server::UdsConnectInfo};
use tracing::{error, info, warn};

use crate::{
    audit::{Audit, Caller},
    config::{self, Config, Mode},
    metrics::Metrics,
    policy::PolicyStatus,
    store::StoreReader,
    versions::{Meta, Versions},
};

const DAY_MS: u64 = 86_400_000;
/// How long a mutation waits for the pipeline / main task to act on it.
const ACT_TIMEOUT: Duration = Duration::from_secs(15);

/// Requests to the pipeline thread.
pub enum Command {
    /// Reload the policy (from the version store or `policy.path`); answers the
    /// new generation or the install error.
    ReloadPolicy(oneshot::Sender<Result<u32, String>>),
}

/// Facts fixed at start-up, for `status`.
#[derive(Clone, Debug, Default)]
pub struct Info {
    /// Start time.
    pub started: Option<Instant>,
    /// Kernel release.
    pub release: String,
    /// (feature, available, detail).
    pub features: Vec<(String, bool, String)>,
    /// Attached programs.
    pub programs: Vec<String>,
}

/// What the API serves and acts on.
pub struct Shared {
    /// Store reads.
    pub store: StoreReader,
    /// Installed policy.
    pub policy: Arc<Mutex<PolicyStatus>>,
    /// Counters.
    pub metrics: Arc<Metrics>,
    /// Running config.
    pub cfg: watch::Receiver<Arc<Config>>,
    /// Applied policy versions.
    pub versions: Arc<Versions>,
    /// Audit log.
    pub audit: Arc<Audit>,
    /// To the pipeline thread.
    pub commands: SyncSender<Command>,
    /// Asks the main task to reload the configuration.
    pub reload: mpsc::Sender<()>,
    /// Live connection events (JSON as written to stdout).
    pub events: broadcast::Sender<Arc<Value>>,
    /// Start-up facts.
    pub info: Info,
    /// gid of the `nexwarden` group, if it exists.
    pub group: Option<u32>,
    /// uid allowed to mutate (0; tests use their own).
    pub admin_uid: u32,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

// ------------------------------------------------------------------ socket

/// gid of `name` in `<root>/etc/group`.
pub fn group_gid(etc_group: &Path, name: &str) -> Option<u32> {
    std::fs::read_to_string(etc_group)
        .ok()?
        .lines()
        .find_map(|l| {
            let mut f = l.split(':');
            (f.next()? == name).then(|| f.nth(1)?.parse().ok())?
        })
}

/// Binds the socket (replacing a stale one), mode 0660, group `group` (root only
/// without it). Called before capabilities are dropped: giving the socket to a
/// group needs CAP_CHOWN.
pub fn bind(path: &Path, group: Option<u32>) -> anyhow::Result<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt as _;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let _ = std::fs::remove_file(path);
    let listener = std::os::unix::net::UnixListener::bind(path)
        .with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    match group {
        Some(gid) => std::os::unix::fs::chown(path, None, Some(gid)).with_context(|| {
            format!(
                "giving {} to group {}",
                path.display(),
                nexwarden_api::GROUP
            )
        })?,
        None => warn!(
            group = nexwarden_api::GROUP,
            "group not found: the API socket is root-only (create the group for read-only access)"
        ),
    }
    info!(socket = %path.display(), group = ?group, "API listening");
    Ok(listener)
}

/// Serves the API on `listener` until the runtime shuts down.
pub fn serve(listener: std::os::unix::net::UnixListener, shared: Shared) -> anyhow::Result<()> {
    listener.set_nonblocking(true)?;
    let listener = tokio::net::UnixListener::from_std(listener)?;
    let svc = AgentServer::new(Service(Arc::new(shared)));
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::UnixListenerStream::new(listener);
        if let Err(e) = tonic::transport::Server::builder()
            .add_service(svc)
            .serve_with_incoming(incoming)
            .await
        {
            error!("API server stopped: {e}");
        }
    });
    Ok(())
}

// ------------------------------------------------------------------ authorisation

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
}

/// Supplementary groups from a `/proc/<pid>/status` text.
fn groups_of(status: &str) -> Vec<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Groups:"))
        .map(|g| {
            g.split_whitespace()
                .filter_map(|x| x.parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// The access decision. `groups` are the caller's supplementary groups.
fn allowed(
    who: Caller,
    access: Access,
    admin_uid: u32,
    group: Option<u32>,
    groups: &[u32],
) -> Result<(), &'static str> {
    if who.uid == admin_uid {
        return Ok(());
    }
    match (access, group) {
        (Access::Write, _) => Err("this call changes the agent: root only"),
        (Access::Read, Some(g)) if who.gid == g || groups.contains(&g) => Ok(()),
        (Access::Read, _) => Err("read-only calls need root or membership of the nexwarden group"),
    }
}

struct Service(Arc<Shared>);

fn caller<T>(req: &Request<T>) -> Option<Caller> {
    let c = req.extensions().get::<UdsConnectInfo>()?.peer_cred?;
    Some(Caller {
        uid: c.uid(),
        gid: c.gid(),
        pid: c.pid(),
    })
}

fn mode_str(m: Mode) -> &'static str {
    match m {
        Mode::Learn => "learn",
        Mode::Audit => "audit",
        Mode::Enforce => "enforce",
    }
}

fn user_name(uid: u32) -> String {
    std::fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|p| {
            p.lines().find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                (f.get(2)? == &uid.to_string().as_str()).then(|| f[0].to_owned())
            })
        })
        .unwrap_or_else(|| uid.to_string())
}

fn version_pb(m: &Meta, current: Option<u64>) -> pb::PolicyVersion {
    pb::PolicyVersion {
        version: m.version,
        name: m.name.clone(),
        applied_ms: m.applied_ms,
        applied_by: m.applied_by.clone(),
        source: m.source.clone(),
        sha256: m.sha256.clone(),
        rules: m.rules,
        current: current == Some(m.version),
    }
}

fn proto_name(p: u8) -> String {
    Protocol::from_number(p).map_or_else(|| p.to_string(), |p| format!("{p:?}").to_lowercase())
}

fn dir_name(d: Direction) -> &'static str {
    if d == Direction::Inbound {
        "inbound"
    } else {
        "outbound"
    }
}

/// A JSON event or decision record as the API's Event.
fn event_pb(v: &Value) -> pb::Event {
    let s = |k: &str| v[k].as_str().unwrap_or_default().to_owned();
    pb::Event {
        time: s("time"),
        tgid: v["tgid"].as_u64().unwrap_or(0) as u32,
        comm: s("comm"),
        exe: s("exe"),
        identity_id: v["identity_id"].as_u64().unwrap_or(0),
        hook: s("hook"),
        direction: s("direction"),
        protocol: s("protocol"),
        local: s("local"),
        remote: s("remote"),
        verdict: s("verdict"),
        mode: s("mode"),
        flags: v["flags"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|f| f.as_str().map(Into::into))
                    .collect()
            })
            .unwrap_or_default(),
        json: v.to_string(),
    }
}

fn event_matches(e: &pb::Event, process: &str, verdict: &str) -> bool {
    (process.is_empty() || e.comm.contains(process) || e.exe.contains(process))
        && (verdict.is_empty() || e.verdict == verdict)
}

impl Service {
    fn cfg(&self) -> Arc<Config> {
        Arc::clone(&self.0.cfg.borrow())
    }

    /// Authorises a call; denied mutating calls are audited.
    fn authorize<T>(
        &self,
        req: &Request<T>,
        access: Access,
        call: &str,
        args: &Value,
    ) -> Result<Caller, Status> {
        let Some(who) = caller(req) else {
            return Err(Status::permission_denied(
                "no peer credentials on this connection",
            ));
        };
        let groups = who
            .pid
            .and_then(|p| std::fs::read_to_string(format!("/proc/{p}/status")).ok())
            .map(|s| groups_of(&s))
            .unwrap_or_default();
        match allowed(who, access, self.0.admin_uid, self.0.group, &groups) {
            Ok(()) => Ok(who),
            Err(why) => {
                if access == Access::Write {
                    self.0
                        .audit
                        .record(now_ms(), who, call, args.clone(), "denied", why);
                }
                Err(Status::permission_denied(why))
            }
        }
    }

    fn export(&self, since_days: u32) -> Result<Observed, Status> {
        let now = now_ms();
        let days = if since_days == 0 {
            self.cfg().learn.window_days
        } else {
            since_days
        };
        self.0
            .store
            .export(now.saturating_sub(u64::from(days) * DAY_MS), now)
            .map_err(|e| Status::internal(format!("store: {e:#}")))
    }

    /// The policy file in use: the current applied version, else `policy.path`.
    fn policy_file(&self) -> PathBuf {
        self.0
            .versions
            .current_path()
            .unwrap_or_else(|| self.cfg().policy.path.clone())
    }

    /// Recently observed flows that the policy in use would block in enforce mode.
    fn would_block(&self) -> Result<(Vec<pb::BlockedFlow>, u64), Status> {
        let path = self.policy_file();
        let policy = match nexwarden_policy::load(&path) {
            Ok(p) => p,
            Err(nexwarden_policy::load::Error::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                return Ok((Vec::new(), 0)); // no policy: uncovered = allow
            }
            Err(e) => {
                return Err(Status::failed_precondition(format!(
                    "policy in use does not load: {e}"
                )));
            }
        };
        let rep = diff(&policy, &self.export(0)?, 0);
        let lines = rep
            .blocked
            .iter()
            .map(|l| pb::BlockedFlow {
                exe: l.exe.clone(),
                user: l.user.clone().unwrap_or_default(),
                direction: dir_name(l.direction).into(),
                protocol: proto_name(l.protocol),
                peer: l.peer.to_string(),
                name: l.name.clone().unwrap_or_default(),
                port: u32::from(l.port),
                count: l.count,
                last_ms: l.last_ms,
            })
            .collect();
        Ok((lines, rep.blocked_connections))
    }

    /// Asks the pipeline to reload the policy and waits for the result.
    async fn reload_policy(&self) -> Result<u32, String> {
        let (tx, rx) = oneshot::channel();
        self.0
            .commands
            .try_send(Command::ReloadPolicy(tx))
            .map_err(|e| format!("pipeline not accepting commands: {e}"))?;
        match tokio::time::timeout(ACT_TIMEOUT, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err("pipeline went away".into()),
            Err(_) => Err("pipeline did not answer in time".into()),
        }
    }

    /// Switches the version store to `v` and installs it; on failure switches back.
    async fn switch(&self, v: Option<u64>, back: Option<u64>) -> Result<u32, String> {
        self.0
            .versions
            .set_current(v)
            .map_err(|e| format!("{e:#}"))?;
        match self.reload_policy().await {
            Ok(g) => Ok(g),
            Err(e) => {
                if let Err(e2) = self.0.versions.set_current(back) {
                    error!("restoring the previous policy version failed: {e2:#}");
                }
                if let Err(e2) = self.reload_policy().await {
                    error!("reinstalling the previous policy failed: {e2}");
                }
                Err(e)
            }
        }
    }

    fn done<T>(
        &self,
        who: Caller,
        call: &str,
        args: Value,
        r: Result<T, String>,
        ok: impl FnOnce(&T) -> String,
    ) -> Result<T, Status> {
        match r {
            Ok(v) => {
                self.0
                    .audit
                    .record(now_ms(), who, call, args, "ok", &ok(&v));
                Ok(v)
            }
            Err(e) => {
                self.0.audit.record(now_ms(), who, call, args, "error", &e);
                Err(Status::aborted(e))
            }
        }
    }
}

type EventStream = Pin<Box<dyn Stream<Item = Result<pb::Event, Status>> + Send>>;

#[tonic::async_trait]
impl Agent for Service {
    async fn status(
        &self,
        req: Request<pb::StatusRequest>,
    ) -> Result<Response<pb::StatusResponse>, Status> {
        self.authorize(&req, Access::Read, "Status", &Value::Null)?;
        let cfg = self.cfg();
        let p = self.0.policy.lock().map(|p| p.clone()).unwrap_or_default();
        let metrics: HashMap<String, u64> = self
            .0
            .metrics
            .snapshot()
            .as_object()
            .map(|o| {
                o.iter()
                    .filter_map(|(k, v)| Some((k.clone(), v.as_u64()?)))
                    .collect()
            })
            .unwrap_or_default();
        let m = |k: &str| metrics.get(k).copied().unwrap_or(0);
        let info = &self.0.info;
        Ok(Response::new(pb::StatusResponse {
            version: env!("CARGO_PKG_VERSION").into(),
            mode: mode_str(cfg.agent.mode).into(),
            mode_source: if config::read_mode_override(&cfg.agent.state_dir).is_some() {
                "nexwarden mode".into()
            } else {
                "config".into()
            },
            unknown_action: serde_json::to_value(cfg.agent.unknown_action)
                .ok()
                .and_then(|v| v.as_str().map(Into::into))
                .unwrap_or_default(),
            uptime_secs: info.started.map_or(0, |t| t.elapsed().as_secs()),
            kernel: Some(pb::KernelInfo {
                release: info.release.clone(),
                features: info
                    .features
                    .iter()
                    .map(|(name, available, detail)| pb::Feature {
                        name: name.clone(),
                        available: *available,
                        detail: detail.clone(),
                    })
                    .collect(),
            }),
            programs: info.programs.clone(),
            loss: Some(pb::EventLoss {
                kernel_dropped: m("kernel_dropped"),
                channel_dropped: m("channel_dropped"),
                events_read: m("events_read"),
            }),
            policy: Some(pb::PolicyInfo {
                name: p.name.unwrap_or_default(),
                version: p.version,
                source: p.path,
                generation: p.generation,
                entries: p.entries as u64,
                covered: p.covered as u64,
                dns_resolved: p.dns_resolved as u64,
                dns_learned: p.dns_learned as u64,
                error: p.error.unwrap_or_default(),
            }),
            metrics,
        }))
    }

    type EventsStream = EventStream;

    async fn events(
        &self,
        req: Request<pb::EventsRequest>,
    ) -> Result<Response<EventStream>, Status> {
        self.authorize(&req, Access::Read, "Events", &Value::Null)?;
        let r = req.into_inner();
        // Subscribe first so nothing falls between the recent ones and the live ones.
        let live = self.0.events.subscribe();
        let recent: Vec<pb::Event> = if r.recent > 0 {
            self.0
                .store
                .recent_decisions(r.recent.min(10_000) as usize)
                .map_err(|e| Status::internal(format!("store: {e:#}")))?
                .iter()
                .map(event_pb)
                .filter(|e| event_matches(e, &r.process, &r.verdict))
                .collect()
        } else {
            Vec::new()
        };
        let first = tokio_stream::iter(recent.into_iter().map(Ok));
        if !r.follow {
            return Ok(Response::new(Box::pin(first)));
        }
        let (process, verdict) = (r.process, r.verdict);
        let live = BroadcastStream::new(live).filter_map(move |v| match v {
            Ok(v) if v["event"] == "connect" => {
                let e = event_pb(&v);
                event_matches(&e, &process, &verdict).then_some(Ok(e))
            }
            Ok(_) => None,
            Err(e) => {
                warn!("event stream subscriber fell behind: {e}");
                None
            }
        });
        Ok(Response::new(Box::pin(first.chain(live))))
    }

    async fn procs(
        &self,
        req: Request<pb::ProcsRequest>,
    ) -> Result<Response<pb::ProcsResponse>, Status> {
        self.authorize(&req, Access::Read, "Procs", &Value::Null)?;
        let days = req.into_inner().since_days;
        let obs = self.export(if days == 0 { u32::MAX / 2 } else { days })?;
        let mut per: HashMap<u64, (u64, u64, u64)> = HashMap::new();
        for f in &obs.flows {
            let e = per.entry(f.identity).or_default();
            e.0 += 1;
            e.1 += f.count;
            e.2 = e.2.max(f.last_ms);
        }
        let mut identities: Vec<pb::Identity> = obs
            .identities
            .iter()
            .map(|i| {
                let (flows, connections, last) = per.get(&i.id).copied().unwrap_or_default();
                let id = &i.identity;
                pb::Identity {
                    id: i.id,
                    exe: id.exe.clone(),
                    sha256: id.sha256.clone().unwrap_or_default(),
                    unit: id.unit.clone().unwrap_or_default(),
                    image: id.container_image.clone().unwrap_or_default(),
                    user: id.user.clone().unwrap_or_default(),
                    partial: i.partial,
                    first_seen_ms: i.first_seen_ms,
                    flows,
                    connections,
                    last_seen_ms: last,
                }
            })
            .collect();
        identities.sort_by(|a, b| b.connections.cmp(&a.connections).then(a.exe.cmp(&b.exe)));
        Ok(Response::new(pb::ProcsResponse { identities }))
    }

    async fn flows(
        &self,
        req: Request<pb::FlowsRequest>,
    ) -> Result<Response<pb::FlowsResponse>, Status> {
        self.authorize(&req, Access::Read, "Flows", &Value::Null)?;
        let r = req.into_inner();
        let obs = self.export(if r.since_days == 0 {
            u32::MAX / 2
        } else {
            r.since_days
        })?;
        let ids: HashMap<u64, &str> = obs
            .identities
            .iter()
            .filter(|i| {
                r.identity.parse::<u64>().ok() == Some(i.id)
                    || (!r.identity.is_empty() && i.identity.exe.contains(&r.identity))
            })
            .map(|i| (i.id, i.identity.exe.as_str()))
            .collect();
        if ids.is_empty() {
            return Err(Status::not_found(format!(
                "no identity matches {:?}",
                r.identity
            )));
        }
        let mut flows: Vec<pb::Flow> = obs
            .flows
            .iter()
            .filter_map(|f| {
                let exe = ids.get(&f.identity)?;
                let name = obs
                    .names
                    .iter()
                    .find(|n| f.peer.bits() == 128 && f.peer.contains(&n.addr))
                    .map(|n| n.name.clone())
                    .unwrap_or_default();
                Some(pb::Flow {
                    identity: f.identity,
                    exe: (*exe).to_owned(),
                    direction: dir_name(f.direction).into(),
                    protocol: proto_name(f.protocol),
                    peer: f.peer.to_string(),
                    name,
                    port: u32::from(f.port),
                    count: f.count,
                    first_ms: f.first_ms,
                    last_ms: f.last_ms,
                })
            })
            .collect();
        flows.sort_by(|a, b| b.count.cmp(&a.count).then(a.peer.cmp(&b.peer)));
        Ok(Response::new(pb::FlowsResponse { flows }))
    }

    async fn export(
        &self,
        req: Request<pb::ExportRequest>,
    ) -> Result<Response<pb::ExportResponse>, Status> {
        self.authorize(&req, Access::Read, "Export", &Value::Null)?;
        let obs = self.export(req.into_inner().since_days)?;
        let observed_json =
            serde_json::to_string(&obs).map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(pb::ExportResponse { observed_json }))
    }

    async fn list_policies(
        &self,
        req: Request<pb::ListPoliciesRequest>,
    ) -> Result<Response<pb::ListPoliciesResponse>, Status> {
        self.authorize(&req, Access::Read, "ListPolicies", &Value::Null)?;
        let cur = self.0.versions.current();
        let versions = self
            .0
            .versions
            .list()
            .iter()
            .map(|m| version_pb(m, cur))
            .collect();
        Ok(Response::new(pb::ListPoliciesResponse { versions }))
    }

    async fn set_mode(
        &self,
        req: Request<pb::SetModeRequest>,
    ) -> Result<Response<pb::SetModeResponse>, Status> {
        let args = json!({ "mode": req.get_ref().mode, "dry_run": req.get_ref().dry_run, "reset": req.get_ref().reset });
        let access = if req.get_ref().dry_run {
            Access::Read
        } else {
            Access::Write
        };
        let who = self.authorize(&req, access, "SetMode", &args)?;
        let r = req.into_inner();
        let cfg = self.cfg();
        let target = if r.reset {
            None
        } else {
            Some(match r.mode.as_str() {
                "learn" => Mode::Learn,
                "audit" => Mode::Audit,
                "enforce" => Mode::Enforce,
                m => {
                    return Err(Status::invalid_argument(format!(
                        "unknown mode {m:?} (learn, audit, enforce)"
                    )));
                }
            })
        };
        let (would_block, would_block_connections) = if target == Some(Mode::Enforce) {
            self.would_block()?
        } else {
            (Vec::new(), 0)
        };
        let mut resp = pb::SetModeResponse {
            previous: mode_str(cfg.agent.mode).into(),
            mode: target.map_or("config", mode_str).into(),
            applied: false,
            would_block,
            would_block_connections,
        };
        if r.dry_run {
            return Ok(Response::new(resp));
        }
        let path = config::mode_override_path(&cfg.agent.state_dir);
        let mut rx = self.0.cfg.clone();
        rx.borrow_and_update();
        let result = async {
            match target {
                Some(m) => std::fs::write(&path, mode_str(m))
                    .map_err(|e| format!("writing {}: {e}", path.display()))?,
                None => match std::fs::remove_file(&path) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                        return Err(format!("removing {}: {e}", path.display()));
                    }
                    _ => {}
                },
            }
            self.0
                .reload
                .try_send(())
                .map_err(|e| format!("cannot reload: {e}"))?;
            match tokio::time::timeout(ACT_TIMEOUT, rx.changed()).await {
                Ok(Ok(())) => Ok(mode_str(rx.borrow().agent.mode).to_owned()),
                _ => Err("the configuration was not reloaded in time".to_owned()),
            }
        }
        .await;
        let mode = self.done(who, "SetMode", args, result, |m| {
            format!("{} -> {m}", resp.previous)
        })?;
        resp.mode = mode;
        resp.applied = true;
        Ok(Response::new(resp))
    }

    async fn apply_policy(
        &self,
        req: Request<pb::ApplyPolicyRequest>,
    ) -> Result<Response<pb::ApplyPolicyResponse>, Status> {
        let args = json!({ "source": req.get_ref().source, "bytes": req.get_ref().yaml.len(), "dry_run": req.get_ref().dry_run, "signed": !req.get_ref().signature.is_empty() });
        let access = if req.get_ref().dry_run {
            Access::Read
        } else {
            Access::Write
        };
        let who = self.authorize(&req, access, "ApplyPolicy", &args)?;
        let r = req.into_inner();
        let origin = if r.source.is_empty() {
            "policy"
        } else {
            r.source.as_str()
        };
        // Signed policies: with trusted keys configured, nothing unsigned installs.
        let keys = self.cfg().policy.keys();
        let signature = (!r.signature.is_empty()).then_some(r.signature.as_str());
        let checked = match (keys.is_empty(), signature) {
            (true, _) => Ok(()),
            (false, None) => Err(
                "policy.trusted_keys is set: the policy must be signed (minisign -Sm <file>, then apply it with its .minisig next to it)".to_owned(),
            ),
            (false, Some(sig)) => keys
                .verify(r.yaml.as_bytes(), sig)
                .map_err(|e| format!("signature rejected: {e}")),
        };
        if let Err(e) = checked {
            if !r.dry_run {
                self.0
                    .audit
                    .record(now_ms(), who, "ApplyPolicy", args, "denied", &e);
            }
            return Err(Status::permission_denied(e));
        }
        let policy: Policy = match nexwarden_policy::from_str(&r.yaml, origin) {
            Ok(p) => p,
            Err(e) => {
                if !r.dry_run {
                    self.0.audit.record(
                        now_ms(),
                        who,
                        "ApplyPolicy",
                        args,
                        "error",
                        &e.to_string(),
                    );
                }
                return Err(Status::invalid_argument(e.to_string()));
            }
        };
        let findings: Vec<String> = lint(&policy).iter().map(ToString::to_string).collect();
        let meta = Meta {
            name: policy.metadata.name.clone(),
            applied_ms: now_ms(),
            applied_by: user_name(who.uid),
            source: r.source.clone(),
            rules: policy.rules.len() as u32,
            ..Meta::default()
        };
        if r.dry_run {
            return Ok(Response::new(pb::ApplyPolicyResponse {
                version: Some(version_pb(&meta, None)),
                lint: findings,
                generation: 0,
            }));
        }
        let result = async {
            let (meta, prev) = self
                .0
                .versions
                .add(&r.yaml, signature, meta)
                .map_err(|e| format!("{e:#}"))?;
            match self.switch(Some(meta.version), prev).await {
                Ok(generation) => Ok((meta, generation)),
                Err(e) => {
                    // Never installed: not a version anyone should roll back to.
                    if let Err(e2) = self.0.versions.remove(meta.version) {
                        error!("removing the failed policy version failed: {e2:#}");
                    }
                    Err(format!(
                        "not installed, version {} still in use: {e}",
                        prev.map_or("none".into(), |v| v.to_string())
                    ))
                }
            }
        }
        .await;
        let (meta, generation) = self.done(who, "ApplyPolicy", args, result, |(m, g)| {
            format!(
                "version {} ({:?}) installed, generation {g}",
                m.version, m.name
            )
        })?;
        Ok(Response::new(pb::ApplyPolicyResponse {
            version: Some(version_pb(&meta, Some(meta.version))),
            lint: findings,
            generation,
        }))
    }

    async fn rollback_policy(
        &self,
        req: Request<pb::RollbackPolicyRequest>,
    ) -> Result<Response<pb::RollbackPolicyResponse>, Status> {
        let args = json!({ "to_version": req.get_ref().to_version });
        let who = self.authorize(&req, Access::Write, "RollbackPolicy", &args)?;
        let to = Some(req.into_inner().to_version).filter(|&v| v != 0);
        let result = async {
            let (from, target) = self
                .0
                .versions
                .rollback_target(to)
                .map_err(|e| format!("{e:#}"))?;
            let generation = self.switch(Some(target), Some(from)).await.map_err(|e| {
                format!("version {target} not installed, version {from} still in use: {e}")
            })?;
            Ok((from, target, generation))
        }
        .await;
        let (from, target, generation) =
            self.done(who, "RollbackPolicy", args, result, |(f, t, g)| {
                format!("version {f} -> {t}, generation {g}")
            })?;
        let meta = self.0.versions.meta(target).unwrap_or(Meta {
            version: target,
            ..Meta::default()
        });
        Ok(Response::new(pb::RollbackPolicyResponse {
            from_version: from,
            version: Some(version_pb(&meta, Some(target))),
            generation,
        }))
    }

    async fn ot_assets(
        &self,
        req: Request<pb::OtAssetsRequest>,
    ) -> Result<Response<pb::OtAssetsResponse>, Status> {
        self.authorize(&req, Access::Read, "OtAssets", &Value::Null)?;
        let days = u64::from(req.into_inner().since_days);
        let since = if days == 0 {
            0
        } else {
            now_ms().saturating_sub(days * DAY_MS)
        };
        let rows = self
            .0
            .store
            .ot_assets(since)
            .map_err(|e| Status::internal(format!("store: {e:#}")))?;
        let assets = rows
            .into_iter()
            .map(|r| {
                let v6 = std::net::Ipv6Addr::from(r.key.peer);
                pb::OtAsset {
                    peer: v6
                        .to_ipv4_mapped()
                        .map_or_else(|| v6.to_string(), |v4| v4.to_string()),
                    protocol: r.asset.name,
                    transport: proto_name(r.key.protocol),
                    port: u32::from(r.key.port),
                    direction: Direction::from_kernel(r.key.direction)
                        .map_or("outbound", dir_name)
                        .into(),
                    identity: r.key.identity,
                    exe: r.exe.unwrap_or_default(),
                    user: r.user.unwrap_or_default(),
                    first_ms: r.asset.first_ms,
                    last_ms: r.asset.last_ms,
                    count: r.asset.count,
                    units: r.asset.units.into_iter().map(u32::from).collect(),
                    functions: r.asset.functions.into_iter().map(u32::from).collect(),
                }
            })
            .collect();
        Ok(Response::new(pb::OtAssetsResponse { assets }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorisation_rules() {
        let root = Caller {
            uid: 0,
            gid: 0,
            pid: None,
        };
        let op = Caller {
            uid: 1000,
            gid: 1000,
            pid: None,
        };
        let g = Some(990);
        assert!(allowed(root, Access::Write, 0, g, &[]).is_ok());
        assert!(
            allowed(op, Access::Read, 0, g, &[]).is_err(),
            "not in the group"
        );
        assert!(
            allowed(op, Access::Read, 0, g, &[4, 990]).is_ok(),
            "supplementary"
        );
        assert!(
            allowed(Caller { gid: 990, ..op }, Access::Read, 0, g, &[]).is_ok(),
            "primary"
        );
        assert!(
            allowed(op, Access::Write, 0, g, &[990]).is_err(),
            "group members never mutate"
        );
        assert!(
            allowed(op, Access::Read, 0, None, &[990]).is_err(),
            "no group: root only"
        );
        assert_eq!(
            groups_of("Name:\tx\nGroups:\t4 24 990 \nNSpid:\t1\n"),
            [4, 24, 990]
        );
    }

    #[test]
    fn finds_group_ids() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("group");
        std::fs::write(&p, "root:x:0:\nnexwarden:x:991:alice,bob\n").unwrap();
        assert_eq!(group_gid(&p, "nexwarden"), Some(991));
        assert_eq!(group_gid(&p, "nexwarde"), None);
    }

    /// The real server on a temporary socket, with the test's own uid as admin and
    /// a fake pipeline that installs whatever it is asked to.
    type Server = (
        nexwarden_api::v1::agent_client::AgentClient<tonic::transport::Channel>,
        Arc<Versions>,
        Arc<Audit>,
    );

    async fn server(d: &Path, admin: bool) -> Server {
        server_cfg(d, admin, |_| {}).await
    }

    async fn server_cfg(d: &Path, admin: bool, tweak: impl FnOnce(&mut Config)) -> Server {
        let store = crate::store::Store::open(d).unwrap();
        let mut cfg = Config::default();
        cfg.agent.state_dir = d.to_owned();
        cfg.policy.path = d.join("none.yaml");
        tweak(&mut cfg);
        let (cfg_tx, cfg_rx) = watch::channel(Arc::new(cfg));
        std::mem::forget(cfg_tx);
        let (cmd_tx, cmd_rx) = std::sync::mpsc::sync_channel::<Command>(4);
        let versions = Arc::new(Versions::open(d).unwrap());
        // A fake pipeline: installs whatever is current, except a policy containing
        // "fail-install" (as the compiler rejects one that is too big).
        let v = Arc::clone(&versions);
        std::thread::spawn(move || {
            let mut n = 0;
            for Command::ReloadPolicy(reply) in cmd_rx {
                let text = v
                    .current_path()
                    .and_then(|p| std::fs::read_to_string(p).ok())
                    .unwrap_or_default();
                let _ = reply.send(if text.contains("fail-install") {
                    Err("rule \"r\": a port list expands to 65535 ports (max 4096)".into())
                } else {
                    n += 1;
                    Ok(n)
                });
            }
        });
        let (reload, _r) = mpsc::channel(1);
        std::mem::forget(_r);
        // SAFETY: geteuid/getegid have no preconditions.
        let me = unsafe { libc::geteuid() };
        let audit = Arc::new(Audit::new(d));
        let shared = Shared {
            store: store.reader(),
            policy: Arc::default(),
            metrics: Arc::default(),
            cfg: cfg_rx,
            versions: Arc::clone(&versions),
            audit: Arc::clone(&audit),
            commands: cmd_tx,
            reload,
            events: broadcast::channel(16).0,
            info: Info::default(),
            // SAFETY: as above.
            group: Some(unsafe { libc::getegid() }),
            admin_uid: if admin { me } else { me.wrapping_add(1) },
        };
        let sock = d.join("api.sock");
        serve(bind(&sock, None).unwrap(), shared).unwrap();
        (
            nexwarden_api::connect(&sock).await.unwrap(),
            versions,
            audit,
        )
    }

    const P1: &str =
        "apiVersion: nexwarden/v1\nkind: Policy\nmetadata: { name: p1 }\ndefaultAction: allow\n";

    #[tokio::test]
    async fn apply_and_rollback_are_audited() {
        let d = tempfile::tempdir().unwrap();
        let (mut c, versions, audit) = server(d.path(), true).await;
        let st = c.status(pb::StatusRequest {}).await.unwrap().into_inner();
        assert_eq!(
            (st.mode.as_str(), st.mode_source.as_str()),
            ("learn", "config")
        );
        let apply = |yaml: &str| pb::ApplyPolicyRequest {
            yaml: yaml.into(),
            source: "p.yaml".into(),
            dry_run: false,
            signature: String::new(),
        };
        let a = c.apply_policy(apply(P1)).await.unwrap().into_inner();
        assert_eq!(a.version.unwrap().version, 1);
        let a = c
            .apply_policy(apply(&P1.replace("p1", "p2")))
            .await
            .unwrap()
            .into_inner();
        assert_eq!((a.version.unwrap().version, a.generation), (2, 2));
        let bad = c.apply_policy(apply("kind: Policy\n")).await.unwrap_err();
        assert_eq!(bad.code(), tonic::Code::InvalidArgument);
        let r = c
            .rollback_policy(pb::RollbackPolicyRequest { to_version: 0 })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            (r.from_version, r.version.unwrap().name.as_str()),
            (2, "p1")
        );
        assert_eq!(versions.current(), Some(1));
        let list = c
            .list_policies(pb::ListPoliciesRequest {})
            .await
            .unwrap()
            .into_inner()
            .versions;
        assert_eq!(
            list.iter()
                .map(|v| (v.version, v.current))
                .collect::<Vec<_>>(),
            [(2, false), (1, true)]
        );
        let log = std::fs::read_to_string(audit.path()).unwrap();
        let calls: Vec<(String, String)> = log
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .map(|v| {
                (
                    v["call"].as_str().unwrap().into(),
                    v["result"].as_str().unwrap().into(),
                )
            })
            .collect();
        let want = [
            ("ApplyPolicy", "ok"),
            ("ApplyPolicy", "ok"),
            ("ApplyPolicy", "error"),
            ("RollbackPolicy", "ok"),
        ];
        assert_eq!(calls, want.map(|(a, b)| (a.to_owned(), b.to_owned())));
    }

    #[tokio::test]
    async fn trusted_keys_require_a_valid_signature() {
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let other = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let sign = |sk: &minisign::SecretKey, data: &str| {
            minisign::sign(None, sk, std::io::Cursor::new(data.as_bytes()), None, None)
                .unwrap()
                .to_string()
        };
        let d = tempfile::tempdir().unwrap();
        let key = kp.pk.to_base64();
        let (mut c, versions, audit) =
            server_cfg(d.path(), true, |cfg| cfg.policy.trusted_keys = vec![key]).await;
        let apply = |signature: String| pb::ApplyPolicyRequest {
            yaml: P1.into(),
            source: "p.yaml".into(),
            dry_run: false,
            signature,
        };
        for (sig, why) in [
            (String::new(), "must be signed"),
            (sign(&other.sk, P1), "signature rejected"),
            (sign(&kp.sk, &P1.replace("p1", "p2")), "signature rejected"),
        ] {
            let e = c.apply_policy(apply(sig)).await.unwrap_err();
            assert_eq!(e.code(), tonic::Code::PermissionDenied);
            assert!(e.message().contains(why), "{}", e.message());
        }
        assert_eq!(versions.current(), None);
        let v = c
            .apply_policy(apply(sign(&kp.sk, P1)))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(v.version.unwrap().version, 1);
        // Stored next to the version, so reloads and rollbacks verify it again.
        assert!(d.path().join("policies/1.yaml.minisig").exists());
        let log = std::fs::read_to_string(audit.path()).unwrap();
        assert_eq!(log.matches("\"denied\"").count(), 3, "{log}");
    }

    #[tokio::test]
    async fn a_failed_install_keeps_the_previous_version() {
        let d = tempfile::tempdir().unwrap();
        let (mut c, versions, audit) = server(d.path(), true).await;
        let apply = |yaml: &str| pb::ApplyPolicyRequest {
            yaml: yaml.into(),
            source: "p.yaml".into(),
            dry_run: false,
            signature: String::new(),
        };
        c.apply_policy(apply(P1)).await.unwrap();
        let e = c
            .apply_policy(apply(&P1.replace("p1", "fail-install")))
            .await
            .unwrap_err();
        assert_eq!(e.code(), tonic::Code::Aborted);
        assert!(
            e.message().contains("version 1 still in use") && e.message().contains("max 4096"),
            "{}",
            e.message()
        );
        assert_eq!(versions.current(), Some(1));
        let listed: Vec<u64> = versions.list().iter().map(|m| m.version).collect();
        assert_eq!(listed, [1], "the failed version is not kept");
        // The installed policy is still version 1: the next apply works and is 2.
        let ok = c
            .apply_policy(apply(&P1.replace("p1", "p2")))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(ok.version.unwrap().version, 2);
        // A version that no longer installs (e.g. it grew too big for the identities
        // seen since): rollback to it fails and version 2 stays.
        std::fs::write(
            d.path().join("policies/1.yaml"),
            P1.replace("p1", "fail-install"),
        )
        .unwrap();
        let e = c
            .rollback_policy(pb::RollbackPolicyRequest { to_version: 1 })
            .await
            .unwrap_err();
        assert_eq!(e.code(), tonic::Code::Aborted);
        assert!(
            e.message().contains("version 2 still in use"),
            "{}",
            e.message()
        );
        assert_eq!(versions.current(), Some(2));
        let results: Vec<String> = std::fs::read_to_string(audit.path())
            .unwrap()
            .lines()
            .map(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                format!(
                    "{}={}",
                    v["call"].as_str().unwrap(),
                    v["result"].as_str().unwrap()
                )
            })
            .collect();
        assert_eq!(
            results,
            [
                "ApplyPolicy=ok",
                "ApplyPolicy=error",
                "ApplyPolicy=ok",
                "RollbackPolicy=error"
            ]
        );
    }

    #[tokio::test]
    async fn ot_assets_are_listed_newest_first() {
        let d = tempfile::tempdir().unwrap();
        {
            let mut s = crate::store::Store::open(d.path()).unwrap();
            let key = crate::store::OtKey {
                peer: nexwarden_common::ipv4_mapped([172, 30, 0, 10]),
                protocol: 6,
                port: 502,
                direction: 1,
                identity: 7,
            };
            let now = now_ms();
            s.add_ot(key, "modbus-tcp", Some((1, 3)), now);
            s.add_ot(
                crate::store::OtKey { port: 102, ..key },
                "s7comm",
                None,
                now - 40 * DAY_MS,
            );
            s.flush().unwrap();
        }
        let (mut c, _, _) = server(d.path(), false).await;
        let all = c
            .ot_assets(pb::OtAssetsRequest { since_days: 0 })
            .await
            .unwrap()
            .into_inner()
            .assets;
        assert_eq!(all.len(), 2);
        let a = &all[0];
        assert_eq!(
            (a.peer.as_str(), a.protocol.as_str(), a.transport.as_str()),
            ("172.30.0.10", "modbus-tcp", "tcp")
        );
        assert_eq!(
            (a.direction.as_str(), a.units.clone(), a.functions.clone()),
            ("outbound", vec![1], vec![3])
        );
        let recent = c
            .ot_assets(pb::OtAssetsRequest { since_days: 30 })
            .await
            .unwrap()
            .into_inner()
            .assets;
        assert_eq!(recent.len(), 1);
    }

    #[tokio::test]
    async fn non_admins_can_read_but_not_mutate() {
        let d = tempfile::tempdir().unwrap();
        let (mut c, versions, audit) = server(d.path(), false).await;
        c.status(pb::StatusRequest {}).await.unwrap();
        let req = pb::ApplyPolicyRequest {
            yaml: P1.into(),
            source: "p.yaml".into(),
            dry_run: false,
            signature: String::new(),
        };
        let e = c.apply_policy(req.clone()).await.unwrap_err();
        assert_eq!(e.code(), tonic::Code::PermissionDenied);
        assert_eq!(versions.current(), None);
        // A dry run only reads.
        c.apply_policy(pb::ApplyPolicyRequest {
            dry_run: true,
            signature: String::new(),
            ..req
        })
        .await
        .unwrap();
        let e = c
            .set_mode(pb::SetModeRequest {
                mode: "enforce".into(),
                dry_run: false,
                reset: false,
            })
            .await
            .unwrap_err();
        assert_eq!(e.code(), tonic::Code::PermissionDenied);
        let log = std::fs::read_to_string(audit.path()).unwrap();
        assert_eq!(log.lines().filter(|l| l.contains("\"denied\"")).count(), 2);
    }
}
