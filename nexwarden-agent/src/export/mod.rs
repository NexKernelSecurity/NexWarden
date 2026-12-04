// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Event export: the pipeline hands native events to every configured sink
//! (docs/EXPORT.md).
//!
//! ```text
//!  pipeline thread ──try_send──► bounded queue ──► sink task: batch ► send ──► destination
//!   (filter, redact;              (per sink;          │ retryable failure
//!    full queue: drop+count)       tokio mpsc)        ▼
//!                                                   disk spool ──backoff, oldest first──┘
//! ```
//!
//! The pipeline never waits on a sink. Each sink task sends batches; when a send
//! fails in a way worth retrying (connection refused, timeout, 5xx, 429...), the
//! batch and everything after it goes to the sink's spool until the destination
//! accepts the oldest spooled segment again (exponential backoff, 1 s to 60 s).
//! Events a destination rejects as invalid are dropped and counted.

pub mod file;
pub mod http;
pub mod otlp;
pub mod redact;
pub mod schema;
pub mod spool;
pub mod syslog;
pub mod tls;

use std::{
    future::Future,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::{sync::mpsc, task::JoinHandle, time::Instant};

use crate::config::{self, SinkCommon};

/// Which events a sink receives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EventFilter {
    /// Process starts.
    Exec,
    /// Process exits.
    Exit,
    /// Every network event (connect, sendmsg, accept, listen, socket creation...).
    Connect,
    /// Network events and Modbus requests that were denied, would be in enforce
    /// mode, or broke an audit-only OT guard.
    Decision,
    /// Detections (docs/EVENTS.md#alerts).
    Alert,
    /// Every inspected Modbus/TCP frame (docs/EVENTS.md#modbus).
    Modbus,
    /// ptrace, process_vm_writev, io_uring network operations and BPF LSM denials
    /// (docs/EVENTS.md#security).
    Security,
}

impl EventFilter {
    fn matches(self, kind: &str, decision: bool) -> bool {
        match self {
            Self::Exec => kind == "exec",
            Self::Exit => kind == "exit",
            Self::Connect => kind == "connect",
            Self::Decision => matches!(kind, "connect" | "modbus") && decision,
            Self::Alert => kind == "alert",
            Self::Modbus => kind == "modbus",
            Self::Security => kind == "security",
        }
    }
}

/// Why a send failed.
#[derive(Debug)]
pub enum SendError {
    /// Worth retrying later (network, 5xx, 429, auth): the batch is spooled.
    Retry(String),
    /// The destination rejected the events as invalid: they are dropped.
    Reject(String),
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Retry(m) => write!(f, "{m} (will retry)"),
            Self::Reject(m) => write!(f, "rejected: {m}"),
        }
    }
}

/// A destination for batches of native events.
pub trait Sink: Send + 'static {
    /// Delivers one batch (in order). `Ok` means every event was accepted (or
    /// individually rejected, counted in `rejected`).
    fn send(
        &mut self,
        batch: &[Value],
        stats: &SinkStats,
    ) -> impl Future<Output = Result<(), SendError>> + Send;
}

/// Per-sink counters (Prometheus `nexwarden_sink_*`).
#[derive(Debug, Default)]
pub struct SinkStats {
    /// Sink name.
    pub name: String,
    /// Sink type (`file`, `syslog`, ...).
    pub kind: &'static str,
    /// Events delivered.
    pub sent: AtomicU64,
    /// Failed send attempts (retryable).
    pub failures: AtomicU64,
    /// Events the destination rejected (dropped).
    pub rejected: AtomicU64,
    /// Events dropped because the in-memory queue was full.
    pub queue_dropped: AtomicU64,
    /// Events written to the spool.
    pub spooled: AtomicU64,
    /// Events dropped from a full spool (oldest first).
    pub spool_dropped: AtomicU64,
    /// Bytes in the spool (gauge).
    pub spool_bytes: AtomicU64,
    /// Events in the in-memory queue (gauge).
    pub queue_depth: AtomicU64,
    /// Queue capacity.
    pub queue_capacity: AtomicU64,
    /// 1 while the destination accepts events, 0 while spooling (gauge).
    pub up: AtomicU64,
}

/// The producer side of one sink, held by the pipeline.
struct Handle {
    events: Vec<EventFilter>,
    redact: Vec<redact::Field>,
    tx: mpsc::Sender<Value>,
    stats: Arc<SinkStats>,
}

/// Fans native events out to the sinks.
#[derive(Default)]
pub struct Exporter {
    sinks: Vec<Handle>,
}

impl Exporter {
    /// Whether any sink takes events of this type (decides whether the pipeline
    /// builds the JSON at all). `decision`: for `connect`, denied or would-deny.
    pub fn wants(&self, kind: &str, decision: bool) -> bool {
        self.sinks
            .iter()
            .any(|s| s.events.iter().any(|f| f.matches(kind, decision)))
    }

    /// Queues `v` for every sink that wants it. Never waits: a full queue drops.
    pub fn publish(&self, v: &Value) {
        let kind = schema::kind(v);
        let decision = schema::is_decision(v);
        for s in &self.sinks {
            if !s.events.iter().any(|f| f.matches(kind, decision)) {
                continue;
            }
            let mut ev = v.clone();
            redact::apply(&s.redact, &mut ev);
            match s.tx.try_send(ev) {
                Ok(()) => {}
                Err(_) => {
                    s.stats.queue_dropped.fetch_add(1, Relaxed);
                }
            }
        }
    }

    /// Every sink's counters.
    pub fn stats(&self) -> Vec<Arc<SinkStats>> {
        self.sinks.iter().map(|s| Arc::clone(&s.stats)).collect()
    }
}

/// Running sink tasks, awaited at shutdown.
pub struct Tasks(Vec<JoinHandle<()>>);

impl Tasks {
    /// Waits up to `limit` for the sinks to flush (they stop when the pipeline
    /// drops the [`Exporter`]); undelivered batches are already spooled.
    pub async fn join(self, limit: Duration) {
        let all = futures_join(self.0);
        if tokio::time::timeout(limit, all).await.is_err() {
            tracing::warn!("sinks did not finish within {limit:?}");
        }
    }
}

async fn futures_join(tasks: Vec<JoinHandle<()>>) {
    for t in tasks {
        let _ = t.await;
    }
}

/// Builds and starts every configured sink on the current tokio runtime. A sink
/// that cannot start (unreadable token file, bad CA file...) is logged and left
/// out: export problems never stop the agent from protecting the host.
pub fn start(cfg: &config::Config) -> (Exporter, Tasks) {
    let mut exporter = Exporter::default();
    let mut tasks = Vec::new();
    let spool_root = cfg.agent.state_dir.join("spool");
    let host = hostname(&cfg.enrich.host_root);
    for out in cfg.sink.outputs() {
        let c = out.common();
        match start_one(&out, &c, &spool_root, &host) {
            Ok((handle, task)) => {
                tracing::info!(sink = %c.name, kind = out.kind(), events = ?c.events, redact = ?c.redact, "event sink started");
                tasks.push(task);
                exporter.sinks.push(handle);
            }
            Err(e) => {
                tracing::error!(sink = %c.name, kind = out.kind(), "event sink not started: {e:#}")
            }
        }
    }
    (exporter, Tasks(tasks))
}

fn start_one(
    out: &config::Output<'_>,
    c: &SinkCommon,
    spool_root: &Path,
    host: &str,
) -> anyhow::Result<(Handle, JoinHandle<()>)> {
    let stats = Arc::new(SinkStats {
        name: c.name.clone(),
        kind: out.kind(),
        ..SinkStats::default()
    });
    stats.queue_capacity.store(c.queue as u64, Relaxed);
    let spool = (c.spool_max_bytes > 0)
        .then(|| spool::Spool::open(&spool_root.join(&c.name), c.spool_max_bytes))
        .transpose()
        .map_err(|e| anyhow::anyhow!("spool: {e}"))?;
    let (tx, rx) = mpsc::channel(c.queue);
    let runner = Runner {
        rx,
        stats: Arc::clone(&stats),
        spool,
        batch: c.batch,
        flush: Duration::from_millis(c.flush_ms),
    };
    let task = match out {
        config::Output::File(f) => runner.spawn(file::FileSink::new(f)?),
        config::Output::Syslog(s) => runner.spawn(syslog::SyslogSink::new(s, false, host)?),
        config::Output::Wazuh(s) => runner.spawn(syslog::SyslogSink::new(s, true, host)?),
        config::Output::Elasticsearch(e) => runner.spawn(http::Elasticsearch::new(e)?),
        config::Output::Splunk(s) => runner.spawn(http::Splunk::new(s, host)?),
        config::Output::Webhook(w) => runner.spawn(http::Webhook::new(w)?),
        config::Output::Otlp(o) => runner.spawn(otlp::OtlpSink::new(o, host)?),
    };
    let handle = Handle {
        events: c.events.clone(),
        redact: c.redact.clone(),
        tx,
        stats,
    };
    Ok((handle, task))
}

/// The host name events carry: the host's (under `host_root`) when the agent
/// runs in a container, else this UTS namespace's.
pub fn hostname(host_root: &Path) -> String {
    let read = |p: &Path| {
        std::fs::read_to_string(p)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let host_file = (host_root != Path::new("/"))
        .then(|| read(&host_root.join("etc/hostname")))
        .flatten();
    host_file
        .or_else(|| read(Path::new("/proc/sys/kernel/hostname")))
        .unwrap_or_else(|| "localhost".into())
}

/// Backoff between attempts while a destination is down.
#[derive(Debug)]
struct Backoff {
    next: Duration,
}

const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);

impl Backoff {
    fn new() -> Self {
        Self { next: BACKOFF_MIN }
    }

    /// The delay before the next attempt (doubling, with up to 25% jitter).
    fn step(&mut self) -> Duration {
        let d = self.next;
        self.next = (self.next * 2).min(BACKOFF_MAX);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |t| t.subsec_nanos());
        d + d.mul_f64(f64::from(nanos % 1000) / 4000.0)
    }
}

/// The consumer side of one sink.
pub struct Runner {
    rx: mpsc::Receiver<Value>,
    stats: Arc<SinkStats>,
    spool: Option<spool::Spool>,
    batch: usize,
    flush: Duration,
}

impl Runner {
    fn spawn<S: Sink>(self, sink: S) -> JoinHandle<()> {
        tokio::spawn(self.run(sink))
    }

    /// Takes the next batch: waits for one event, then up to `flush` for more.
    async fn next_batch(&mut self, until: Option<Instant>) -> Option<Vec<Value>> {
        let first = match until {
            Some(t) => match tokio::time::timeout_at(t, self.rx.recv()).await {
                Ok(v) => v?,
                Err(_) => return Some(Vec::new()), // retry is due
            },
            None => self.rx.recv().await?,
        };
        let mut batch = vec![first];
        let deadline = Instant::now() + self.flush;
        while batch.len() < self.batch {
            match self.rx.try_recv() {
                Ok(v) => batch.push(v),
                Err(mpsc::error::TryRecvError::Empty) => {
                    match tokio::time::timeout_at(deadline, self.rx.recv()).await {
                        Ok(Some(v)) => batch.push(v),
                        _ => break,
                    }
                }
                Err(mpsc::error::TryRecvError::Disconnected) => break,
            }
        }
        Some(batch)
    }

    fn gauges(&self) {
        self.stats.queue_depth.store(self.rx.len() as u64, Relaxed);
        if let Some(s) = &self.spool {
            self.stats.spool_bytes.store(s.bytes(), Relaxed);
        }
    }

    fn spool_batch(&mut self, batch: &[Value]) -> bool {
        if batch.is_empty() {
            return true;
        }
        let Some(spool) = self.spool.as_mut() else {
            self.stats
                .spool_dropped
                .fetch_add(batch.len() as u64, Relaxed);
            return false;
        };
        let lines: Vec<String> = batch.iter().map(Value::to_string).collect();
        match spool.append(&lines) {
            Ok(dropped) => {
                self.stats.spooled.fetch_add(lines.len() as u64, Relaxed);
                self.stats.spool_dropped.fetch_add(dropped, Relaxed);
                true
            }
            Err(e) => {
                tracing::error!(sink = %self.stats.name, "spool write failed, {} events lost: {e}", lines.len());
                self.stats
                    .spool_dropped
                    .fetch_add(lines.len() as u64, Relaxed);
                false
            }
        }
    }

    /// Sends `batch`; `Err` (retryable) leaves it to the caller.
    async fn deliver<S: Sink>(&self, sink: &mut S, batch: &[Value]) -> Result<(), String> {
        let rejected_before = self.stats.rejected.load(Relaxed);
        match sink.send(batch, &self.stats).await {
            Ok(()) => {
                // Sinks count events rejected individually (bulk item errors).
                let rejected = self
                    .stats
                    .rejected
                    .load(Relaxed)
                    .saturating_sub(rejected_before);
                self.stats
                    .sent
                    .fetch_add((batch.len() as u64).saturating_sub(rejected), Relaxed);
                Ok(())
            }
            Err(SendError::Reject(m)) => {
                tracing::warn!(sink = %self.stats.name, events = batch.len(), "destination rejected events: {m}");
                self.stats.rejected.fetch_add(batch.len() as u64, Relaxed);
                Ok(())
            }
            Err(SendError::Retry(m)) => {
                self.stats.failures.fetch_add(1, Relaxed);
                Err(m)
            }
        }
    }

    /// Drains spooled segments, oldest first. Returns false (and the position
    /// reached) when the destination fails again.
    async fn drain<S: Sink>(&mut self, sink: &mut S, pos: &mut usize) -> Result<(), String> {
        loop {
            let next = match self.spool.as_mut().map(spool::Spool::oldest) {
                Some(Ok(Some(s))) => s,
                Some(Ok(None)) | None => return Ok(()),
                Some(Err(e)) => {
                    tracing::error!(sink = %self.stats.name, "spool read failed: {e}");
                    return Err(e.to_string());
                }
            };
            let (seq, lines) = next;
            let events: Vec<Value> = lines
                .iter()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect();
            while *pos < events.len() {
                let end = (*pos + self.batch).min(events.len());
                self.deliver(sink, &events[*pos..end]).await?;
                *pos = end;
                self.gauges();
            }
            *pos = 0;
            if let Some(s) = self.spool.as_mut()
                && let Err(e) = s.remove(seq)
            {
                tracing::error!(sink = %self.stats.name, "spool cleanup failed: {e}");
                return Err(e.to_string());
            }
        }
    }

    /// The sink task: runs until the pipeline drops the [`Exporter`].
    pub async fn run<S: Sink>(mut self, mut sink: S) {
        let mut backoff = Backoff::new();
        let mut pos = 0usize; // events of the oldest segment already delivered
        let mut retry_at = self
            .spool
            .as_ref()
            .is_some_and(|s| !s.is_empty())
            .then(Instant::now);
        self.stats.up.store(u64::from(retry_at.is_none()), Relaxed);
        loop {
            let Some(batch) = self.next_batch(retry_at).await else {
                break;
            };
            if let Some(at) = retry_at {
                self.spool_batch(&batch);
                if Instant::now() < at {
                    self.gauges();
                    continue;
                }
                match self.drain(&mut sink, &mut pos).await {
                    Ok(()) => {
                        tracing::info!(sink = %self.stats.name, "destination is back; spool drained");
                        retry_at = None;
                        backoff = Backoff::new();
                        self.stats.up.store(1, Relaxed);
                    }
                    Err(_) => retry_at = Some(Instant::now() + backoff.step()),
                }
            } else if !batch.is_empty()
                && let Err(m) = self.deliver(&mut sink, &batch).await
            {
                let spooled = self.spool_batch(&batch);
                tracing::warn!(sink = %self.stats.name, spooling = spooled, "destination unavailable: {m}");
                if spooled {
                    retry_at = Some(Instant::now() + backoff.step());
                    self.stats.up.store(0, Relaxed);
                }
            }
            self.gauges();
        }
        // The pipeline stopped: one last attempt at whatever is spooled.
        if retry_at.is_some() {
            let _ = self.drain(&mut sink, &mut pos).await;
        }
        self.gauges();
    }
}

/// Validates sink settings shared by every type.
pub fn validate_common(kind: &str, c: &SinkCommon) -> anyhow::Result<()> {
    anyhow::ensure!(
        !c.name.is_empty()
            && c.name.len() <= 64
            && c.name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'),
        "sink.{kind}: name {:?} must be 1-64 characters of [a-z0-9_-]",
        c.name
    );
    anyhow::ensure!(
        !c.events.is_empty(),
        "sink {}: events must not be empty",
        c.name
    );
    anyhow::ensure!(
        (1..=10_000_000).contains(&c.queue),
        "sink {}: queue must be 1..=10000000",
        c.name
    );
    anyhow::ensure!(
        (1..=100_000).contains(&c.batch),
        "sink {}: batch must be 1..=100000",
        c.name
    );
    anyhow::ensure!(
        c.flush_ms <= 60_000,
        "sink {}: flush_ms must be <= 60000",
        c.name
    );
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
