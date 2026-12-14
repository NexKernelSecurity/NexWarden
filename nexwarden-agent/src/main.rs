// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `nexwardend`: the NexWarden daemon.
//!
//! ```text
//!  kernel ring buffer ──reader task──► bounded channel ──► pipeline thread
//!                       (never waits;      (drop+count      Enrich ► Classify ► Evaluate ► Sink
//!                        drops when full)    when full)        │          │                 │
//!                                                              /proc   IDENTITY map      redb store,
//!                                                                                        stdout JSON
//! ```
//!
//! The main task owns signals (SIGHUP reload, SIGTERM/SIGINT shutdown), the systemd
//! watchdog, periodic metrics and the kernel programs' lifetime.

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc::{SyncSender, TrySendError, sync_channel},
    },
    time::Duration,
};

use anyhow::Context as _;
use aya::maps::{MapData, PerCpuArray, RingBuf};
use clap::Parser;
use config::{Config, LogFormat, Mode, UnknownAction};
use events::Event;
use metrics::Metrics;
use nexwarden_agent::{
    api, audit, config, dns, enrich, events, export, kernel, metrics, ops, pipeline, policy, prom,
    store, tamper, versions,
};
use tokio::{
    io::{Interest, unix::AsyncFd},
    signal::unix::{SignalKind, signal},
    sync::watch,
};
use tracing::{debug, error, info, warn};
use tracing_subscriber::{
    EnvFilter, layer::SubscriberExt as _, reload, util::SubscriberInitExt as _,
};

/// NexWarden daemon: process-aware network defense.
#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Configuration file.
    #[arg(long, default_value = config::DEFAULT_PATH)]
    config: PathBuf,
    /// Override agent.mode.
    #[arg(long, value_enum)]
    mode: Option<Mode>,
    /// Override agent.unknown_action.
    #[arg(long, value_enum)]
    unknown: Option<UnknownAction>,
    /// Override agent.state_dir.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Override agent.pin_dir.
    #[arg(long)]
    pin_dir: Option<PathBuf>,
    /// Override agent.cgroup.
    #[arg(long)]
    cgroup: Option<PathBuf>,
    /// Override agent.ringbuf_bytes.
    #[arg(long)]
    ringbuf_bytes: Option<u32>,
    /// Override sink.stdout_events (enable).
    #[arg(long)]
    stdout_events: bool,
}

impl Args {
    /// Loads the file and applies command-line overrides (which also win on reload).
    fn config(&self) -> anyhow::Result<(Config, bool)> {
        let (mut c, found) = Config::load(&self.config)?;
        let a = &mut c.agent;
        if let Some(v) = self.mode {
            a.mode = v;
        }
        if let Some(v) = self.unknown {
            a.unknown_action = v;
        }
        if let Some(v) = &self.state_dir {
            a.state_dir.clone_from(v);
        }
        if let Some(v) = &self.pin_dir {
            a.pin_dir.clone_from(v);
        }
        if let Some(v) = &self.cgroup {
            a.cgroup.clone_from(v);
        }
        if let Some(v) = self.ringbuf_bytes {
            a.ringbuf_bytes = v;
        }
        if self.stdout_events {
            c.sink.stdout_events = true;
        }
        // `nexwarden mode` persists an explicit operator choice; it wins.
        if let Some(m) = config::read_mode_override(&c.agent.state_dir) {
            c.agent.mode = m;
        }
        c.validate()?;
        Ok((c, found))
    }
}

type LogHandle = reload::Handle<EnvFilter, tracing_subscriber::Registry>;

/// Parses a log filter without regex span matching: a field filter is a
/// literal, and a crafted directive cannot make the regex engine allocate
/// unbounded memory (the agent has no spans to match, so nothing is lost).
fn env_filter(level: &str) -> Option<EnvFilter> {
    EnvFilter::builder()
        .with_regex(false)
        .parse(level)
        .ok()
}

/// The log filter: `RUST_LOG` when it is set and valid, else `[log] level`.
fn log_filter(cfg: &Config) -> EnvFilter {
    std::env::var("RUST_LOG")
        .ok()
        .and_then(|s| env_filter(&config::log_filter(&s)))
        .or_else(|| env_filter(&config::log_filter(&cfg.log.level)))
        .unwrap_or_else(|| EnvFilter::new("info"))
}

fn init_logging(cfg: &Config) -> LogHandle {
    let filter = log_filter(cfg);
    let (filter, handle) = reload::Layer::new(filter);
    let fmt = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);
    let registry = tracing_subscriber::registry().with(filter);
    match cfg.log.format {
        LogFormat::Json => registry.with(fmt.json().flatten_event(true)).init(),
        LogFormat::Text => registry.with(fmt).init(),
    }
    handle
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let (cfg, found) = args.config()?;
    let log = init_logging(&cfg);
    if !found {
        warn!(path = %args.config.display(), "config file not found; using defaults");
    }
    let notifier = ops::Notifier::from_env();
    match run(&args, cfg, &log, &notifier).await {
        Ok(()) => Ok(()),
        Err(e) => {
            error!("fatal: {e:#}");
            notifier.notify("STOPPING=1");
            Err(e)
        }
    }
}

/// Ring buffer reader: decode and hand off, never wait on the pipeline.
async fn reader(
    mut ring: AsyncFd<RingBuf<MapData>>,
    tx: SyncSender<Event>,
    metrics: Arc<Metrics>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            guard = ring.readable_mut() => {
                let mut guard = match guard {
                    Ok(g) => g,
                    Err(e) => { error!("ring buffer poll failed: {e}"); return; }
                };
                let rb = guard.get_inner_mut();
                while let Some(item) = rb.next() {
                    Metrics::inc(&metrics.events_read);
                    let Some(ev) = Event::decode(&item) else {
                        warn!(len = item.len(), "undecodable ring buffer record");
                        continue;
                    };
                    match tx.try_send(ev) {
                        Ok(()) => Metrics::inc(&metrics.pipeline_queue),
                        Err(TrySendError::Full(_)) => Metrics::inc(&metrics.channel_dropped),
                        Err(TrySendError::Disconnected(_)) => return,
                    }
                }
                guard.clear_ready();
            }
        }
    }
}

async fn run(
    args: &Args,
    mut cfg: Config,
    log: &LogHandle,
    notifier: &ops::Notifier,
) -> anyhow::Result<()> {
    let kv = ops::kernel_version()?;
    let paranoid = ops::perf_event_paranoid();
    let needs = ops::required(kv, paranoid);
    if ops::drop_unless_needed(&needs, caps::Capability::CAP_SYS_ADMIN)
        .context("dropping CAP_SYS_ADMIN")?
    {
        debug!(paranoid, "CAP_SYS_ADMIN not needed on this kernel, dropped");
    } else if kv >= (5, 8) && paranoid > 2 {
        info!(
            paranoid,
            "kernel.perf_event_paranoid > 2: keeping CAP_SYS_ADMIN until the tracepoints are attached"
        );
    }
    ops::check_caps(&needs)?;
    // The DNS sniffer needs CAP_NET_RAW only to open its socket, so it is opened
    // before capabilities are dropped; without it, dns: rules still resolve.
    let started = std::time::Instant::now();
    let sniffer = if cfg.dns.sniff {
        match dns::open_sniffer() {
            Ok(fd) => Some(fd),
            Err(e) => {
                warn!(
                    "DNS response sniffing disabled ({e}); dns: rules use the agent's own lookups only"
                );
                None
            }
        }
    } else {
        None
    };
    if kv < (5, 11) {
        ops::raise_memlock()?;
    }

    let store = store::Store::open(&cfg.agent.state_dir)?;
    let (ids, flows, decisions) = store.counts()?;
    info!(state_dir = %cfg.agent.state_dir.display(), identities = ids, flows, decisions, "store opened");
    let trusted = enrich::procfs::is_host_pid_ns(&cfg.enrich.host_root);
    // Our own pid only means something to the kernel if /proc is the host's.
    let agent_pid = trusted.then(std::process::id);
    let mut k = kernel::Kernel::load(&cfg, agent_pid)?;
    k.pin_maps(&cfg.agent.pin_dir)?;
    k.attach(&cfg)?;
    // Bound before capabilities are dropped: giving it to the group needs CAP_CHOWN.
    let api_group = api::group_gid(std::path::Path::new("/etc/group"), nexwarden_api::GROUP);
    let api_listener = api::bind(&cfg.api.socket, api_group)
        .with_context(|| format!("API socket {}", cfg.api.socket.display()))?;
    let prom_listener = if cfg.metrics.enabled {
        let l = std::net::TcpListener::bind(cfg.metrics.listen)
            .with_context(|| format!("metrics endpoint {}", cfg.metrics.listen))?;
        l.set_nonblocking(true)?;
        if !cfg.metrics.listen.ip().is_loopback() {
            warn!(listen = %cfg.metrics.listen, "the metrics endpoint is reachable from the network without authentication");
        }
        Some(tokio::net::TcpListener::from_std(l)?)
    } else {
        None
    };
    let dropped = ops::drop_caps(&needs).context("dropping capabilities")?;
    info!(kernel = %format!("{}.{}", kv.0, kv.1), dropped = ?dropped, kept = ?needs.iter().filter(|n| n.at_runtime).map(|n| n.cap).collect::<Vec<_>>(), "capabilities reduced to the runtime set");

    let drops = PerCpuArray::<MapData, u64>::try_from(k.take_map(nexwarden_common::maps::DROPS)?)?;
    let ring = RingBuf::try_from(k.take_map(nexwarden_common::maps::EVENTS)?)?;
    // SAFETY: the AsyncFd owns the RingBuf, which owns its map fd for its whole
    // lifetime and always returns that same fd from as_raw_fd().
    let ring = unsafe { AsyncFd::register_with_interest(ring, Interest::READABLE) }
        .map_err(|e| e.into_parts().1)
        .context("registering ring buffer fd")?;
    let maps = kernel::AyaMaps::take(&mut k)?;

    let programs = k.attached();
    if !trusted {
        warn!(host_root = %cfg.enrich.host_root.display(), "this procfs is not the host PID namespace: event pids would not match it, so /proc enrichment is off and records are partial");
    }
    let metrics = Arc::new(Metrics::default());
    let shared = Arc::new(cfg.clone());
    let (cfg_tx, cfg_rx) = watch::channel(Arc::clone(&shared));
    let (tx, rx) = sync_channel::<Event>(cfg.agent.channel_capacity);
    let heartbeat = Arc::new(AtomicU64::new(events::monotonic_ns()));

    // DNS: our own lookups of policy names, and answers seen on the wire.
    let (dns_tx, dns_rx) = sync_channel::<dns::Update>(4096);
    let nameservers = dns::nameservers(&cfg.dns.resolv_conf);
    let policy_names = Arc::new(std::sync::Mutex::new(Vec::new()));
    dns::spawn_resolver(
        Arc::clone(&policy_names),
        nameservers.clone(),
        cfg.dns.min_ttl_secs,
        cfg.dns.max_ttl_secs,
        dns_tx.clone(),
    )?;
    let sniffing = sniffer.is_some();
    if let Some(fd) = sniffer {
        dns::spawn_sniffer(fd, dns_tx)?;
        info!("learning DNS answers from responses on the wire");
    }
    let versions = Arc::new(versions::Versions::open(&cfg.agent.state_dir)?);
    let engine =
        policy::Engine::new(&cfg, &nameservers, policy_names).with_versions(Arc::clone(&versions));
    let (cmd_tx, cmd_rx) = sync_channel::<api::Command>(16);
    let (live_tx, _) = tokio::sync::broadcast::channel(1024);
    let (reload_tx, mut reload_rx) = tokio::sync::mpsc::channel::<()>(4);
    let api_shared = api::Shared {
        store: store.reader(),
        policy: Arc::clone(&engine.status),
        metrics: Arc::clone(&metrics),
        cfg: cfg_rx.clone(),
        versions,
        audit: {
            let a = audit::Audit::new(&cfg.agent.state_dir);
            info!(path = %a.path().display(), "audit log for mutating API calls");
            Arc::new(a)
        },
        commands: cmd_tx,
        reload: reload_tx,
        events: live_tx.clone(),
        info: api::Info {
            started: Some(started),
            release: std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .unwrap_or_default()
                .trim()
                .to_owned(),
            features: ops::features(&cfg.enrich.host_root, trusted, sniffing),
            programs,
        },
        group: api_group,
        admin_uid: 0,
    };
    api::serve(api_listener, api_shared)?;
    let (exporter, sink_tasks) = export::start(&cfg);
    if let Some(l) = prom_listener {
        let sources = prom::Sources {
            metrics: Arc::clone(&metrics),
            policy: Arc::clone(&engine.status),
            sinks: exporter.stats(),
            cfg: cfg_rx.clone(),
            queue_capacity: cfg.agent.channel_capacity,
        };
        info!(listen = %cfg.metrics.listen, "Prometheus metrics at /metrics");
        tokio::spawn(prom::serve(l, sources));
    }

    let heartbeat_port = tamper::heartbeat_port();
    let tamper_every = Duration::from_secs(cfg.tamper.check_interval_secs.max(1));
    let (tamper_tx, tamper_rx) = sync_channel::<String>(64);
    let pipeline = {
        let enricher = enrich::Enricher::new(&cfg.enrich, trusted);
        let out: Box<dyn std::io::Write + Send> =
            Box::new(std::io::LineWriter::new(std::io::stdout()));
        let mut p = pipeline::Pipeline::new(
            shared,
            enricher,
            store,
            maps,
            Arc::clone(&metrics),
            Some(out),
            engine,
        )
        .with_agent_pid(agent_pid)
        .with_dns(dns_rx)
        .with_api(cmd_rx, live_tx)
        .with_export(exporter)
        .with_tamper(
            tamper::Heartbeat::new(heartbeat_port, tamper_every),
            tamper_rx,
        );
        let (hb, scan) = (Arc::clone(&heartbeat), cfg.enrich.startup_scan);
        std::thread::Builder::new()
            .name("pipeline".into())
            .spawn(move || {
                p.load_policy();
                if scan {
                    let n = p.startup_scan();
                    info!(processes = n, "startup scan classified running processes");
                }
                p.run(rx, cfg_rx, hb);
            })?
    };
    let (stop_tx, stop_rx) = watch::channel(false);
    let reader = tokio::spawn(reader(ring, tx, Arc::clone(&metrics), stop_rx));

    notifier.notify("READY=1");
    if cfg.sink.stdout_events {
        // Readiness marker for consumers of the event stream (the stdout counterpart of
        // READY=1): everything after it is attributed by attached programs.
        use std::io::Write as _;
        let ready = serde_json::json!({ "event": "agent_ready", "mode": cfg.agent.mode, "unknown_action": cfg.agent.unknown_action, "on_exit": cfg.agent.on_exit });
        writeln!(std::io::stdout(), "{ready}")?;
    }
    info!(mode = ?cfg.agent.mode, unknown_action = ?cfg.agent.unknown_action, on_exit = ?cfg.agent.on_exit, stdout_events = cfg.sink.stdout_events, "nexwardend running");

    let mut term = signal(SignalKind::terminate())?;
    let mut hup = signal(SignalKind::hangup())?;
    let watchdog = ops::Notifier::watchdog_interval();
    let mut wd_tick = tokio::time::interval(watchdog.unwrap_or(Duration::from_secs(3600)));
    let metrics_every = Duration::from_secs(cfg.agent.metrics_interval_secs.max(1));
    let mut metrics_tick = tokio::time::interval(metrics_every);
    metrics_tick.tick().await;
    let mut gauge_tick = tokio::time::interval(Duration::from_secs(5));
    let mut tamper_tick = tokio::time::interval(tamper_every);
    loop {
        tokio::select! {
            r = tokio::signal::ctrl_c() => { r?; info!("SIGINT"); break; }
            _ = term.recv() => { info!("SIGTERM"); break; }
            _ = hup.recv() => reload_config(args, &mut cfg, log, &cfg_tx, notifier),
            // `nexwarden mode` wrote the persisted override.
            Some(()) = reload_rx.recv() => reload_config(args, &mut cfg, log, &cfg_tx, notifier),
            _ = wd_tick.tick(), if watchdog.is_some() => {
                let age = Duration::from_nanos(events::monotonic_ns().saturating_sub(heartbeat.load(Relaxed)));
                if age < watchdog.unwrap_or_default() * 2 && !reader.is_finished() {
                    notifier.notify("WATCHDOG=1");
                } else {
                    warn!(?age, reader_alive = !reader.is_finished(), "pipeline stalled: withholding watchdog ping");
                }
            }
            _ = gauge_tick.tick() => Metrics::set(&metrics.kernel_dropped, kernel_drops(&drops)),
            _ = tamper_tick.tick(), if cfg.tamper.check_interval_secs > 0 => {
                tamper::send_heartbeat(heartbeat_port);
                for problem in k.check_pins() {
                    let _ = tamper_tx.try_send(problem);
                }
            }
            _ = metrics_tick.tick() => {
                Metrics::set(&metrics.kernel_dropped, kernel_drops(&drops));
                if cfg.agent.metrics_interval_secs > 0 {
                    info!(metrics = %metrics.snapshot(), "metrics");
                }
                if pipeline.is_finished() {
                    anyhow::bail!("pipeline thread exited unexpectedly");
                }
            }
        }
    }

    notifier.notify("STOPPING=1");
    let _ = stop_tx.send(true);
    let _ = reader.await;
    // The reader dropped the sender: the pipeline drains the channel, commits, exits.
    let joined = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::task::spawn_blocking(move || pipeline.join()),
    )
    .await;
    match joined {
        Ok(Ok(Ok(()))) => {}
        Ok(_) => error!("pipeline thread panicked"),
        Err(_) => warn!("pipeline did not finish within 15s; exiting anyway"),
    }
    // The pipeline dropped the exporter: sinks flush (or spool) and stop.
    sink_tasks.join(Duration::from_secs(5)).await;
    Metrics::set(&metrics.kernel_dropped, kernel_drops(&drops));
    info!(metrics = %metrics.snapshot(), "final metrics");
    k.shutdown(&cfg);
    Ok(())
}

/// Re-reads the configuration (SIGHUP, or a mode change through the API) and
/// hands the reloadable part to the pipeline, which writes MODE and re-reads the
/// policy.
fn reload_config(
    args: &Args,
    cfg: &mut Config,
    log: &LogHandle,
    cfg_tx: &watch::Sender<Arc<Config>>,
    notifier: &ops::Notifier,
) {
    notifier.notify(&format!(
        "RELOADING=1\nMONOTONIC_USEC={}",
        events::monotonic_ns() / 1000
    ));
    match args.config() {
        Err(e) => error!("reload rejected, keeping the running config: {e:#}"),
        Ok((new, _)) => {
            let cold = cfg.restart_required(&new);
            if !cold.is_empty() {
                warn!(settings = ?cold, "these settings need a restart; keeping their old values");
            }
            let mut applied = new.clone();
            applied.agent.clone_from(&cfg.agent);
            applied.agent.mode = new.agent.mode;
            applied.agent.unknown_action = new.agent.unknown_action;
            applied.agent.metrics_interval_secs = new.agent.metrics_interval_secs;
            applied.enrich.host_root.clone_from(&cfg.enrich.host_root);
            applied.enrich.process_cache_entries = cfg.enrich.process_cache_entries;
            applied.enrich.hash_cache_entries = cfg.enrich.hash_cache_entries;
            applied.log.format = cfg.log.format;
            applied.dns.sniff = cfg.dns.sniff;
            applied.dns.resolv_conf.clone_from(&cfg.dns.resolv_conf);
            applied.api.clone_from(&cfg.api);
            if let Err(e) = log.reload(log_filter(&applied)) {
                error!("log level reload failed: {e}");
            }
            *cfg = applied;
            let _ = cfg_tx.send(Arc::new(cfg.clone()));
            info!(mode = ?cfg.agent.mode, unknown_action = ?cfg.agent.unknown_action, "configuration reloaded");
        }
    }
    notifier.notify("READY=1");
}

fn kernel_drops(drops: &PerCpuArray<MapData, u64>) -> u64 {
    drops.get(&0, 0).map(|v| v.iter().sum()).unwrap_or(0)
}
