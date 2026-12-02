// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `nexwardend`: the NexWarden daemon.
//!
//! Loads the kernel programs, attaches the socket hooks to the root cgroup (whole
//! host), writes the operating mode, and streams every event as one JSON line on
//! stdout. Logs go to stderr via `tracing`.

mod events;
mod tracefs;

use std::{
    fs::File,
    io::Write as _,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context as _, bail};
use aya::{
    Ebpf, EbpfLoader,
    maps::{Array, HashMap, MapData, PerCpuArray, RingBuf},
    programs::{CgroupAttachMode, CgroupSock, CgroupSockAddr, TracePoint},
};
use clap::{Parser, ValueEnum};
use events::{Clock, Event, Proc, Renderer, mode_name};
use nexwarden_common::{Config, DEFAULT_RINGBUF_BYTES, ProcessInfo, action, maps, mode};
use tokio::{
    io::{Interest, unix::AsyncFd},
    signal::unix::{SignalKind, signal},
};
use tracing::{info, warn};

/// NexWarden daemon: process-attributed network events and in-kernel policy.
#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Operating mode. Only `enforce` ever blocks traffic.
    #[arg(long, value_enum, default_value_t = Mode::Learn)]
    mode: Mode,
    /// Action for processes userspace has not classified yet.
    #[arg(long, value_enum, default_value_t = Unknown::Allow)]
    unknown: Unknown,
    /// Ring buffer size in bytes (power of two, at least one page).
    #[arg(long, default_value_t = DEFAULT_RINGBUF_BYTES)]
    ringbuf_bytes: u32,
    /// cgroup v2 directory to attach socket hooks to (root = whole host).
    #[arg(long, default_value = "/sys/fs/cgroup")]
    cgroup: PathBuf,
    /// Pin IDENTITY, POLICY and MODE under this bpffs directory (removed on exit).
    #[arg(long)]
    pin_dir: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Mode {
    Learn,
    Audit,
    Enforce,
}

#[derive(Clone, Copy, ValueEnum)]
enum Unknown {
    Allow,
    Deny,
}

const SOCK_ADDR_PROGS: &[&str] = &["nw_connect4", "nw_connect6", "nw_sendmsg4", "nw_sendmsg6"];
// bpf_link_create (used on 5.7+) rejects non-zero flags for cgroups; cgroup links
// always coexist with other programs, so "Single" here does not exclude anyone.
const LINK_MODE: CgroupAttachMode = CgroupAttachMode::Single;
const PINNED: &[&str] = &[maps::IDENTITY, maps::POLICY, maps::MODE];

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();
    let rb = args.ringbuf_bytes;
    if !rb.is_power_of_two() || rb < 4096 {
        bail!("--ringbuf-bytes must be a power of two >= 4096, got {rb}");
    }

    let mut ebpf = EbpfLoader::new()
        .map_max_entries(maps::EVENTS, rb)
        .load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/nexwarden-ebpf"
        )))
        .context("loading eBPF object (root or CAP_BPF+CAP_PERFMON+CAP_NET_ADMIN needed)")?;

    let cfg = Config {
        mode: match args.mode {
            Mode::Learn => mode::LEARN,
            Mode::Audit => mode::AUDIT,
            Mode::Enforce => mode::ENFORCE,
        },
        unknown_action: match args.unknown {
            Unknown::Allow => action::ALLOW,
            Unknown::Deny => action::DENY,
        },
    };
    Array::<_, Config>::try_from(map(&mut ebpf, maps::MODE)?)?.set(0, &cfg, 0)?;

    let pinned = match &args.pin_dir {
        Some(dir) => pin(&ebpf, dir)?,
        None => Vec::new(),
    };
    let result = run(&mut ebpf, &args, cfg).await;
    for p in &pinned {
        if let Err(e) = std::fs::remove_file(p) {
            warn!("unpinning {}: {e}", p.display());
        }
    }
    result
}

fn map<'a>(ebpf: &'a mut Ebpf, name: &str) -> anyhow::Result<&'a mut aya::maps::Map> {
    ebpf.map_mut(name)
        .with_context(|| format!("map {name} missing from object"))
}

fn pin(ebpf: &Ebpf, dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut done = Vec::new();
    for name in PINNED {
        let path = dir.join(name);
        let _ = std::fs::remove_file(&path); // stale pin from a crashed run
        ebpf.map(name)
            .with_context(|| format!("map {name} missing"))?
            .pin(&path)
            .with_context(|| format!("pinning {name} at {} (is bpffs mounted?)", path.display()))?;
        done.push(path);
    }
    Ok(done)
}

fn attach_tracepoint(
    ebpf: &mut Ebpf,
    tfs: &Path,
    prog: &str,
    cat: &str,
    name: &str,
) -> anyhow::Result<()> {
    tracefs::verify(tfs, cat, name)?;
    let p: &mut TracePoint = ebpf
        .program_mut(prog)
        .with_context(|| format!("program {prog} missing"))?
        .try_into()?;
    p.load().with_context(|| format!("loading {prog}"))?;
    p.attach(cat, name)
        .with_context(|| format!("attaching {prog} to {cat}/{name}"))?;
    Ok(())
}

async fn run(ebpf: &mut Ebpf, args: &Args, cfg: Config) -> anyhow::Result<()> {
    let tfs = tracefs::root().context("tracefs not mounted (/sys/kernel/tracing)")?;
    // Process tracking first so network events find their process entries.
    attach_tracepoint(ebpf, &tfs, "nw_exec", "sched", "sched_process_exec")?;
    attach_tracepoint(ebpf, &tfs, "nw_fork", "sched", "sched_process_fork")?;
    attach_tracepoint(ebpf, &tfs, "nw_exit", "sched", "sched_process_exit")?;
    attach_tracepoint(ebpf, &tfs, "nw_inet_state", "sock", "inet_sock_set_state")?;
    if let Err(e) = attach_tracepoint(ebpf, &tfs, "nw_socket", "syscalls", "sys_enter_socket") {
        warn!("AF_PACKET sockets will not be reported: {e:#}");
    }

    let cgroup = File::open(&args.cgroup)
        .with_context(|| format!("opening cgroup {}", args.cgroup.display()))?;
    for name in SOCK_ADDR_PROGS {
        let p: &mut CgroupSockAddr = ebpf
            .program_mut(name)
            .with_context(|| format!("program {name} missing"))?
            .try_into()?;
        p.load().with_context(|| format!("loading {name}"))?;
        p.attach(&cgroup, LINK_MODE)
            .with_context(|| format!("attaching {name}"))?;
    }
    let p: &mut CgroupSock = ebpf
        .program_mut("nw_sock_create")
        .context("program nw_sock_create missing")?
        .try_into()?;
    p.load().context("loading nw_sock_create")?;
    p.attach(&cgroup, LINK_MODE)
        .context("attaching nw_sock_create")?;

    let ring = RingBuf::try_from(ebpf.take_map(maps::EVENTS).context("EVENTS missing")?)?;
    let drops =
        PerCpuArray::<_, u64>::try_from(ebpf.take_map(maps::DROPS).context("DROPS missing")?)?;
    let table = HashMap::<_, u32, ProcessInfo>::try_from(
        ebpf.take_map(maps::PROCESS_TABLE)
            .context("PROCESS_TABLE missing")?,
    )?;

    // SAFETY: the AsyncFd owns the RingBuf, which owns its map fd for its whole lifetime
    // and always returns that same fd from as_raw_fd().
    let mut ring = unsafe { AsyncFd::register_with_interest(ring, Interest::READABLE) }
        .map_err(|e| e.into_parts().1)
        .context("registering ring buffer fd")?;

    let host_pidns = in_initial_pid_ns();
    if !host_pidns {
        warn!(
            "nexwardend is not in the initial PID namespace: event tgids are host PIDs, and \
             /proc enrichment is disabled (it would describe the wrong processes); run with \
             the host PID namespace (e.g. --pid=host) for exe paths of pre-existing processes"
        );
    }
    let mut renderer = Renderer::new(Clock::new()?);
    let mut stdout = std::io::stdout().lock();
    let ready = serde_json::json!({
        "event": "agent_ready",
        "mode": mode_name(cfg.mode),
        "unknown_action": if cfg.unknown_action == action::DENY { "deny" } else { "allow" },
        "ringbuf_bytes": args.ringbuf_bytes,
        "cgroup": args.cgroup,
    });
    writeln!(stdout, "{ready}")?;
    info!(cgroup = %args.cgroup.display(), mode = mode_name(cfg.mode), "attached; streaming events");

    let mut term = signal(SignalKind::terminate())?;
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    let (mut received, mut reported_drops) = (0u64, 0u64);
    loop {
        tokio::select! {
            r = tokio::signal::ctrl_c() => { r?; break; }
            _ = term.recv() => break,
            _ = tick.tick() => {
                let total = total_drops(&drops);
                if total > reported_drops {
                    warn!(lost = total - reported_drops, total, "ring buffer full: events dropped");
                    reported_drops = total;
                }
            }
            guard = ring.readable_mut() => {
                let mut guard = guard?;
                let rb = guard.get_inner_mut();
                while let Some(item) = rb.next() {
                    received += 1;
                    let Some(ev) = Event::decode(&item) else {
                        warn!(len = item.len(), "undecodable ring buffer record");
                        continue;
                    };
                    let line = renderer.render(&ev, |tgid| lookup_proc(&table, tgid, host_pidns))?;
                    writeln!(stdout, "{line}")?;
                }
                guard.clear_ready();
            }
        }
    }
    info!(received, dropped = total_drops(&drops), "shutting down");
    Ok(())
}

fn total_drops(drops: &PerCpuArray<MapData, u64>) -> u64 {
    match drops.get(&0, 0) {
        Ok(per_cpu) => per_cpu.iter().sum(),
        Err(e) => {
            warn!("reading DROPS: {e}");
            0
        }
    }
}

/// The init PID namespace always has this inode (`PROC_PID_INIT_INO`).
const INIT_PID_NS: &str = "pid:[4026531836]";

/// Event tgids come from `bpf_get_current_pid_tgid`, i.e. the initial PID namespace.
fn in_initial_pid_ns() -> bool {
    std::fs::read_link("/proc/self/ns/pid").is_ok_and(|l| l.as_os_str() == INIT_PID_NS)
}

/// Kernel table first (covers children of known processes), then /proc for processes
/// that started before the agent (only when our /proc numbers PIDs like the kernel).
fn lookup_proc(
    table: &HashMap<MapData, u32, ProcessInfo>,
    tgid: u32,
    host_pidns: bool,
) -> Option<Proc> {
    let kernel = table.get(&tgid, 0).ok().map(|p| Proc::from(&p));
    if !host_pidns || kernel.as_ref().is_some_and(|p| p.exe.is_some()) {
        return kernel;
    }
    let exe = std::fs::read_link(format!("/proc/{tgid}/exe")).ok()?;
    let ppid = std::fs::read_to_string(format!("/proc/{tgid}/stat"))
        .ok()
        .and_then(|s| {
            s.rsplit(')')
                .next()?
                .split_whitespace()
                .nth(1)?
                .parse()
                .ok()
        })
        .unwrap_or(0);
    Some(Proc {
        ppid,
        exe: Some(exe.display().to_string()),
    })
}
