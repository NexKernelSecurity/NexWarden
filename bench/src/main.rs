// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! NexWarden performance harness (docs/PERFORMANCE.md). Run it through
//! `cargo xtask bench`, which builds the agents and runs this as root.
//!
//! - **Latency:** `TcpStream::connect` (socket + connect on loopback, the hooks'
//!   whole cost on the connecting side) p50/p99 without NexWarden, with the agent
//!   in audit mode, and in enforce mode with a policy covering the generator.
//! - **Load:** paced TCP connections at each rate for a fixed time; the agent's CPU
//!   (utime + stime of its process), the generator's CPU (which includes the eBPF
//!   programs, charged to the connecting thread), events and sampling counters, RSS.
//! - **Compare:** two agents (e.g. `head` and `base`) measured interleaved on the
//!   same machine; `compare` fails on a regression over the threshold.
//!
//! The generator runs in a child process started after the agent, so the agent
//! classifies it from its exec like any other process.

use std::{
    io::{Read as _, Write as _},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    os::fd::AsRawFd as _,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context as _, bail, ensure};
use clap::Parser;
use serde_json::{Value, json};

const DIR: &str = "/tmp/nexwarden-bench";
const PIN_DIR: &str = "/sys/fs/bpf/nexwarden-bench";
const METRICS: &str = "127.0.0.1:19480";
/// Port of [`METRICS`]: the harness, covered by the bench policy too, reads it.
const METRICS_PORT: u16 = 19480;
/// Loopback port the generator listens on (the enforce policy allows exactly it).
const PORT: u16 = 19481;

#[derive(Parser)]
enum Cmd {
    /// Measure: no agent, then each agent in audit and enforce mode (root).
    Run {
        /// `name=path` of a nexwardend binary; repeat to compare (e.g. head and base).
        #[arg(long = "agent", required = true)]
        agents: Vec<String>,
        /// Rounds; latency figures are the median over rounds.
        #[arg(long, default_value_t = 3)]
        rounds: usize,
        /// connect() calls per latency run.
        #[arg(long, default_value_t = 20_000)]
        samples: usize,
        /// Connection rates of the load test (connections per second).
        #[arg(long, value_delimiter = ',', default_value = "1000,10000,50000")]
        rates: Vec<u64>,
        /// Seconds per load step.
        #[arg(long, default_value_t = 10)]
        secs: u64,
        /// Agent modes to measure. Enforce needs the agent in the initial PID
        /// namespace (not WSL2 or a container), like enforcement itself.
        #[arg(long, value_delimiter = ',', default_value = "audit,enforce")]
        modes: Vec<String>,
        /// Results file (JSON).
        #[arg(long)]
        out: PathBuf,
    },
    /// Fail if `head` regressed against `base` by more than `--max-regression` %.
    Compare {
        /// Results of `run` with agents named head and base.
        results: PathBuf,
        /// Allowed regression in percent.
        #[arg(long, default_value_t = 10.0)]
        max_regression: f64,
    },
    /// Markdown tables of a results file.
    Report {
        /// Results of `run`.
        results: PathBuf,
    },
    /// (internal) connect() latency samples against a local listener.
    GenLatency {
        #[arg(long)]
        samples: usize,
        /// Wait until a connection outside the policy gets EPERM first.
        #[arg(long)]
        expect_enforce: bool,
    },
    /// (internal) paced connections.
    GenRate {
        #[arg(long)]
        rate: u64,
        #[arg(long)]
        secs: u64,
        #[arg(long)]
        expect_enforce: bool,
    },
}

fn main() -> anyhow::Result<()> {
    match Cmd::parse() {
        Cmd::Run {
            agents,
            rounds,
            samples,
            rates,
            secs,
            modes,
            out,
        } => {
            let agents = agents
                .iter()
                .map(|a| {
                    let (n, p) = a.split_once('=').context("--agent takes name=path")?;
                    Ok((n.to_owned(), PathBuf::from(p)))
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            if let Some(m) = modes.iter().find(|m| *m != "audit" && *m != "enforce") {
                bail!("unknown mode {m}: audit or enforce");
            }
            let r = run(&agents, rounds, samples, &rates, secs, &modes)?;
            if let Some(d) = out.parent() {
                std::fs::create_dir_all(d)?;
            }
            std::fs::write(&out, serde_json::to_string_pretty(&r)?)?;
            print!("{}", report(&r));
            Ok(())
        }
        Cmd::Compare {
            results,
            max_regression,
        } => {
            let r: Value = serde_json::from_str(&std::fs::read_to_string(&results)?)?;
            let (lines, failed) = compare(&r, max_regression);
            for l in &lines {
                println!("{l}");
            }
            ensure!(
                failed == 0,
                "{failed} metric(s) regressed by more than {max_regression}%"
            );
            Ok(())
        }
        Cmd::Report { results } => {
            let r: Value = serde_json::from_str(&std::fs::read_to_string(&results)?)?;
            print!("{}", report(&r));
            Ok(())
        }
        Cmd::GenLatency {
            samples,
            expect_enforce,
        } => {
            let _srv = Server::start()?;
            if expect_enforce {
                wait_enforced()?;
            }
            let mut us = Vec::with_capacity(samples);
            for _ in 0..samples {
                let t = Instant::now();
                let s = TcpStream::connect((Ipv4Addr::LOCALHOST, PORT))?;
                us.push(t.elapsed().as_secs_f64() * 1e6);
                reset(&s);
            }
            us.sort_by(f64::total_cmp);
            let pct = |p: f64| us[((us.len() - 1) as f64 * p) as usize];
            let mean = us.iter().sum::<f64>() / us.len() as f64;
            println!(
                "{}",
                json!({ "p50": pct(0.50), "p99": pct(0.99), "mean": mean })
            );
            Ok(())
        }
        Cmd::GenRate {
            rate,
            secs,
            expect_enforce,
        } => {
            let _srv = Server::start()?;
            if expect_enforce {
                wait_enforced()?;
            }
            let cpu0 = self_cpu();
            let t0 = Instant::now();
            let threads = 4u64;
            let handles: Vec<_> = (0..threads)
                .map(|_| {
                    std::thread::spawn(move || {
                        let every = Duration::from_secs_f64(threads as f64 / rate as f64);
                        let end = Instant::now() + Duration::from_secs(secs);
                        let mut next = Instant::now();
                        let (mut ok, mut err) = (0u64, 0u64);
                        while next < end {
                            match TcpStream::connect((Ipv4Addr::LOCALHOST, PORT)) {
                                Ok(s) => {
                                    ok += 1;
                                    reset(&s);
                                }
                                Err(_) => err += 1,
                            }
                            next += every;
                            if let Some(d) = next.checked_duration_since(Instant::now()) {
                                std::thread::sleep(d);
                            }
                        }
                        (ok, err)
                    })
                })
                .collect();
            let (mut ok, mut err) = (0, 0);
            for h in handles {
                let (o, e) = h.join().map_err(|_| anyhow::anyhow!("generator thread"))?;
                ok += o;
                err += e;
            }
            let wall = t0.elapsed().as_secs_f64();
            println!(
                "{}",
                json!({
                    "achieved_rate": ok as f64 / wall,
                    "errors": err,
                    "cpu_pct": (self_cpu() - cpu0) / wall * 100.0,
                })
            );
            Ok(())
        }
    }
}

/// Closes with RST (SO_LINGER 0): no TIME_WAIT, so high rates never run out of ports.
fn reset(s: &TcpStream) {
    let l = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: valid socket fd for the lifetime of `s`; `l` is a properly sized linger.
    unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const l).cast(),
            size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

/// This process's CPU time (user + system, all threads) in seconds.
fn self_cpu() -> f64 {
    // SAFETY: getrusage fills the zeroed struct; RUSAGE_SELF is always valid.
    let ru = unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut ru);
        ru
    };
    let tv = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    tv(ru.ru_utime) + tv(ru.ru_stime)
}

/// Accept threads on the bench port; connections are dropped as they come.
struct Server;
impl Server {
    fn start() -> anyhow::Result<Self> {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, PORT)).context("binding the bench port")?;
        // std listens with a backlog of 128; a full queue drops SYNs and stalls the
        // sender for a 1 s retransmit, so raise it (capped by net.core.somaxconn).
        // SAFETY: listen(2) on our own bound socket fd.
        unsafe {
            libc::listen(l.as_raw_fd(), 4096);
        }
        for _ in 0..4 {
            let l = l.try_clone()?;
            std::thread::spawn(move || {
                for c in l.incoming() {
                    drop(c);
                }
            });
        }
        Ok(Self)
    }
}

/// In enforce mode the generator's identity must be covered before measuring: a
/// port outside the policy then fails with EPERM instead of "connection refused".
fn wait_enforced() -> anyhow::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match TcpStream::connect((Ipv4Addr::LOCALHOST, PORT + 1)) {
            Err(e) if e.raw_os_error() == Some(libc::EPERM) => return Ok(()),
            _ if Instant::now() > deadline => {
                bail!("the generator was never covered by the bench policy")
            }
            _ => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

/// A running agent; stopped with SIGTERM on drop.
struct Agent(Child);
impl Drop for Agent {
    fn drop(&mut self) {
        // SAFETY: plain kill(2) on our own child's pid.
        unsafe {
            libc::kill(self.0.id() as i32, libc::SIGTERM);
        }
        let _ = self.0.wait();
    }
}

impl Agent {
    fn start(bin: &Path, mode: &str) -> anyhow::Result<Self> {
        let _ = std::fs::remove_dir_all(DIR);
        std::fs::create_dir_all(DIR)?;
        let me = std::fs::canonicalize(std::env::current_exe()?)?;
        std::fs::write(
            format!("{DIR}/policy.yaml"),
            format!(
                "apiVersion: nexwarden/v1\nkind: Policy\nmetadata: {{ name: bench }}\ndefaultAction: allow\nrules:\n  - name: generator\n    selector: {{ exe: \"{}\" }}\n    network:\n      - {{ protocol: tcp, cidr: 127.0.0.1/32, ports: [{PORT}, {METRICS_PORT}] }}\n      - {{ direction: inbound, protocol: tcp, cidr: 127.0.0.1/32, ports: [{PORT}] }}\n",
                me.display()
            ),
        )?;
        std::fs::write(
            format!("{DIR}/config.toml"),
            format!(
                "[agent]\nmode = \"{mode}\"\nstate_dir = \"{DIR}/state\"\npin_dir = \"{PIN_DIR}\"\nmetrics_interval_secs = 0\n\
                 [policy]\npath = \"{DIR}/policy.yaml\"\n[api]\nsocket = \"{DIR}/api.sock\"\n\
                 [dns]\nresolve = false\n[metrics]\nenabled = true\nlisten = \"{METRICS}\"\n"
            ),
        )?;
        let log = std::fs::File::create(format!("{DIR}/agent.log"))?;
        let child = Command::new(bin)
            .arg("--config")
            .arg(format!("{DIR}/config.toml"))
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .with_context(|| format!("starting {}", bin.display()))?;
        let agent = Self(child);
        let deadline = Instant::now() + Duration::from_secs(60);
        while metrics().is_err() {
            ensure!(
                Instant::now() < deadline,
                "agent never served metrics; log: {DIR}/agent.log"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
        Ok(agent)
    }

    fn pid(&self) -> u32 {
        self.0.id()
    }
}

/// The agent's Prometheus page.
fn metrics() -> anyhow::Result<String> {
    let addr: SocketAddr = METRICS.parse()?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(1))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    write!(s, "GET /metrics HTTP/1.0\r\nHost: {METRICS}\r\n\r\n")?;
    let mut body = String::new();
    s.read_to_string(&mut body)?;
    ensure!(
        body.starts_with("HTTP/1.") && body.contains(" 200 "),
        "metrics: {body:.80}"
    );
    Ok(body)
}

/// Sum of every sample of `name` on the metrics page.
fn metric_sum(page: &str, name: &str) -> f64 {
    page.lines()
        .filter(|l| l.starts_with(name) && l[name.len()..].starts_with([' ', '{']))
        .filter_map(|l| l.rsplit(' ').next()?.parse::<f64>().ok())
        .sum()
}

/// utime + stime of `pid` in seconds.
fn proc_cpu(pid: u32) -> anyhow::Result<f64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // Fields after the ")" that closes comm: state is field 3, utime 14, stime 15.
    let rest = stat.rsplit_once(')').context("stat")?.1;
    let f: Vec<&str> = rest.split_whitespace().collect();
    let ticks: f64 =
        f.get(11).context("utime")?.parse::<f64>()? + f.get(12).context("stime")?.parse::<f64>()?;
    // SAFETY: sysconf has no preconditions.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    Ok(ticks / hz)
}

/// VmRSS and VmHWM of `pid` in MiB.
fn proc_mem(pid: u32) -> anyhow::Result<(f64, f64)> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
    let kb = |key: &str| -> anyhow::Result<f64> {
        let l = status
            .lines()
            .find(|l| l.starts_with(key))
            .with_context(|| key.to_owned())?;
        Ok(l.split_whitespace()
            .nth(1)
            .context("value")?
            .parse::<f64>()?
            / 1024.0)
    };
    Ok((kb("VmRSS:")?, kb("VmHWM:")?))
}

/// Runs this binary's generator subcommand and parses its JSON line.
fn generator(args: &[String]) -> anyhow::Result<Value> {
    let out = Command::new(std::env::current_exe()?)
        .args(args)
        .stderr(Stdio::inherit())
        .output()?;
    ensure!(
        out.status.success(),
        "generator {args:?} failed: {}",
        out.status
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

/// One load step's runs merged: every number is the median over the runs.
fn median_step(runs: &[Value]) -> Value {
    fn merge(runs: &[&Value]) -> Value {
        let Some(&first) = runs.first() else {
            return Value::Null;
        };
        match first {
            Value::Object(m) => Value::Object(
                m.keys()
                    .map(|k| {
                        let vals: Vec<&Value> = runs.iter().map(|r| &r[k.as_str()]).collect();
                        (k.clone(), merge(&vals))
                    })
                    .collect(),
            ),
            // Equal everywhere (the rate): keep it as it is.
            Value::Number(_) if runs.iter().all(|r| *r == first) => first.clone(),
            Value::Number(_) => json!(median(runs.iter().filter_map(|r| r.as_f64()).collect())),
            other => other.clone(),
        }
    }
    merge(&runs.iter().collect::<Vec<_>>())
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v.get(v.len() / 2).copied().unwrap_or(f64::NAN)
}

fn host() -> Value {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let cpuinfo = read("/proc/cpuinfo");
    let cpu = cpuinfo
        .lines()
        .find_map(|l| l.strip_prefix("model name"))
        .map(|l| l.trim_start_matches([' ', '\t', ':']).to_owned());
    let mem_gib = read("/proc/meminfo")
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|l| l.split_whitespace().next()?.parse::<f64>().ok())
        .map(|kb| (kb / 1024.0 / 1024.0 * 10.0).round() / 10.0);
    json!({
        "cpu": cpu,
        "cpus": std::thread::available_parallelism().map(|n| n.get()).ok(),
        "mem_gib": mem_gib,
        "kernel": read("/proc/sys/kernel/osrelease").trim(),
        "hypervisor": cpuinfo.contains(" hypervisor"),
    })
}

fn run(
    agents: &[(String, PathBuf)],
    rounds: usize,
    samples: usize,
    rates: &[u64],
    secs: u64,
    modes: &[String],
) -> anyhow::Result<Value> {
    let mut lat: std::collections::BTreeMap<String, Vec<Value>> = Default::default();
    let latency = |enforce: bool| {
        let mut a = vec![
            "gen-latency".to_owned(),
            "--samples".into(),
            samples.to_string(),
        ];
        if enforce {
            a.push("--expect-enforce".into());
        }
        generator(&a)
    };
    // Interleaved rounds: none, then each agent in each mode, so drift on the
    // machine hits every configuration alike.
    for round in 1..=rounds {
        eprintln!("bench: latency round {round}/{rounds}");
        lat.entry("none".into()).or_default().push(latency(false)?);
        for (name, bin) in agents {
            for mode in modes.iter().map(String::as_str) {
                let _a = Agent::start(bin, mode)?;
                std::thread::sleep(Duration::from_secs(1));
                lat.entry(format!("{name}/{mode}"))
                    .or_default()
                    .push(latency(mode == "enforce")?);
            }
        }
    }
    let latency_us: serde_json::Map<String, Value> = lat
        .into_iter()
        .map(|(k, runs)| {
            let m = |f: &str| median(runs.iter().filter_map(|r| r[f].as_f64()).collect());
            let each = |f: &str| runs.iter().map(|r| r[f].clone()).collect::<Vec<_>>();
            (
                k,
                // `rounds`: the per-round figures, for the gate's overlap check.
                json!({ "p50": m("p50"), "p99": m("p99"), "mean": m("mean"),
                        "rounds": { "p50": each("p50"), "p99": each("p99") } }),
            )
        })
        .collect();

    let mut load = Vec::new();
    let step = |agent: Option<(&str, &Path, &str)>, rate: u64| -> anyhow::Result<Value> {
        let mut args = vec![
            "gen-rate".to_owned(),
            "--rate".into(),
            rate.to_string(),
            "--secs".into(),
            secs.to_string(),
        ];
        let Some((name, bin, mode)) = agent else {
            let g = generator(&args)?;
            return Ok(json!({ "config": "none", "rate": rate, "generator": g }));
        };
        if mode == "enforce" {
            args.push("--expect-enforce".into());
        }
        let a = Agent::start(bin, mode)?;
        std::thread::sleep(Duration::from_secs(1));
        let before = metrics()?;
        let cpu0 = proc_cpu(a.pid())?;
        let t0 = Instant::now();
        let g = generator(&args)?;
        let agent_cpu = (proc_cpu(a.pid())? - cpu0) / t0.elapsed().as_secs_f64() * 100.0;
        // Let the pipeline drain what the step queued before reading counters.
        std::thread::sleep(Duration::from_secs(1));
        let after = metrics()?;
        let d = |n: &str| metric_sum(&after, n) - metric_sum(&before, n);
        let (rss, hwm) = proc_mem(a.pid())?;
        Ok(json!({
            "config": format!("{name}/{mode}"),
            "rate": rate,
            "generator": g,
            "agent_cpu_pct": agent_cpu,
            "agent_rss_mib": rss,
            "agent_peak_rss_mib": hwm,
            "events": d("nexwarden_events_total"),
            "sampled": d("nexwarden_events_sampled_total"),
            "ringbuf_dropped": d("nexwarden_ringbuf_dropped_total"),
            "pipeline_dropped": d("nexwarden_pipeline_dropped_total"),
        }))
    };
    // Rounds again, interleaved; each figure is the median over rounds (one load
    // step on a shared machine is too noisy to compare at 10%).
    let mut steps: Vec<Vec<Value>> = Vec::new();
    for round in 1..=rounds {
        let mut i = 0;
        for &rate in rates {
            eprintln!("bench: load {rate}/s, round {round}/{rounds}");
            let mut add = |v: Value| {
                if steps.len() <= i {
                    steps.push(Vec::new());
                }
                if let Some(s) = steps.get_mut(i) {
                    s.push(v);
                }
                i += 1;
            };
            add(step(None, rate)?);
            for (name, bin) in agents {
                for mode in modes.iter().map(String::as_str) {
                    add(step(Some((name, bin, mode)), rate)?);
                }
            }
        }
    }
    for runs in &steps {
        let mut m = median_step(runs);
        let each = |f: &str| runs.iter().map(|r| r[f].clone()).collect::<Vec<_>>();
        m["rounds"] = json!({ "agent_cpu_pct": each("agent_cpu_pct"), "agent_peak_rss_mib": each("agent_peak_rss_mib") });
        load.push(m);
    }
    Ok(json!({
        "host": host(),
        "settings": { "rounds": rounds, "samples": samples, "secs": secs, "rates": rates, "modes": modes },
        "latency_us": latency_us,
        "load": load,
    }))
}

/// Markdown tables of a results file.
fn report(r: &Value) -> String {
    let mut s = String::new();
    let h = &r["host"];
    s.push_str(&format!(
        "Host: {} ({} CPUs, {} GiB, kernel {}{}).\n\n",
        h["cpu"].as_str().unwrap_or("?"),
        h["cpus"],
        h["mem_gib"],
        h["kernel"].as_str().unwrap_or("?"),
        if h["hypervisor"] == true {
            ", virtualized"
        } else {
            ""
        }
    ));
    s.push_str("### connect() latency (µs, median of rounds)\n\n| Configuration | p50 | p99 | mean | p50 overhead | p99 overhead |\n|---|---|---|---|---|---|\n");
    let lat = &r["latency_us"];
    let none = &lat["none"];
    if let Some(m) = lat.as_object() {
        for (k, v) in m {
            let f = |x: &Value| x.as_f64().unwrap_or(f64::NAN);
            s.push_str(&format!(
                "| {k} | {:.1} | {:.1} | {:.1} | {:+.1} | {:+.1} |\n",
                f(&v["p50"]),
                f(&v["p99"]),
                f(&v["mean"]),
                f(&v["p50"]) - f(&none["p50"]),
                f(&v["p99"]) - f(&none["p99"]),
            ));
        }
    }
    s.push_str("\n### Load\n\n| Configuration | Target /s | Achieved /s | Agent CPU % | Generator CPU % | Agent RSS MiB | Events | Sampled | Ring buffer drops | Pipeline drops |\n|---|---|---|---|---|---|---|---|---|---|\n");
    for l in r["load"].as_array().into_iter().flatten() {
        let n = |x: &Value, d: usize| x.as_f64().map_or("-".to_owned(), |v| format!("{v:.d$}"));
        s.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            l["config"].as_str().unwrap_or("?"),
            l["rate"],
            n(&l["generator"]["achieved_rate"], 0),
            n(&l["agent_cpu_pct"], 1),
            n(&l["generator"]["cpu_pct"], 1),
            n(&l["agent_rss_mib"], 1),
            n(&l["events"], 0),
            n(&l["sampled"], 0),
            n(&l["ringbuf_dropped"], 0),
            n(&l["pipeline_dropped"], 0),
        ));
    }
    s
}

/// Metrics compared between `head` and `base`, with the absolute change below
/// which a difference counts as noise (shared CI machines jitter by about that).
///
/// A metric fails only if its median is worse by more than `max_pct` and the
/// floor, and every round of head is worse than every round of base. Public
/// runners moved the medians of an unchanged agent by 12% between modes of one
/// run (PR #14), but interleaved rounds of a real regression do not overlap.
fn compare(r: &Value, max_pct: f64) -> (Vec<String>, usize) {
    struct Check {
        name: String,
        head: f64,
        base: f64,
        floor: f64,
        head_rounds: Vec<f64>,
        base_rounds: Vec<f64>,
    }
    let nums = |v: &Value| -> Vec<f64> {
        v.as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_f64)
            .collect()
    };
    let mut checks: Vec<Check> = Vec::new();
    let lat = &r["latency_us"];
    let over = |cfg: &str, f: &str| {
        lat[cfg][f].as_f64().unwrap_or(f64::NAN) - lat["none"][f].as_f64().unwrap_or(f64::NAN)
    };
    // Overhead per round: each round measured `none` and the agent back to back.
    let over_rounds = |cfg: &str, f: &str| -> Vec<f64> {
        let none = nums(&lat["none"]["rounds"][f]);
        let a = nums(&lat[cfg]["rounds"][f]);
        if a.len() != none.len() {
            return Vec::new();
        }
        a.iter().zip(&none).map(|(a, n)| a - n).collect()
    };
    for mode in ["audit", "enforce"] {
        for f in ["p50", "p99"] {
            let (h, b) = (format!("head/{mode}"), format!("base/{mode}"));
            checks.push(Check {
                name: format!("{mode} connect() {f} overhead µs"),
                head: over(&h, f),
                base: over(&b, f),
                // The tail jitters more: in one CI run the unchanged base agent's
                // p99 overhead differed by 2.4 µs between its audit and enforce runs.
                floor: if f == "p99" { 5.0 } else { 2.0 },
                head_rounds: over_rounds(&h, f),
                base_rounds: over_rounds(&b, f),
            });
        }
    }
    let load: Vec<&Value> = r["load"].as_array().into_iter().flatten().collect();
    let find = |cfg: &str, rate: &Value| {
        load.iter()
            .find(|l| l["config"] == cfg && &l["rate"] == rate)
    };
    for l in load
        .iter()
        .filter(|l| l["config"] == "head/audit" || l["config"] == "head/enforce")
    {
        let cfg = l["config"].as_str().unwrap_or("?");
        let mode = cfg.trim_start_matches("head/");
        let Some(b) = find(&format!("base/{mode}"), &l["rate"]) else {
            continue;
        };
        // CPU at 10,000/s swung by 2-3 points between head and base with an
        // identical agent binary (PR #4, three runs; base itself ranged 14-33%).
        for (field, floor) in [("agent_cpu_pct", 5.0), ("agent_peak_rss_mib", 2.0)] {
            checks.push(Check {
                name: format!("{mode} {}/s {field}", l["rate"]),
                head: l[field].as_f64().unwrap_or(f64::NAN),
                base: b[field].as_f64().unwrap_or(f64::NAN),
                floor,
                head_rounds: nums(&l["rounds"][field]),
                base_rounds: nums(&b["rounds"][field]),
            });
        }
    }
    let mut failed = 0;
    let lines = checks
        .into_iter()
        .map(|c| {
            let worse = c.head > c.base * (1.0 + max_pct / 100.0) && c.head - c.base > c.floor;
            // Without per-round figures (an older results file) the medians decide.
            let apart = c.head_rounds.is_empty()
                || c.base_rounds.is_empty()
                || c.head_rounds.iter().copied().fold(f64::INFINITY, f64::min)
                    > c.base_rounds
                        .iter()
                        .copied()
                        .fold(f64::NEG_INFINITY, f64::max);
            let bad = worse && apart;
            failed += usize::from(bad);
            format!(
                "{} {}: base {:.2} -> head {:.2} ({:+.1}%)",
                match (bad, worse) {
                    (true, _) => "REGRESSION",
                    (false, true) => "noise (rounds overlap)",
                    (false, false) => "ok",
                },
                c.name,
                c.base,
                c.head,
                (c.head - c.base) / c.base.abs().max(f64::EPSILON) * 100.0
            )
        })
        .collect();
    (lines, failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_steps_merge_to_medians() {
        let runs = [
            json!({ "config": "head/audit", "rate": 1000, "agent_cpu_pct": 3.0, "generator": { "cpu_pct": 9.0 } }),
            json!({ "config": "head/audit", "rate": 1000, "agent_cpu_pct": 9.0, "generator": { "cpu_pct": 7.0 } }),
            json!({ "config": "head/audit", "rate": 1000, "agent_cpu_pct": 4.0, "generator": { "cpu_pct": 8.0 } }),
        ];
        let m = median_step(&runs);
        assert_eq!(m["config"], "head/audit");
        assert_eq!(m["rate"], 1000);
        assert_eq!(m["agent_cpu_pct"], 4.0);
        assert_eq!(m["generator"]["cpu_pct"], 8.0);
    }

    fn results(head_p50: f64, head_cpu: f64) -> Value {
        json!({
            "latency_us": {
                "none": { "p50": 10.0, "p99": 20.0 },
                "base/audit": { "p50": 14.0, "p99": 26.0 },
                "base/enforce": { "p50": 15.0, "p99": 27.0 },
                "head/audit": { "p50": head_p50, "p99": 26.0 },
                "head/enforce": { "p50": 15.0, "p99": 27.0 },
            },
            "load": [
                { "config": "base/audit", "rate": 1000, "agent_cpu_pct": 10.0, "agent_peak_rss_mib": 40.0 },
                { "config": "head/audit", "rate": 1000, "agent_cpu_pct": head_cpu, "agent_peak_rss_mib": 40.0 },
            ],
        })
    }

    #[test]
    fn compare_flags_only_real_regressions() {
        // Same numbers: nothing fails.
        assert_eq!(compare(&results(14.0, 10.0), 10.0).1, 0);
        // Overhead 4 -> 7 µs: +75% and over the 2 µs floor.
        assert_eq!(compare(&results(17.0, 10.0), 10.0).1, 1);
        // Overhead 4 -> 5 µs: +25% but under the floor (noise).
        assert_eq!(compare(&results(15.0, 10.0), 10.0).1, 0);
        // CPU 10 -> 15.5 %: +55% and 5.5 points.
        assert_eq!(compare(&results(14.0, 15.5), 10.0).1, 1);
        // CPU 10 -> 14.5 %: +45% but under the 5-point floor (noise).
        assert_eq!(compare(&results(14.0, 14.5), 10.0).1, 0);
        // CPU 10 -> 10.9 %: under 10%.
        assert_eq!(compare(&results(14.0, 10.9), 10.0).1, 0);
    }

    #[test]
    fn compare_needs_rounds_apart() {
        let with_rounds = |head: [f64; 3], base: [f64; 3]| {
            json!({
                "latency_us": {
                    "none": { "p50": 10.0, "p99": 20.0, "rounds": { "p50": [10.0, 10.0, 10.0], "p99": [20.0, 20.0, 20.0] } },
                    "base/audit": { "p50": base[1], "p99": 26.0, "rounds": { "p50": base, "p99": [26.0, 26.0, 26.0] } },
                    "head/audit": { "p50": head[1], "p99": 26.0, "rounds": { "p50": head, "p99": [26.0, 26.0, 26.0] } },
                },
                "load": [],
            })
        };
        // Medians 32 -> 36 µs (+4 µs, +17%), but one head round beat a base round.
        assert_eq!(
            compare(&with_rounds([31.0, 36.0, 40.0], [30.0, 32.0, 33.0]), 10.0).1,
            0
        );
        // The same medians with every head round worse: a regression.
        assert_eq!(
            compare(&with_rounds([34.0, 36.0, 40.0], [30.0, 32.0, 33.0]), 10.0).1,
            1
        );
        // Rounds apart but the medians within 10% and the floor: not a regression.
        assert_eq!(
            compare(&with_rounds([33.5, 33.5, 33.5], [32.0, 32.0, 33.0]), 10.0).1,
            0
        );
    }

    #[test]
    fn sums_metric_samples() {
        let page = "# HELP x\nnexwarden_events_total{kind=\"exec\"} 3\nnexwarden_events_total{kind=\"connect\"} 7\nnexwarden_events_total_other 100\n";
        assert_eq!(metric_sum(page, "nexwarden_events_total"), 10.0);
    }
}
