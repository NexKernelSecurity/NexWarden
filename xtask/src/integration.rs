// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Host integration test for the kernel side and nexwardend. Needs root and a real
//! kernel: run it in a VM (`cargo xtask vm-test`) or a privileged container. The
//! enforcement phase switches the whole host to enforce mode with an empty policy
//! for a few seconds; nexwardend classifies every process it can, so classified
//! processes other than the probe are denied during that window too.
//!
//! 1. Attribution: `curl https://1.1.1.1` and `nc -u 8.8.8.8 53` must each produce a
//!    connect event carrying the right tgid, comm and destination.
//! 2. Alerts, export and metrics: each built-in detection fires on real events,
//!    alerts reach a file sink and a signed webhook, and `/metrics` counts them.
//! 3. Enforcement: a classified Python process (identity 4242) is denied without a
//!    rule, allowed by a matching /24 rule, denied by a non-matching rule, and
//!    allowed-but-flagged in audit mode.
//! 4. Learn -> generate -> enforce with the CLI.
//! 5. `dns:` rules: an answer a process reads (kernel recvmsg hook + sniffer)
//!    opens the name's addresses for that process's identity only; with
//!    `dns.resolve` the agent's own resolution opens them for every selected one.
//! 6. Control plane: `policy apply` twice, `policy rollback`, `mode`, read-only
//!    access for the nexwarden group, root-only mutations, and the audit log.
//!
//! Events carry host (initial PID namespace) tgids, and the test may itself run in a
//! child PID namespace (containers, WSL2). So it never trusts its own view of PIDs:
//! it learns its host tgid from a marker connect, then finds each child's host tgid
//! from the Exec event whose ppid is that tgid.

use std::{
    io::{BufRead as _, BufReader, Write as _},
    net::UdpSocket,
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::mpsc::{Receiver, channel},
    time::{Duration, Instant},
};

use anyhow::{Context as _, bail, ensure};
use aya::maps::{Array, HashMap, LpmTrie, Map, MapData, lpm_trie::Key};
use nexwarden_common::{
    Config, PolicyKey, action, direction, ipv4_mapped, ipv4_prefix, maps, mode, proto,
};
use serde_json::Value;

const PIN_DIR: &str = "/sys/fs/bpf/nexwarden-it";
const IDENTITY_ID: u64 = 4242;
const EPERM: &str = "1";
const T: Duration = Duration::from_secs(15);
const DIR: &str = "/tmp/nexwarden-it";
/// Group with read-only API access.
const GROUP: &str = "nexwarden";

fn config_toml(mode: &str) -> String {
    config_toml_dns(mode, true)
}

fn config_toml_dns(mode: &str, resolve: bool) -> String {
    format!(
        "[agent]\nmode = \"{mode}\"\nstate_dir = \"{DIR}/state\"\npin_dir = \"{PIN_DIR}\"\n\
         [sink]\nstdout_events = true\n[policy]\npath = \"{DIR}/policy.yaml\"\n[api]\nsocket = \"{DIR}/api.sock\"\n\
         [dns]\nresolve = {resolve}\n\
         [metrics]\nenabled = true\nlisten = \"127.0.0.1:{METRICS_PORT}\"\nmap_usage_interval_secs = 1\n\
         [alerts]\nthreat_intel_file = \"{DIR}/intel.txt\"\n\
         [[sink.file]]\nname = \"it-file\"\npath = \"{DIR}/export/events.jsonl\"\n\
         events = [\"exec\", \"exit\", \"connect\", \"alert\"]\nflush_ms = 100\n\
         [[sink.webhook]]\nname = \"it-hook\"\nurl = \"http://127.0.0.1:{HOOK_PORT}/hook\"\n\
         secret_file = \"{DIR}/hook.secret\"\nevents = [\"alert\"]\nflush_ms = 100\n"
    )
}

/// Prometheus endpoint and webhook receiver of the integration phase.
const METRICS_PORT: u16 = 19475;
const HOOK_PORT: u16 = 19476;
/// Threat-intel range (TEST-NET-1) for the `threat_intel` rule.
const INTEL_NET: &str = "192.0.2.0/24";

/// One webhook request: (lowercase headers, body).
type Hook = (Vec<(String, String)>, Vec<u8>);

/// A minimal HTTP/1.1 receiver for the webhook sink, answering 200 to everything.
fn hook_receiver() -> anyhow::Result<std::sync::Arc<std::sync::Mutex<Vec<Hook>>>> {
    use std::io::Read as _;
    let l =
        std::net::TcpListener::bind(("127.0.0.1", HOOK_PORT)).context("webhook receiver port")?;
    let got = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let all = std::sync::Arc::clone(&got);
    std::thread::spawn(move || {
        for conn in l.incoming().map_while(Result::ok) {
            let got = std::sync::Arc::clone(&all);
            std::thread::spawn(move || -> std::io::Result<()> {
                let mut w = conn.try_clone()?;
                let mut r = BufReader::new(conn);
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line)? == 0 {
                        return Ok(());
                    }
                    let mut headers = Vec::new();
                    loop {
                        let mut h = String::new();
                        r.read_line(&mut h)?;
                        let h = h.trim_end();
                        if h.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = h.split_once(':') {
                            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
                        }
                    }
                    let len = headers
                        .iter()
                        .find(|(k, _)| k == "content-length")
                        .and_then(|(_, v)| v.parse().ok())
                        .unwrap_or(0);
                    let mut body = vec![0u8; len];
                    r.read_exact(&mut body)?;
                    if let Ok(mut g) = got.lock() {
                        g.push((headers, body));
                    }
                    w.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")?;
                }
            });
        }
    });
    Ok(got)
}

/// Value of the series `series` (name plus labels, exactly as exposed).
fn metric(text: &str, series: &str) -> Option<f64> {
    text.lines()
        .find_map(|l| l.strip_prefix(series)?.strip_prefix(' '))
        .and_then(|v| v.trim().parse().ok())
}

/// Writes the config and sends SIGHUP.
fn reload(agent_pid: u32, toml: &str) -> anyhow::Result<()> {
    std::fs::write(format!("{DIR}/config.toml"), toml)?;
    ensure!(
        Command::new("kill")
            .args(["-HUP", &agent_pid.to_string()])
            .status()?
            .success(),
        "SIGHUP failed"
    );
    Ok(())
}

/// Runs the CLI against the agent: (exit code, stdout + stderr).
fn nexwarden(cli: &Path, args: &[&str]) -> anyhow::Result<(i32, String)> {
    let o = Command::new(cli)
        .arg("--socket")
        .arg(format!("{DIR}/api.sock"))
        .args(args)
        .output()
        .context("running nexwarden")?;
    Ok((
        o.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    ))
}

/// Polls `nexwarden status` until `pred` holds.
fn status(cli: &Path, pred: &dyn Fn(&Value) -> bool) -> anyhow::Result<Value> {
    let deadline = Instant::now() + T;
    loop {
        let (rc, out) = nexwarden(cli, &["--json", "status"])?;
        if rc == 0
            && let Ok(v) = serde_json::from_str::<Value>(&out)
            && pred(&v)
        {
            return Ok(v);
        }
        ensure!(
            Instant::now() < deadline,
            "agent status never matched: {out}"
        );
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// Kills the child on drop so a failed assertion never leaves anything running.
pub(crate) struct Guard(pub(crate) Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let _ = self.0.wait();
    }
}

pub(crate) fn effective_uid() -> anyhow::Result<u32> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let line = status
        .lines()
        .find(|l| l.starts_with("Uid:"))
        .context("no Uid line")?;
    Ok(line.split_whitespace().nth(2).context("no euid")?.parse()?)
}

/// Entry point: re-executes itself under sudo if needed.
/// Phases of the integration test, in the order they run (`--phase` picks some).
pub const PHASES: [&str; 6] = [
    "attribution",
    "alerts",
    "enforcement",
    "learn-generate-enforce",
    "dns",
    "control-plane",
];

/// What to run and where to write the compatibility report.
pub struct Opts {
    /// Phases to run (empty: all).
    pub phases: Vec<String>,
    /// Write a JSON report (kernel, features, per-phase results) here.
    pub report: Option<PathBuf>,
    /// Name of the platform in the report, e.g. "Ubuntu 24.04".
    pub label: String,
}

pub fn run(agent: &Path, cli: &Path, o: &Opts) -> anyhow::Result<()> {
    if let Some(bad) = o.phases.iter().find(|p| !PHASES.contains(&p.as_str())) {
        bail!("unknown phase {bad}; phases: {}", PHASES.join(", "));
    }
    if effective_uid()? != 0 {
        let me = std::env::current_exe()?;
        let mut sudo = Command::new("sudo");
        sudo.arg("-E")
            .arg(me)
            .args(["integration-test", "--no-build", "--agent"])
            .arg(agent)
            .arg("--cli")
            .arg(cli)
            .args(["--label", &o.label]);
        for p in &o.phases {
            sudo.args(["--phase", p]);
        }
        if let Some(r) = &o.report {
            sudo.arg("--report").arg(std::path::absolute(r)?);
        }
        let status = sudo.status().context("spawning sudo")?;
        ensure!(status.success(), "integration test failed");
        return Ok(());
    }
    mount_bpffs()?;
    let _ = std::fs::remove_dir_all(DIR);
    std::fs::create_dir_all(DIR)?;
    // Read-only API access is for this group (the agent looks it up at start).
    let _ = Command::new("groupadd").args(["-f", GROUP]).status();
    std::fs::write(format!("{DIR}/config.toml"), config_toml("audit"))?;
    std::fs::write(
        format!("{DIR}/intel.txt"),
        format!(
            "# test feed
{INTEL_NET}
"
        ),
    )?;
    std::fs::write(
        format!("{DIR}/hook.secret"),
        "it-secret
",
    )?;
    let hooks = hook_receiver()?;
    let mut report = Report::new(&o.label);
    let started = start_agent(agent).and_then(|(agent, events)| {
        let me = Events {
            rx: events,
            host_tgid: 0,
        }
        .with_host_tgid()?;
        Ok((agent, me))
    });
    let (agent, me) = match started {
        Ok(s) => s,
        Err(e) => {
            report.phase("start", &Err(e));
            return report.finish(o.report.as_deref());
        }
    };
    if let Ok(v) = status(cli, &|_| true) {
        report.kernel_info(&v);
    }
    let pid = agent.0.id();
    let selected = |name: &str| o.phases.is_empty() || o.phases.iter().any(|p| p == name);
    // A failed phase restores what it changed, so the next ones still run and the
    // report shows every result.
    for name in PHASES.into_iter().filter(|n| selected(n)) {
        println!("--- phase {name}");
        let r = match name {
            "attribution" => me.attribution(),
            "alerts" => me.alerts_export_metrics(&hooks),
            "enforcement" => me.enforcement(),
            "learn-generate-enforce" => me.learn_generate_enforce(pid, cli),
            "dns" => me.dns_rules(pid, cli),
            _ => control_plane(cli),
        };
        if let Err(e) = &r {
            println!("FAIL phase {name}: {e:#}");
        }
        report.phase(name, &r);
    }
    drop(agent);
    let leftover = if Path::new(PIN_DIR).join(maps::POLICY_0).exists() {
        Err(anyhow::anyhow!("agent left pinned maps behind"))
    } else {
        Ok(())
    };
    report.phase("clean-exit", &leftover);
    report.finish(o.report.as_deref())?;
    println!("integration test: all checks passed");
    Ok(())
}

/// Compatibility report of one run (docs/COMPATIBILITY.md is built from these).
struct Report(Value);

impl Report {
    fn new(label: &str) -> Self {
        let read = |p: &str| std::fs::read_to_string(p).map(|s| s.trim().to_owned()).ok();
        let os = read("/etc/os-release").and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("PRETTY_NAME="))
                .map(|v| v.trim_matches('"').to_owned())
        });
        Self(serde_json::json!({
            "label": label,
            "kernel": read("/proc/sys/kernel/osrelease"),
            "os": os,
            "btf": Path::new("/sys/kernel/btf/vmlinux").exists(),
            "lsm": read("/sys/kernel/security/lsm"),
            "phases": [],
        }))
    }

    fn kernel_info(&mut self, status: &Value) {
        self.0["features"] = status["kernel"]["features"].clone();
        self.0["programs"] = status["programs"].clone();
    }

    fn phase(&mut self, name: &str, r: &anyhow::Result<()>) {
        let entry = match r {
            Ok(()) => serde_json::json!({ "name": name, "result": "pass" }),
            Err(e) => {
                serde_json::json!({ "name": name, "result": "fail", "detail": format!("{e:#}") })
            }
        };
        if let Some(p) = self.0["phases"].as_array_mut() {
            p.push(entry);
        }
    }

    /// Writes the report and fails if any phase failed.
    fn finish(mut self, path: Option<&Path>) -> anyhow::Result<()> {
        let failed: Vec<String> = self.0["phases"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["result"] == "fail")
            .filter_map(|p| p["name"].as_str().map(str::to_owned))
            .collect();
        self.0["result"] = if failed.is_empty() { "pass" } else { "fail" }.into();
        if let Some(path) = path {
            std::fs::write(path, serde_json::to_string_pretty(&self.0)?)
                .with_context(|| format!("writing {}", path.display()))?;
        }
        ensure!(failed.is_empty(), "failed phases: {}", failed.join(", "));
        Ok(())
    }
}

pub(crate) fn mount_bpffs() -> anyhow::Result<()> {
    let mounts = std::fs::read_to_string("/proc/mounts")?;
    if !mounts
        .lines()
        .any(|l| l.split_whitespace().nth(1) == Some("/sys/fs/bpf"))
    {
        let ok = Command::new("mount")
            .args(["-t", "bpf", "bpf", "/sys/fs/bpf"])
            .status()?
            .success();
        ensure!(ok, "mounting bpffs at /sys/fs/bpf failed");
    }
    Ok(())
}

fn start_agent(agent: &Path) -> anyhow::Result<(Guard, Receiver<Value>)> {
    start_agent_with(agent, Path::new(&format!("{DIR}/config.toml")))
}

/// Starts the agent with `config` and waits until it is ready; its stdout events
/// arrive on the receiver.
pub(crate) fn start_agent_with(
    agent: &Path,
    config: &Path,
) -> anyhow::Result<(Guard, Receiver<Value>)> {
    let mut child = Command::new(agent)
        .arg("--config")
        .arg(config)
        .stdout(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting {}", agent.display()))?;
    let stdout = child.stdout.take().context("agent stdout")?;
    let guard = Guard(child);
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        // Keep draining until EOF so the agent never sees EPIPE while shutting down.
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Ok(v) = serde_json::from_str::<Value>(&line) {
                let _ = tx.send(v);
            }
        }
    });
    let events = Events { rx, host_tgid: 0 };
    events
        .wait_for(Duration::from_secs(30), |v| v["event"] == "agent_ready")
        .context("agent never became ready")?;
    Ok((guard, events.rx))
}

pub(crate) struct Events {
    pub(crate) rx: Receiver<Value>,
    /// This process's tgid as the kernel reports it.
    pub(crate) host_tgid: u64,
}

fn connect_event(v: &Value, tgid: u64, remote: &str, protocol: &str) -> bool {
    v["event"] == "connect"
        && v["tgid"] == tgid
        && v["remote"] == remote
        && v["protocol"] == protocol
        && v["direction"] == "outbound"
}

impl Events {
    /// Next event matching `pred`, skipping others, or an error after `timeout`.
    pub(crate) fn wait_for(
        &self,
        timeout: Duration,
        pred: impl Fn(&Value) -> bool,
    ) -> anyhow::Result<Value> {
        let deadline = Instant::now() + timeout;
        let verbose = std::env::var_os("NW_IT_VERBOSE").is_some();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.rx.recv_timeout(left) {
                Ok(v) if pred(&v) => return Ok(v),
                Ok(v) if verbose => eprintln!("skip {v}"),
                Ok(_) => {}
                Err(_) => bail!("timed out after {timeout:?}"),
            }
        }
    }

    /// Learns our host tgid from a UDP connect to a port nobody else uses.
    fn with_host_tgid(mut self) -> anyhow::Result<Self> {
        let port = 40000 + (std::process::id() % 20000) as u16;
        let sock = UdpSocket::bind("127.0.0.1:0")?;
        sock.connect(("127.0.0.1", port))?;
        let remote = format!("127.0.0.1:{port}");
        let ev = self
            .wait_for(T, |v| {
                v["event"] == "connect" && v["remote"] == remote.as_str() && v["protocol"] == "udp"
            })
            .context("no event for the marker connect")?;
        self.host_tgid = ev["tgid"].as_u64().context("marker tgid")?;
        println!(
            "ok  marker connect: this test runs as host tgid {}",
            self.host_tgid
        );
        Ok(self)
    }

    /// Spawns `cmd` and returns it with its host tgid (from its Exec event).
    fn spawn(&self, cmd: &mut Command, comm: &str) -> anyhow::Result<(Child, u64)> {
        let child = cmd.spawn().with_context(|| format!("running {comm}"))?;
        let me = self.host_tgid;
        let ev = self
            .wait_for(T, |v| {
                v["event"] == "exec" && v["ppid"] == me && v["comm"] == comm
            })
            .with_context(|| format!("no exec event for {comm} with ppid {me}"))?;
        Ok((child, ev["tgid"].as_u64().context("exec tgid")?))
    }

    fn attribution(&self) -> anyhow::Result<()> {
        let mut curl = Command::new("curl");
        curl.args([
            "-sS",
            "-o",
            "/dev/null",
            "--max-time",
            "10",
            "https://1.1.1.1",
        ]);
        let (child, tgid) = self.spawn(&mut curl, "curl")?;
        let _curl = Guard(child);
        let ev = self
            .wait_for(T, |v| connect_event(v, tgid, "1.1.1.1:443", "tcp"))
            .with_context(|| format!("no connect event for curl (tgid {tgid}) -> 1.1.1.1:443"))?;
        ensure!(
            ev["comm"] == "curl" && ev["hook"] == "connect4",
            "curl event: {ev}"
        );
        ensure!(
            ev["exe"].as_str().is_some_and(|e| e.ends_with("/curl")),
            "curl exe: {ev}"
        );
        ensure!(ev["ppid"] == self.host_tgid, "curl ppid: {ev}");
        println!("ok  curl https://1.1.1.1  -> {ev}");

        let mut nc = Command::new("nc");
        nc.args(["-u", "-w1", "8.8.8.8", "53"]).stdin(Stdio::null());
        let (child, tgid) = self.spawn(&mut nc, "nc")?;
        let _nc = Guard(child);
        let ev = self
            .wait_for(T, |v| connect_event(v, tgid, "8.8.8.8:53", "udp"))
            .with_context(|| format!("no connect event for nc (tgid {tgid}) -> 8.8.8.8:53"))?;
        ensure!(
            ev["comm"] == "nc" && ev["exe"].as_str().is_some_and(|e| e.contains("nc")),
            "nc event: {ev}"
        );
        println!("ok  nc -u 8.8.8.8 53      -> {ev}");
        Ok(())
    }

    /// The built-in detections fire on real kernel events (audit mode), reach the
    /// file and webhook sinks, and show up on the Prometheus endpoint.
    fn alerts_export_metrics(&self, hooks: &std::sync::Mutex<Vec<Hook>>) -> anyhow::Result<()> {
        let alert = |rule: &str, tgid: u64| -> anyhow::Result<Value> {
            let a = self
                .wait_for(T, |v| {
                    v["event"] == "alert" && v["rule"] == rule && v["tgid"] == tgid
                })
                .with_context(|| format!("no {rule} alert for tgid {tgid}"))?;
            println!("ok  alert {rule}: {}", a["summary"]);
            Ok(a)
        };
        // A server binary run from /tmp: its first outbound connection is new, and it
        // uses the network from a temporary location.
        let bin = format!("{DIR}/bin");
        std::fs::create_dir_all(&bin)?;
        let nc = String::from_utf8(
            Command::new("sh")
                .args(["-c", "command -v nc"])
                .output()?
                .stdout,
        )?;
        let sshd = format!("{bin}/sshd");
        std::fs::copy(nc.trim(), &sshd).context("copying nc")?;
        let mut cmd = Command::new(&sshd);
        cmd.args(["-u", "-w1", "127.0.0.2", "9"])
            .stdin(Stdio::null());
        let (child, tgid) = self.spawn(&mut cmd, "sshd")?;
        let _g = Guard(child);
        // Both rules fire on the same event, in rule order.
        alert("server_first_outbound", tgid)?;
        alert("temp_exe_network", tgid)?;

        // A connection to an address in the threat-intel file.
        let mut cmd = Command::new("nc");
        cmd.args(["-u", "-w1", "192.0.2.10", "9"])
            .stdin(Stdio::null());
        let (child, tgid) = self.spawn(&mut cmd, "nc")?;
        let _g = Guard(child);
        let a = alert("threat_intel", tgid)?;
        ensure!(
            a["indicator"] == "192.0.2.10" && a["severity"] == "critical",
            "{a}"
        );

        // A new listening port: the kernel's listen event, then the alert.
        let port = 19477;
        let mut cmd = Command::new("nc");
        cmd.args(["-l", "127.0.0.1", &port.to_string()])
            .stdin(Stdio::null());
        let (child, tgid) = self.spawn(&mut cmd, "nc")?;
        let _g = Guard(child);
        let local = format!("127.0.0.1:{port}");
        self.wait_for(T, |v| {
            v["event"] == "connect"
                && v["hook"] == "listen"
                && v["tgid"] == tgid
                && v["local"] == local.as_str()
        })
        .with_context(|| format!("no listen event for nc (tgid {tgid}) on {local}"))?;
        alert("new_listener", tgid)?;

        // A raw socket from a process not on the allow list.
        let mut cmd = Command::new("python3");
        cmd.args(["-c", "import socket, time; socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); time.sleep(1)"]);
        let (child, tgid) = self.spawn(&mut cmd, "python3")?;
        let _g = Guard(child);
        alert("raw_socket", tgid)?;

        // The webhook sink delivered every alert, signed.
        let rules = [
            "server_first_outbound",
            "temp_exe_network",
            "threat_intel",
            "new_listener",
            "raw_socket",
        ];
        let deadline = Instant::now() + T;
        loop {
            let got = hooks.lock().map(|h| h.clone()).unwrap_or_default();
            let alerts: Vec<Value> = got
                .iter()
                .filter_map(|(_, b)| serde_json::from_slice::<Vec<Value>>(b).ok())
                .flatten()
                .collect();
            if rules.iter().all(|r| alerts.iter().any(|a| a["rule"] == *r)) {
                let (headers, _) = &got[0];
                let h = |k: &str| {
                    headers
                        .iter()
                        .find(|(n, _)| n == k)
                        .map(|(_, v)| v.as_str())
                };
                ensure!(
                    h("x-nexwarden-signature").is_some_and(|s| s.starts_with("v1=")),
                    "{headers:?}"
                );
                ensure!(
                    h("x-nexwarden-schema").is_some_and(|s| s.starts_with("native/1.")),
                    "{headers:?}"
                );
                ensure!(
                    alerts.iter().all(|a| a["event"] == "alert"),
                    "only alerts go to the webhook"
                );
                println!(
                    "ok  webhook sink: {} requests, {} alerts, signed",
                    got.len(),
                    alerts.len()
                );
                break;
            }
            ensure!(
                Instant::now() < deadline,
                "webhook got {} alerts: {alerts:?}",
                alerts.len()
            );
            std::thread::sleep(Duration::from_millis(200));
        }

        // The file sink has the raw events too, stamped with the schema.
        let file = std::fs::read_to_string(format!("{DIR}/export/events.jsonl"))
            .context("file sink output")?;
        let lines: Vec<Value> = file
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        for kind in ["exec", "connect", "alert"] {
            ensure!(
                lines.iter().any(|v| v["event"] == kind),
                "file sink has no {kind} event"
            );
        }
        ensure!(
            lines.iter().all(|v| v["schema_version"]
                .as_str()
                .is_some_and(|s| s.starts_with("1."))
                && v["id"].is_string()
                && v["host"].is_string()),
            "unstamped event in the file sink"
        );
        ensure!(
            lines.iter().any(|v| v["hook"] == "listen"),
            "file sink has no listen event"
        );
        println!("ok  file sink: {} events", lines.len());

        // The Prometheus endpoint counts all of it.
        let deadline = Instant::now() + T;
        loop {
            let out = Command::new("curl")
                .args([
                    "-sS",
                    "--max-time",
                    "5",
                    &format!("http://127.0.0.1:{METRICS_PORT}/metrics"),
                ])
                .output()?;
            let text = String::from_utf8_lossy(&out.stdout);
            let at_least = |series: &str, n: f64| metric(&text, series).is_some_and(|v| v >= n);
            let ok = at_least("nexwarden_events_total{type=\"connect4\"}", 1.0)
                && at_least("nexwarden_events_total{type=\"listen\"}", 1.0)
                && at_least("nexwarden_events_total{type=\"exec\"}", 1.0)
                && rules
                    .iter()
                    .all(|r| at_least(&format!("nexwarden_alerts_total{{rule=\"{r}\"}}"), 1.0))
                && at_least(
                    "nexwarden_sink_sent_total{sink=\"it-hook\",type=\"webhook\"}",
                    5.0,
                )
                && at_least("nexwarden_sink_up{sink=\"it-file\",type=\"file\"}", 1.0)
                && at_least("nexwarden_map_entries{map=\"IDENTITY\"}", 1.0)
                && at_least("nexwarden_map_capacity{map=\"IDENTITY\"}", 1.0)
                && metric(&text, "nexwarden_mode{mode=\"audit\"}") == Some(1.0)
                && metric(&text, "nexwarden_ringbuf_dropped_total").is_some();
            if ok {
                println!("ok  metrics: events, alerts, sinks, map usage and mode on /metrics");
                break;
            }
            ensure!(Instant::now() < deadline, "metrics never matched:\n{text}");
            std::thread::sleep(Duration::from_millis(500));
        }
        Ok(())
    }

    fn enforcement(&self) -> anyhow::Result<()> {
        let mut mode_map = open(maps::MODE, Array::<MapData, Config>::try_from)?;
        let mut identity = open(maps::IDENTITY, HashMap::<MapData, u32, u64>::try_from)?;
        // Rules go into the bank the kernel currently uses (no policy file is loaded,
        // so the agent leaves the generation alone).
        let current = mode_map.get(&0, 0)?;
        let bank = maps::policy_bank(current.policy_gen);
        let mut policy = open(bank, LpmTrie::<MapData, PolicyKey, u32>::try_from)?;
        let set_mode = |m: &mut Array<MapData, Config>, mode| {
            m.set(
                0,
                &Config {
                    mode,
                    unknown_action: action::ALLOW,
                    ..current
                },
                0,
            )
        };
        // Mark identity 4242 as covered by the policy: without a matching rule it is
        // denied (no_rule) rather than given the default action.
        let (marker_len, marker_key) = PolicyKey::marker(IDENTITY_ID);
        let marker = Key::new(marker_len, marker_key);
        policy.insert(&marker, &action::DENY, 0)?;

        let mut probe = Probe::start(self)?;
        let tgid = u32::try_from(probe.tgid)?;
        identity.insert(&tgid, &IDENTITY_ID, 0)?;
        set_mode(&mut mode_map, mode::ENFORCE)?;

        let rule = |net: [u8; 4], bits| {
            let k = PolicyKey::new(
                IDENTITY_ID,
                proto::TCP,
                direction::OUTBOUND,
                443,
                ipv4_mapped(net),
            );
            Key::new(PolicyKey::prefix_len(ipv4_prefix(bits)), k)
        };
        let mut check =
            |name: &str, want_eperm: bool, verdict: &str, flag: &str| -> anyhow::Result<()> {
                let rc = probe.connect()?;
                ensure!(
                    (rc == EPERM) == want_eperm,
                    "{name}: connect returned {rc}, want EPERM={want_eperm}"
                );
                let ev = self
                    .wait_for(T, |v| connect_event(v, probe.tgid, "1.1.1.1:443", "tcp"))
                    .with_context(|| format!("{name}: no event"))?;
                ensure!(
                    ev["identity_id"] == IDENTITY_ID && ev["verdict"] == verdict,
                    "{name}: {ev}"
                );
                let has_flag = ev["flags"]
                    .as_array()
                    .is_some_and(|f| f.iter().any(|x| x == flag));
                ensure!(
                    flag.is_empty() || has_flag,
                    "{name}: missing flag {flag}: {ev}"
                );
                println!(
                    "ok  {name:<32} -> connect rc={rc} verdict={verdict} flags={}",
                    ev["flags"]
                );
                Ok(())
            };

        let result = (|| -> anyhow::Result<()> {
            check("enforce, no rule", true, "deny", "no_rule")?;
            policy.insert(&rule([1, 1, 1, 0], 24), &action::ALLOW, 0)?;
            check("enforce, allow 1.1.1.0/24:443", false, "allow", "")?;
            policy.remove(&rule([1, 1, 1, 0], 24))?;
            policy.insert(&rule([9, 9, 9, 0], 24), &action::ALLOW, 0)?;
            check("enforce, allow only 9.9.9.0/24", true, "deny", "no_rule")?;
            set_mode(&mut mode_map, mode::AUDIT)?;
            check("audit, same policy", false, "allow", "would_deny")?;
            Ok(())
        })();
        // Fail safe whatever happened above.
        let _ = set_mode(&mut mode_map, mode::AUDIT);
        let _ = identity.remove(&tgid);
        let _ = policy.remove(&marker);
        let _ = policy.remove(&rule([9, 9, 9, 0], 24));
        result
    }
}

impl Events {
    /// Learn for `NW_IT_LEARN_SECS` (default 60) seconds, generate a policy with the
    /// CLI, check it with validate and diff, switch to enforce with it, then confirm
    /// normal traffic still passes and a new destination from the same binary gets
    /// EPERM.
    fn learn_generate_enforce(&self, agent_pid: u32, cli: &Path) -> anyhow::Result<()> {
        let reload = |mode: &str| reload(agent_pid, &config_toml(mode));
        let nexwarden = |args: &[&str]| nexwarden(cli, args);
        let status = |pred: &dyn Fn(&Value) -> bool| status(cli, pred);

        reload("learn")?;
        status(&|v| v["mode"] == "learn")?;
        let mut probe = Probe::start(self)?;
        let secs: u64 = std::env::var("NW_IT_LEARN_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60);
        println!("..  learning normal traffic of the probe for {secs}s");
        let until = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < until {
            ensure!(
                probe.send("tcp", "1.1.1.1", 443)? == "0",
                "learning: tcp 1.1.1.1:443 failed"
            );
            ensure!(
                probe.send("udp", "8.8.8.8", 53)? == "0",
                "learning: udp 8.8.8.8:53 failed"
            );
            std::thread::sleep(Duration::from_secs(2));
        }
        std::thread::sleep(Duration::from_secs(2)); // store commit

        let file = format!("{DIR}/generated.yaml");
        let (rc, out) = nexwarden(&[
            "policy",
            "generate",
            "--since-days",
            "1",
            "--name",
            "it-learned",
            "-o",
            &file,
        ])?;
        ensure!(rc == 0, "generate failed: {out}");
        let yaml = std::fs::read_to_string(&file)?;
        ensure!(
            yaml.contains("cidr: \"1.1.1.1/32\"") && yaml.contains("cidr: \"8.8.8.8/32\""),
            "generated policy misses the learned flows:\n{yaml}"
        );
        println!(
            "ok  policy generate -> {} rules",
            yaml.matches("  - name:").count()
        );
        let (rc, out) = nexwarden(&["policy", "validate", &file])?;
        ensure!(rc == 0, "validate failed: {out}");
        let (rc, out) = nexwarden(&["policy", "diff", &file, "--days", "1"])?;
        ensure!(
            rc == 0 && out.contains("nothing would be blocked"),
            "diff of the generated policy blocks learned traffic:\n{out}"
        );
        println!("ok  policy validate + diff: nothing would be blocked");

        std::fs::copy(&file, format!("{DIR}/policy.yaml"))?;
        reload("enforce")?;
        status(&|v| {
            v["mode"] == "enforce"
                && v["policy"]["name"] == "it-learned"
                && v["policy"]["covered"].as_u64().unwrap_or(0) > 0
        })?;
        println!("ok  enforce mode with the generated policy installed");

        let result = (|| -> anyhow::Result<()> {
            for (proto, host, port) in [("tcp", "1.1.1.1", 443), ("udp", "8.8.8.8", 53)] {
                let rc = probe.send(proto, host, port)?;
                ensure!(
                    rc == "0",
                    "normal traffic {proto} {host}:{port} returned {rc} under enforce"
                );
            }
            println!("ok  learned traffic still passes (tcp 1.1.1.1:443, udp 8.8.8.8:53)");
            let rc = probe.send("tcp", "9.9.9.9", 443)?;
            ensure!(
                rc == EPERM,
                "unexpected connection to 9.9.9.9:443 returned {rc}, want EPERM"
            );
            let ev = self
                .wait_for(T, |v| connect_event(v, probe.tgid, "9.9.9.9:443", "tcp"))
                .context("no event for the denied connection")?;
            ensure!(
                ev["verdict"] == "deny"
                    && ev["flags"]
                        .as_array()
                        .is_some_and(|f| f.iter().any(|x| x == "no_rule")),
                "denied event: {ev}"
            );
            println!(
                "ok  new destination from the same binary -> EPERM, verdict=deny flags={}",
                ev["flags"]
            );
            Ok(())
        })();
        // Back to audit without a policy, whatever happened.
        let _ = std::fs::remove_file(format!("{DIR}/policy.yaml"));
        let _ = reload("audit");
        result
    }

    /// `dns:` rules end to end, in enforce mode with `defaultAction: allow` (only
    /// Python processes are covered). Needs working DNS and internet in the guest.
    fn dns_rules(&self, agent_pid: u32, cli: &Path) -> anyhow::Result<()> {
        std::fs::write(
            format!("{DIR}/policy.yaml"),
            "apiVersion: nexwarden/v1\nkind: Policy\nmetadata: { name: it-dns }\ndefaultAction: allow\nrules:\n  - name: probe\n    selector: { exe: \"/usr/bin/python3*\" }\n    network:\n      - { protocol: udp, cidr: 0.0.0.0/0, ports: [53] }\n      - { protocol: tcp, dns: dns.google, ports: [443] }\n      - { protocol: tcp, dns: one.one.one.one, ports: [443] }\n",
        )?;
        let result = (|| -> anyhow::Result<()> {
            reload(agent_pid, &config_toml_dns("enforce", false))?;
            status(cli, &|v| {
                v["mode"] == "enforce" && v["policy"]["name"] == "it-dns"
            })?;
            let mut root = Probe::start(self)?;
            let mut nobody = Probe::start_as(self, Some(65534))?;
            for (who, p) in [("root", &mut root), ("nobody", &mut nobody)] {
                let rc = p.send("tcp", "8.8.8.8", 443)?;
                ensure!(
                    rc == EPERM,
                    "{who}: 8.8.8.8:443 before any answer returned {rc}, want EPERM"
                );
            }
            println!("ok  dns rule, nothing learned yet: 8.8.8.8:443 -> EPERM for both probes");

            let addrs = root.resolve("dns.google")?;
            ensure!(
                addrs.split(',').any(|a| a == "8.8.8.8"),
                "dns.google resolved to {addrs}"
            );
            let ev = self
                .wait_for(T, |v| {
                    v["event"] == "connect"
                        && v["tgid"] == root.tgid
                        && (v["hook"] == "recvmsg4" || v["hook"] == "recvmsg6")
                })
                .context("no recvmsg event for the probe's DNS answer")?;
            println!(
                "ok  probe (root) resolved dns.google -> {addrs}; kernel saw it read the answer from {} at {}",
                ev["remote"], ev["local"]
            );
            // Other identities (systemd-resolved reading the upstream answer) learn
            // too, so wait for the probe's own connection rather than a count.
            let deadline = Instant::now() + T;
            loop {
                let rc = root.send("tcp", "8.8.8.8", 443)?;
                if rc == "0" {
                    break;
                }
                ensure!(
                    Instant::now() < deadline,
                    "root: 8.8.8.8:443 after its own answer returned {rc}"
                );
                std::thread::sleep(Duration::from_millis(500));
            }
            let rc = nobody.send("tcp", "8.8.8.8", 443)?;
            ensure!(
                rc == EPERM,
                "nobody: 8.8.8.8:443 learned by another identity returned {rc}, want EPERM"
            );
            println!(
                "ok  learned answer is scoped: root -> 0, nobody (same rule, other identity) -> EPERM"
            );

            reload(agent_pid, &config_toml_dns("enforce", true))?;
            // The agent resolves the names one by one, each followed by a rebuild.
            let deadline = Instant::now() + T;
            loop {
                let rc = nobody.send("tcp", "1.0.0.1", 443)?;
                if rc == "0" {
                    break;
                }
                ensure!(
                    Instant::now() < deadline,
                    "nobody: 1.0.0.1:443 (one.one.one.one, agent-resolved) returned {rc}"
                );
                std::thread::sleep(Duration::from_millis(500));
            }
            println!(
                "ok  dns.resolve = true: one.one.one.one resolved by the agent -> 1.0.0.1:443 allowed for nobody"
            );
            Ok(())
        })();
        let _ = std::fs::remove_file(format!("{DIR}/policy.yaml"));
        let _ = reload(agent_pid, &config_toml("audit"));
        result
    }
}

/// `policy apply` -> `apply` -> `rollback` through the CLI and the agent's API,
/// the read/write split by peer credentials, `mode`, and the audit log. Runs last:
/// applied versions and the mode override take precedence over the config file.
fn control_plane(cli: &Path) -> anyhow::Result<()> {
    let policy = |n: u32| {
        format!(
            "apiVersion: nexwarden/v1\nkind: Policy\nmetadata: {{ name: it-cp-{n} }}\ndefaultAction: allow\nrules:\n  - name: probe\n    selector: {{ exe: \"/usr/bin/python3*\" }}\n    network: [ {{ protocol: tcp, cidr: 10.{n}.0.0/16, ports: [443] }} ]\n"
        )
    };
    let json = |args: &[&str]| -> anyhow::Result<Value> {
        let mut a = vec!["--json"];
        a.extend_from_slice(args);
        let (rc, out) = nexwarden(cli, &a)?;
        ensure!(rc == 0, "nexwarden {args:?} exited {rc}: {out}");
        Ok(serde_json::from_str(&out)?)
    };
    let mut versions = Vec::new();
    for n in [1, 2] {
        let file = format!("{DIR}/cp-{n}.yaml");
        std::fs::write(&file, policy(n))?;
        let r = json(&["policy", "apply", &file])?;
        versions.push(
            r["version"]["version"]
                .as_u64()
                .context("applied version")?,
        );
    }
    let st = json(&["status"])?;
    ensure!(
        st["policy"]["name"] == "it-cp-2" && st["policy"]["version"].as_u64() == Some(versions[1]),
        "after two applies: {}",
        st["policy"]
    );
    println!(
        "ok  policy apply x2 -> versions {versions:?}, it-cp-2 installed (generation {})",
        st["policy"]["generation"]
    );

    let (rc, out) = nexwarden(cli, &["policy", "rollback"])?;
    ensure!(rc == 0, "rollback exited {rc}: {out}");
    let st = json(&["status"])?;
    ensure!(
        st["policy"]["name"] == "it-cp-1",
        "after rollback: {}",
        st["policy"]
    );
    let list = json(&["policy", "list"])?;
    let current: Vec<u64> = list["versions"]
        .as_array()
        .context("versions")?
        .iter()
        .filter(|v| v["current"] == true)
        .filter_map(|v| v["version"].as_u64())
        .collect();
    ensure!(current == [versions[0]], "current after rollback: {list}");
    println!(
        "ok  policy rollback -> {} (version {}) installed again: {}",
        st["policy"]["name"],
        versions[0],
        out.trim()
    );

    // A policy the real compiler rejects (65535 ports for the Python identities the
    // agent knows): nothing changes, and the failed version is not kept.
    let big = format!("{DIR}/cp-big.yaml");
    std::fs::write(
        &big,
        policy(3).replace("ports: [443]", "ports: [\"1-65535\"]"),
    )?;
    let (rc, out) = nexwarden(cli, &["policy", "apply", &big])?;
    ensure!(
        rc == 1 && out.contains("still in use") && out.contains("4096"),
        "oversized policy: rc {rc}: {out}"
    );
    let st = json(&["status"])?;
    ensure!(
        st["policy"]["name"] == "it-cp-1"
            && st["policy"]["version"].as_u64() == Some(versions[0])
            && st["policy"]["error"] == "",
        "after the failed apply: {}",
        st["policy"]
    );
    let list = json(&["policy", "list"])?;
    ensure!(
        list["versions"].as_array().map(Vec::len) == Some(2),
        "failed version kept: {list}"
    );
    println!(
        "ok  failed apply (compiler rejects it) -> rc 1, version 1 (it-cp-1) reinstalled, no error left, failed version not listed: {}",
        out.trim()
    );

    // Features detected on this kernel (its BTF), and doctor against the live agent.
    let st = json(&["status"])?;
    let features: Vec<String> = st["kernel"]["features"]
        .as_array()
        .context("features")?
        .iter()
        .map(|f| {
            format!(
                "{}={}",
                f["name"].as_str().unwrap_or("?"),
                if f["available"] == true { "yes" } else { "no" }
            )
        })
        .collect();
    ensure!(
        features.iter().any(|f| f == "ring_buffer=yes") && features.iter().any(|f| f == "btf=yes"),
        "features: {features:?}"
    );
    println!(
        "ok  status on {}: {}",
        st["kernel"]["release"],
        features.join(" ")
    );
    let checks = json(&["doctor", "--state-dir", &format!("{DIR}/state")]);
    let checks = match checks {
        Ok(c) => c,
        Err(e) => bail!("doctor failed on a host that runs the agent: {e:#}"),
    };
    let summary: Vec<String> = checks
        .as_array()
        .context("doctor checks")?
        .iter()
        .map(|c| {
            format!(
                "{}={}",
                c["name"].as_str().unwrap_or("?"),
                c["level"].as_str().unwrap_or("?")
            )
        })
        .collect();
    ensure!(
        summary.iter().any(|s| s == "agent_capabilities=ok")
            && summary.iter().any(|s| s == "agent=ok"),
        "doctor: {summary:?}"
    );
    println!("ok  doctor (exit 0): {}", summary.join(" "));

    // Peer credentials: nobody in the nexwarden group may read but not mutate;
    // nobody outside it cannot even connect (socket 0660 root:nexwarden).
    let gid = std::fs::read_to_string("/etc/group")?
        .lines()
        .find_map(|l| {
            l.strip_prefix(&format!("{}:x:", GROUP))?
                .split(':')
                .next()?
                .parse::<u32>()
                .ok()
        })
        .context("nexwarden group")?;
    let as_nobody = |groups: Option<u32>, args: &[&str]| -> anyhow::Result<(i32, String)> {
        let mut c = Command::new("setpriv");
        c.args(["--reuid=65534", "--regid=65534"]);
        match groups {
            Some(g) => c.arg(format!("--groups={g}")),
            None => c.arg("--clear-groups"),
        };
        let o = c
            .arg(cli)
            .arg("--socket")
            .arg(format!("{DIR}/api.sock"))
            .args(args)
            .output()?;
        Ok((
            o.status.code().unwrap_or(-1),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        ))
    };
    let (rc, out) = as_nobody(Some(gid), &["status"])?;
    ensure!(rc == 0, "group member status exited {rc}: {out}");
    let (rc, out) = as_nobody(Some(gid), &["policy", "rollback"])?;
    ensure!(
        rc == 4 && out.contains("root only"),
        "group member rollback: rc {rc}: {out}"
    );
    let (rc, out) = as_nobody(None, &["status"])?;
    ensure!(rc == 4, "non-member status: rc {rc}: {out}");
    println!(
        "ok  peer credentials: nexwarden group may read (status rc 0) but not roll back (rc 4); others cannot connect (rc 4)"
    );

    let st = json(&["mode", "learn"])?;
    ensure!(st["applied"] == true, "mode learn: {st}");
    let st = json(&["status"])?;
    ensure!(
        st["mode"] == "learn" && st["mode_source"] == "nexwarden mode",
        "after mode learn: {st}"
    );
    let st = json(&["mode", "--reset"])?;
    ensure!(st["applied"] == true, "mode --reset: {st}");
    let st = json(&["status"])?;
    ensure!(
        st["mode"] == "audit" && st["mode_source"] == "config",
        "after mode --reset: {st}"
    );
    println!(
        "ok  mode learn (persisted override) and mode --reset (back to the config file's audit)"
    );

    // Live events: follow, then make a connection and expect it on the stream.
    let mut follow = Guard(
        Command::new(cli)
            .arg("--socket")
            .arg(format!("{DIR}/api.sock"))
            .args([
                "--json",
                "events",
                "--follow",
                "--recent",
                "0",
                "--process",
                "curl",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .context("nexwarden events --follow")?,
    );
    let stdout = follow.0.stdout.take().context("events stdout")?;
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let deadline = Instant::now() + T;
    let mut other = 0;
    let ev = 'found: loop {
        // The subscription is made asynchronously: retry until the connect arrives.
        let _ = Command::new("curl")
            .args(["-s", "-o", "/dev/null", "-m", "2", "http://1.1.1.1"])
            .status();
        while let Ok(line) = rx.recv_timeout(Duration::from_secs(1)) {
            let ev: Value = serde_json::from_str(&line)?;
            ensure!(
                ev["exe"].as_str().is_some_and(|e| e.contains("curl")),
                "--process curl let through: {line}"
            );
            if ev["remote"] == "1.1.1.1:80" {
                break 'found ev;
            }
            other += 1; // curl's socket creation events
        }
        ensure!(
            Instant::now() < deadline,
            "no live connect event from `nexwarden events --follow` ({other} other events)"
        );
    };
    drop(follow);
    println!(
        "ok  events --follow streamed the live connection: {} -> {} ({})",
        ev["exe"], ev["remote"], ev["verdict"]
    );

    let log = std::fs::read_to_string(format!("{DIR}/state/audit.log"))?;
    let calls: Vec<(String, String)> = log
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .map(|v| {
            (
                v["call"].as_str().unwrap_or_default().to_owned(),
                v["result"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    let want = [
        ("ApplyPolicy", "ok"),
        ("ApplyPolicy", "ok"),
        ("RollbackPolicy", "ok"),
        ("ApplyPolicy", "error"),
        ("RollbackPolicy", "denied"),
        ("SetMode", "ok"),
        ("SetMode", "ok"),
    ];
    ensure!(
        calls == want.map(|(a, b)| (a.to_owned(), b.to_owned())),
        "audit log:\n{log}"
    );
    println!(
        "ok  audit log: {} entries ({})",
        calls.len(),
        calls
            .iter()
            .map(|(c, r)| format!("{c}={r}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(())
}

fn open<T>(name: &str, f: impl FnOnce(Map) -> Result<T, aya::maps::MapError>) -> anyhow::Result<T> {
    let path = PathBuf::from(PIN_DIR).join(name);
    let data = MapData::from_pin(&path).with_context(|| format!("opening {}", path.display()))?;
    Ok(f(Map::from_map_data(data)?)?)
}

/// A Python process that, per stdin line `tcp|udp HOST PORT`, makes one TCP
/// connect or one unconnected UDP sendto and prints the errno (0 = ok, 1 = EPERM
/// from our hook); `resolve NAME` prints the IPv4 addresses getaddrinfo returns.
/// It never execs, so its identity stays the same throughout.
struct Probe {
    _child: Guard,
    tgid: u64,
    stdin: ChildStdin,
    out: BufReader<ChildStdout>,
}

impl Probe {
    fn start(events: &Events) -> anyhow::Result<Self> {
        Self::start_as(events, None)
    }

    /// As [`start`](Self::start), as uid (and gid) `uid`: a different identity, same binary.
    fn start_as(events: &Events, uid: Option<u32>) -> anyhow::Result<Self> {
        let code = "import socket,sys\nprint('ready',flush=True)\nfor line in sys.stdin:\n    w=line.split(); p,h=w[0],w[1]\n    if p=='resolve':\n        try: print(','.join(sorted({a[4][0] for a in socket.getaddrinfo(h,443,socket.AF_INET,socket.SOCK_STREAM)})),flush=True)\n        except OSError as e: print('error',e,flush=True)\n        continue\n    port=w[2]\n    try:\n        if p=='tcp':\n            s=socket.socket(); s.settimeout(5); rc=s.connect_ex((h,int(port))); s.close()\n        else:\n            s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b'x',(h,int(port))); rc=0; s.close()\n    except OSError as e:\n        rc=e.errno\n    print(rc,flush=True)\n";
        let mut cmd = match uid {
            None => Command::new("python3"),
            Some(u) => {
                let mut c = Command::new("setpriv");
                c.args([
                    &format!("--reuid={u}"),
                    &format!("--regid={u}"),
                    "--clear-groups",
                    "python3",
                ]);
                c
            }
        };
        cmd.args(["-u", "-c", code])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let (mut child, tgid) = events.spawn(&mut cmd, "python3")?;
        let stdin = child.stdin.take().context("python stdin")?;
        let out = BufReader::new(child.stdout.take().context("python stdout")?);
        let mut probe = Self {
            _child: Guard(child),
            tgid,
            stdin,
            out,
        };
        ensure!(probe.line()? == "ready", "python probe did not start");
        Ok(probe)
    }

    fn line(&mut self) -> anyhow::Result<String> {
        let mut s = String::new();
        self.out.read_line(&mut s)?;
        Ok(s.trim().to_owned())
    }

    fn connect(&mut self) -> anyhow::Result<String> {
        self.send("tcp", "1.1.1.1", 443)
    }

    fn send(&mut self, proto: &str, host: &str, port: u16) -> anyhow::Result<String> {
        writeln!(self.stdin, "{proto} {host} {port}")?;
        self.line()
    }

    fn resolve(&mut self, name: &str) -> anyhow::Result<String> {
        writeln!(self.stdin, "resolve {name}")?;
        self.line()
    }
}
