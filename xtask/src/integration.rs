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
//! 2. Enforcement: a classified Python process (identity 4242) is denied without a
//!    rule, allowed by a matching /24 rule, denied by a non-matching rule, and
//!    allowed-but-flagged in audit mode.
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

/// Kills the child on drop so a failed assertion never leaves anything running.
struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let _ = self.0.wait();
    }
}

fn effective_uid() -> anyhow::Result<u32> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let line = status
        .lines()
        .find(|l| l.starts_with("Uid:"))
        .context("no Uid line")?;
    Ok(line.split_whitespace().nth(2).context("no euid")?.parse()?)
}

/// Entry point: re-executes itself under sudo if needed.
pub fn run(agent: &Path) -> anyhow::Result<()> {
    if effective_uid()? != 0 {
        let me = std::env::current_exe()?;
        let status = Command::new("sudo")
            .arg("-E")
            .arg(me)
            .args(["integration-test", "--no-build", "--agent"])
            .arg(agent)
            .status()
            .context("spawning sudo")?;
        ensure!(status.success(), "integration test failed");
        return Ok(());
    }
    mount_bpffs()?;
    let (agent, events) = start_agent(agent)?;
    let me = Events {
        rx: events,
        host_tgid: 0,
    }
    .with_host_tgid()?;
    me.attribution()?;
    me.enforcement()?;
    drop(agent);
    ensure!(
        !Path::new(PIN_DIR).join(maps::POLICY).exists(),
        "agent left pinned maps behind"
    );
    println!("integration test: all checks passed");
    Ok(())
}

fn mount_bpffs() -> anyhow::Result<()> {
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
    let mut child = Command::new(agent)
        .args(["--mode", "audit", "--pin-dir", PIN_DIR, "--stdout-events"])
        .args([
            "--state-dir",
            "/tmp/nexwarden-it-state",
            "--config",
            "/nonexistent/nexwarden-it.toml",
        ])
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

struct Events {
    rx: Receiver<Value>,
    /// This process's tgid as the kernel reports it.
    host_tgid: u64,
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
    fn wait_for(&self, timeout: Duration, pred: impl Fn(&Value) -> bool) -> anyhow::Result<Value> {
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

    fn enforcement(&self) -> anyhow::Result<()> {
        let mut mode_map = open(maps::MODE, Array::<MapData, Config>::try_from)?;
        let mut identity = open(maps::IDENTITY, HashMap::<MapData, u32, u64>::try_from)?;
        let mut policy = open(maps::POLICY, LpmTrie::<MapData, PolicyKey, u32>::try_from)?;
        let set_mode = |m: &mut Array<MapData, Config>, mode| {
            m.set(
                0,
                &Config {
                    mode,
                    unknown_action: action::ALLOW,
                },
                0,
            )
        };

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
        result
    }
}

fn open<T>(name: &str, f: impl FnOnce(Map) -> Result<T, aya::maps::MapError>) -> anyhow::Result<T> {
    let path = PathBuf::from(PIN_DIR).join(name);
    let data = MapData::from_pin(&path).with_context(|| format!("opening {}", path.display()))?;
    Ok(f(Map::from_map_data(data)?)?)
}

/// A Python process that runs one TCP connect to 1.1.1.1:443 per stdin line and
/// prints the errno (0 = connected, 1 = EPERM from our hook). It never execs, so the
/// identity written for it stays valid.
struct Probe {
    _child: Guard,
    tgid: u64,
    stdin: ChildStdin,
    out: BufReader<ChildStdout>,
}

impl Probe {
    fn start(events: &Events) -> anyhow::Result<Self> {
        let code = "import socket,sys\nprint('ready',flush=True)\nfor _ in sys.stdin:\n    s=socket.socket(); s.settimeout(5)\n    print(s.connect_ex(('1.1.1.1',443)),flush=True); s.close()\n";
        let mut cmd = Command::new("python3");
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
        writeln!(self.stdin)?;
        self.line()
    }
}
