// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! End-to-end test of the OT lab (`examples/ot-lab`): `cargo xtask ot-lab-test`.
//! Needs root, docker with compose, and a kernel nexwardend runs on. It switches
//! the host to enforce mode with the lab policy (default allow, only Modbus to the
//! lab's PLC restricted) for as long as it runs.
//!
//! 1. Builds the lab image, starts nexwardend, then the lab.
//! 2. The HMI's reads (function 3) are allowed and reported.
//! 3. The attacker's connect to the PLC is refused (EPERM) by the Modbus guard.
//! 4. A write (function 6) from the HMI binary is dropped: the client times out,
//!    the kernel reports it, and the PLC's register keeps its value.
//! 5. `nexwarden ot assets` lists the PLC with the HMI and both function codes.

use std::{
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use anyhow::{Context as _, bail, ensure};
use serde_json::Value;

use crate::integration::{Events, effective_uid, mount_bpffs, start_agent_with};

const DIR: &str = "/tmp/nexwarden-otlab-it";
const PLC: &str = "172.30.0.10:502";
const HMI_EXE: &str = "/opt/hmi/bin/hmi";
/// Time for the lab containers to start and poll.
const T: Duration = Duration::from_secs(60);

/// `docker compose` in the lab directory.
struct Lab(PathBuf);

impl Lab {
    fn compose(&self, args: &[&str]) -> anyhow::Result<std::process::Output> {
        Command::new("docker")
            .arg("compose")
            .args(args)
            .current_dir(&self.0)
            .output()
            .context("running docker compose")
    }

    fn up(&self, args: &[&str]) -> anyhow::Result<()> {
        let o = self.compose(args)?;
        ensure!(
            o.status.success(),
            "docker compose {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&o.stderr)
        );
        Ok(())
    }

    /// Runs the lab client with the HMI binary: (exit code, output).
    fn hmi(&self, args: &[&str]) -> anyhow::Result<(i32, String)> {
        let mut a = vec!["exec", "-T", "hmi", HMI_EXE, "/lab/client.py"];
        a.extend_from_slice(args);
        let o = self.compose(&a)?;
        Ok((
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stdout).trim().to_owned(),
        ))
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = self.compose(&["down", "--timeout", "2"]);
    }
}

fn config(policy: &Path) -> String {
    format!(
        "[agent]\nmode = \"enforce\"\nstate_dir = \"{DIR}/state\"\npin_dir = \"/sys/fs/bpf/nexwarden-otlab-it\"\n\
         [sink]\nstdout_events = true\n[policy]\npath = \"{}\"\n[api]\nsocket = \"{DIR}/api.sock\"\n",
        policy.display()
    )
}

fn has_flag(v: &Value, flag: &str) -> bool {
    v["flags"]
        .as_array()
        .is_some_and(|f| f.iter().any(|x| x == flag))
}

fn is_hmi(v: &Value) -> bool {
    v["exe"].as_str().is_some_and(|e| e.ends_with(HMI_EXE))
}

/// Entry point: re-executes itself under sudo if needed.
pub fn run(agent: &Path, cli: &Path) -> anyhow::Result<()> {
    if effective_uid()? != 0 {
        let status = Command::new("sudo")
            .arg("-E")
            .arg(std::env::current_exe()?)
            .args(["ot-lab-test", "--no-build", "--agent"])
            .arg(agent)
            .arg("--cli")
            .arg(cli)
            .status()
            .context("spawning sudo")?;
        ensure!(status.success(), "ot-lab test failed");
        return Ok(());
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/ot-lab");
    let dir = dir
        .canonicalize()
        .with_context(|| format!("{}", dir.display()))?;
    let lab = Lab(dir.clone());
    lab.up(&["build", "--quiet"])
        .context("building the lab image (is docker running?)")?;
    let _ = lab.compose(&["down", "--timeout", "2"]); // a previous run's containers

    mount_bpffs()?;
    let _ = std::fs::remove_dir_all(DIR);
    std::fs::create_dir_all(DIR)?;
    let cfg = Path::new(DIR).join("config.toml");
    std::fs::write(&cfg, config(&dir.join("policy.yaml")))?;
    // Started before the lab: every lab connection is made under the policy.
    let (agent_guard, rx) = start_agent_with(agent, &cfg)?;
    let ev = Events { rx, host_tgid: 0 };
    lab.up(&["up", "-d"])?;
    println!("ok  lab started under nexwardend (enforce, policy ot-lab)");

    let read = ev
        .wait_for(T, |v| {
            v["event"] == "modbus"
                && is_hmi(v)
                && v["modbus_function_code"] == 3
                && v["verdict"] == "allow"
        })
        .context("no allowed read (function 3) from the HMI")?;
    println!(
        "ok  HMI read allowed: unit {} {} -> {}",
        read["modbus_unit_id"], read["modbus_function"], read["remote"]
    );

    let refused = ev
        .wait_for(T, |v| {
            v["event"] == "connect"
                && v["remote"] == PLC
                && !is_hmi(v)
                && v["verdict"] == "deny"
                && has_flag(v, "ot_guard")
        })
        .context("the attacker's connect was not refused by the guard")?;
    println!(
        "ok  attacker refused at connect: {} flags {}",
        refused["exe"], refused["flags"]
    );

    // A just-started process may be refused once before it is classified (the
    // guard covers unknown processes); its retry must then be the dropped write.
    let mut write = (0, String::new());
    for _ in 0..5 {
        write = lab.hmi(&["write", "0", "9999"])?;
        if write.0 != 3 {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    ensure!(
        write.0 == 2,
        "HMI write: want a dropped request (exit 2), got {write:?}"
    );
    let dropped = ev
        .wait_for(T, |v| {
            v["event"] == "modbus"
                && is_hmi(v)
                && v["modbus_function_code"] == 6
                && v["verdict"] == "deny"
        })
        .context("no denied write (function 6) event")?;
    println!(
        "ok  HMI write dropped: {} flags {}",
        dropped["modbus_function"], dropped["flags"]
    );

    let (rc, value) = lab.hmi(&["read", "0"])?;
    ensure!(
        rc == 0 && value == "1200",
        "PLC register 0 changed: {rc} {value}"
    );
    println!("ok  PLC register 0 unchanged (1200)");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let o = Command::new(cli)
            .arg("--socket")
            .arg(format!("{DIR}/api.sock"))
            .args(["--json", "ot", "assets"])
            .output()?;
        let v: Value = serde_json::from_slice(&o.stdout).unwrap_or_default();
        let hmi = v["assets"].as_array().and_then(|a| {
            a.iter().find(|x| {
                x["peer"] == "172.30.0.10"
                    && x["protocol"] == "modbus-tcp"
                    && x["exe"].as_str().is_some_and(|e| e.ends_with(HMI_EXE))
            })
        });
        let functions = hmi.map(|h| h["functions"].clone()).unwrap_or_default();
        if functions
            .as_array()
            .is_some_and(|f| f.contains(&3.into()) && f.contains(&6.into()))
        {
            println!("ok  ot assets: PLC 172.30.0.10 modbus-tcp, HMI functions {functions}");
            break;
        }
        if Instant::now() > deadline {
            bail!("ot assets never listed the HMI with functions 3 and 6: {v}");
        }
        std::thread::sleep(Duration::from_millis(500));
    }

    drop(lab);
    drop(agent_guard);
    println!("ot-lab test: all checks passed");
    Ok(())
}
