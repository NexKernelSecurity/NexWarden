// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Upstream kernels through little-vm-helper (<https://github.com/cilium/little-vm-helper>):
//! `quay.io/lvh-images/complexity-test:<tag>` images ship a vanilla kernel with BTF
//! and a Debian userspace. The VM mounts the repository at `/host`, so the guest
//! runs the static musl builds from `target/` and writes its report there.
//!
//! Needs the `lvh` CLI (`docker cp` it out of `quay.io/lvh-images/lvh:<LVH_VERSION>`),
//! `zstd`, `ssh`, QEMU with KVM, and sudo.

use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context as _, bail, ensure};

/// lvh release the CI installs (same as `lvh` on a developer machine ideally).
pub const LVH_VERSION: &str = "v0.0.35";
const IMAGE: &str = "quay.io/lvh-images/complexity-test";
const SSH_PORT: &str = "2232";

fn ssh(script: &str) -> Command {
    let mut c = Command::new("ssh");
    c.args([
        "-p",
        SSH_PORT,
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "ConnectTimeout=5",
        "root@localhost",
        script,
    ]);
    c
}

/// Boots `tag` and runs the integration test in it. `root` is the repository
/// (mounted at /host); `report` must live under it.
pub fn run(
    tag: &str,
    label: &str,
    root: &Path,
    bins: &Path,
    report: &Path,
    timeout: Duration,
) -> anyhow::Result<()> {
    let dir = root.join("target/lvh");
    fs::create_dir_all(&dir)?;
    crate::compat::write_failure(report, label, "boot", "no report from the guest")?;

    // Each tag pulls into its own directory; the file name and layout inside are
    // lvh's business, so look for the image instead of guessing its name.
    let pulled = dir.join(tag);
    let qcow = match find_image(&pulled, "qcow2") {
        Some(q) => q,
        None => {
            let ok = Command::new("lvh")
                .args(["images", "pull", &format!("{IMAGE}:{tag}"), "--dir"])
                .arg(&pulled)
                .status()
                .with_context(|| format!("running lvh: install it with `docker cp $(docker create quay.io/lvh-images/lvh:{LVH_VERSION}):/usr/bin/lvh ~/.local/bin/`"))?
                .success();
            ensure!(ok, "lvh images pull {IMAGE}:{tag} failed");
            if let Some(zst) = find_image(&pulled, "zst") {
                let ok = Command::new("zstd")
                    .args(["-dfq", "--rm"])
                    .arg(&zst)
                    .status()
                    .context("running zstd")?
                    .success();
                ensure!(ok, "decompressing {} failed", zst.display());
            }
            find_image(&pulled, "qcow2").with_context(|| {
                format!(
                    "no qcow2 image under {} after lvh images pull; found: {:?}",
                    pulled.display(),
                    files(&pulled)
                )
            })?
        }
    };

    let console = dir.join("console.log");
    let ok = Command::new("sudo")
        .args(["lvh", "run", "--daemonize", "--cpu=2", "--mem=4G"])
        .arg(format!("--host-mount={}", root.display()))
        .arg(format!("--image={}", qcow.display()))
        .args(["-p", &format!("{SSH_PORT}:22"), "--serial-port", "0"])
        .arg(format!("--console-log-file={}", console.display()))
        .status()
        .context("running sudo lvh run")?
        .success();
    ensure!(ok, "lvh run failed (console: {})", console.display());
    let stop = Stop;

    let deadline = Instant::now() + timeout;
    while !ssh("true")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        if Instant::now() > deadline {
            bail!(
                "the lvh VM never accepted ssh; console: {}",
                console.display()
            );
        }
        std::thread::sleep(Duration::from_secs(2));
    }

    let guest = |p: &Path| -> anyhow::Result<String> {
        let rel = p
            .strip_prefix(root)
            .with_context(|| format!("{} is not under {}", p.display(), root.display()))?;
        Ok(format!("/host/{}", rel.display()))
    };
    let script = format!(
        r#"set -u
uname -r
for i in $(seq 30); do curl -s -o /dev/null --max-time 3 https://1.1.1.1 && break; sleep 2; done
command -v nc >/dev/null && command -v python3 >/dev/null || {{
  apt-get update -qq && apt-get install -y -qq netcat-openbsd python3 >/dev/null; }}
{bins}/xtask integration-test --no-build --agent {bins}/nexwardend --cli {bins}/nexwarden \
  --label '{label}' --report {report}
"#,
        bins = guest(bins)?,
        report = guest(report)?,
    );
    let ok = ssh(&script).status().context("running ssh")?.success();
    drop(stop);
    ensure!(
        ok,
        "integration test failed on {tag} (console: {})",
        console.display()
    );
    println!("lvh {tag}: PASS");
    Ok(())
}

/// Every file under `dir`.
fn files(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(files(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// The first file under `dir` with extension `ext` (`qcow2`, or `zst` for a
/// compressed `.qcow2.zst`).
fn find_image(dir: &Path, ext: &str) -> Option<std::path::PathBuf> {
    files(dir).into_iter().find(|p| {
        p.extension().is_some_and(|x| x == ext)
            && (ext == "qcow2" || p.to_string_lossy().ends_with(".qcow2.zst"))
    })
}

/// Stops the VM however the run ends.
struct Stop;
impl Drop for Stop {
    fn drop(&mut self) {
        let _ = ssh("poweroff -f")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        std::thread::sleep(Duration::from_secs(2));
        let _ = Command::new("sudo")
            .args(["pkill", "-f", "qemu-system.*complexity-test"])
            .status();
    }
}
