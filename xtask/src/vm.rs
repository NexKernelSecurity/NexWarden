// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `cargo xtask vm-test`: runs `integration-test` inside a QEMU guest booted from a
//! distro cloud image, so the kernel programs are checked on a specific kernel
//! (default: Ubuntu 22.04, kernel 5.15) without touching the host.
//!
//! The guest gets static (musl) builds of `nexwardend` and `xtask` plus a run script
//! on the cloud-init seed ISO. cloud-init runs the script as root; it prints
//! `NWVM|`-prefixed lines on the serial console and powers off. The host streams the
//! console, keeps a full copy in `<target>/vm/console.log`, and passes or fails on the
//! `NWVM| RESULT <rc>` line.

use std::{
    fs,
    io::{BufRead as _, BufReader, Write as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc::channel,
    time::{Duration, Instant},
};

use anyhow::{Context as _, bail, ensure};

/// Rust target the guest binaries are built for.
pub const MUSL: &str = "x86_64-unknown-linux-musl";

// The serial getty would vhangup() ttyS0 when it starts and kill the run script's
// console output mid-test, so it is masked before it can start.
const USER_DATA: &str = "#cloud-config
bootcmd:
  - [systemctl, mask, --runtime, serial-getty@ttyS0.service]
runcmd:
  - [sh, -c, 'mkdir -p /nw && mount -o ro LABEL=cidata /nw && bash /nw/run.sh']
";

const RUN_SH: &str = r#"#!/bin/bash
# Runs inside the guest as root (cloud-init runcmd).
systemctl stop serial-getty@ttyS0.service 2>/dev/null
exec > /dev/ttyS0 2>&1
say() { echo "NWVM| $*"; }
say "kernel $(uname -r)"
say "btf $([ -e /sys/kernel/btf/vmlinux ] && echo yes || echo no), cgroup $(stat -fc %T /sys/fs/cgroup)"
install -m 0755 /nw/nexwardend /nw/xtask /nw/nexwarden /root/
for i in $(seq 30); do curl -s -o /dev/null --max-time 3 https://1.1.1.1 && break; sleep 2; done
# The test drives nc and python3; minimal images (Debian, Rocky) lack nc.
if ! command -v nc >/dev/null; then
  if command -v apt-get >/dev/null; then apt-get update -qq && apt-get install -y -qq netcat-openbsd
  else dnf install -y -q nmap-ncat; fi >/dev/null 2>&1
fi
/root/xtask integration-test --no-build --agent /root/nexwardend --cli /root/nexwarden \
  --label "$(cat /nw/label)" --report /root/compat.json 2>&1 | sed -u 's/^/NWVM| /'
rc=${PIPESTATUS[0]}
say "COMPAT $(tr -d '\n' < /root/compat.json 2>/dev/null)"

# systemd smoke test of packaging/nexwardend.service: READY notification, the
# capability set after start-up, SIGHUP reload and a clean detaching stop.
say "--- systemd unit"
install -m 0755 /root/nexwardend /usr/sbin/nexwardend
mkdir -p /etc/nexwarden && printf '[agent]\nmode = "audit"\n' > /etc/nexwarden/config.toml
install -m 0644 /nw/nexwardend.service /etc/systemd/system/nexwardend.service
systemctl daemon-reload
sd=0
fail() { say "systemd smoke check failed: $*"; sd=1; }
systemctl start nexwardend || fail "start (audit)"   # Type=notify: returns once READY=1 arrived
sleep 2
pid=$(systemctl show -p MainPID --value nexwardend)
say "active=$(systemctl is-active nexwardend) pid=$pid"
say "CapEff $(grep CapEff /proc/$pid/status | awk '{print $2}') = $(capsh --decode=$(grep CapEff /proc/$pid/status | awk '{print $2}') 2>/dev/null | cut -d= -f2)"
# Watchdog: WatchdogSec=30 kills a silent service; still the same pid after 35 s.
sleep 35
[ "$(systemctl show -p MainPID --value nexwardend)" = "$pid" ] && [ "$(systemctl show -p NRestarts --value nexwardend)" = 0 ] || fail "watchdog: pid changed or restarted"
say "watchdog: pid after 35s $(systemctl show -p MainPID --value nexwardend), restarts $(systemctl show -p NRestarts --value nexwardend)"
# Self-checks ran (10 s interval) under the unit's sandbox without false alarms.
tampers=$(journalctl -u nexwardend --no-pager | grep -c "TAMPERING DETECTED")
say "tamper self-check: $tampers findings"
[ "$tampers" = 0 ] || { journalctl -u nexwardend --no-pager | grep "TAMPERING" | sed 's/^/NWVM| /'; fail "tamper self-check"; }
say "$(systemd-analyze security nexwardend --no-pager 2>/dev/null | grep 'Overall exposure')"
printf '[agent]\nmode = "learn"\n' > /etc/nexwarden/config.toml
systemctl reload nexwardend || fail "reload"
sleep 1
systemctl stop nexwardend || fail "stop after reload"

# Fail-open "keep": links survive a crash; the restarted agent releases the old ones;
# a detach-mode run leaves nothing pinned.
printf '[agent]\non_exit = "keep"\n' > /etc/nexwarden/config.toml
systemctl start nexwardend || fail "start (keep)"
sleep 2
kill -9 "$(systemctl show -p MainPID --value nexwardend)"
sleep 0.5
links=$(ls /sys/fs/bpf/nexwarden/links 2>/dev/null | wc -l)
say "keep: $links links still pinned after SIGKILL: $(ls /sys/fs/bpf/nexwarden/links | tr '\n' ' ')"
[ "$links" -gt 0 ] || fail "keep: no links pinned after SIGKILL"
# Restart=on-failure brings it back after 2 s; start-up then takes a few seconds more.
for i in $(seq 30); do
  released=$(journalctl -u nexwardend -o cat --no-pager | grep -c 'released link left attached by a previous run')
  [ "$released" -ge "$links" ] && [ "$(systemctl is-active nexwardend)" = active ] && break
  sleep 1
done
say "keep: restarted agent released $released old links, active=$(systemctl is-active nexwardend)"
[ "$released" -ge "$links" ] || fail "keep: old links not released"
systemctl stop nexwardend
printf '[agent]\non_exit = "detach"\n' > /etc/nexwarden/config.toml
systemctl start nexwardend && systemctl stop nexwardend || fail "start/stop (detach)"
say "detach: links left pinned: $(ls /sys/fs/bpf/nexwarden/links 2>/dev/null | wc -l)"
[ -z "$(ls /sys/fs/bpf/nexwarden/links 2>/dev/null)" ] || fail "detach: links left pinned"
journalctl -u nexwardend -o cat --no-pager | grep -E 'capabilities reduced|configuration reloaded|kernel programs (attached|detached)|startup scan' | cut -c1-400 | sed 's/^/NWVM| journal: /'
journalctl -u nexwardend -o cat --no-pager | grep -q 'configuration reloaded' || fail "no 'configuration reloaded' in the journal"
journalctl -u nexwardend -o cat --no-pager | grep -q 'kernel programs detached' || fail "no 'kernel programs detached' in the journal"
[ "$(ls /sys/fs/bpf/nexwarden 2>/dev/null | grep -c IDENTITY)" = 0 ] || fail "IDENTITY map still pinned: $(ls /sys/fs/bpf/nexwarden | tr '\n' ' ')"
if [ $sd != 0 ]; then
  systemctl status nexwardend --no-pager -l 2>&1 | tail -15 | sed 's/^/NWVM| status: /'
  journalctl -u nexwardend -o cat --no-pager | grep -v '"level":"INFO"' | tail -25 | cut -c1-400 | sed 's/^/NWVM| journal: /'
fi
say "systemd smoke: $([ $sd = 0 ] && echo ok || echo FAILED)"
[ $rc = 0 ] && rc=$sd
say "RESULT $rc"
sync
poweroff -f
"#;

/// Options for one VM run.
pub struct Opts {
    /// Cloud image URL (qcow2); its directory must serve a `SHA256SUMS` file.
    pub image: String,
    /// Give up after this long.
    pub timeout: Duration,
    /// Directory with the musl `nexwardend` and `xtask` binaries.
    pub bins: PathBuf,
    /// Working/cache directory (`<target>/vm`).
    pub dir: PathBuf,
    /// Platform name in the compatibility report.
    pub label: String,
    /// Write the compatibility report here (also when the guest never reports).
    pub report: Option<PathBuf>,
}

fn tool(candidates: &[&str], hint: &str) -> anyhow::Result<String> {
    for c in candidates {
        let found = Command::new("sh")
            .args(["-c", &format!("command -v {c}")])
            .stdout(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if found {
            return Ok((*c).to_owned());
        }
    }
    bail!("none of {candidates:?} found; install {hint}")
}

fn run(cmd: &mut Command) -> anyhow::Result<()> {
    let status = cmd.status().with_context(|| format!("spawning {cmd:?}"))?;
    ensure!(status.success(), "{cmd:?} failed: {status}");
    Ok(())
}

fn output(cmd: &mut Command) -> anyhow::Result<String> {
    let out = cmd.output().with_context(|| format!("spawning {cmd:?}"))?;
    ensure!(
        out.status.success(),
        "{cmd:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?)
}

/// Checksum files distros publish next to their images: Ubuntu SHA256SUMS, Debian
/// SHA512SUMS, Rocky and Alma CHECKSUM.
const SUMS: [&str; 3] = ["SHA256SUMS", "SHA512SUMS", "CHECKSUM"];

/// The checksum listed for `name`, in GNU (`<hash>  [*]<name>`) or BSD
/// (`SHA256 (<name>) = <hash>`) format.
fn listed_hash(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let l = l.trim();
        if let Some((algo_file, hash)) = l.split_once(") = ") {
            let file = algo_file.split_once(" (")?.1;
            return (file == name).then(|| hash.trim().to_owned());
        }
        let (hash, file) = l.split_once(char::is_whitespace)?;
        (file.trim().trim_start_matches('*') == name && hash.chars().all(|c| c.is_ascii_hexdigit()))
            .then(|| hash.to_owned())
    })
}

/// Downloads the image once, verified against the checksum file published next
/// to it (SHA-256 or SHA-512, by the hash's length).
fn fetch_image(url: &str, dir: &Path) -> anyhow::Result<PathBuf> {
    let (base, name) = url.rsplit_once('/').context("image URL has no file name")?;
    let path = dir.join(name);
    if path.exists() {
        return Ok(path);
    }
    let want = SUMS
        .iter()
        .find_map(|f| {
            let sums = output(Command::new("curl").args(["-sSfL", &format!("{base}/{f}")])).ok()?;
            listed_hash(&sums, name)
        })
        .with_context(|| format!("{name} not listed in any of {SUMS:?} under {base}"))?;
    let tool = if want.len() == 128 {
        "sha512sum"
    } else {
        "sha256sum"
    };
    let part = dir.join(format!("{name}.part"));
    println!("vm-test: downloading {url} (cached in {})", dir.display());
    run(Command::new("curl")
        .args(["-fL", "--progress-bar", "-o"])
        .arg(&part)
        .arg(url))?;
    let got = output(Command::new(tool).arg(&part))?;
    let got = got.split_whitespace().next().unwrap_or_default();
    if got != want {
        let _ = fs::remove_file(&part);
        bail!("{tool} mismatch for {name}: got {got}, want {want}");
    }
    fs::rename(&part, &path)?;
    Ok(path)
}

/// KVM if we can open /dev/kvm, else (much slower) TCG emulation.
fn accel() -> &'static [&'static str] {
    let kvm = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_ok();
    if kvm {
        &["-accel", "kvm", "-cpu", "host"]
    } else {
        println!(
            "vm-test: /dev/kvm not usable (add yourself to the kvm group); using slow TCG emulation"
        );
        &["-accel", "tcg"]
    }
}

/// Boots the guest and runs the integration test inside it.
pub fn vm_test(o: &Opts) -> anyhow::Result<()> {
    let qemu = tool(
        &["qemu-system-x86_64"],
        "qemu-system-x86 (apt) / qemu-system-x86-core (dnf)",
    )?;
    let qemu_img = tool(&["qemu-img"], "qemu-utils (apt) / qemu-img (dnf)")?;
    let mkiso = tool(
        &["genisoimage", "mkisofs", "xorrisofs"],
        "genisoimage or xorriso",
    )?;
    tool(&["curl"], "curl")?;
    tool(&["sha256sum"], "coreutils")?;
    if let Some(r) = &o.report {
        // A guest that never reports still shows up in the table, as failed.
        crate::compat::write_failure(r, &o.label, "boot", "no report from the guest")?;
    }
    for bin in ["nexwardend", "xtask", "nexwarden"] {
        ensure!(
            o.bins.join(bin).exists(),
            "{} missing (build for {MUSL})",
            o.bins.join(bin).display()
        );
    }

    fs::create_dir_all(&o.dir)?;
    let image = fetch_image(&o.image, &o.dir)?;

    // Fresh per-run state: a copy-on-write overlay (the cached image stays pristine)
    // and the seed ISO.
    let work = o.dir.join("run");
    let _ = fs::remove_dir_all(&work);
    let seed = work.join("seed");
    fs::create_dir_all(&seed)?;
    let overlay = work.join("overlay.qcow2");
    // Never smaller than the image (Rocky's is 10G): a shorter disk cuts off the
    // GPT backup header and the kernel finds no partitions.
    let info = Command::new(&qemu_img)
        .args(["info", "--output=json"])
        .arg(&image)
        .output()
        .context("running qemu-img info")?;
    let virtual_size = serde_json::from_slice::<serde_json::Value>(&info.stdout)
        .ok()
        .and_then(|v| v["virtual-size"].as_u64())
        .unwrap_or(0);
    let size = virtual_size.max(8 << 30);
    run(Command::new(&qemu_img)
        .args(["create", "-q", "-f", "qcow2", "-F", "qcow2", "-b"])
        .arg(fs::canonicalize(&image)?)
        .arg(&overlay)
        .arg(size.to_string()))?;
    fs::write(seed.join("user-data"), USER_DATA)?;
    fs::write(
        seed.join("meta-data"),
        "instance-id: nexwarden-vm-test\nlocal-hostname: nwvm\n",
    )?;
    fs::write(seed.join("run.sh"), RUN_SH)?;
    fs::write(seed.join("label"), &o.label)?;
    for bin in ["nexwardend", "xtask", "nexwarden"] {
        fs::copy(o.bins.join(bin), seed.join(bin))?;
    }
    let unit = Path::new(env!("CARGO_MANIFEST_DIR")).join("../packaging/nexwardend.service");
    fs::copy(&unit, seed.join("nexwardend.service"))
        .with_context(|| format!("copying {}", unit.display()))?;
    let iso = work.join("seed.iso");
    run(Command::new(&mkiso)
        .args(["-quiet", "-output"])
        .arg(&iso)
        .args(["-volid", "cidata", "-joliet", "-rock"])
        .arg(&seed))?;

    let console_path = o.dir.join("console.log");
    let mut console = fs::File::create(&console_path)?;
    let mut child = Command::new(qemu)
        .args(accel())
        .args(["-m", "2048", "-smp", "2", "-nographic", "-no-reboot"])
        .arg("-drive")
        .arg(format!("if=virtio,format=qcow2,file={}", overlay.display()))
        .arg("-drive")
        .arg(format!(
            "media=cdrom,format=raw,readonly=on,file={}",
            iso.display()
        ))
        .args([
            "-netdev",
            "user,id=n0",
            "-device",
            "virtio-net-pci,netdev=n0",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .context("starting qemu")?;
    let stdout = child.stdout.take().context("qemu stdout")?;
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).split(b'\n').map_while(Result::ok) {
            let _ = tx.send(
                String::from_utf8_lossy(&line)
                    .trim_end_matches('\r')
                    .to_owned(),
            );
        }
    });

    println!(
        "vm-test: booting {} (timeout {:?})",
        image.display(),
        o.timeout
    );
    let deadline = Instant::now() + o.timeout;
    let mut result = None;
    let mut compat = None;
    let mut smoke = None;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(line) => {
                writeln!(console, "{line}")?;
                if let Some(msg) = line.split_once("NWVM| ").map(|(_, m)| m) {
                    if let Some(json) = msg.strip_prefix("COMPAT ") {
                        compat = serde_json::from_str::<serde_json::Value>(json).ok();
                        continue;
                    }
                    println!("  {msg}");
                    if let Some(r) = msg.strip_prefix("systemd smoke: ") {
                        smoke = Some(r.trim() == "ok");
                    }
                    if let Some(rc) = msg.strip_prefix("RESULT ") {
                        result = Some(rc.trim().to_owned());
                    }
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break, // qemu exited
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                break;
            }
        }
    }
    let _ = child.wait();
    if let (Some(path), Some(mut report)) = (&o.report, compat) {
        let ok = smoke == Some(true);
        if let Some(p) = report["phases"].as_array_mut() {
            p.push(serde_json::json!({
                "name": "systemd-unit",
                "result": if ok { "pass" } else { "fail" },
            }));
        }
        if !ok {
            report["result"] = "fail".into();
        }
        fs::write(path, serde_json::to_string_pretty(&report)?)?;
    }
    match result.as_deref() {
        Some("0") => {
            println!("vm-test: PASS (full console: {})", console_path.display());
            Ok(())
        }
        Some(rc) => bail!(
            "integration test failed in the guest (rc {rc}); console: {}",
            console_path.display()
        ),
        None => bail!(
            "no result from the guest (boot or cloud-init problem, or timeout); console: {}",
            console_path.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::listed_hash;

    #[test]
    fn checksum_formats() {
        let gnu = "abc123 *ubuntu.img\ndef456  debian.qcow2\n";
        assert_eq!(listed_hash(gnu, "ubuntu.img").as_deref(), Some("abc123"));
        assert_eq!(listed_hash(gnu, "debian.qcow2").as_deref(), Some("def456"));
        let bsd = "# Rocky.qcow2: 1 bytes\nSHA256 (Rocky.qcow2) = 4f88\n";
        assert_eq!(listed_hash(bsd, "Rocky.qcow2").as_deref(), Some("4f88"));
        assert_eq!(listed_hash(bsd, "other"), None);
    }
}
