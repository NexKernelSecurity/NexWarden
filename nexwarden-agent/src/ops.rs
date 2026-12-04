// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Process-level operations: capabilities, systemd notification and watchdog.

use std::{
    os::{
        linux::net::SocketAddrExt as _,
        unix::net::{SocketAddr, UnixDatagram},
    },
    time::Duration,
};

use anyhow::{Context as _, bail};
use caps::{CapSet, Capability, CapsHashSet};

/// Running kernel as (major, minor).
pub fn kernel_version() -> anyhow::Result<(u32, u32)> {
    let s =
        std::fs::read_to_string("/proc/sys/kernel/osrelease").context("reading kernel version")?;
    parse_version(&s).with_context(|| format!("unparseable kernel version {s:?}"))
}

fn parse_version(s: &str) -> Option<(u32, u32)> {
    let mut it = s.trim().split(['.', '-']);
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

/// A capability the agent needs, and why.
pub struct Need {
    /// The capability.
    pub cap: Capability,
    /// Why it is needed.
    pub why: &'static str,
    /// Still needed after the programs are attached.
    pub at_runtime: bool,
    /// The agent runs without it (a feature is disabled instead).
    pub optional: bool,
}

/// `kernel.perf_event_paranoid`; 2 (the upstream default) if unreadable.
pub fn perf_event_paranoid() -> i32 {
    std::fs::read_to_string("/proc/sys/kernel/perf_event_paranoid")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(2)
}

/// Capabilities needed on kernel `v` with `kernel.perf_event_paranoid` at
/// `paranoid` (see docs/PRIVILEGES.md).
pub fn required(v: (u32, u32), paranoid: i32) -> Vec<Need> {
    let mut n = Vec::new();
    let mut add = |cap, why, at_runtime| {
        n.push(Need {
            cap,
            why,
            at_runtime,
            optional: false,
        })
    };
    if v >= (5, 8) {
        add(
            Capability::CAP_BPF,
            "create maps, load programs, and every later bpf() map read/write (IDENTITY, MODE)",
            true,
        );
        add(
            Capability::CAP_PERFMON,
            "load tracing programs and attach tracepoints (perf_event_open)",
            false,
        );
        if paranoid > 2 {
            add(
                Capability::CAP_SYS_ADMIN,
                "attach tracepoints: perf_event_paranoid > 2 (Debian's default 3) restricts perf_event_open to CAP_SYS_ADMIN",
                false,
            );
        }
    } else {
        add(
            Capability::CAP_SYS_ADMIN,
            "bpf() before 5.8 has no CAP_BPF/CAP_PERFMON split",
            true,
        );
    }
    add(
        Capability::CAP_NET_ADMIN,
        "load and attach cgroup sock/sock_addr programs to the root cgroup",
        false,
    );
    if v < (5, 11) {
        add(
            Capability::CAP_SYS_RESOURCE,
            "raise RLIMIT_MEMLOCK: before 5.11 BPF memory is charged to it",
            false,
        );
    }
    add(
        Capability::CAP_SYS_PTRACE,
        "read /proc/<pid>/exe (and open it for hashing) of other users' and privileged processes",
        true,
    );
    add(
        Capability::CAP_DAC_READ_SEARCH,
        "hash binaries and read container runtime state that are not readable by the agent's uid",
        true,
    );
    n.push(Need {
        cap: Capability::CAP_CHOWN,
        why: "give the API socket to the nexwarden group (read-only CLI access for its members); optional",
        at_runtime: false,
        optional: true,
    });
    n.push(Need {
        cap: Capability::CAP_NET_RAW,
        why: "open the AF_PACKET socket that learns DNS answers (dns.sniff); optional",
        at_runtime: false,
        optional: true,
    });
    n
}

/// Fails with an explanation if any required capability is missing.
pub fn check_caps(needs: &[Need]) -> anyhow::Result<()> {
    let missing: Vec<String> = needs
        .iter()
        .filter(|n| !n.optional && !caps::has_cap(None, CapSet::Effective, n.cap).unwrap_or(false))
        .map(|n| format!("  {}: {}", n.cap, n.why))
        .collect();
    if !missing.is_empty() {
        bail!(
            "missing capabilities (run as root, or see packaging/nexwardend.service):\n{}",
            missing.join("\n")
        );
    }
    Ok(())
}

/// Drops `cap` now unless `needs` lists it. The unit grants CAP_SYS_ADMIN for
/// the kernels that need it; everywhere else it is gone before anything runs.
pub fn drop_unless_needed(needs: &[Need], cap: Capability) -> anyhow::Result<bool> {
    if needs.iter().any(|n| n.cap == cap) || !caps::has_cap(None, CapSet::Permitted, cap)? {
        return Ok(false);
    }
    // Effective first: it must stay a subset of permitted.
    for set in [CapSet::Effective, CapSet::Permitted, CapSet::Inheritable] {
        caps::drop(None, set, cap)?;
    }
    Ok(true)
}

/// Drops every capability not needed at runtime (after the programs are attached).
pub fn drop_caps(needs: &[Need]) -> anyhow::Result<Vec<Capability>> {
    let keep: CapsHashSet = needs
        .iter()
        .filter(|n| n.at_runtime)
        .map(|n| n.cap)
        .collect();
    let before = caps::read(None, CapSet::Permitted)?;
    caps::clear(None, CapSet::Ambient)?;
    for set in [CapSet::Effective, CapSet::Permitted, CapSet::Inheritable] {
        let cur = caps::read(None, set)?;
        caps::set(None, set, &cur.intersection(&keep).copied().collect())?;
    }
    let mut dropped: Vec<Capability> = before.difference(&keep).copied().collect();
    dropped.sort_by_key(|c| c.index());
    Ok(dropped)
}

/// Raises RLIMIT_MEMLOCK (needed for BPF maps before 5.11).
pub fn raise_memlock() -> anyhow::Result<()> {
    let lim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: setrlimit with a valid pointer to an initialised rlimit.
    if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &lim) } != 0 {
        bail!(
            "setrlimit(RLIMIT_MEMLOCK): {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

/// BPF features and the BTF enumerator whose presence declares them.
const BTF_FEATURES: [(&str, &str, &str); 7] = [
    ("ring_buffer", "BPF_MAP_TYPE_RINGBUF", "BPF ring buffer"),
    ("bpf_loop", "BPF_FUNC_loop", "bpf_loop helper"),
    (
        "ima_file_hash",
        "BPF_FUNC_ima_file_hash",
        "in-kernel binary hash",
    ),
    (
        "user_ringbuf",
        "BPF_MAP_TYPE_USER_RINGBUF",
        "user ring buffer",
    ),
    ("tcx", "BPF_TCX_INGRESS", "link-based TC attach"),
    ("netkit", "BPF_NETKIT_PRIMARY", "netkit devices"),
    ("bpf_token", "BPF_TOKEN_CREATE", "delegated BPF loading"),
];

/// Whether the BTF blob declares `name` (BTF keeps every enumerator name as a
/// NUL-terminated string).
fn btf_declares(btf: &[u8], name: &str) -> bool {
    let mut needle = Vec::with_capacity(name.len() + 2);
    needle.push(0);
    needle.extend_from_slice(name.as_bytes());
    needle.push(0);
    btf.windows(needle.len()).any(|w| w == needle)
}

/// Kernel features, as (name, available, detail), for `nexwarden status`. They are
/// detected on the running kernel, never inferred from its version (distribution
/// kernels backport): BPF helpers, map types, attach types and commands from the
/// kernel's own BTF (`enum bpf_func_id`, `bpf_map_type`, ...), the rest from
/// sysfs and the agent's own state. `root` is the host root (`enrich.host_root`).
pub fn features(
    root: &std::path::Path,
    host_pid_ns: bool,
    dns_sniffer: bool,
) -> Vec<(String, bool, String)> {
    let at = |p: &str| root.join(p.trim_start_matches('/'));
    let lsm = std::fs::read_to_string(at("/sys/kernel/security/lsm")).unwrap_or_default();
    let btf = std::fs::read(at("/sys/kernel/btf/vmlinux")).ok();
    let mut f: Vec<(String, bool, String)> = vec![
        (
            "btf".into(),
            btf.is_some(),
            "/sys/kernel/btf/vmlinux (CONFIG_DEBUG_INFO_BTF)".into(),
        ),
        (
            "cgroup_v2".into(),
            at("/sys/fs/cgroup/cgroup.controllers").exists(),
            "unified hierarchy at /sys/fs/cgroup".into(),
        ),
        (
            "bpf_lsm".into(),
            lsm.split(',').any(|l| l.trim() == "bpf"),
            "active LSM list contains bpf (boot with lsm=...,bpf); not used yet".into(),
        ),
    ];
    for (name, symbol, what) in BTF_FEATURES {
        let (available, detail) = match &btf {
            Some(b) if btf_declares(b, symbol) => {
                (true, format!("{what}: kernel BTF declares {symbol}"))
            }
            Some(_) => (
                false,
                format!("{what}: not in this kernel ({symbol} absent from its BTF)"),
            ),
            None => (false, format!("{what}: unknown (no kernel BTF)")),
        };
        f.push((name.into(), available, detail));
    }
    f.push((
        "host_pid_namespace".into(),
        host_pid_ns,
        "/proc is the host's: full process enrichment".into(),
    ));
    f.push((
        "dns_sniffer".into(),
        dns_sniffer,
        "per-process DNS learning (dns.sniff, CAP_NET_RAW)".into(),
    ));
    f
}

/// sd_notify(3) without libsystemd: datagrams to `$NOTIFY_SOCKET`.
pub struct Notifier {
    sock: Option<(UnixDatagram, SocketAddr)>,
}

impl Notifier {
    /// Connects to `$NOTIFY_SOCKET` if systemd set it.
    pub fn from_env() -> Self {
        let sock = std::env::var("NOTIFY_SOCKET").ok().and_then(|path| {
            let addr = match path.strip_prefix('@') {
                Some(abs) => SocketAddr::from_abstract_name(abs.as_bytes()).ok()?,
                None => SocketAddr::from_pathname(&path).ok()?,
            };
            Some((UnixDatagram::unbound().ok()?, addr))
        });
        Self { sock }
    }

    /// Sends a state string such as `READY=1`.
    pub fn notify(&self, state: &str) {
        if let Some((sock, addr)) = &self.sock
            && let Err(e) = sock.send_to_addr(state.as_bytes(), addr)
        {
            tracing::warn!("sd_notify({state}): {e}");
        }
    }

    /// Watchdog ping interval: half of `$WATCHDOG_USEC`, if the watchdog is for us.
    pub fn watchdog_interval() -> Option<Duration> {
        let usec: u64 = std::env::var("WATCHDOG_USEC").ok()?.parse().ok()?;
        if let Ok(pid) = std::env::var("WATCHDOG_PID")
            && pid.parse::<u32>().ok() != Some(std::process::id())
        {
            return None;
        }
        (usec > 0).then(|| Duration::from_micros(usec / 2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn features_come_from_the_kernels_btf_not_its_version() {
        let d = tempfile::tempdir().unwrap();
        let w = |p: &str, b: &[u8]| {
            let p = d.path().join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b).unwrap();
        };
        // A string section declaring the ring buffer and bpf_loop only; a longer
        // name containing another one must not count as it.
        w(
            "sys/kernel/btf/vmlinux",
            b"\x9f\xeb\x01\0junk\0BPF_MAP_TYPE_RINGBUF\0BPF_FUNC_loop\0BPF_TCX_INGRESS_X\0",
        );
        w("sys/kernel/security/lsm", b"lockdown,capability,bpf");
        let f = features(d.path(), true, false);
        let has = |n: &str| f.iter().find(|x| x.0 == n).map(|x| x.1);
        assert_eq!(has("btf"), Some(true));
        assert_eq!(has("bpf_lsm"), Some(true));
        assert_eq!(has("ring_buffer"), Some(true));
        assert_eq!(has("bpf_loop"), Some(true));
        assert_eq!(
            has("tcx"),
            Some(false),
            "BPF_TCX_INGRESS_X is not BPF_TCX_INGRESS"
        );
        assert_eq!(has("user_ringbuf"), Some(false));
        assert_eq!(
            (has("cgroup_v2"), has("dns_sniffer")),
            (Some(false), Some(false))
        );
        // Without BTF nothing is claimed.
        std::fs::remove_file(d.path().join("sys/kernel/btf/vmlinux")).unwrap();
        let f = features(d.path(), true, false);
        assert!(
            f.iter()
                .filter(|x| x.0 != "bpf_lsm" && x.0 != "host_pid_namespace")
                .all(|x| !x.1)
        );
    }

    #[test]
    fn parses_kernel_versions() {
        assert_eq!(parse_version("5.15.0-203-generic\n"), Some((5, 15)));
        assert_eq!(
            parse_version("6.6.114.1-microsoft-standard-WSL2"),
            Some((6, 6))
        );
        assert_eq!(parse_version("garbage"), None);
    }

    #[test]
    fn capability_sets_follow_the_kernel() {
        let names_p = |v, p| {
            required(v, p)
                .iter()
                .map(|n| n.cap.to_string())
                .collect::<Vec<_>>()
        };
        let names = |v| {
            required(v, 2)
                .iter()
                .map(|n| n.cap.to_string())
                .collect::<Vec<_>>()
        };
        let modern = names((5, 15));
        assert_eq!(
            modern,
            [
                "CAP_BPF",
                "CAP_PERFMON",
                "CAP_NET_ADMIN",
                "CAP_SYS_PTRACE",
                "CAP_DAC_READ_SEARCH",
                "CAP_CHOWN",
                "CAP_NET_RAW"
            ]
        );
        assert!(names((5, 10)).contains(&"CAP_SYS_RESOURCE".to_owned()));
        let old = names((5, 4));
        assert!(old.contains(&"CAP_SYS_ADMIN".to_owned()) && !old.contains(&"CAP_BPF".to_owned()));
        let debian = names_p((6, 1), 3);
        assert!(debian.contains(&"CAP_SYS_ADMIN".to_owned()));
        assert!(
            !required((6, 1), 3)
                .iter()
                .any(|n| n.cap == Capability::CAP_SYS_ADMIN && n.at_runtime),
            "CAP_SYS_ADMIN for perf must go with the attach-only set"
        );
        let runtime: Vec<_> = required((6, 6), 3)
            .into_iter()
            .filter(|n| n.at_runtime)
            .map(|n| n.cap.to_string())
            .collect();
        assert_eq!(
            runtime,
            ["CAP_BPF", "CAP_SYS_PTRACE", "CAP_DAC_READ_SEARCH"]
        );
    }

    #[test]
    fn notifier_sends_to_notify_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let server = UnixDatagram::bind(&path).unwrap();
        let n = Notifier {
            sock: Some((
                UnixDatagram::unbound().unwrap(),
                SocketAddr::from_pathname(&path).unwrap(),
            )),
        };
        n.notify("READY=1");
        let mut buf = [0u8; 32];
        let len = server.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"READY=1");
    }
}
