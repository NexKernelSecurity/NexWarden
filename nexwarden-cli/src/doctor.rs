// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `nexwarden doctor`: can this host run nexwardend? Every check says what it
//! found and, when something is wrong, how to fix it. File checks read below a
//! host root so they can be tested against a fake one.

use std::path::{Path, PathBuf};

use serde::Serialize;

/// Outcome of a check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Fine.
    Ok,
    /// Works, with a limitation.
    Warn,
    /// nexwardend will not work (well).
    Fail,
}

/// One check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Check {
    /// What was checked.
    pub name: &'static str,
    /// Outcome.
    pub level: Level,
    /// What was found.
    pub detail: String,
    /// How to fix it (empty when ok).
    pub fix: String,
}

/// Facts that are not files.
pub trait Sys {
    /// Effective uid.
    fn euid(&self) -> u32;
    /// Whether the kernel considers the clock synchronised (None: unknown).
    fn clock_synced(&self) -> Option<bool>;
    /// Free bytes on the filesystem holding `path`.
    fn free_bytes(&self, path: &Path) -> Option<u64>;
}

/// The running system.
pub struct RealSys;

impl Sys for RealSys {
    fn euid(&self) -> u32 {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() }
    }

    fn clock_synced(&self) -> Option<bool> {
        // SAFETY: zeroed timex is valid; modes = 0 only reads the state.
        let mut tx: libc::timex = unsafe { std::mem::zeroed() };
        // SAFETY: valid pointer to an initialised timex for the duration of the call.
        let state = unsafe { libc::adjtimex(&mut tx) };
        (state >= 0).then_some(state != libc::TIME_ERROR)
    }

    fn free_bytes(&self, path: &Path) -> Option<u64> {
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).ok()?;
        // SAFETY: zeroed statvfs is valid as an out-parameter.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: c is a valid NUL-terminated path, st a valid out-pointer.
        (unsafe { libc::statvfs(c.as_ptr(), &mut st) } == 0).then(|| st.f_bavail * st.f_frsize)
    }
}

fn check(
    name: &'static str,
    level: Level,
    detail: impl Into<String>,
    fix: impl Into<String>,
) -> Check {
    let fix = if level == Level::Ok {
        String::new()
    } else {
        fix.into()
    };
    Check {
        name,
        level,
        detail: detail.into(),
        fix,
    }
}

/// Required capabilities: (bit, name).
const NEEDED_CAPS: [(u32, &str); 5] = [
    (39, "CAP_BPF"),
    (38, "CAP_PERFMON"),
    (12, "CAP_NET_ADMIN"),
    (19, "CAP_SYS_PTRACE"),
    (2, "CAP_DAC_READ_SEARCH"),
];
/// Optional ones: (bit, name).
const OPTIONAL_CAPS: [(u32, &str); 2] = [(13, "CAP_NET_RAW"), (0, "CAP_CHOWN")];

/// What the agent keeps after attaching (docs/PRIVILEGES.md): (bit, name).
const RUNTIME_CAPS: [(u32, &str); 3] = [
    (39, "CAP_BPF"),
    (19, "CAP_SYS_PTRACE"),
    (2, "CAP_DAC_READ_SEARCH"),
];

/// Unit files, in systemd's precedence order.
const UNIT_PATHS: [&str; 3] = [
    "/etc/systemd/system/nexwardend.service",
    "/usr/lib/systemd/system/nexwardend.service",
    "/lib/systemd/system/nexwardend.service",
];

const MIB: u64 = 1024 * 1024;

/// A capability mask from a `/proc/<pid>/status` field.
fn cap_field(status: &str, field: &str) -> u64 {
    status
        .lines()
        .find_map(|l| l.strip_prefix(field))
        .and_then(|h| u64::from_str_radix(h.trim(), 16).ok())
        .unwrap_or(0)
}

/// [`NEEDED_CAPS`], plus `CAP_SYS_ADMIN` when `kernel.perf_event_paranoid` > 2
/// (Debian's default): attaching tracepoints then needs it.
fn needed_caps(root: &Path) -> Vec<(u32, &'static str)> {
    let mut v = NEEDED_CAPS.to_vec();
    let paranoid = std::fs::read_to_string(root.join("proc/sys/kernel/perf_event_paranoid"))
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok());
    if paranoid.is_some_and(|p| p > 2) {
        v.push((21, "CAP_SYS_ADMIN"));
    }
    v
}

fn lacking(mask: u64, caps: &[(u32, &'static str)]) -> Vec<&'static str> {
    caps.iter()
        .filter(|(bit, _)| mask & (1 << bit) == 0)
        .map(|(_, n)| *n)
        .collect()
}

/// The running agent's capabilities (effective: what it uses now; bounding: what
/// a restart can get), or, if it is not running, the unit file's bounding set.
fn agent_capabilities(root: &Path) -> Check {
    let name = "agent_capabilities";
    let needed = needed_caps(root);
    let proc_dir = root.join("proc");
    let agent = std::fs::read_dir(&proc_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
        })
        .find(|e| {
            std::fs::read_to_string(e.path().join("comm")).is_ok_and(|c| c.trim() == "nexwardend")
        });
    if let Some(e) = agent {
        let pid = e.file_name().to_string_lossy().into_owned();
        let status = std::fs::read_to_string(e.path().join("status")).unwrap_or_default();
        let eff = lacking(cap_field(&status, "CapEff:"), &RUNTIME_CAPS);
        let bnd = lacking(cap_field(&status, "CapBnd:"), &needed);
        return if !eff.is_empty() {
            check(
                name,
                Level::Fail,
                format!("nexwardend (pid {pid}) runs without {}", eff.join(", ")),
                "start it with packaging/nexwardend.service, as root",
            )
        } else if !bnd.is_empty() {
            check(
                name,
                Level::Fail,
                format!(
                    "nexwardend (pid {pid}) works now, but a restart would fail: its bounding set lacks {}",
                    bnd.join(", ")
                ),
                "use CapabilityBoundingSet from packaging/nexwardend.service, then `systemctl daemon-reload`",
            )
        } else {
            check(
                name,
                Level::Ok,
                format!(
                    "nexwardend (pid {pid}) has its runtime capabilities, and a restart can get the start-up ones"
                ),
                "",
            )
        };
    }
    let Some((path, unit)) = UNIT_PATHS.iter().find_map(|p| {
        Some((
            *p,
            std::fs::read_to_string(root.join(p.trim_start_matches('/'))).ok()?,
        ))
    }) else {
        return check(
            name,
            Level::Warn,
            "nexwardend is not running and no nexwardend.service is installed",
            "install packaging/nexwardend.service to /etc/systemd/system",
        );
    };
    let mut allowed: Option<Vec<String>> = None;
    for line in unit
        .lines()
        .filter_map(|l| l.trim().strip_prefix("CapabilityBoundingSet="))
    {
        allowed
            .get_or_insert_with(Vec::new)
            .extend(line.split_whitespace().map(str::to_owned));
    }
    let missing: Vec<&str> = match &allowed {
        None => Vec::new(), // no restriction
        Some(a) if a.first().is_some_and(|f| f.starts_with('~')) => needed
            .iter()
            .map(|(_, n)| *n)
            .filter(|n| a.iter().any(|x| x.trim_start_matches('~') == *n))
            .collect(),
        Some(a) => needed
            .iter()
            .map(|(_, n)| *n)
            .filter(|n| !a.iter().any(|x| x == n))
            .collect(),
    };
    if missing.is_empty() {
        check(
            name,
            Level::Ok,
            format!("not running; {path} allows the needed capabilities"),
            "",
        )
    } else {
        check(
            name,
            Level::Fail,
            format!("not running; {path} withholds {}", missing.join(", ")),
            "use CapabilityBoundingSet from packaging/nexwardend.service, then `systemctl daemon-reload`",
        )
    }
}

/// Runs every check. `root` is the host root, `state_dir` the agent's state dir.
pub fn run(root: &Path, state_dir: &Path, sys: &dyn Sys) -> Vec<Check> {
    let at = |p: &str| root.join(p.trim_start_matches('/'));
    let read = |p: &str| std::fs::read_to_string(at(p)).unwrap_or_default();
    let mut out = Vec::new();

    let release = read("/proc/sys/kernel/osrelease").trim().to_owned();
    let mut it = release.split(['.', '-']);
    let ver: Option<(u32, u32)> = (|| Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?)))();
    out.push(match ver {
        Some(v) if v >= (5, 15) => check("kernel", Level::Ok, format!("Linux {release}"), ""),
        // RHEL 9 and rebuilds: 5.14 with the BPF features of later kernels backported.
        Some((5, 14)) if release.contains(".el9") => check(
            "kernel",
            Level::Warn,
            format!("Linux {release}: RHEL 9 kernel, below the 5.15 baseline but tested in the kernel matrix"),
            "see docs/COMPATIBILITY.md (rocky-9) for what passes on it",
        ),
        Some(_) => check(
            "kernel",
            Level::Fail,
            format!("Linux {release} is older than 5.15"),
            "upgrade to Linux 5.15 LTS or newer",
        ),
        None => check(
            "kernel",
            Level::Fail,
            "kernel release unreadable",
            "check that /proc is mounted",
        ),
    });

    out.push(if at("/sys/kernel/btf/vmlinux").exists() {
        check("btf", Level::Ok, "/sys/kernel/btf/vmlinux present", "")
    } else {
        check(
            "btf",
            Level::Fail,
            "/sys/kernel/btf/vmlinux missing",
            "use a kernel built with CONFIG_DEBUG_INFO_BTF=y (all major distributions since 2021)",
        )
    });

    out.push(if at("/sys/fs/cgroup/cgroup.controllers").exists() {
        check(
            "cgroup_v2",
            Level::Ok,
            "unified hierarchy at /sys/fs/cgroup",
            "",
        )
    } else {
        check(
            "cgroup_v2",
            Level::Fail,
            "/sys/fs/cgroup is not cgroup v2",
            "boot with systemd.unified_cgroup_hierarchy=1 (default on current distributions)",
        )
    });

    let lsm = read("/sys/kernel/security/lsm");
    out.push(if lsm.split(',').any(|l| l.trim() == "bpf") {
        check(
            "bpf_lsm",
            Level::Ok,
            format!("active LSMs: {}", lsm.trim()),
            "",
        )
    } else {
        check(
            "bpf_lsm",
            Level::Warn,
            "BPF LSM not active (not needed yet; later features use it)",
            "add bpf to lsm= on the kernel command line, e.g. lsm=lockdown,yama,apparmor,bpf",
        )
    });

    out.push(if sys.euid() != 0 {
        check("capabilities", Level::Warn, "not root: cannot tell which capabilities nexwardend would get", "run `sudo nexwarden doctor`")
    } else {
        let bnd = read("/proc/self/status")
            .lines()
            .find_map(|l| l.strip_prefix("CapBnd:"))
            .and_then(|h| u64::from_str_radix(h.trim(), 16).ok())
            .unwrap_or(0);
        let missing = |caps: &[(u32, &'static str)]| -> Vec<&'static str> {
            caps.iter().filter(|(bit, _)| bnd & (1 << bit) == 0).map(|(_, n)| *n).collect()
        };
        let (need, opt) = (missing(&needed_caps(root)), missing(&OPTIONAL_CAPS));
        if !need.is_empty() {
            check("capabilities", Level::Fail, format!("bounding set lacks {}", need.join(", ")), "run nexwardend as root with packaging/nexwardend.service (CapabilityBoundingSet), or a privileged container")
        } else if !opt.is_empty() {
            check("capabilities", Level::Warn, format!("bounding set lacks optional {}", opt.join(", ")), "CAP_NET_RAW enables per-process DNS learning, CAP_CHOWN group access to the API socket")
        } else {
            check("capabilities", Level::Ok, "all needed capabilities are available", "")
        }
    });

    out.push(agent_capabilities(root));

    out.push(match sys.clock_synced() {
        Some(true) => check("clock", Level::Ok, "system clock synchronised", ""),
        Some(false) => check(
            "clock",
            Level::Warn,
            "system clock not synchronised (event times, DNS TTLs and retention use it)",
            "enable NTP: `timedatectl set-ntp true` (or chrony)",
        ),
        None => check(
            "clock",
            Level::Warn,
            "clock synchronisation state unknown",
            "check `timedatectl`",
        ),
    });

    // The nearest existing directory: the state dir may not exist before the first start.
    let existing: PathBuf = state_dir
        .ancestors()
        .find(|p| p.exists())
        .unwrap_or(Path::new("/"))
        .to_owned();
    out.push(match sys.free_bytes(&existing) {
        Some(b) if b >= 1024 * MIB => check(
            "disk",
            Level::Ok,
            format!("{} MiB free for {}", b / MIB, state_dir.display()),
            "",
        ),
        Some(b) if b >= 100 * MIB => check(
            "disk",
            Level::Warn,
            format!("only {} MiB free for {}", b / MIB, state_dir.display()),
            "free space: the flow store and policy versions live there (1 GiB recommended)",
        ),
        Some(b) => check(
            "disk",
            Level::Fail,
            format!("{} MiB free for {}", b / MIB, state_dir.display()),
            "free at least 100 MiB (1 GiB recommended)",
        ),
        None => check(
            "disk",
            Level::Warn,
            format!("free space of {} unknown", state_dir.display()),
            "check `df`",
        ),
    });
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Configurable fake.
    pub struct Fake {
        /// euid.
        pub euid: u32,
        /// Clock.
        pub synced: Option<bool>,
        /// Free bytes.
        pub free: Option<u64>,
    }

    impl Sys for Fake {
        fn euid(&self) -> u32 {
            self.euid
        }
        fn clock_synced(&self) -> Option<bool> {
            self.synced
        }
        fn free_bytes(&self, _: &Path) -> Option<u64> {
            self.free
        }
    }

    /// A fake host root: a good one, or one with every problem.
    pub fn host(good: bool) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let w = |p: &str, s: &str| {
            let p = d.path().join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, s).unwrap();
        };
        if good {
            w("proc/sys/kernel/osrelease", "5.15.0-203-generic\n");
            w("sys/kernel/btf/vmlinux", "");
            w("sys/fs/cgroup/cgroup.controllers", "cpu io memory\n");
            w(
                "sys/kernel/security/lsm",
                "lockdown,capability,yama,apparmor,bpf",
            );
            w(
                "proc/self/status",
                "Name:\tnexwarden\nCapBnd:\t000001ffffffffff\n",
            );
            // A running agent after dropping capabilities, from the shipped unit.
            w("proc/4242/comm", "nexwardend\n");
            w(
                "proc/4242/status",
                "Name:\tnexwardend\nCapEff:\t0000008000080004\nCapBnd:\t000000c000083005\n",
            );
        } else {
            w(
                "etc/systemd/system/nexwardend.service",
                "[Service]\nCapabilityBoundingSet=CAP_BPF CAP_NET_ADMIN\n",
            );
            w("proc/sys/kernel/osrelease", "5.10.0-28-amd64\n");
            w("sys/kernel/security/lsm", "lockdown,capability,yama");
            w(
                "proc/self/status",
                "Name:\tnexwarden\nCapBnd:\t0000000000003000\n",
            );
        }
        d
    }

    #[test]
    fn levels() {
        let good = host(true);
        let ok = run(
            good.path(),
            Path::new("/var/lib/nexwarden"),
            &Fake {
                euid: 0,
                synced: Some(true),
                free: Some(5 << 30),
            },
        );
        assert!(
            ok.iter().all(|c| c.level == Level::Ok && c.fix.is_empty()),
            "{ok:#?}"
        );
        let bad = host(false);
        let r = run(
            bad.path(),
            Path::new("/var/lib/nexwarden"),
            &Fake {
                euid: 0,
                synced: Some(false),
                free: Some(50 * MIB),
            },
        );
        let level = |n: &str| r.iter().find(|c| c.name == n).unwrap().level;
        for n in [
            "kernel",
            "btf",
            "cgroup_v2",
            "capabilities",
            "agent_capabilities",
            "disk",
        ] {
            assert_eq!(level(n), Level::Fail, "{n}");
        }
        assert_eq!(
            (level("bpf_lsm"), level("clock")),
            (Level::Warn, Level::Warn)
        );
        assert!(r.iter().all(|c| c.level == Level::Ok || !c.fix.is_empty()));
        let kernel = |release: &str| {
            std::fs::write(good.path().join("proc/sys/kernel/osrelease"), release).unwrap();
            let r = run(
                good.path(),
                Path::new("/var/lib/nexwarden"),
                &Fake {
                    euid: 0,
                    synced: Some(true),
                    free: Some(5 << 30),
                },
            );
            r.into_iter().find(|c| c.name == "kernel").unwrap().level
        };
        assert_eq!(
            kernel(
                "5.14.0-741.22.1.el9_9.x86_64
"
            ),
            Level::Warn
        );
        assert_eq!(
            kernel(
                "5.14.21-150500.55-default
"
            ),
            Level::Fail
        );
    }

    #[test]
    fn agent_capability_cases() {
        let d = tempfile::tempdir().unwrap();
        let w = |p: &str, s: &str| {
            let p = d.path().join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, s).unwrap();
        };
        assert_eq!(
            agent_capabilities(d.path()).level,
            Level::Warn,
            "nothing installed"
        );
        w(
            "lib/systemd/system/nexwardend.service",
            "[Service]\nUser=root\n",
        );
        assert_eq!(
            agent_capabilities(d.path()).level,
            Level::Ok,
            "no bounding set: unrestricted"
        );
        w(
            "etc/systemd/system/nexwardend.service",
            "CapabilityBoundingSet=~CAP_SYS_PTRACE\n",
        );
        let c = agent_capabilities(d.path());
        assert!(
            c.level == Level::Fail && c.detail.contains("CAP_SYS_PTRACE"),
            "{c:?}"
        );
        // Running, but the bounding set no longer allows a restart.
        w("proc/77/comm", "nexwardend\n");
        w(
            "proc/77/status",
            "CapEff:\t0000008000080004\nCapBnd:\t0000008000080004\n",
        );
        let c = agent_capabilities(d.path());
        assert!(
            c.level == Level::Fail && c.detail.contains("restart would fail"),
            "{c:?}"
        );
        w(
            "proc/77/status",
            "CapEff:\t0000000000000000\nCapBnd:\t000000c000083005\n",
        );
        let c = agent_capabilities(d.path());
        assert!(
            c.level == Level::Fail && c.detail.contains("runs without CAP_BPF"),
            "{c:?}"
        );
        // Debian: perf_event_paranoid 3 needs CAP_SYS_ADMIN to attach tracepoints.
        w(
            "proc/77/status",
            "CapEff:	0000008000080004
CapBnd:	000000c000083005
",
        );
        assert_eq!(agent_capabilities(d.path()).level, Level::Ok);
        w(
            "proc/sys/kernel/perf_event_paranoid",
            "3
",
        );
        let c = agent_capabilities(d.path());
        assert!(
            c.level == Level::Fail && c.detail.contains("CAP_SYS_ADMIN"),
            "{c:?}"
        );
    }
}
