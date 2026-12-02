// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Readers for `/proc/<pid>/*` under a configurable host root (tests use a fake tree).

use std::{
    io,
    path::{Path, PathBuf},
};

/// Fields of `/proc/<pid>/stat` the agent uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stat {
    /// Command name (between the parentheses).
    pub comm: String,
    /// Parent pid.
    pub ppid: u32,
    /// Start time in clock ticks since boot; changes when a pid is reused.
    pub starttime: u64,
}

/// `<root>/proc/<pid>`.
pub fn dir(root: &Path, pid: u32) -> PathBuf {
    root.join("proc").join(pid.to_string())
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

/// Parses `/proc/<pid>/stat`. `comm` may contain spaces and parentheses, so the
/// fields after it are located from the *last* `)`.
pub fn stat(root: &Path, pid: u32) -> io::Result<Stat> {
    let s = std::fs::read_to_string(dir(root, pid).join("stat"))?;
    parse_stat(&s).ok_or_else(|| invalid("malformed stat"))
}

fn parse_stat(s: &str) -> Option<Stat> {
    let open = s.find('(')?;
    let close = s.rfind(')')?;
    let comm = s.get(open + 1..close)?.to_owned();
    let rest: Vec<&str> = s.get(close + 1..)?.split_whitespace().collect();
    // rest[0] is field 3 (state); ppid is field 4, starttime field 22.
    Some(Stat {
        comm,
        ppid: rest.get(1)?.parse().ok()?,
        starttime: rest.get(19)?.parse().ok()?,
    })
}

/// Real uid and gid from `/proc/<pid>/status`.
pub fn ids(root: &Path, pid: u32) -> io::Result<(u32, u32)> {
    let s = std::fs::read_to_string(dir(root, pid).join("status"))?;
    let field = |name: &str| {
        s.lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|v| v.split_whitespace().next()?.parse().ok())
            .ok_or_else(|| invalid(name))
    };
    Ok((field("Uid:")?, field("Gid:")?))
}

/// Raw arguments from `/proc/<pid>/cmdline` (empty for kernel threads and zombies).
pub fn cmdline(root: &Path, pid: u32) -> io::Result<Vec<Vec<u8>>> {
    let raw = std::fs::read(dir(root, pid).join("cmdline"))?;
    Ok(raw
        .split(|&b| b == 0)
        .filter(|a| !a.is_empty())
        .map(<[u8]>::to_vec)
        .collect())
}

/// Target of `/proc/<pid>/exe` and whether the binary was deleted since exec.
pub fn exe(root: &Path, pid: u32) -> io::Result<(String, bool)> {
    let link = std::fs::read_link(dir(root, pid).join("exe"))?;
    let s = link.to_string_lossy().into_owned();
    Ok(match s.strip_suffix(" (deleted)") {
        Some(p) => (p.to_owned(), true),
        None => (s, false),
    })
}

/// The cgroup v2 path (`0::/...` line) from `/proc/<pid>/cgroup`; on hybrid hosts
/// falls back to the `name=systemd` hierarchy.
pub fn cgroup(root: &Path, pid: u32) -> io::Result<String> {
    let s = std::fs::read_to_string(dir(root, pid).join("cgroup"))?;
    let v2 = s.lines().find_map(|l| l.strip_prefix("0::"));
    let systemd = || {
        s.lines()
            .find_map(|l| l.split_once(":name=systemd:").map(|(_, p)| p))
    };
    v2.or_else(systemd)
        .map(str::to_owned)
        .ok_or_else(|| invalid("no cgroup v2 or systemd line"))
}

/// Numeric entries of `<root>/proc`.
pub fn pids(root: &Path) -> io::Result<Vec<u32>> {
    Ok(std::fs::read_dir(root.join("proc"))?
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .collect())
}

/// Whether `<root>/proc` numbers pids like the kernel's event tgids (initial PID
/// namespace). Checked through pid 1's namespace link: in a procfs mounted from the
/// host PID namespace, pid 1 is the host init.
pub fn is_host_pid_ns(root: &Path) -> bool {
    std::fs::read_link(dir(root, 1).join("ns/pid"))
        .is_ok_and(|l| l.as_os_str() == "pid:[4026531836]")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrich::testfs::FakeHost;

    #[test]
    fn stat_handles_parens_in_comm() {
        let s = parse_stat(
            "42 (we(ird) name)) S 7 42 42 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 12345 0 0",
        )
        .unwrap();
        assert_eq!(
            s,
            Stat {
                comm: "we(ird) name)".into(),
                ppid: 7,
                starttime: 12345
            }
        );
        assert!(parse_stat("garbage").is_none());
    }

    #[test]
    fn reads_fake_process() {
        let h = FakeHost::new();
        h.process(
            100,
            1,
            "nginx",
            "/usr/sbin/nginx",
            &["nginx", "-g", "daemon off;"],
            33,
            "0::/system.slice/nginx.service\n",
        );
        let r = h.root();
        assert_eq!(stat(r, 100).unwrap().ppid, 1);
        assert_eq!(ids(r, 100).unwrap(), (33, 33));
        assert_eq!(cmdline(r, 100).unwrap()[2], b"daemon off;");
        assert_eq!(
            exe(r, 100).unwrap().0,
            h.path("usr/sbin/nginx").display().to_string()
        );
        assert_eq!(cgroup(r, 100).unwrap(), "/system.slice/nginx.service");
        assert!(pids(r).unwrap().contains(&100));
        assert!(stat(r, 999).is_err());
    }

    #[test]
    fn hybrid_cgroup_falls_back_to_systemd_hierarchy() {
        let h = FakeHost::new();
        h.process(
            5,
            1,
            "x",
            "/bin/x",
            &["x"],
            0,
            "4:memory:/foo\n1:name=systemd:/system.slice/x.service\n",
        );
        assert_eq!(cgroup(h.root(), 5).unwrap(), "/system.slice/x.service");
    }
}
