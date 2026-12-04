// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Enrich stage: turns a tgid (plus what the kernel captured at exec) into a
//! [`ProcessRecord`](crate::enrich::ProcessRecord) with executable, SHA-256, args, users, unit, container and
//! parent chain. Falls back to the exec-time data, marked `partial`, when
//! `/proc/<pid>` is already gone (short-lived processes) or cannot be trusted.

pub mod args;
pub mod cgroup;
pub mod hash;
pub mod procfs;
#[cfg(test)]
pub mod testfs;
pub mod users;

use std::path::PathBuf;

use serde::Serialize;

use crate::config;
use args::ArgPolicy;
use cgroup::{Container, ContainerMeta};
use hash::{HashCache, Hashed};
use users::UserDb;

/// What the kernel knows about a process (Exec event or PROCESS_TABLE entry).
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// Parent tgid (0 unknown).
    pub ppid: u32,
    /// Real uid.
    pub uid: u32,
    /// Real gid.
    pub gid: u32,
    /// Command name.
    pub comm: String,
    /// Exec filename, if the kernel saw the exec.
    pub filename: Option<String>,
}

/// One ancestor in the parent chain.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Ancestor {
    /// Pid.
    pub pid: u32,
    /// Executable, if readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    /// Sanitised arguments.
    pub args: Vec<String>,
}

/// Fully enriched process.
#[derive(Clone, Debug, Serialize)]
pub struct ProcessRecord {
    /// Process id (tgid).
    pub tgid: u32,
    /// Parent pid (0 unknown).
    pub ppid: u32,
    /// Command name.
    pub comm: String,
    /// Executable path.
    pub exe: Option<String>,
    /// The binary was deleted or replaced after exec.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub exe_deleted: bool,
    /// SHA-256 of the running binary.
    pub sha256: Option<String>,
    /// Why there is no hash.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash_skipped: Option<&'static str>,
    /// Sanitised arguments.
    pub args: Vec<String>,
    /// Real uid.
    pub uid: u32,
    /// User name.
    pub user: Option<String>,
    /// Real gid.
    pub gid: u32,
    /// Group name.
    pub group: Option<String>,
    /// systemd unit.
    pub unit: Option<String>,
    /// Container.
    pub container: Option<Container>,
    /// Parent chain, nearest first.
    pub ancestors: Vec<Ancestor>,
    /// `/proc` was unavailable: fields come from the exec-time kernel data.
    pub partial: bool,
    /// `/proc/<pid>/stat` start time, to detect pid reuse.
    #[serde(skip)]
    pub starttime: Option<u64>,
}

/// Enrichment state and caches.
pub struct Enricher {
    root: PathBuf,
    trusted: bool,
    cfg: config::Enrich,
    hashes: HashCache,
    users: UserDb,
    meta: ContainerMeta,
}

impl Enricher {
    /// `trusted`: `<host_root>/proc` numbers pids like the kernel (see
    /// [`procfs::is_host_pid_ns`]); otherwise only kernel data is used.
    pub fn new(cfg: &config::Enrich, trusted: bool) -> Self {
        let root = cfg.host_root.clone();
        Self {
            hashes: HashCache::new(cfg.hash_cache_entries),
            users: UserDb::new(&root),
            meta: ContainerMeta::new(&root, 1024),
            root,
            trusted,
            cfg: cfg.clone(),
        }
    }

    /// Applies reloadable settings (root and cache sizes need a restart).
    pub fn set_config(&mut self, cfg: &config::Enrich) {
        self.cfg = cfg.clone();
    }

    /// (hashes computed, hash cache hits).
    pub fn hash_stats(&self) -> (u64, u64) {
        (self.hashes.computed, self.hashes.hits)
    }

    /// Current start time of `tgid`, if it is alive.
    pub fn starttime(&self, tgid: u32) -> Option<u64> {
        self.trusted
            .then(|| procfs::stat(&self.root, tgid).ok().map(|s| s.starttime))
            .flatten()
    }

    /// Live pids (empty when `/proc` is not trusted).
    pub fn pids(&self) -> Vec<u32> {
        if self.trusted {
            procfs::pids(&self.root).unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    fn policy(&self) -> ArgPolicy<'_> {
        ArgPolicy {
            max_args: self.cfg.max_args,
            max_len: self.cfg.max_arg_len,
            keys: &self.cfg.redact_keys,
        }
    }

    fn ancestors(&self, mut pid: u32) -> Vec<Ancestor> {
        let mut out = Vec::new();
        while pid != 0 && out.len() < self.cfg.max_ancestors {
            let Ok(st) = procfs::stat(&self.root, pid) else {
                break;
            };
            out.push(Ancestor {
                pid,
                exe: procfs::exe(&self.root, pid).ok().map(|e| e.0),
                args: procfs::cmdline(&self.root, pid)
                    .map(|a| self.policy().apply(&a))
                    .unwrap_or_default(),
            });
            pid = st.ppid;
        }
        out
    }

    /// Enriches `tgid`; `kernel` is the exec-time fallback.
    pub fn enrich(&mut self, tgid: u32, kernel: &Snapshot) -> ProcessRecord {
        let live = if self.trusted {
            procfs::stat(&self.root, tgid).ok()
        } else {
            None
        };
        let Some(st) = live else {
            return self.partial(
                tgid,
                kernel,
                if self.trusted {
                    "process_gone"
                } else {
                    "proc_untrusted"
                },
            );
        };
        let (uid, gid) = procfs::ids(&self.root, tgid).unwrap_or((kernel.uid, kernel.gid));
        let exe = procfs::exe(&self.root, tgid).ok();
        let (sha256, hash_skipped) = match self.hashes.hash(
            &procfs::dir(&self.root, tgid).join("exe"),
            self.cfg.hash_max_bytes,
        ) {
            Ok(Hashed::Sha256(h)) => (Some(h), None),
            Ok(Hashed::TooLarge) => (None, Some("too_large")),
            Err(_) => (None, Some("unreadable")),
        };
        let args = procfs::cmdline(&self.root, tgid)
            .map(|a| self.policy().apply(&a))
            .unwrap_or_default();
        let cg = procfs::cgroup(&self.root, tgid)
            .map(|p| cgroup::parse(&p))
            .unwrap_or_default();
        let mut container = cg.container;
        if let Some(c) = container.as_mut() {
            self.meta.fill(c);
        }
        // The process may have exited mid-way: without an exe link we only have the
        // exec-time filename.
        let partial = exe.is_none() && procfs::stat(&self.root, tgid).is_err();
        ProcessRecord {
            tgid,
            ppid: st.ppid,
            comm: st.comm,
            exe_deleted: exe.as_ref().is_some_and(|e| e.1),
            exe: exe.map(|e| e.0).or_else(|| kernel.filename.clone()),
            sha256,
            hash_skipped,
            args,
            uid,
            user: self.users.user(uid),
            gid,
            group: self.users.group(gid),
            unit: cg.unit,
            container,
            ancestors: self.ancestors(st.ppid),
            partial,
            starttime: Some(st.starttime),
        }
    }

    fn partial(&mut self, tgid: u32, k: &Snapshot, why: &'static str) -> ProcessRecord {
        ProcessRecord {
            tgid,
            ppid: k.ppid,
            comm: k.comm.clone(),
            exe: k.filename.clone().filter(|f| !f.is_empty()),
            exe_deleted: false,
            sha256: None,
            hash_skipped: Some(why),
            args: Vec::new(),
            uid: k.uid,
            user: self.users.user(k.uid),
            gid: k.gid,
            group: self.users.group(k.gid),
            unit: None,
            container: None,
            ancestors: if self.trusted {
                self.ancestors(k.ppid)
            } else {
                Vec::new()
            },
            partial: true,
            starttime: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use testfs::FakeHost;

    fn cfg(h: &FakeHost) -> config::Enrich {
        config::Enrich {
            host_root: h.root().to_owned(),
            ..config::Enrich::default()
        }
    }

    fn host() -> FakeHost {
        let h = FakeHost::new();
        h.file(
            "etc/passwd",
            "root:x:0:0::/root:/bin/sh\nscada:x:1200:1200::/opt/scada:/bin/sh\n",
        );
        h.file("etc/group", "root:x:0:\nscada:x:1200:\n");
        h.process(
            1,
            0,
            "systemd",
            "/usr/lib/systemd/systemd",
            &["/sbin/init"],
            0,
            "0::/init.scope\n",
        );
        h.process(
            500,
            1,
            "sshd",
            "/usr/sbin/sshd",
            &["sshd: /usr/sbin/sshd -D"],
            0,
            "0::/system.slice/ssh.service\n",
        );
        h.process(
            600,
            500,
            "bash",
            "/usr/bin/bash",
            &["-bash"],
            1200,
            "0::/user.slice/user-1200.slice/session-4.scope\n",
        );
        h.process(
            700,
            600,
            "modbus-gw",
            "/opt/scada/bin/modbus-gw",
            &["modbus-gw", "--token", "abc123", "--port", "502"],
            1200,
            "0::/system.slice/modbus-gw.service\n",
        );
        h
    }

    #[test]
    fn full_record() {
        let h = host();
        let mut e = Enricher::new(&cfg(&h), true);
        let r = e.enrich(700, &Snapshot::default());
        assert!(!r.partial);
        assert_eq!(
            r.exe.as_deref(),
            Some(h.path("opt/scada/bin/modbus-gw").to_str().unwrap())
        );
        assert_eq!(r.sha256.as_ref().map(String::len), Some(64));
        assert_eq!(
            r.args,
            ["modbus-gw", "--token", "<redacted>", "--port", "502"]
        );
        assert_eq!(
            (r.user.as_deref(), r.group.as_deref()),
            (Some("scada"), Some("scada"))
        );
        assert_eq!(r.unit.as_deref(), Some("modbus-gw.service"));
        let chain: Vec<u32> = r.ancestors.iter().map(|a| a.pid).collect();
        assert_eq!(chain, [600, 500, 1]);
        assert_eq!(r.ancestors[0].args, ["-bash"]);
        assert_eq!(r.starttime, Some(70_000));
    }

    #[test]
    fn ancestor_depth_is_limited() {
        let h = host();
        let mut c = cfg(&h);
        c.max_ancestors = 2;
        let r = Enricher::new(&c, true).enrich(700, &Snapshot::default());
        assert_eq!(r.ancestors.len(), 2);
    }

    #[test]
    fn short_lived_process_falls_back_to_exec_data() {
        let h = host();
        h.process(
            800,
            600,
            "curl",
            "/usr/bin/curl",
            &["curl", "x"],
            1200,
            "0::/\n",
        );
        h.kill(800);
        let k = Snapshot {
            ppid: 600,
            uid: 1200,
            gid: 1200,
            comm: "curl".into(),
            filename: Some("/usr/bin/curl".into()),
        };
        let r = Enricher::new(&cfg(&h), true).enrich(800, &k);
        assert!(r.partial);
        assert_eq!(
            (r.exe.as_deref(), r.comm.as_str(), r.user.as_deref()),
            (Some("/usr/bin/curl"), "curl", Some("scada"))
        );
        assert_eq!(
            (r.sha256.as_deref(), r.hash_skipped),
            (None, Some("process_gone"))
        );
        // The parent is still alive, so the chain is still there.
        assert_eq!(r.ancestors.first().map(|a| a.pid), Some(600));
    }

    #[test]
    fn untrusted_proc_is_never_read() {
        let h = host();
        let k = Snapshot {
            comm: "modbus-gw".into(),
            filename: Some("/opt/scada/bin/modbus-gw".into()),
            ..Snapshot::default()
        };
        let mut e = Enricher::new(&cfg(&h), false);
        let r = e.enrich(700, &k);
        assert!(r.partial && r.ancestors.is_empty());
        assert_eq!(r.hash_skipped, Some("proc_untrusted"));
        assert!(e.pids().is_empty() && e.starttime(700).is_none());
    }

    #[test]
    fn hashing_is_cached_across_processes_of_one_binary() {
        let h = host();
        h.process(
            701,
            1,
            "modbus-gw",
            "/opt/scada/bin/modbus-gw",
            &["modbus-gw"],
            1200,
            "0::/\n",
        );
        let mut e = Enricher::new(&cfg(&h), true);
        let a = e.enrich(700, &Snapshot::default());
        let b = e.enrich(701, &Snapshot::default());
        assert_eq!(a.sha256, b.sha256);
        assert_eq!(e.hash_stats(), (1, 1));
    }

    #[test]
    fn container_processes_get_container_metadata() {
        let h = host();
        let id = "a".repeat(64);
        h.process(
            900,
            1,
            "nginx",
            "/usr/sbin/nginx",
            &["nginx"],
            0,
            &format!("0::/system.slice/docker-{id}.scope\n"),
        );
        h.file(
            &format!("var/lib/docker/containers/{id}/config.v2.json"),
            r#"{"Config":{"Image":"nginx:1.27"}}"#,
        );
        let r = Enricher::new(&cfg(&h), true).enrich(900, &Snapshot::default());
        let c = r.container.unwrap();
        assert_eq!(
            (c.runtime, c.image.as_deref()),
            (cgroup::Runtime::Docker, Some("nginx:1.27"))
        );
        assert_eq!(r.unit, None);
    }
}
