// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Fake host filesystem (`/proc`, `/etc`, runtime state) for enrichment tests.

use std::{
    fs,
    path::{Path, PathBuf},
};

/// A temporary directory laid out like a host root.
pub struct FakeHost {
    dir: tempfile::TempDir,
}

impl FakeHost {
    /// Empty fake host.
    pub fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    /// The host root to pass to the enricher.
    pub fn root(&self) -> &Path {
        self.dir.path()
    }

    /// Absolute path of `rel` inside the fake host.
    pub fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel.trim_start_matches('/'))
    }

    /// Writes a file (creating parents).
    pub fn file(&self, rel: &str, content: impl AsRef<[u8]>) {
        let p = self.path(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    /// Creates `/proc/<pid>` for a process running `exe` (the binary is created with
    /// content derived from its path unless it already exists).
    #[allow(clippy::too_many_arguments)]
    pub fn process(
        &self,
        pid: u32,
        ppid: u32,
        comm: &str,
        exe: &str,
        args: &[&str],
        uid: u32,
        cgroup: &str,
    ) {
        let bin = self.path(exe);
        if !bin.exists() {
            self.file(exe, format!("ELF binary {exe}"));
        }
        let d = format!("proc/{pid}");
        self.file(&format!("{d}/stat"), format!("{pid} ({comm}) S {ppid} {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {} 0 0\n", pid as u64 * 100));
        self.file(&format!("{d}/status"), format!("Name:\t{comm}\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{uid}\t{uid}\t{uid}\t{uid}\n"));
        self.file(
            &format!("{d}/cmdline"),
            args.iter().map(|a| format!("{a}\0")).collect::<String>(),
        );
        self.file(&format!("{d}/cgroup"), cgroup);
        let link = self.path(&format!("{d}/exe"));
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(&bin, link).unwrap();
    }

    /// Simulates the process exiting.
    pub fn kill(&self, pid: u32) {
        fs::remove_dir_all(self.path(&format!("proc/{pid}"))).unwrap();
    }

    /// Simulates the pid being reused: same pid, new start time.
    pub fn bump_starttime(&self, pid: u32) {
        let p = self.path(&format!("proc/{pid}/stat"));
        let s = fs::read_to_string(&p).unwrap();
        fs::write(
            p,
            s.replacen(
                &format!(" {} ", pid as u64 * 100),
                &format!(" {} ", pid as u64 * 100 + 1),
                1,
            ),
        )
        .unwrap();
    }
}
