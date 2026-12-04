// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Applied policy versions (`nexwarden policy apply` / `rollback`), kept in
//! `<state_dir>/policies`:
//!
//! - `<n>.yaml`: the policy as applied (one file, includes resolved),
//! - `<n>.yaml.minisig`: its signature, when it was applied signed,
//! - `<n>.json`: who applied it, when, from where,
//! - `current`: the version in use.
//!
//! The last [`KEEP`](crate::versions::KEEP) versions are kept (never the current one is removed). Once a
//! version has been applied it takes precedence over `policy.path` in the config.
//! Every file is replaced by write-to-temporary + rename, so a crash leaves either
//! the old or the new state.

use std::{
    io::Write as _,
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    sync::Mutex,
};

use anyhow::{Context as _, bail};
use nexwarden_policy::sign::signature_path;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Versions kept.
pub const KEEP: usize = 10;

/// What is recorded about a version.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    /// Version number (1, 2, ...). Only the number of an apply that failed to
    /// install is reused: that version is removed again.
    pub version: u64,
    /// `metadata.name`.
    pub name: String,
    /// When it was applied (Unix ms).
    pub applied_ms: u64,
    /// Who applied it.
    pub applied_by: String,
    /// File it came from, on the CLI's side.
    pub source: String,
    /// SHA-256 of the stored YAML.
    pub sha256: String,
    /// Rules.
    pub rules: u32,
}

/// The version store.
pub struct Versions {
    dir: PathBuf,
    lock: Mutex<()>,
}

fn write_atomic(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path).with_context(|| format!("renaming to {}", path.display()))?;
    Ok(())
}

impl Versions {
    /// Opens (creating) `<state_dir>/policies`.
    pub fn open(state_dir: &Path) -> anyhow::Result<Self> {
        let dir = state_dir.join("policies");
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        Ok(Self {
            dir,
            lock: Mutex::new(()),
        })
    }

    fn guard(&self) -> anyhow::Result<std::sync::MutexGuard<'_, ()>> {
        self.lock
            .lock()
            .map_err(|_| anyhow::anyhow!("version store lock poisoned"))
    }

    /// The version in use, if any was applied.
    pub fn current(&self) -> Option<u64> {
        std::fs::read_to_string(self.dir.join("current"))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    /// File of the version in use.
    pub fn current_path(&self) -> Option<PathBuf> {
        self.current().map(|v| self.yaml(v)).filter(|p| p.exists())
    }

    fn yaml(&self, v: u64) -> PathBuf {
        self.dir.join(format!("{v}.yaml"))
    }

    fn meta_path(&self, v: u64) -> PathBuf {
        self.dir.join(format!("{v}.json"))
    }

    fn numbers(&self) -> Vec<u64> {
        let mut v: Vec<u64> = std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.strip_suffix(".yaml")?.parse().ok())
            .collect();
        v.sort_unstable();
        v
    }

    /// Metadata of version `v`.
    pub fn meta(&self, v: u64) -> Option<Meta> {
        serde_json::from_slice(&std::fs::read(self.meta_path(v)).ok()?).ok()
    }

    /// Versions, newest first.
    pub fn list(&self) -> Vec<Meta> {
        self.numbers()
            .into_iter()
            .rev()
            .filter_map(|v| self.meta(v))
            .collect()
    }

    /// Stores a new version (with its minisign signature, if any) and makes it
    /// current. Returns it and the previous current version (to restore if
    /// installing it fails).
    pub fn add(
        &self,
        yaml: &str,
        signature: Option<&str>,
        mut meta: Meta,
    ) -> anyhow::Result<(Meta, Option<u64>)> {
        let _g = self.guard()?;
        let prev = self.current();
        let next = self
            .numbers()
            .last()
            .copied()
            .unwrap_or(0)
            .max(prev.unwrap_or(0))
            + 1;
        meta.version = next;
        meta.sha256 = Sha256::digest(yaml.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        write_atomic(&self.yaml(next), yaml.as_bytes())?;
        let sig = signature_path(&self.yaml(next));
        match signature {
            Some(text) => write_atomic(&sig, text.as_bytes())?,
            None => {
                let _ = std::fs::remove_file(&sig); // left by a removed version
            }
        }
        write_atomic(&self.meta_path(next), &serde_json::to_vec_pretty(&meta)?)?;
        write_atomic(&self.dir.join("current"), next.to_string().as_bytes())?;
        self.prune(next);
        Ok((meta, prev))
    }

    /// Makes `v` current (None: no applied version, `policy.path` applies again).
    pub fn set_current(&self, v: Option<u64>) -> anyhow::Result<()> {
        let _g = self.guard()?;
        match v {
            Some(v) => {
                if !self.yaml(v).exists() {
                    bail!("policy version {v} does not exist (kept: the last {KEEP})");
                }
                write_atomic(&self.dir.join("current"), v.to_string().as_bytes())
            }
            None => match std::fs::remove_file(self.dir.join("current")) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
                _ => Ok(()),
            },
        }
    }

    /// Removes version `v` (an apply that failed to install). Never the current one.
    pub fn remove(&self, v: u64) -> anyhow::Result<()> {
        let _g = self.guard()?;
        if self.current() == Some(v) {
            bail!("version {v} is in use");
        }
        for p in [
            self.yaml(v),
            signature_path(&self.yaml(v)),
            self.meta_path(v),
        ] {
            match std::fs::remove_file(&p) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        Ok(())
    }

    /// The version a rollback goes to: `to`, or the newest one older than current.
    pub fn rollback_target(&self, to: Option<u64>) -> anyhow::Result<(u64, u64)> {
        let Some(cur) = self.current() else {
            bail!("no policy has been applied with `nexwarden policy apply`");
        };
        let target = match to {
            Some(v) if v == cur => bail!("version {v} is already in use"),
            Some(v) => v,
            None => match self.numbers().into_iter().rev().find(|&v| v < cur) {
                Some(v) => v,
                None => bail!("no version older than {cur} is kept"),
            },
        };
        if !self.yaml(target).exists() {
            bail!("policy version {target} does not exist (kept: the last {KEEP})");
        }
        Ok((cur, target))
    }

    fn prune(&self, current: u64) {
        let all = self.numbers();
        let excess = all.len().saturating_sub(KEEP);
        for v in all.iter().filter(|v| **v != current).take(excess) {
            let _ = std::fs::remove_file(self.yaml(*v));
            let _ = std::fs::remove_file(signature_path(&self.yaml(*v)));
            let _ = std::fs::remove_file(self.meta_path(*v));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(name: &str) -> Meta {
        Meta {
            name: name.into(),
            ..Meta::default()
        }
    }

    #[test]
    fn keeps_the_last_ten_and_rolls_back() {
        let d = tempfile::tempdir().unwrap();
        let s = Versions::open(d.path()).unwrap();
        assert_eq!((s.current(), s.current_path()), (None, None));
        assert!(s.rollback_target(None).is_err());
        let (m, prev) = s.add("a", None, meta("p1")).unwrap();
        assert_eq!((m.version, prev), (1, None));
        assert_eq!(m.sha256.len(), 64);
        assert!(s.rollback_target(None).is_err(), "nothing older");
        for i in 2..=12 {
            s.add(&format!("v{i}"), None, meta(&format!("p{i}")))
                .unwrap();
        }
        let list = s.list();
        assert_eq!(list.len(), KEEP);
        assert_eq!((list[0].version, list[KEEP - 1].version), (12, 3));
        assert_eq!(s.current(), Some(12));
        assert_eq!(s.rollback_target(None).unwrap(), (12, 11));
        assert!(s.rollback_target(Some(1)).is_err(), "pruned");
        assert!(s.rollback_target(Some(12)).is_err(), "already current");
        s.set_current(Some(5)).unwrap();
        assert_eq!(
            std::fs::read_to_string(s.current_path().unwrap()).unwrap(),
            "v5"
        );
        // A new version after a rollback gets the next number, not 6.
        assert_eq!(s.add("x", None, meta("x")).unwrap().0.version, 13);
        assert!(s.set_current(Some(99)).is_err());
        s.set_current(None).unwrap();
        assert_eq!(s.current(), None);
    }

    #[test]
    fn pruning_never_removes_the_current_version() {
        let d = tempfile::tempdir().unwrap();
        let s = Versions::open(d.path()).unwrap();
        for i in 1..=KEEP {
            s.add("n", None, meta(&format!("p{i}"))).unwrap();
        }
        s.set_current(Some(1)).unwrap();
        for v in [11, 12] {
            std::fs::write(s.yaml(v), "x").unwrap();
        }
        s.prune(1);
        assert!(s.yaml(1).exists(), "current kept although oldest");
        assert!(!s.yaml(2).exists() && !s.yaml(3).exists());
        assert_eq!(s.numbers().len(), KEEP);
    }
}
