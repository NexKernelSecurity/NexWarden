// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Audit log of mutating API calls: `<state_dir>/audit.log`, one JSON object per
//! line, mode 0600. Every attempt is recorded, including denied and failed ones.
//! At [`MAX_BYTES`](crate::audit::MAX_BYTES) the file is renamed to `audit.log.1` (one old file is kept).

use std::{
    io::Write as _,
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    sync::Mutex,
};

use serde_json::{Value, json};

/// Size at which the log is rotated.
pub const MAX_BYTES: u64 = 10 * 1024 * 1024;

/// Who made a call (from SO_PEERCRED).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caller {
    /// uid.
    pub uid: u32,
    /// Primary gid.
    pub gid: u32,
    /// pid (in the agent's PID namespace), if known.
    pub pid: Option<i32>,
}

/// The audit log.
pub struct Audit {
    path: PathBuf,
    lock: Mutex<()>,
}

impl Audit {
    /// Log at `<state_dir>/audit.log`.
    pub fn new(state_dir: &Path) -> Self {
        Self {
            path: state_dir.join("audit.log"),
            lock: Mutex::new(()),
        }
    }

    /// Path of the log.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Records one call. `result` is "ok", "denied" or "error". Failing to write
    /// is logged, never fatal to the call (the tracing log also has it).
    pub fn record(
        &self,
        now_ms: u64,
        who: Caller,
        call: &str,
        args: Value,
        result: &str,
        detail: &str,
    ) {
        let line = json!({
            "time": nexwarden_policy::generate::rfc3339(now_ms),
            "uid": who.uid, "gid": who.gid, "pid": who.pid,
            "call": call, "args": args, "result": result, "detail": detail,
        });
        tracing::info!(target: "audit", uid = who.uid, pid = ?who.pid, call, result, detail, "API call");
        let Ok(_g) = self.lock.lock() else { return };
        if let Err(e) = self.append(&line) {
            tracing::error!(path = %self.path.display(), "audit log write failed: {e}");
        }
    }

    fn append(&self, line: &Value) -> std::io::Result<()> {
        if std::fs::metadata(&self.path).is_ok_and(|m| m.len() >= MAX_BYTES) {
            std::fs::rename(&self.path, self.path.with_extension("log.1"))?;
        }
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&self.path)?;
        writeln!(f, "{line}")?;
        f.sync_data()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_json_lines_and_rotates() {
        let d = tempfile::tempdir().unwrap();
        let a = Audit::new(d.path());
        let who = Caller {
            uid: 0,
            gid: 0,
            pid: Some(42),
        };
        a.record(
            0,
            who,
            "ApplyPolicy",
            json!({"source": "p.yaml"}),
            "ok",
            "version 1",
        );
        a.record(
            0,
            Caller { uid: 1000, ..who },
            "SetMode",
            json!({"mode": "enforce"}),
            "denied",
            "root only",
        );
        let text = std::fs::read_to_string(a.path()).unwrap();
        let lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            (lines[1]["uid"].as_u64(), lines[1]["result"].as_str()),
            (Some(1000), Some("denied"))
        );
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(a.path()).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Rotation.
        std::fs::write(a.path(), vec![b'x'; MAX_BYTES as usize]).unwrap();
        a.record(0, who, "RollbackPolicy", json!({}), "ok", "");
        assert_eq!(
            std::fs::read_to_string(a.path()).unwrap().lines().count(),
            1
        );
        assert!(d.path().join("audit.log.1").exists());
    }
}
