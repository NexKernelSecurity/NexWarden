// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Local API for the `nexwarden` CLI: a unix socket (mode 0600) taking one JSON
//! request line and answering with one JSON line.
//!
//! - `{"cmd":"status"}` -> mode, installed policy, metrics
//! - `{"cmd":"export","since_days":7}` -> identities, flows and DNS answers
//!   (`nexwarden_policy::observed::Observed`) for `policy generate` / `policy diff`

use std::{
    io::{BufRead as _, BufReader, Read as _, Write as _},
    os::unix::{
        fs::PermissionsExt as _,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::{config::Config, metrics::Metrics, policy::PolicyStatus, store::StoreReader};

const MAX_REQUEST: u64 = 64 * 1024;
const DAY_MS: u64 = 86_400_000;

/// What the API serves.
pub struct Shared {
    /// Store reads.
    pub store: StoreReader,
    /// Installed policy.
    pub policy: Arc<Mutex<PolicyStatus>>,
    /// Counters.
    pub metrics: Arc<Metrics>,
    /// Running config.
    pub cfg: watch::Receiver<Arc<Config>>,
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum Request {
    Status,
    Export { since_days: Option<u32> },
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn answer(shared: &Shared, req: &str) -> Value {
    let cfg = Arc::clone(&shared.cfg.borrow());
    match serde_json::from_str::<Request>(req) {
        Err(e) => json!({ "ok": false, "error": format!("bad request: {e}") }),
        Ok(Request::Status) => {
            let policy = shared.policy.lock().map(|p| p.clone()).unwrap_or_default();
            json!({ "ok": true, "data": {
                "mode": cfg.agent.mode, "unknown_action": cfg.agent.unknown_action,
                "policy": policy, "metrics": shared.metrics.snapshot(),
            }})
        }
        Ok(Request::Export { since_days }) => {
            let now = now_ms();
            let since =
                now.saturating_sub(u64::from(since_days.unwrap_or(cfg.learn.window_days)) * DAY_MS);
            match shared.store.export(since, now) {
                Ok(o) => json!({ "ok": true, "data": o }),
                Err(e) => json!({ "ok": false, "error": format!("{e:#}") }),
            }
        }
    }
}

fn handle(shared: &Shared, stream: UnixStream) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut line = String::new();
    BufReader::new((&stream).take(MAX_REQUEST)).read_line(&mut line)?;
    let mut w = &stream;
    writeln!(w, "{}", answer(shared, &line))
}

/// Binds the socket (replacing a stale one) and serves requests on a thread.
pub fn serve(path: &Path, shared: Shared) -> anyhow::Result<std::thread::JoinHandle<()>> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    info!(socket = %path.display(), "API listening");
    Ok(std::thread::Builder::new()
        .name("api".into())
        .spawn(move || {
            for stream in listener.incoming() {
                match stream {
                    Ok(s) => {
                        if let Err(e) = handle(&shared, s) {
                            warn!("API request failed: {e}");
                        }
                    }
                    Err(e) => warn!("API accept failed: {e}"),
                }
            }
        })?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serves_status_and_export_and_rejects_garbage() {
        let d = tempfile::tempdir().unwrap();
        let store = crate::store::Store::open(d.path()).unwrap();
        let (_tx, cfg) = watch::channel(Arc::new(Config::default()));
        let shared = Shared {
            store: store.reader(),
            policy: Arc::default(),
            metrics: Arc::default(),
            cfg,
        };
        let sock = d.path().join("api.sock");
        serve(&sock, shared).unwrap();
        assert_eq!(
            std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let ask = |req: &str| -> Value {
            let mut s = UnixStream::connect(&sock).unwrap();
            writeln!(s, "{req}").unwrap();
            let mut out = String::new();
            BufReader::new(s).read_line(&mut out).unwrap();
            serde_json::from_str(&out).unwrap()
        };
        let st = ask(r#"{"cmd":"status"}"#);
        assert_eq!(
            (st["ok"].as_bool(), st["data"]["mode"].as_str()),
            (Some(true), Some("learn"))
        );
        let ex = ask(r#"{"cmd":"export","since_days":3}"#);
        assert_eq!(ex["data"]["flows"], json!([]));
        assert_eq!(ask(r#"{"cmd":"rm -rf"}"#)["ok"], json!(false));
    }
}
