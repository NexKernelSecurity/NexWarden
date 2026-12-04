// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! The Prometheus endpoint (`[metrics]`, off by default): `GET /metrics` in the
//! text exposition format on a loopback address. No authentication: anything
//! other than loopback should sit behind a TLS proxy.

use std::{
    fmt::Write as _,
    sync::{Arc, Mutex, atomic::Ordering::Relaxed},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
    sync::watch,
};

use crate::{
    config::Config,
    export::SinkStats,
    metrics::{self, Metrics},
    policy::PolicyStatus,
};

/// Everything the endpoint reports.
#[derive(Clone)]
pub struct Sources {
    /// Agent counters.
    pub metrics: Arc<Metrics>,
    /// Installed policy.
    pub policy: Arc<Mutex<PolicyStatus>>,
    /// Export sinks.
    pub sinks: Vec<Arc<SinkStats>>,
    /// Running configuration (mode).
    pub cfg: watch::Receiver<Arc<Config>>,
    /// Capacity of the reader -> pipeline channel.
    pub queue_capacity: usize,
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

struct Out(String);

impl Out {
    fn head(&mut self, name: &str, ty: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}\n# TYPE {name} {ty}");
    }

    fn line(&mut self, name: &str, labels: &[(&str, &str)], v: u64) {
        let l: Vec<String> = labels
            .iter()
            .map(|(k, x)| format!("{k}=\"{}\"", esc(x)))
            .collect();
        if l.is_empty() {
            let _ = writeln!(self.0, "{name} {v}");
        } else {
            let _ = writeln!(self.0, "{name}{{{}}} {v}", l.join(","));
        }
    }

    fn one(&mut self, name: &str, ty: &str, help: &str, v: u64) {
        self.head(name, ty, help);
        self.line(name, &[], v);
    }
}

/// Counters of [`Metrics`] that are gauges, not monotonic.
const GAUGES: &[&str] = &[
    "hashes_computed",
    "hash_cache_hits",
    "identity_written",
    "identity_write_errors",
    "identity_reverted",
    "pipeline_queue",
];

/// The exposition text.
pub fn render(s: &Sources) -> String {
    let m = &s.metrics;
    let mut o = Out(String::new());
    o.head("nexwarden_build_info", "gauge", "Agent version.");
    o.line(
        "nexwarden_build_info",
        &[("version", env!("CARGO_PKG_VERSION"))],
        1,
    );
    let mode = format!("{:?}", s.cfg.borrow().agent.mode).to_lowercase();
    o.head(
        "nexwarden_mode",
        "gauge",
        "Operating mode (1 for the current one).",
    );
    for x in ["learn", "audit", "enforce"] {
        o.line("nexwarden_mode", &[("mode", x)], u64::from(x == mode));
    }

    o.head(
        "nexwarden_events_total",
        "counter",
        "Events processed, by type (exec, exit, or the network hook).",
    );
    for (i, c) in m.labeled.events.iter().enumerate() {
        o.line(
            "nexwarden_events_total",
            &[("type", metrics::slot_name(i))],
            c.load(Relaxed),
        );
    }
    o.one(
        "nexwarden_ringbuf_dropped_total",
        "counter",
        "Events the kernel could not write because the ring buffer was full.",
        m.kernel_dropped.load(Relaxed),
    );
    o.one(
        "nexwarden_pipeline_dropped_total",
        "counter",
        "Events dropped because the pipeline queue was full.",
        m.channel_dropped.load(Relaxed),
    );
    o.one(
        "nexwarden_events_sampled_total",
        "counter",
        "Routine events left out of the output by [limits] events_per_second.",
        m.events_sampled.load(Relaxed),
    );
    o.one(
        "nexwarden_tamper_detected_total",
        "counter",
        "Self-check failures: kernel hooks, pins or maps changed by someone else.",
        m.tamper_detected.load(Relaxed),
    );
    o.one(
        "nexwarden_pipeline_queue_depth",
        "gauge",
        "Events waiting between the ring buffer reader and the pipeline.",
        m.pipeline_queue.load(Relaxed),
    );
    o.one(
        "nexwarden_pipeline_queue_capacity",
        "gauge",
        "Capacity of the pipeline queue.",
        s.queue_capacity as u64,
    );

    o.head(
        "nexwarden_enrich_cache_hits_total",
        "counter",
        "Enrichment cache hits.",
    );
    o.line(
        "nexwarden_enrich_cache_hits_total",
        &[("cache", "process")],
        m.process_cache_hits.load(Relaxed),
    );
    o.line(
        "nexwarden_enrich_cache_hits_total",
        &[("cache", "hash")],
        m.hash_cache_hits.load(Relaxed),
    );
    o.head(
        "nexwarden_enrich_cache_misses_total",
        "counter",
        "Enrichment cache misses (work done).",
    );
    o.line(
        "nexwarden_enrich_cache_misses_total",
        &[("cache", "process")],
        m.process_cache_misses.load(Relaxed),
    );
    o.line(
        "nexwarden_enrich_cache_misses_total",
        &[("cache", "hash")],
        m.hashes_computed.load(Relaxed),
    );

    o.head("nexwarden_denies_total", "counter", "Denied connections (verdict=deny) and connections enforce mode would deny (verdict=would_deny), by identity.");
    let rows = m
        .labeled
        .denies
        .lock()
        .map(|d| d.rows())
        .unwrap_or_default();
    for (id, exe, deny, would) in &rows {
        for (verdict, v) in [("deny", deny), ("would_deny", would)] {
            if *v > 0 {
                o.line(
                    "nexwarden_denies_total",
                    &[("identity", id), ("exe", exe), ("verdict", verdict)],
                    *v,
                );
            }
        }
    }
    o.head(
        "nexwarden_alerts_total",
        "counter",
        "Alerts raised by the built-in detections, by rule.",
    );
    let alerts = m
        .labeled
        .alerts
        .lock()
        .map(|a| a.clone())
        .unwrap_or_default();
    for r in crate::detect::RULES {
        o.line(
            "nexwarden_alerts_total",
            &[("rule", r)],
            alerts.get(r).copied().unwrap_or(0),
        );
    }

    let p = s.policy.lock().map(|p| p.clone()).unwrap_or_default();
    o.one(
        "nexwarden_policy_generation",
        "gauge",
        "MODE.policy_gen after the last policy install.",
        u64::from(p.generation),
    );
    o.one(
        "nexwarden_policy_version",
        "gauge",
        "Applied policy version in use (0: the config file's policy.path).",
        p.version,
    );
    o.one(
        "nexwarden_policy_entries",
        "gauge",
        "Kernel policy entries installed.",
        p.entries as u64,
    );
    o.one(
        "nexwarden_policy_error",
        "gauge",
        "1 if the last policy load or install failed.",
        u64::from(p.error.is_some()),
    );

    let maps = m.labeled.maps.lock().map(|v| v.clone()).unwrap_or_default();
    o.head(
        "nexwarden_map_entries",
        "gauge",
        "Entries in use in a kernel map.",
    );
    for u in &maps {
        o.line("nexwarden_map_entries", &[("map", u.name)], u.used);
    }
    o.head(
        "nexwarden_map_capacity",
        "gauge",
        "max_entries of a kernel map.",
    );
    for u in &maps {
        o.line("nexwarden_map_capacity", &[("map", u.name)], u.capacity);
    }

    type Pick = fn(&SinkStats) -> u64;
    let sink_metrics: [(&str, &str, &str, Pick); 10] = [
        (
            "nexwarden_sink_sent_total",
            "counter",
            "Events delivered.",
            |x| x.sent.load(Relaxed),
        ),
        (
            "nexwarden_sink_failures_total",
            "counter",
            "Failed send attempts (retried).",
            |x| x.failures.load(Relaxed),
        ),
        (
            "nexwarden_sink_rejected_total",
            "counter",
            "Events the destination rejected (dropped).",
            |x| x.rejected.load(Relaxed),
        ),
        (
            "nexwarden_sink_queue_dropped_total",
            "counter",
            "Events dropped because the sink's queue was full.",
            |x| x.queue_dropped.load(Relaxed),
        ),
        (
            "nexwarden_sink_spooled_total",
            "counter",
            "Events written to the disk spool.",
            |x| x.spooled.load(Relaxed),
        ),
        (
            "nexwarden_sink_spool_dropped_total",
            "counter",
            "Events dropped from a full spool, or with no spool while the destination was down.",
            |x| x.spool_dropped.load(Relaxed),
        ),
        (
            "nexwarden_sink_spool_bytes",
            "gauge",
            "Bytes in the disk spool.",
            |x| x.spool_bytes.load(Relaxed),
        ),
        (
            "nexwarden_sink_queue_depth",
            "gauge",
            "Events in the sink's queue.",
            |x| x.queue_depth.load(Relaxed),
        ),
        (
            "nexwarden_sink_queue_capacity",
            "gauge",
            "Capacity of the sink's queue.",
            |x| x.queue_capacity.load(Relaxed),
        ),
        (
            "nexwarden_sink_up",
            "gauge",
            "1 while the destination accepts events, 0 while spooling.",
            |x| x.up.load(Relaxed),
        ),
    ];
    for (name, ty, help, pick) in sink_metrics {
        o.head(name, ty, help);
        for x in &s.sinks {
            o.line(name, &[("sink", &x.name), ("type", x.kind)], pick(x));
        }
    }

    // Every other agent counter, as `nexwarden_agent_<name>`.
    if let serde_json::Value::Object(all) = m.snapshot() {
        for (k, v) in all {
            let gauge = GAUGES.contains(&k.as_str());
            let name = if gauge {
                format!("nexwarden_agent_{k}")
            } else {
                format!("nexwarden_agent_{k}_total")
            };
            o.one(
                &name,
                if gauge { "gauge" } else { "counter" },
                &format!("Agent counter {k}."),
                v.as_u64().unwrap_or(0),
            );
        }
    }
    o.0
}

/// Binds the endpoint (before capabilities are dropped, though no port below 1024
/// needs it by default) and serves it.
pub async fn serve(listener: TcpListener, sources: Sources) {
    loop {
        let Ok((mut conn, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let sources = sources.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            let mut n = 0;
            let read = tokio::time::timeout(Duration::from_secs(5), async {
                while n < buf.len() {
                    let r = conn.read(&mut buf[n..]).await?;
                    if r == 0 {
                        break;
                    }
                    n += r;
                    if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Ok::<_, std::io::Error>(())
            })
            .await;
            if !matches!(read, Ok(Ok(()))) {
                return;
            }
            let line = buf[..n].split(|&b| b == b'\r').next().unwrap_or(&[]);
            let (status, ctype, body) = match line {
                l if l.starts_with(b"GET /metrics ") || l == b"GET /metrics" => (
                    "200 OK",
                    "text/plain; version=0.0.4; charset=utf-8",
                    render(&sources),
                ),
                l if l.starts_with(b"GET ") => {
                    ("404 Not Found", "text/plain", "see /metrics\n".to_owned())
                }
                _ => (
                    "405 Method Not Allowed",
                    "text/plain",
                    "GET only\n".to_owned(),
                ),
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = conn.write_all(resp.as_bytes()).await;
            let _ = conn.shutdown().await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sources() -> Sources {
        let m = Arc::new(Metrics::default());
        Metrics::inc(&m.labeled.events[metrics::hook_slot(nexwarden_common::hook::CONNECT4)]);
        Metrics::set(&m.kernel_dropped, 3);
        if let Ok(mut d) = m.labeled.denies.lock() {
            d.add(0xabc, "/usr/bin/curl", false, 1);
            d.add(0xabc, "/usr/bin/curl", true, 1);
            d.add(0xdef, "/usr/bin/wget", false, 1); // over the label limit
        }
        if let Ok(mut v) = m.labeled.maps.lock() {
            v.push(metrics::MapUsage {
                name: "IDENTITY",
                used: 10,
                capacity: 131_072,
            });
        }
        let stats = Arc::new(SinkStats {
            name: "siem".into(),
            kind: "syslog",
            ..SinkStats::default()
        });
        stats.sent.store(5, Relaxed);
        let (_, cfg) = watch::channel(Arc::new(Config::default()));
        Sources {
            metrics: m,
            policy: Arc::new(Mutex::new(PolicyStatus {
                generation: 4,
                ..PolicyStatus::default()
            })),
            sinks: vec![stats],
            cfg,
            queue_capacity: 65_536,
        }
    }

    #[test]
    fn exposition_has_the_asked_for_series() {
        let t = render(&sources());
        for want in [
            "nexwarden_events_total{type=\"connect4\"} 1",
            "nexwarden_events_total{type=\"listen\"} 0",
            "nexwarden_ringbuf_dropped_total 3",
            "nexwarden_pipeline_queue_depth 0",
            "nexwarden_enrich_cache_hits_total{cache=\"process\"} 0",
            "nexwarden_denies_total{identity=\"0000000000000abc\",exe=\"/usr/bin/curl\",verdict=\"deny\"} 1",
            "nexwarden_denies_total{identity=\"0000000000000abc\",exe=\"/usr/bin/curl\",verdict=\"would_deny\"} 1",
            "nexwarden_denies_total{identity=\"other\",exe=\"\",verdict=\"deny\"} 1",
            "nexwarden_alerts_total{rule=\"raw_socket\"} 0",
            "nexwarden_policy_generation 4",
            "nexwarden_map_entries{map=\"IDENTITY\"} 10",
            "nexwarden_map_capacity{map=\"IDENTITY\"} 131072",
            "nexwarden_sink_sent_total{sink=\"siem\",type=\"syslog\"} 5",
            "nexwarden_mode{mode=\"learn\"} 1",
            "nexwarden_agent_events_read_total 0",
            "# TYPE nexwarden_agent_hash_cache_hits gauge",
        ] {
            assert!(t.contains(want), "missing {want:?} in\n{t}");
        }
        // Every series has HELP and TYPE, and names are valid.
        for l in t.lines().filter(|l| !l.starts_with('#')) {
            let name = l.split(['{', ' ']).next().unwrap();
            assert!(t.contains(&format!("# TYPE {name} ")), "{name}");
            assert!(
                name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "{name}"
            );
        }
    }

    /// deploy/grafana/nexwarden.json only queries series the agent exports.
    #[test]
    fn grafana_dashboard_uses_exported_metrics() {
        let t = render(&sources());
        let dash = include_str!("../../deploy/grafana/nexwarden.json");
        let mut n = 0;
        for part in dash.split("nexwarden_").skip(1) {
            let name: String = part
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || *c == '_')
                .collect();
            assert!(
                t.contains(&format!("# TYPE nexwarden_{name} ")),
                "dashboard queries nexwarden_{name}"
            );
            n += 1;
        }
        assert!(n > 20);
    }

    #[tokio::test]
    async fn serves_get_metrics_only() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(serve(l, sources()));
        let get = |path: &'static str| async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            c.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut s = String::new();
            c.read_to_string(&mut s).await.unwrap();
            s
        };
        let ok = get("/metrics").await;
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"), "{ok}");
        assert!(ok.contains("nexwarden_build_info{version="));
        assert!(get("/").await.starts_with("HTTP/1.1 404"));
    }
}
