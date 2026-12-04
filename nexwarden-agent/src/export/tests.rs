// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Sink tests against mock servers: a minimal HTTP/1.1 server (killable, with
//! its connections, to simulate a destination going down) and an OTLP/gRPC
//! collector. Syslog and file sinks are tested in their modules.

use std::{
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
};

use super::*;
use crate::config::{self, Output};

/// One request the mock received.
#[derive(Clone, Debug)]
pub struct Req {
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Req {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

type Reply = Arc<dyn Fn(&Req) -> (u16, String) + Send + Sync>;

/// A minimal HTTP/1.1 server. Aborting it drops its connections too.
pub struct Mock {
    pub addr: SocketAddr,
    pub reqs: Arc<Mutex<Vec<Req>>>,
    task: JoinHandle<()>,
}

impl Mock {
    async fn start(addr: SocketAddr, reqs: Arc<Mutex<Vec<Req>>>, reply: Reply) -> Self {
        let l = TcpListener::bind(addr).await.unwrap();
        let addr = l.local_addr().unwrap();
        let r = Arc::clone(&reqs);
        let task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    Ok((s, _)) = l.accept() => { conns.spawn(serve(s, Arc::clone(&r), Arc::clone(&reply))); }
                    Some(_) = conns.join_next(), if !conns.is_empty() => {}
                }
            }
        });
        Self { addr, reqs, task }
    }

    async fn new(reply: impl Fn(&Req) -> (u16, String) + Send + Sync + 'static) -> Self {
        Self::start(
            "127.0.0.1:0".parse().unwrap(),
            Arc::default(),
            Arc::new(reply),
        )
        .await
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn take(&self) -> Vec<Req> {
        std::mem::take(&mut *self.reqs.lock().unwrap())
    }

    /// Kills the server and every open connection.
    fn kill(self) -> (SocketAddr, Arc<Mutex<Vec<Req>>>) {
        self.task.abort();
        (self.addr, self.reqs)
    }
}

async fn serve(s: TcpStream, reqs: Arc<Mutex<Vec<Req>>>, reply: Reply) {
    let mut r = BufReader::new(s);
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).await.unwrap_or(0) == 0 {
            return;
        }
        let path = line.split(' ').nth(1).unwrap_or("").to_owned();
        let mut headers = Vec::new();
        loop {
            let mut h = String::new();
            if r.read_line(&mut h).await.unwrap_or(0) == 0 {
                return;
            }
            let h = h.trim_end();
            if h.is_empty() {
                break;
            }
            if let Some((k, v)) = h.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
            }
        }
        let len: usize = headers
            .iter()
            .find(|(k, _)| k == "content-length")
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; len];
        if r.read_exact(&mut body).await.is_err() {
            return;
        }
        let req = Req {
            path,
            headers,
            body,
        };
        let (code, text) = reply(&req);
        reqs.lock().unwrap().push(req);
        let resp = format!(
            "HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{text}",
            text.len()
        );
        if r.get_mut().write_all(resp.as_bytes()).await.is_err() {
            return;
        }
    }
}

fn ev(n: u64) -> Value {
    let mut v = schema::tests::connect();
    v["id"] = format!("run-{n}").into();
    v["tgid"] = n.into();
    v
}

fn secret_file(dir: &Path, s: &str) -> std::path::PathBuf {
    let p = dir.join("secret");
    std::fs::write(&p, format!("{s}\n")).unwrap();
    p
}

/// Starts one configured sink like the agent does; returns its exporter and task.
fn start(out: Output<'_>, spool_root: &Path) -> (Exporter, JoinHandle<()>, Arc<SinkStats>) {
    let c = out.common();
    let (h, task) = start_one(&out, &c, spool_root, "agent-host").unwrap();
    let stats = Arc::clone(&h.stats);
    (Exporter { sinks: vec![h] }, task, stats)
}

async fn until(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    for _ in 0..secs * 20 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

fn quick<T: Default>(f: impl FnOnce(&mut T)) -> T {
    let mut t = T::default();
    f(&mut t);
    t
}

#[tokio::test]
async fn elasticsearch_bulk_creates_ecs_documents_by_id() {
    let d = tempfile::tempdir().unwrap();
    let mock = Mock::new(|r| {
        // The second request: one document rejected, one already there (409).
        if r.text().contains("run-3") {
            return (
                200,
                json!({ "errors": true, "items": [
                { "create": { "status": 201 } },
                { "create": { "status": 400, "error": { "type": "mapper_parsing_exception" } } },
                { "create": { "status": 409 } } ] })
                .to_string(),
            );
        }
        (200, json!({ "errors": false, "items": [] }).to_string())
    })
    .await;
    let key = secret_file(d.path(), "a2V5");
    let cfg = quick(|c: &mut config::ElasticsearchSink| {
        c.url = mock.url();
        c.api_key_file = Some(key.clone());
        c.pipeline = Some("geo ip".into());
        c.events = vec![EventFilter::Connect];
        c.flush_ms = 10;
    });
    let mut es = http::Elasticsearch::new(&cfg).unwrap();
    let stats = SinkStats::default();
    es.send(&[ev(1), ev(2)], &stats).await.unwrap();
    let r = &mock.take()[0];
    assert_eq!(r.path, "/_bulk?pipeline=geo%20ip");
    assert_eq!(r.header("authorization"), Some("ApiKey a2V5"));
    assert_eq!(r.header("content-type"), Some("application/x-ndjson"));
    let lines: Vec<Value> = r
        .text()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(
        lines[0],
        json!({ "create": { "_index": "logs-nexwarden-default", "_id": "run-1" } })
    );
    assert_eq!(lines[1]["destination"]["ip"], "93.184.216.34");
    assert_eq!(lines[1]["event"]["id"], "run-1");
    assert_eq!(lines[1]["ecs"]["version"], schema::ECS_VERSION);
    // Item errors: 400 counts as rejected, 409 (a retried duplicate) as delivered.
    es.send(&[ev(3), ev(4), ev(5)], &stats).await.unwrap();
    assert_eq!(stats.rejected.load(Relaxed), 1);
}

#[tokio::test]
async fn oversized_responses_are_not_buffered() {
    let mock = Mock::new(|_| (200, "x".repeat(http::MAX_RESPONSE + 1))).await;
    let cfg = quick(|c: &mut config::ElasticsearchSink| c.url = mock.url());
    let mut es = http::Elasticsearch::new(&cfg).unwrap();
    match es.send(&[ev(1)], &SinkStats::default()).await {
        Err(SendError::Retry(m)) => assert!(m.contains("response larger"), "{m}"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn elasticsearch_throttling_is_retried() {
    let mock = Mock::new(|_| {
        (
            200,
            json!({ "errors": true, "items": [{ "create": { "status": 429 } }] }).to_string(),
        )
    })
    .await;
    let cfg = quick(|c: &mut config::ElasticsearchSink| c.url = mock.url());
    let mut es = http::Elasticsearch::new(&cfg).unwrap();
    assert!(matches!(
        es.send(&[ev(1)], &SinkStats::default()).await,
        Err(SendError::Retry(_))
    ));
}

#[tokio::test]
async fn splunk_hec_events_carry_time_and_metadata() {
    let d = tempfile::tempdir().unwrap();
    let mock = Mock::new(|r| match r.header("authorization") {
        Some("Splunk 00000000-tok") => (200, r#"{"text":"Success","code":0}"#.into()),
        _ => (403, r#"{"text":"Invalid token","code":4}"#.into()),
    })
    .await;
    let cfg = quick(|c: &mut config::SplunkSink| {
        c.url = mock.url();
        c.token_file = secret_file(d.path(), "00000000-tok");
        c.index = Some("ot".into());
        c.format = schema::Format::Ecs;
    });
    let mut s = http::Splunk::new(&cfg, "agent-host").unwrap();
    s.send(&[ev(1), ev(2)], &SinkStats::default())
        .await
        .unwrap();
    let r = &mock.take()[0];
    assert_eq!(r.path, "/services/collector/event");
    let docs: Vec<Value> = serde_json::Deserializer::from_slice(&r.body)
        .into_iter::<Value>()
        .map(Result::unwrap)
        .collect();
    assert_eq!(docs.len(), 2);
    assert_eq!(docs[0]["time"], 1_796_378_400.123);
    assert_eq!(docs[0]["host"], "hmi-01");
    assert_eq!(
        (docs[0]["index"].clone(), docs[0]["sourcetype"].clone()),
        (json!("ot"), json!("nexwarden:event"))
    );
    assert_eq!(docs[0]["event"]["process"]["pid"], 1);
    // A wrong token is retried (the events are kept), not dropped.
    let cfg = quick(|c: &mut config::SplunkSink| {
        c.url = mock.url();
        c.token_file = secret_file(d.path(), "wrong");
    });
    let mut bad = http::Splunk::new(&cfg, "h").unwrap();
    assert!(matches!(
        bad.send(&[ev(1)], &SinkStats::default()).await,
        Err(SendError::Retry(_))
    ));
}

#[tokio::test]
async fn webhook_payloads_are_signed() {
    let d = tempfile::tempdir().unwrap();
    let mock = Mock::new(|_| (204, String::new())).await;
    let cfg = quick(|c: &mut config::WebhookSink| {
        c.url = format!("{}/hook", mock.url());
        c.secret_file = secret_file(d.path(), "s3cret");
        c.headers.insert("x-tenant".into(), "plant-a".into());
    });
    let mut w = http::Webhook::new(&cfg).unwrap();
    w.send(&[ev(1), ev(2)], &SinkStats::default())
        .await
        .unwrap();
    let r = &mock.take()[0];
    // What a receiver does: recompute the HMAC over "<timestamp>.<body>".
    let ts: u64 = r.header("x-nexwarden-timestamp").unwrap().parse().unwrap();
    assert_eq!(
        r.header("x-nexwarden-signature").unwrap(),
        http::signature(b"s3cret", ts, &r.body)
    );
    assert_ne!(
        r.header("x-nexwarden-signature").unwrap(),
        http::signature(b"other", ts, &r.body)
    );
    assert_eq!(
        r.header("x-nexwarden-schema"),
        Some(format!("native/{}", schema::SCHEMA_VERSION).as_str())
    );
    assert_eq!(r.header("x-tenant"), Some("plant-a"));
    let body: Vec<Value> = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(body, vec![ev(1), ev(2)]);
    // A 400 means the receiver refuses the payload: rejected, not retried.
    let bad = Mock::new(|_| (400, "bad".into())).await;
    let cfg = quick(|c: &mut config::WebhookSink| {
        c.url = bad.url();
        c.secret_file = secret_file(d.path(), "s3cret");
    });
    let mut w = http::Webhook::new(&cfg).unwrap();
    assert!(matches!(
        w.send(&[ev(1)], &SinkStats::default()).await,
        Err(SendError::Reject(_))
    ));
}

mod otlp_mock {
    use opentelemetry_proto::tonic::collector::logs::v1::{
        ExportLogsServiceRequest, ExportLogsServiceResponse,
        logs_service_server::{LogsService, LogsServiceServer},
    };
    use tonic::{Request, Response, Status};

    use super::*;

    /// (authorization header, request) per export call.
    pub type Got = Arc<Mutex<Vec<(Option<String>, ExportLogsServiceRequest)>>>;

    #[derive(Default, Clone)]
    pub struct Collector {
        pub got: Got,
    }

    #[tonic::async_trait]
    impl LogsService for Collector {
        async fn export(
            &self,
            r: Request<ExportLogsServiceRequest>,
        ) -> Result<Response<ExportLogsServiceResponse>, Status> {
            let auth = r
                .metadata()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            self.got.lock().unwrap().push((auth, r.into_inner()));
            Ok(Response::new(ExportLogsServiceResponse::default()))
        }
    }

    pub async fn start() -> (SocketAddr, Collector) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let c = Collector::default();
        let svc = LogsServiceServer::new(c.clone());
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(svc)
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(l)),
        );
        (addr, c)
    }
}

#[tokio::test]
async fn otlp_exports_log_records_with_resource_and_headers() {
    use opentelemetry_proto::tonic::common::v1::any_value::Value as Av;
    let (addr, collector) = otlp_mock::start().await;
    let cfg = quick(|c: &mut config::OtlpSink| {
        c.endpoint = format!("http://{addr}");
        c.headers.insert("Authorization".into(), "Bearer t".into());
    });
    let mut s = otlp::OtlpSink::new(&cfg, "agent-host").unwrap();
    s.send(&[ev(1), ev(2), ev(3)], &SinkStats::default())
        .await
        .unwrap();
    let got = collector.got.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    let (auth, req) = &got[0];
    assert_eq!(auth.as_deref(), Some("Bearer t"));
    let rl = &req.resource_logs[0];
    let res: Vec<(String, Option<Av>)> = rl
        .resource
        .as_ref()
        .unwrap()
        .attributes
        .iter()
        .map(|a| (a.key.clone(), a.value.clone().and_then(|v| v.value)))
        .collect();
    assert!(res.contains(&(
        "service.name".into(),
        Some(Av::StringValue("nexwarden".into()))
    )));
    assert!(res.contains(&(
        "host.name".into(),
        Some(Av::StringValue("agent-host".into()))
    )));
    let records = &rl.scope_logs[0].log_records;
    assert_eq!(records.len(), 3);
    assert!(records[0].attributes.iter().any(|a| a.key == "event.id"
        && a.value.clone().and_then(|v| v.value) == Some(Av::StringValue("run-1".into()))));
    // A collector that is down is a retry, not a loss.
    let cfg = quick(|c: &mut config::OtlpSink| c.endpoint = "http://127.0.0.1:1".into());
    let mut down = otlp::OtlpSink::new(&cfg, "h").unwrap();
    assert!(matches!(
        down.send(&[ev(1)], &SinkStats::default()).await,
        Err(SendError::Retry(_))
    ));
}

/// The destination dies mid-stream: events spool to disk while it is down and are
/// all delivered, in order, once it is back; nothing is left in the spool.
#[tokio::test]
async fn spool_carries_events_across_a_destination_outage() {
    let d = tempfile::tempdir().unwrap();
    let mock = Mock::new(|_| (200, String::new())).await;
    let cfg = quick(|c: &mut config::WebhookSink| {
        c.name = "hook".into();
        c.url = mock.url();
        c.secret_file = secret_file(d.path(), "k");
        c.events = vec![EventFilter::Connect];
        c.batch = 10;
        c.flush_ms = 5;
    });
    let spool_root = d.path().join("spool");
    let (exporter, task, stats) = start(Output::Webhook(&cfg), &spool_root);
    let received = |reqs: &Arc<Mutex<Vec<Req>>>| -> Vec<u64> {
        reqs.lock()
            .unwrap()
            .iter()
            .flat_map(|r| serde_json::from_slice::<Vec<Value>>(&r.body).unwrap())
            .map(|v| v["tgid"].as_u64().unwrap())
            .collect()
    };
    for n in 1..=100 {
        exporter.publish(&ev(n));
        if n % 10 == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    until("first half delivered", 10, || {
        received(&mock.reqs).len() >= 100
    })
    .await;

    // Kill the destination, with its connections, and keep producing.
    let (addr, reqs) = mock.kill();
    for n in 101..=300 {
        exporter.publish(&ev(n));
        if n % 10 == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    until("events spooled", 10, || {
        stats.spooled.load(Relaxed) > 0 && stats.up.load(Relaxed) == 0
    })
    .await;
    assert!(
        std::fs::read_dir(spool_root.join("hook")).unwrap().count() > 0,
        "segments on disk"
    );

    // Back up on the same address: the spool drains with backoff.
    let mock = Mock::start(addr, reqs, Arc::new(|_| (200, String::new()))).await;
    until("all events delivered", 30, || {
        let mut got = received(&mock.reqs);
        got.dedup(); // at least once: a batch in flight at the kill may repeat
        got == (1..=300).collect::<Vec<_>>()
    })
    .await;
    until("sink up", 5, || stats.up.load(Relaxed) == 1).await;
    assert_eq!(stats.spool_dropped.load(Relaxed), 0);
    assert_eq!(stats.queue_dropped.load(Relaxed), 0);
    assert_eq!(
        std::fs::read_dir(spool_root.join("hook")).unwrap().count(),
        0,
        "spool emptied"
    );

    // Shutdown: dropping the exporter stops the task.
    drop(exporter);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
}

/// Spooled events survive an agent restart.
#[tokio::test]
async fn spool_is_drained_after_a_restart() {
    let d = tempfile::tempdir().unwrap();
    let spool_root = d.path().join("spool");
    let cfg = quick(|c: &mut config::WebhookSink| {
        c.name = "hook".into();
        c.url = "http://127.0.0.1:1".into(); // nothing listens
        c.secret_file = secret_file(d.path(), "k");
        c.events = vec![EventFilter::Connect];
        c.flush_ms = 5;
    });
    let (exporter, task, stats) = start(Output::Webhook(&cfg), &spool_root);
    for n in 1..=20 {
        exporter.publish(&ev(n));
    }
    until("spooled", 10, || stats.spooled.load(Relaxed) == 20).await;
    drop(exporter);
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();

    let mock = Mock::new(|_| (200, String::new())).await;
    let cfg = config::WebhookSink {
        url: mock.url(),
        ..cfg
    };
    let (exporter, _task, stats) = start(Output::Webhook(&cfg), &spool_root);
    until("spool drained", 10, || stats.sent.load(Relaxed) == 20).await;
    drop(exporter);
}

#[tokio::test]
async fn filters_and_redaction_are_per_sink() {
    let d = tempfile::tempdir().unwrap();
    let a = d.path().join("alerts.jsonl");
    let b = d.path().join("all.jsonl");
    let alerts_only = quick(|c: &mut config::FileSink| {
        c.name = "a".into();
        c.path = a.clone();
        c.events = vec![EventFilter::Alert];
        c.flush_ms = 1;
    });
    let everything = quick(|c: &mut config::FileSink| {
        c.name = "b".into();
        c.path = b.clone();
        c.events = vec![EventFilter::Exec, EventFilter::Connect];
        c.redact = vec![redact::Field::Args, redact::Field::User];
        c.flush_ms = 1;
    });
    let (ea, ta, _) = start(Output::File(&alerts_only), &d.path().join("spool"));
    let (eb, tb, _) = start(Output::File(&everything), &d.path().join("spool"));
    let exec = json!({ "event": "exec", "args": ["psql", "-W"], "user": "alice", "id": "x-1" });
    let alert = json!({ "event": "alert", "rule": "raw_socket", "user": "alice", "id": "x-2" });
    assert!(!ea.wants("exec", false) && ea.wants("alert", false));
    assert!(eb.wants("connect", false) && !eb.wants("exit", false));
    for e in [&ea, &eb] {
        e.publish(&exec);
        e.publish(&alert);
    }
    drop((ea, eb));
    for t in [ta, tb] {
        tokio::time::timeout(Duration::from_secs(5), t)
            .await
            .unwrap()
            .unwrap();
    }
    let read = |p: &Path| -> Vec<Value> {
        std::fs::read_to_string(p)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    };
    assert_eq!(read(&a), vec![alert.clone()]);
    let got = read(&b);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["args"], json!([redact::REDACTED]));
    assert_eq!(got[0]["user"], redact::REDACTED);
}

/// The Wazuh rules only reference fields the native schema has.
#[test]
fn wazuh_rules_match_the_schema() {
    let rules = include_str!("../../../deploy/wazuh/nexwarden_rules.xml");
    let decoder = include_str!("../../../deploy/wazuh/nexwarden_decoders.xml");
    assert!(decoder.contains("<program_name>^nexwarden$</program_name>"));
    assert!(decoder.contains("JSON_Decoder"));
    let native: Vec<&str> = include_str!("../../../docs/EVENTS.md")
        .lines()
        .filter_map(|l| l.strip_prefix("| `")?.split('`').next())
        .collect();
    let mut checked = 0;
    for part in rules.split("<field name=\"").skip(1) {
        let field = part.split('"').next().unwrap();
        let top = field.split('.').next().unwrap();
        assert!(
            native.contains(&top),
            "rule field {field} is not in docs/EVENTS.md"
        );
        checked += 1;
    }
    assert!(checked >= 5);
}
