// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! HTTP sinks: Elasticsearch/OpenSearch bulk, Splunk HEC and the signed webhook.
//!
//! Status codes: 2xx delivered; 408, 429, 5xx and also 401/403 (a token being
//! rotated should not lose events) are retried from the spool; any other 4xx
//! means the destination rejected the events, which are dropped and counted.

use std::{path::Path, sync::atomic::Ordering::Relaxed, time::Duration};

use anyhow::Context as _;
use reqwest::{Client, RequestBuilder, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::{SendError, Sink, SinkStats, schema};
use crate::config;

/// Reads a secret from a file (trailing newline removed).
fn secret(p: &Path) -> anyhow::Result<String> {
    let s = std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
    let s = s.trim_end_matches(['\r', '\n']).to_owned();
    anyhow::ensure!(!s.is_empty(), "{} is empty", p.display());
    Ok(s)
}

fn client(ca_file: Option<&Path>, timeout_secs: u64) -> anyhow::Result<Client> {
    let tls = super::tls::client_config(ca_file)?;
    Ok(Client::builder()
        .use_preconfigured_tls((*tls).clone())
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .connect_timeout(Duration::from_secs(10))
        .user_agent(concat!("nexwarden/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

fn status_error(status: StatusCode, body: &str) -> SendError {
    let body: String = body.chars().take(300).collect();
    let msg = format!("HTTP {status}: {body}");
    match status.as_u16() {
        401 | 403 | 408 | 429 => SendError::Retry(msg),
        s if s >= 500 => SendError::Retry(msg),
        _ => SendError::Reject(msg),
    }
}

/// Largest response body read from a sink: a compromised or broken endpoint must
/// not make the agent buffer without bound.
pub(crate) const MAX_RESPONSE: usize = 8 << 20;

/// Sends a request; returns the response body of a 2xx.
async fn send(req: RequestBuilder) -> Result<String, SendError> {
    let mut resp = req
        .send()
        .await
        .map_err(|e| SendError::Retry(error_chain(&e)))?;
    let status = resp.status();
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.unwrap_or(None) {
        if body.len() + chunk.len() > MAX_RESPONSE {
            return Err(SendError::Retry(format!(
                "response larger than {MAX_RESPONSE} bytes (HTTP {status})"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    let body = String::from_utf8_lossy(&body).into_owned();
    if status.is_success() {
        Ok(body)
    } else {
        Err(status_error(status, &body))
    }
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}

// ------------------------------------------------------------------ Elasticsearch

/// `[[sink.elasticsearch]]`: `_bulk` with `create` operations keyed by the event id,
/// so a retried batch never duplicates documents (409 counts as delivered).
pub struct Elasticsearch {
    client: Client,
    url: String,
    index: String,
    auth: Option<String>,
}

impl Elasticsearch {
    /// Reads the credentials and builds the client.
    pub fn new(c: &config::ElasticsearchSink) -> anyhow::Result<Self> {
        let auth = match (&c.username, &c.password_file, &c.api_key_file) {
            (_, _, Some(k)) => Some(format!("ApiKey {}", secret(k)?)),
            (Some(u), Some(p), None) => {
                use base64::Engine as _;
                let pair = format!("{u}:{}", secret(p)?);
                Some(format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(pair)
                ))
            }
            _ => None,
        };
        let mut url = format!("{}/_bulk", c.url.trim_end_matches('/'));
        if let Some(p) = &c.pipeline {
            url.push_str("?pipeline=");
            url.push_str(&urlencode(p));
        }
        Ok(Self {
            client: client(c.ca_file.as_deref(), c.timeout_secs)?,
            url,
            index: c.index.clone(),
            auth,
        })
    }
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

impl Sink for Elasticsearch {
    async fn send(&mut self, batch: &[Value], stats: &SinkStats) -> Result<(), SendError> {
        let mut body = String::new();
        for v in batch {
            let mut op = json!({ "create": { "_index": self.index } });
            if let Some(id) = v.get("id").and_then(Value::as_str) {
                op["create"]["_id"] = id.into();
            }
            body.push_str(&op.to_string());
            body.push('\n');
            body.push_str(&schema::ecs(v).to_string());
            body.push('\n');
        }
        let mut req = self
            .client
            .post(&self.url)
            .header("content-type", "application/x-ndjson")
            .body(body);
        if let Some(a) = &self.auth {
            req = req.header("authorization", a);
        }
        let resp: Value = serde_json::from_str(&send(req).await?)
            .map_err(|e| SendError::Retry(format!("bulk response: {e}")))?;
        if resp["errors"] != Value::Bool(true) {
            return Ok(());
        }
        let (mut retry, mut rejected, mut reason) = (0, 0u64, None);
        for item in resp["items"].as_array().into_iter().flatten() {
            let r = &item["create"];
            match r["status"].as_u64().unwrap_or(0) {
                200..=299 | 409 => {}
                429 | 500.. => retry += 1,
                _ => {
                    rejected += 1;
                    reason.get_or_insert_with(|| r["error"].to_string());
                }
            }
        }
        if retry > 0 {
            return Err(SendError::Retry(format!(
                "{retry} documents throttled or failed"
            )));
        }
        if rejected > 0 {
            stats.rejected.fetch_add(rejected, Relaxed);
            tracing::warn!(sink = %stats.name, rejected, "documents rejected: {}", reason.unwrap_or_default());
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ Splunk

/// `[[sink.splunk]]`: HEC `/services/collector/event`, one JSON object per event.
pub struct Splunk {
    client: Client,
    url: String,
    token: String,
    meta: Value,
    format: schema::Format,
}

impl Splunk {
    /// Reads the token and builds the client.
    pub fn new(c: &config::SplunkSink, host: &str) -> anyhow::Result<Self> {
        let mut meta = json!({ "host": host, "source": c.source, "sourcetype": c.sourcetype });
        if let Some(i) = &c.index {
            meta["index"] = i.as_str().into();
        }
        Ok(Self {
            client: client(c.ca_file.as_deref(), c.timeout_secs)?,
            url: format!("{}/services/collector/event", c.url.trim_end_matches('/')),
            token: format!("Splunk {}", secret(&c.token_file)?),
            meta,
            format: c.format,
        })
    }
}

impl Sink for Splunk {
    async fn send(&mut self, batch: &[Value], _: &SinkStats) -> Result<(), SendError> {
        let mut body = String::new();
        for v in batch {
            let mut e = self.meta.clone();
            if let Some(h) = v.get("host").and_then(Value::as_str) {
                e["host"] = h.into();
            }
            e["time"] = json!(schema::unix_ms(v) as f64 / 1000.0);
            e["event"] = schema::render(self.format, v);
            body.push_str(&e.to_string());
            body.push('\n');
        }
        let req = self
            .client
            .post(&self.url)
            .header("authorization", &self.token)
            .header("content-type", "application/json")
            .body(body);
        send(req).await.map(|_| ())
    }
}

// ------------------------------------------------------------------ Webhook

/// HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(k.map(|b| b ^ 0x36));
    inner.update(msg);
    let mut outer = Sha256::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// The signature header value for `body` sent at `ts` (Unix seconds).
pub fn signature(secret: &[u8], ts: u64, body: &[u8]) -> String {
    let mut msg = format!("{ts}.").into_bytes();
    msg.extend_from_slice(body);
    let mac = hmac_sha256(secret, &msg);
    let hex: String = mac.iter().map(|b| format!("{b:02x}")).collect();
    format!("v1={hex}")
}

/// `[[sink.webhook]]`: POSTs each batch as a JSON array, signed with
/// `X-NexWarden-Signature: v1=hex(HMAC-SHA256(secret, "<timestamp>.<body>"))`.
pub struct Webhook {
    client: Client,
    url: String,
    secret: Vec<u8>,
    format: schema::Format,
    headers: reqwest::header::HeaderMap,
}

impl Webhook {
    /// Reads the secret and builds the client.
    pub fn new(c: &config::WebhookSink) -> anyhow::Result<Self> {
        let mut headers = reqwest::header::HeaderMap::new();
        for (k, v) in &c.headers {
            headers.insert(
                reqwest::header::HeaderName::from_bytes(k.as_bytes())
                    .with_context(|| format!("header {k:?}"))?,
                v.parse().with_context(|| format!("header {k:?}"))?,
            );
        }
        Ok(Self {
            client: client(c.ca_file.as_deref(), c.timeout_secs)?,
            url: c.url.clone(),
            secret: secret(&c.secret_file)?.into_bytes(),
            format: c.format,
            headers,
        })
    }
}

impl Sink for Webhook {
    async fn send(&mut self, batch: &[Value], _: &SinkStats) -> Result<(), SendError> {
        let docs: Vec<Value> = batch
            .iter()
            .map(|v| schema::render(self.format, v))
            .collect();
        let body = serde_json::to_vec(&docs).map_err(|e| SendError::Reject(e.to_string()))?;
        let ts = jiff::Timestamp::now().as_second().max(0) as u64;
        let req = self
            .client
            .post(&self.url)
            .headers(self.headers.clone())
            .header("content-type", "application/json")
            .header("x-nexwarden-timestamp", ts.to_string())
            .header("x-nexwarden-signature", signature(&self.secret, ts, &body))
            .header(
                "x-nexwarden-schema",
                format!("{:?}/{}", self.format, schema::SCHEMA_VERSION).to_lowercase(),
            )
            .body(body);
        send(req).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_rfc_4231() {
        let hex = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        // Test case 2.
        assert_eq!(
            hex(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test case 6: a key longer than the block size.
        assert_eq!(
            hex(hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        assert_eq!(&signature(b"k", 1, b"[]")[..3], "v1=");
    }

    #[test]
    fn statuses() {
        for (code, retry) in [
            (500, true),
            (503, true),
            (429, true),
            (401, true),
            (403, true),
            (400, false),
            (404, false),
            (413, false),
        ] {
            let e = status_error(StatusCode::from_u16(code).unwrap(), "x");
            assert_eq!(matches!(e, SendError::Retry(_)), retry, "{code}");
        }
        assert_eq!(urlencode("a b/c"), "a%20b%2Fc");
    }
}
