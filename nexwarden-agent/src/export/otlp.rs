// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `[[sink.otlp]]`: OpenTelemetry logs over OTLP/gRPC (`LogsService/Export`).
//!
//! Each event is one LogRecord: the time of the event, a severity, the one-line
//! summary as the body, and the ECS fields flattened to dotted attributes
//! (`process.executable`, `destination.ip`, ...). The resource carries
//! `service.name = nexwarden`, `service.version` and `host.name`.

use std::{str::FromStr as _, time::Duration};

use anyhow::Context as _;
use opentelemetry_proto::tonic::{
    collector::logs::v1::{ExportLogsServiceRequest, logs_service_client::LogsServiceClient},
    common::v1::{AnyValue, ArrayValue, InstrumentationScope, KeyValue, any_value},
    logs::v1::{LogRecord, ResourceLogs, ScopeLogs},
    resource::v1::Resource,
};
use serde_json::Value;
use tonic::{
    Code,
    metadata::{MetadataKey, MetadataMap, MetadataValue},
    transport::{Certificate, Channel, ClientTlsConfig, Endpoint},
};

use super::{SendError, Sink, SinkStats, schema};
use crate::config;

/// The OTLP sink.
pub struct OtlpSink {
    client: LogsServiceClient<Channel>,
    headers: MetadataMap,
    resource: Resource,
}

fn kv(key: &str, v: any_value::Value) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue { value: Some(v) }),
        ..KeyValue::default()
    }
}

fn scalar(v: &Value) -> Option<any_value::Value> {
    Some(match v {
        Value::String(s) => any_value::Value::StringValue(s.clone()),
        Value::Bool(b) => any_value::Value::BoolValue(*b),
        Value::Number(n) => match n.as_i64() {
            Some(i) => any_value::Value::IntValue(i),
            None => any_value::Value::DoubleValue(n.as_f64()?),
        },
        Value::Array(a) => any_value::Value::ArrayValue(ArrayValue {
            values: a
                .iter()
                .map(|x| AnyValue {
                    value: scalar(x).or_else(|| Some(any_value::Value::StringValue(x.to_string()))),
                })
                .collect(),
        }),
        Value::Object(_) => any_value::Value::StringValue(v.to_string()),
        Value::Null => return None,
    })
}

/// Flattens nested objects into dotted keys.
fn flatten(prefix: &str, v: &Value, out: &mut Vec<KeyValue>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten(&key, x, out);
            }
        }
        _ => {
            if let Some(s) = scalar(v) {
                out.push(kv(prefix, s));
            }
        }
    }
}

/// (OTel severity number, text) of an event.
fn severity(v: &Value) -> (i32, &'static str) {
    match schema::severity(v) {
        "critical" => (21, "FATAL"),
        "high" => (17, "ERROR"),
        "medium" => (13, "WARN"),
        "low" => (12, "INFO4"),
        _ => (9, "INFO"),
    }
}

/// One event as a LogRecord.
pub fn record(v: &Value) -> LogRecord {
    let ms = schema::unix_ms(v).max(0) as u64;
    let mut attributes = Vec::new();
    let mut ecs = schema::ecs(v);
    if let Some(m) = ecs.as_object_mut() {
        m.remove("@timestamp");
        m.remove("message");
    }
    flatten("", &ecs, &mut attributes);
    let (number, text) = severity(v);
    LogRecord {
        time_unix_nano: ms * 1_000_000,
        observed_time_unix_nano: jiff::Timestamp::now().as_nanosecond().max(0) as u64,
        severity_number: number,
        severity_text: text.into(),
        body: Some(AnyValue {
            value: Some(any_value::Value::StringValue(schema::message(v))),
        }),
        attributes,
        ..LogRecord::default()
    }
}

impl OtlpSink {
    /// Builds a lazily connecting channel.
    pub fn new(c: &config::OtlpSink, host: &str) -> anyhow::Result<Self> {
        let timeout = Duration::from_secs(c.timeout_secs.max(1));
        let mut ep = Endpoint::from_str(&c.endpoint)
            .with_context(|| format!("endpoint {:?}", c.endpoint))?
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(10));
        if c.endpoint.starts_with("https://") {
            let mut tls = ClientTlsConfig::new().with_native_roots();
            if let Some(p) = &c.ca_file {
                let pem = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
                tls = tls.ca_certificate(Certificate::from_pem(pem));
            }
            ep = ep.tls_config(tls)?;
        }
        let mut headers = MetadataMap::new();
        for (k, v) in &c.headers {
            let key = MetadataKey::from_bytes(k.to_ascii_lowercase().as_bytes())
                .with_context(|| format!("header {k:?}"))?;
            let val =
                MetadataValue::try_from(v.as_str()).with_context(|| format!("header {k:?}"))?;
            headers.insert(key, val);
        }
        let resource = Resource {
            attributes: vec![
                kv(
                    "service.name",
                    any_value::Value::StringValue("nexwarden".into()),
                ),
                kv(
                    "service.version",
                    any_value::Value::StringValue(schema::AGENT_VERSION.into()),
                ),
                kv("host.name", any_value::Value::StringValue(host.into())),
            ],
            ..Resource::default()
        };
        Ok(Self {
            client: LogsServiceClient::new(ep.connect_lazy()),
            headers,
            resource,
        })
    }
}

impl Sink for OtlpSink {
    async fn send(&mut self, batch: &[Value], stats: &SinkStats) -> Result<(), SendError> {
        let req = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(self.resource.clone()),
                scope_logs: vec![ScopeLogs {
                    scope: Some(InstrumentationScope {
                        name: "nexwarden".into(),
                        version: schema::AGENT_VERSION.into(),
                        ..InstrumentationScope::default()
                    }),
                    log_records: batch.iter().map(record).collect(),
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };
        let mut req = tonic::Request::new(req);
        for kv in self.headers.iter() {
            if let tonic::metadata::KeyAndValueRef::Ascii(k, v) = kv {
                req.metadata_mut().insert(k.clone(), v.clone());
            }
        }
        match self.client.export(req).await {
            Ok(r) => {
                if let Some(p) = r.into_inner().partial_success
                    && p.rejected_log_records > 0
                {
                    let n = p.rejected_log_records.max(0) as u64;
                    stats
                        .rejected
                        .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                    tracing::warn!(sink = %stats.name, rejected = n, "collector rejected log records: {}", p.error_message);
                }
                Ok(())
            }
            Err(s) => {
                let msg = format!("{:?}: {}", s.code(), s.message());
                match s.code() {
                    Code::InvalidArgument
                    | Code::FailedPrecondition
                    | Code::OutOfRange
                    | Code::Unimplemented => Err(SendError::Reject(msg)),
                    _ => Err(SendError::Retry(msg)),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::export::schema::tests::connect;

    #[test]
    fn records_carry_time_severity_and_ecs_attributes() {
        let r = record(&connect());
        assert_eq!(r.time_unix_nano, 1_796_378_400_123_000_000);
        assert_eq!((r.severity_number, r.severity_text.as_str()), (13, "WARN"));
        let attr = |k: &str| {
            r.attributes
                .iter()
                .find(|a| a.key == k)
                .and_then(|a| a.value.clone())
                .and_then(|v| v.value)
        };
        assert_eq!(
            attr("destination.ip"),
            Some(any_value::Value::StringValue("93.184.216.34".into()))
        );
        assert_eq!(
            attr("destination.port"),
            Some(any_value::Value::IntValue(443))
        );
        assert_eq!(
            attr("process.executable"),
            Some(any_value::Value::StringValue("/usr/bin/curl".into()))
        );
        assert!(attr("@timestamp").is_none());
        assert!(matches!(
            r.body.and_then(|b| b.value),
            Some(any_value::Value::StringValue(s)) if s.starts_with("deny connect4 /usr/bin/curl")
        ));
    }
}
