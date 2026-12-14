// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `/etc/nexwarden/config.toml`: schema, defaults, validation and reload rules.
//! The documented default (docs/CONFIG.md) is parsed by a unit test.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, bail, ensure};
use serde::{Deserialize, Serialize};

pub use crate::export::{
    EventFilter, redact::Field as RedactField, schema::Format as ExportFormat,
};

/// Default config file location.
pub const DEFAULT_PATH: &str = "/etc/nexwarden/config.toml";

/// Whole configuration file.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Daemon and kernel settings.
    pub agent: Agent,
    /// Enrichment knobs.
    pub enrich: Enrich,
    /// Flow aggregation and retention.
    pub flows: Flows,
    /// Decision log.
    pub decisions: Decisions,
    /// Logging.
    pub log: Log,
    /// Event output.
    pub sink: Sink,
    /// Policy file.
    pub policy: PolicyCfg,
    /// DNS for `dns:` rules.
    pub dns: Dns,
    /// Local API (CLI) socket.
    pub api: Api,
    /// Learning window.
    pub learn: Learn,
    /// Prometheus endpoint.
    pub metrics: MetricsCfg,
    /// Built-in detections.
    pub alerts: Alerts,
    /// Self-protection.
    pub tamper: Tamper,
    /// Event rate limits.
    pub limits: Limits,
}

/// Operating mode written to the kernel `MODE` map.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Allow all, record would-be decisions.
    #[default]
    Learn,
    /// Allow all, record would-be decisions.
    Audit,
    /// Deny connect/sendmsg not allowed by policy.
    Enforce,
}

/// Action for processes without an identity.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum UnknownAction {
    /// Allow (flagged `unknown_identity`).
    #[default]
    Allow,
    /// Deny (only in enforce mode).
    Deny,
}

/// What happens to the kernel programs when the agent exits or crashes.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OnExit {
    /// Programs detach with the process (also on crash); the host is unprotected but
    /// never blocked by a stale policy.
    #[default]
    Detach,
    /// Links and maps are pinned and stay attached in their last mode, so enforcement
    /// survives agent crashes and restarts.
    Keep,
}

/// Log output format.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// One JSON object per line (journald / log shippers).
    #[default]
    Json,
    /// Human-readable.
    Text,
}

/// `[agent]`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Agent {
    /// Operating mode.
    pub mode: Mode,
    /// Action for unclassified processes.
    pub unknown_action: UnknownAction,
    /// Fail-open behaviour.
    pub on_exit: OnExit,
    /// Local database and state.
    pub state_dir: PathBuf,
    /// bpffs directory for pinned maps (and links with `on_exit = "keep"`).
    pub pin_dir: PathBuf,
    /// cgroup v2 directory the socket hooks attach to (root = whole host).
    pub cgroup: PathBuf,
    /// Kernel ring buffer size in bytes (power of two, >= 4096).
    pub ringbuf_bytes: u32,
    /// Events buffered between the ring buffer reader and the pipeline.
    pub channel_capacity: usize,
    /// Seconds between metrics log lines (0 = off).
    pub metrics_interval_secs: u64,
}

impl Default for Agent {
    fn default() -> Self {
        Self {
            mode: Mode::Learn,
            unknown_action: UnknownAction::Allow,
            on_exit: OnExit::Detach,
            state_dir: "/var/lib/nexwarden".into(),
            pin_dir: "/sys/fs/bpf/nexwarden".into(),
            cgroup: "/sys/fs/cgroup".into(),
            ringbuf_bytes: nexwarden_common::DEFAULT_RINGBUF_BYTES,
            channel_capacity: 65_536,
            metrics_interval_secs: 60,
        }
    }
}

/// `[enrich]`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Enrich {
    /// Where the host's `/proc`, `/etc` and container runtime state are visible
    /// (`/` normally, e.g. `/host` when the agent runs in a container).
    pub host_root: PathBuf,
    /// Parent chain depth recorded for each process.
    pub max_ancestors: usize,
    /// Arguments kept per process (the rest are summarised).
    pub max_args: usize,
    /// Characters kept per argument.
    pub max_arg_len: usize,
    /// Argument keys whose values are redacted (case-insensitive substring match).
    pub redact_keys: Vec<String>,
    /// Binaries larger than this are not hashed.
    pub hash_max_bytes: u64,
    /// Processes kept in the in-memory cache.
    pub process_cache_entries: usize,
    /// Binary hashes kept in the in-memory cache.
    pub hash_cache_entries: usize,
    /// Classify already-running processes at startup.
    pub startup_scan: bool,
}

impl Default for Enrich {
    fn default() -> Self {
        Self {
            host_root: "/".into(),
            max_ancestors: 5,
            max_args: 32,
            max_arg_len: 256,
            redact_keys: [
                "password",
                "passwd",
                "pwd",
                "secret",
                "token",
                "apikey",
                "api_key",
                "api-key",
                "auth",
                "credential",
                "private",
                "session",
                "cookie",
            ]
            .map(String::from)
            .to_vec(),
            hash_max_bytes: 512 * 1024 * 1024,
            process_cache_entries: 16_384,
            hash_cache_entries: 8_192,
            startup_scan: true,
        }
    }
}

/// `[flows]`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Flows {
    /// Remote IPv4 addresses are aggregated to this prefix length.
    pub ipv4_prefix: u8,
    /// Remote IPv6 addresses are aggregated to this prefix length.
    pub ipv6_prefix: u8,
    /// Maximum stored flows (oldest `last_seen` evicted first).
    pub max_entries: u64,
    /// Flows not seen for this many days are deleted.
    pub max_age_days: u32,
}

impl Default for Flows {
    fn default() -> Self {
        Self {
            ipv4_prefix: 32,
            ipv6_prefix: 64,
            max_entries: 1_000_000,
            max_age_days: 90,
        }
    }
}

/// `[decisions]`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Decisions {
    /// Also log plain allows (normally only deny, would-deny and audit-rule matches).
    pub log_allowed: bool,
    /// Maximum stored decisions (oldest deleted first).
    pub max_entries: u64,
    /// Decisions older than this many days are deleted.
    pub max_age_days: u32,
}

impl Default for Decisions {
    fn default() -> Self {
        Self {
            log_allowed: false,
            max_entries: 1_000_000,
            max_age_days: 30,
        }
    }
}

/// `[log]`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Log {
    /// Output format.
    pub format: LogFormat,
    /// `tracing` filter, e.g. `info` or `info,nexwardend=debug` (RUST_LOG overrides).
    pub level: String,
}

impl Default for Log {
    fn default() -> Self {
        Self {
            format: LogFormat::Json,
            level: "info".into(),
        }
    }
}

/// A `[log] level` with the whitespace around each comma-separated directive
/// removed.
///
/// `tracing-subscriber` 0.3.23 computes a directive's byte offsets on its
/// trimmed form but slices the untrimmed one, so leading whitespace plus a
/// non-ASCII character panics in its parser (tokio-rs/tracing#3696). Trimming
/// each directive first, as the syntax is meant, keeps it on valid boundaries.
pub fn log_filter(level: &str) -> String {
    level.split(',').map(str::trim).collect::<Vec<_>>().join(",")
}

/// `[sink]`: stdout, and the export sinks (docs/EXPORT.md), each a list.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Sink {
    /// Write every enriched event as a JSON line on stdout.
    pub stdout_events: bool,
    /// `[[sink.file]]`: JSON lines files with rotation.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub file: Vec<FileSink>,
    /// `[[sink.syslog]]`: RFC 5424, CEF or JSON over UDP, TCP or TLS.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub syslog: Vec<SyslogSink>,
    /// `[[sink.wazuh]]`: syslog in the format of `deploy/wazuh/` (JSON by default).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub wazuh: Vec<SyslogSink>,
    /// `[[sink.elasticsearch]]`: Elasticsearch/OpenSearch bulk API, ECS documents.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub elasticsearch: Vec<ElasticsearchSink>,
    /// `[[sink.splunk]]`: Splunk HTTP Event Collector.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub splunk: Vec<SplunkSink>,
    /// `[[sink.otlp]]`: OpenTelemetry logs over OTLP/gRPC.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub otlp: Vec<OtlpSink>,
    /// `[[sink.webhook]]`: HTTP POST of JSON batches, HMAC-SHA256 signed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub webhook: Vec<WebhookSink>,
}

/// Settings every export sink has.
#[derive(Clone, Debug, PartialEq)]
pub struct SinkCommon {
    /// Name (spool directory, metrics label).
    pub name: String,
    /// Event types sent.
    pub events: Vec<EventFilter>,
    /// Fields redacted before queueing.
    pub redact: Vec<RedactField>,
    /// In-memory queue capacity (events).
    pub queue: usize,
    /// Events per send.
    pub batch: usize,
    /// Longest wait to fill a batch (ms).
    pub flush_ms: u64,
    /// Disk spool limit (0: no spool, drop while the destination is down).
    pub spool_max_bytes: u64,
}

fn default_events() -> Vec<EventFilter> {
    vec![
        EventFilter::Alert,
        EventFilter::Decision,
        EventFilter::Security,
    ]
}

/// Declares a sink config struct: the common settings plus its own.
macro_rules! sink_cfg {
    ($(#[$m:meta])* $name:ident { $($(#[$fm:meta])* $f:ident : $t:ty = $d:expr,)* }) => {
        $(#[$m])*
        #[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
        #[serde(default, deny_unknown_fields)]
        pub struct $name {
            /// Unique name: spool directory and metrics label (`[a-z0-9_-]`;
            /// defaults to the sink type).
            pub name: String,
            /// Event types sent: `exec`, `exit`, `connect`, `decision`, `alert`.
            pub events: Vec<EventFilter>,
            /// Fields redacted before queueing: `args`, `user`, `uid`, `host`.
            pub redact: Vec<RedactField>,
            /// In-memory queue (events); when full, new events are dropped and counted.
            pub queue: usize,
            /// Events per send.
            pub batch: usize,
            /// Longest wait to fill a batch (ms).
            pub flush_ms: u64,
            /// Disk spool for while the destination is down (bytes; 0 = drop instead).
            pub spool_max_bytes: u64,
            $($(#[$fm])* pub $f: $t,)*
        }

        impl Default for $name {
            fn default() -> Self {
                Self {
                    name: String::new(),
                    events: default_events(),
                    redact: Vec::new(),
                    queue: 10_000,
                    batch: 500,
                    flush_ms: 500,
                    spool_max_bytes: 256 * 1024 * 1024,
                    $($f: $d,)*
                }
            }
        }

        impl $name {
            /// The common settings; an empty name becomes `kind`.
            pub fn common(&self, kind: &str) -> SinkCommon {
                SinkCommon {
                    name: if self.name.is_empty() { kind.to_owned() } else { self.name.clone() },
                    events: self.events.clone(),
                    redact: self.redact.clone(),
                    queue: self.queue,
                    batch: self.batch,
                    flush_ms: self.flush_ms,
                    spool_max_bytes: self.spool_max_bytes,
                }
            }
        }
    };
}

/// Syslog transport.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// UDP (RFC 5426), one datagram per event.
    #[default]
    Udp,
    /// TCP (RFC 6587).
    Tcp,
    /// TLS (RFC 5425).
    Tls,
}

/// Syslog message format.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SyslogFormat {
    /// RFC 5424 header, the native event as JSON in MSG.
    Rfc5424,
    /// BSD (RFC 3164) header, CEF message.
    Cef,
    /// BSD (RFC 3164) header, `nexwarden: ` and the native event as JSON (Wazuh).
    Json,
}

sink_cfg! {
    /// `[[sink.file]]`.
    FileSink {
        /// File written (absolute).
        path: PathBuf = "/var/log/nexwarden/events.jsonl".into(),
        /// `native`, `ecs` or `ocsf`.
        format: ExportFormat = ExportFormat::Native,
        /// Rotate when the file would grow past this.
        max_bytes: u64 = 100 * 1024 * 1024,
        /// Rotated files kept (`path.1` is the newest).
        max_files: u32 = 5,
    }
}

sink_cfg! {
    /// `[[sink.syslog]]` and `[[sink.wazuh]]`.
    SyslogSink {
        /// `host:port` of the collector.
        address: String = "127.0.0.1:514".into(),
        /// `udp`, `tcp` or `tls`.
        protocol: Transport = Transport::Udp,
        /// `rfc5424`, `cef` or `json` (default: `rfc5424`; `json` for wazuh).
        format: Option<SyslogFormat> = None,
        /// Facility name (`local0`..`local7`, `auth`, `authpriv`, `daemon`, `user`, ...).
        facility: String = "local4".into(),
        /// APP-NAME / tag.
        app_name: String = "nexwarden".into(),
        /// Extra CA certificates (PEM) for `tls`, on top of the system store.
        ca_file: Option<PathBuf> = None,
        /// TLS server name, if it differs from the host in `address`.
        server_name: Option<String> = None,
    }
}

sink_cfg! {
    /// `[[sink.elasticsearch]]` (also OpenSearch).
    ElasticsearchSink {
        /// Base URL, e.g. `https://es.plant.local:9200`.
        url: String = "http://127.0.0.1:9200".into(),
        /// Index or data stream (`create` operations, ECS documents).
        index: String = "logs-nexwarden-default".into(),
        /// Basic auth user (with `password_file`).
        username: Option<String> = None,
        /// File holding the basic auth password.
        password_file: Option<PathBuf> = None,
        /// File holding an API key (`Authorization: ApiKey ...`), instead of basic auth.
        api_key_file: Option<PathBuf> = None,
        /// Ingest pipeline.
        pipeline: Option<String> = None,
        /// Extra CA certificates (PEM), on top of the system store.
        ca_file: Option<PathBuf> = None,
        /// Request timeout.
        timeout_secs: u64 = 10,
    }
}

sink_cfg! {
    /// `[[sink.splunk]]`.
    SplunkSink {
        /// HEC base URL, e.g. `https://splunk.plant.local:8088`.
        url: String = "https://127.0.0.1:8088".into(),
        /// File holding the HEC token.
        token_file: PathBuf = PathBuf::new(),
        /// Index (default: the token's).
        index: Option<String> = None,
        /// Sourcetype.
        sourcetype: String = "nexwarden:event".into(),
        /// Source.
        source: String = "nexwarden".into(),
        /// `native`, `ecs` or `ocsf`.
        format: ExportFormat = ExportFormat::Native,
        /// Extra CA certificates (PEM), on top of the system store.
        ca_file: Option<PathBuf> = None,
        /// Request timeout.
        timeout_secs: u64 = 10,
    }
}

sink_cfg! {
    /// `[[sink.otlp]]`.
    OtlpSink {
        /// Collector endpoint: `http://host:4317`, or `https://` for TLS.
        endpoint: String = "http://127.0.0.1:4317".into(),
        /// Extra gRPC metadata, e.g. `{ authorization = "Bearer ..." }`.
        headers: BTreeMap<String, String> = BTreeMap::new(),
        /// Extra CA certificate (PEM) for `https://`, on top of the system store.
        ca_file: Option<PathBuf> = None,
        /// Request timeout.
        timeout_secs: u64 = 10,
    }
}

sink_cfg! {
    /// `[[sink.webhook]]`.
    WebhookSink {
        /// URL the batches are POSTed to.
        url: String = String::new(),
        /// File holding the HMAC-SHA256 key (required).
        secret_file: PathBuf = PathBuf::new(),
        /// `native`, `ecs` or `ocsf`.
        format: ExportFormat = ExportFormat::Native,
        /// Extra request headers.
        headers: BTreeMap<String, String> = BTreeMap::new(),
        /// Extra CA certificates (PEM), on top of the system store.
        ca_file: Option<PathBuf> = None,
        /// Request timeout.
        timeout_secs: u64 = 10,
    }
}

/// One configured sink.
#[derive(Debug, PartialEq)]
pub enum Output<'a> {
    /// `[[sink.file]]`.
    File(&'a FileSink),
    /// `[[sink.syslog]]`.
    Syslog(&'a SyslogSink),
    /// `[[sink.wazuh]]`.
    Wazuh(&'a SyslogSink),
    /// `[[sink.elasticsearch]]`.
    Elasticsearch(&'a ElasticsearchSink),
    /// `[[sink.splunk]]`.
    Splunk(&'a SplunkSink),
    /// `[[sink.otlp]]`.
    Otlp(&'a OtlpSink),
    /// `[[sink.webhook]]`.
    Webhook(&'a WebhookSink),
}

impl Output<'_> {
    /// The sink type, as in the config section name.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::File(_) => "file",
            Self::Syslog(_) => "syslog",
            Self::Wazuh(_) => "wazuh",
            Self::Elasticsearch(_) => "elasticsearch",
            Self::Splunk(_) => "splunk",
            Self::Otlp(_) => "otlp",
            Self::Webhook(_) => "webhook",
        }
    }

    /// The common settings.
    pub fn common(&self) -> SinkCommon {
        let k = self.kind();
        match self {
            Self::File(c) => c.common(k),
            Self::Syslog(c) | Self::Wazuh(c) => c.common(k),
            Self::Elasticsearch(c) => c.common(k),
            Self::Splunk(c) => c.common(k),
            Self::Otlp(c) => c.common(k),
            Self::Webhook(c) => c.common(k),
        }
    }
}

impl Sink {
    /// Every configured export sink.
    pub fn outputs(&self) -> Vec<Output<'_>> {
        let mut v = Vec::new();
        v.extend(self.file.iter().map(Output::File));
        v.extend(self.syslog.iter().map(Output::Syslog));
        v.extend(self.wazuh.iter().map(Output::Wazuh));
        v.extend(self.elasticsearch.iter().map(Output::Elasticsearch));
        v.extend(self.splunk.iter().map(Output::Splunk));
        v.extend(self.otlp.iter().map(Output::Otlp));
        v.extend(self.webhook.iter().map(Output::Webhook));
        v
    }

    fn validate(&self) -> anyhow::Result<()> {
        let mut names = std::collections::BTreeSet::new();
        for o in self.outputs() {
            let c = o.common();
            crate::export::validate_common(o.kind(), &c)?;
            ensure!(
                names.insert(c.name.clone()),
                "two sinks are named {:?}: give each [[sink.{}]] a distinct name",
                c.name,
                o.kind()
            );
            let n = &c.name;
            let url = |u: &str| {
                ensure!(
                    u.starts_with("http://") || u.starts_with("https://"),
                    "sink {n}: {u:?} must start with http:// or https://"
                );
                Ok(())
            };
            let abs = |what: &str, p: &Path| {
                ensure!(p.is_absolute(), "sink {n}: {what} must be an absolute path");
                Ok(())
            };
            match o {
                Output::File(f) => {
                    abs("path", &f.path)?;
                    ensure!(f.max_bytes >= 4096, "sink {n}: max_bytes must be >= 4096");
                    ensure!(f.max_files <= 1000, "sink {n}: max_files must be <= 1000");
                }
                Output::Syslog(s) | Output::Wazuh(s) => {
                    ensure!(
                        s.address
                            .rsplit_once(':')
                            .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok()),
                        "sink {n}: address {:?} must be host:port",
                        s.address
                    );
                    ensure!(
                        crate::export::syslog::facility(&s.facility).is_some(),
                        "sink {n}: unknown facility {:?}",
                        s.facility
                    );
                    ensure!(
                        !s.app_name.is_empty()
                            && s.app_name.len() <= 48
                            && s.app_name.bytes().all(|b| b.is_ascii_graphic()),
                        "sink {n}: app_name must be 1-48 printable ASCII characters"
                    );
                    if let Some(p) = &s.ca_file {
                        abs("ca_file", p)?;
                    }
                }
                Output::Elasticsearch(e) => {
                    url(&e.url)?;
                    ensure!(!e.index.is_empty(), "sink {n}: index must not be empty");
                    ensure!(
                        !(e.password_file.is_some() && e.api_key_file.is_some()),
                        "sink {n}: use password_file or api_key_file, not both"
                    );
                    ensure!(
                        e.password_file.is_none() || e.username.is_some(),
                        "sink {n}: password_file needs username"
                    );
                    for p in [&e.password_file, &e.api_key_file, &e.ca_file]
                        .into_iter()
                        .flatten()
                    {
                        abs("file", p)?;
                    }
                }
                Output::Splunk(s) => {
                    url(&s.url)?;
                    abs("token_file", &s.token_file)?;
                    if let Some(p) = &s.ca_file {
                        abs("ca_file", p)?;
                    }
                }
                Output::Otlp(o) => {
                    url(&o.endpoint)?;
                    if let Some(p) = &o.ca_file {
                        abs("ca_file", p)?;
                    }
                }
                Output::Webhook(w) => {
                    url(&w.url)?;
                    abs("secret_file", &w.secret_file)?;
                    if let Some(p) = &w.ca_file {
                        abs("ca_file", p)?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// `[metrics]`: the Prometheus endpoint.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsCfg {
    /// Serve `GET /metrics`.
    pub enabled: bool,
    /// Address served. Loopback by default; anything else is exposed to the network
    /// without authentication (put a TLS proxy in front).
    pub listen: std::net::SocketAddr,
    /// Distinct identities labelled in `nexwarden_denies_total`; the rest count
    /// under `identity="other"`.
    pub max_identity_labels: usize,
    /// How often kernel map usage is counted (seconds).
    pub map_usage_interval_secs: u64,
}

impl Default for MetricsCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: std::net::SocketAddr::from(([127, 0, 0, 1], 9475)),
            max_identity_labels: 256,
            map_usage_interval_secs: 30,
        }
    }
}

/// `[alerts]`: the built-in detections (docs/EVENTS.md#alerts).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Alerts {
    /// Run the detections (in every mode).
    pub enabled: bool,
    /// Rules turned off, by id.
    pub disabled_rules: Vec<String>,
    /// Executable names (or full paths) that are servers: their first outbound
    /// connection to a destination raises `server_first_outbound`.
    pub server_binaries: Vec<String>,
    /// Path prefixes binaries should not run network code from (`temp_exe_network`;
    /// memfd binaries always count).
    pub temp_paths: Vec<String>,
    /// Executable names (or full paths) allowed raw and packet sockets.
    pub raw_socket_allow: Vec<String>,
    /// Threat-intel feed: one IP address or CIDR per line, `#` comments. Re-read when
    /// it changes. Unset: rule off.
    pub threat_intel_file: Option<PathBuf>,
    /// The same alert (rule, identity, detail) is raised at most once per this.
    pub suppress_secs: u64,
}

impl Default for Alerts {
    fn default() -> Self {
        let v = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect();
        Self {
            enabled: true,
            disabled_rules: Vec::new(),
            server_binaries: v(&[
                "nginx",
                "apache2",
                "httpd",
                "lighttpd",
                "caddy",
                "haproxy",
                "sshd",
                "postgres",
                "mysqld",
                "mariadbd",
                "redis-server",
                "mongod",
                "memcached",
                "named",
                "dovecot",
                "vsftpd",
                "proftpd",
                "smbd",
                "slapd",
                "php-fpm",
                "mosquitto",
                "influxd",
            ]),
            temp_paths: v(&["/tmp/", "/var/tmp/", "/dev/shm/"]),
            raw_socket_allow: v(&[
                "ping",
                "ping6",
                "arping",
                "traceroute",
                "dhclient",
                "dhcpcd",
                "systemd-networkd",
                "NetworkManager",
                "lldpd",
                "tcpdump",
                "nexwardend",
            ]),
            threat_intel_file: None,
            suppress_secs: 3600,
        }
    }
}

/// `[policy]`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyCfg {
    /// Policy YAML; a missing file means "no policy" (every identity uncovered,
    /// default allow). Re-read on SIGHUP.
    pub path: PathBuf,
    /// minisign public keys (the `RW...` line or a whole `minisign.pub`). When set,
    /// every policy and rule pack file needs a valid `<file>.minisig` by one of
    /// them, and `policy apply` needs a signature: unsigned policies are rejected.
    pub trusted_keys: Vec<String>,
}

impl Default for PolicyCfg {
    fn default() -> Self {
        Self {
            path: "/etc/nexwarden/policy.yaml".into(),
            trusted_keys: Vec::new(),
        }
    }
}

impl PolicyCfg {
    /// The parsed trusted keys (validated with the config).
    pub fn keys(&self) -> nexwarden_policy::sign::Keys {
        nexwarden_policy::sign::Keys::parse(&self.trusted_keys).unwrap_or_default()
    }
}

/// `[tamper]`: self-protection (docs/THREAT-MODEL.md).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Tamper {
    /// Seconds between self-checks (0 = off): the socket hooks still run (heartbeat),
    /// pinned objects are still ours, and MODE, the policy banks and IDENTITY hold
    /// what the agent wrote. Any failure raises a critical `tamper` alert.
    pub check_interval_secs: u64,
    /// With the BPF LSM active (`lsm=...,bpf`): refuse other processes, root
    /// included, file descriptors for the agent's maps, programs and links.
    pub lsm_guard: bool,
}

impl Default for Tamper {
    fn default() -> Self {
        Self {
            check_interval_secs: 10,
            lsm_guard: false,
        }
    }
}

/// `[limits]`: behaviour under event storms.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Routine events (allowed connections, exec, exit) written to stdout and the
    /// sinks per second; beyond it they are sampled and counted
    /// (`events_sampled`). 0 = no limit. Decisions, alerts, security and Modbus
    /// violation events are never sampled.
    pub events_per_second: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            events_per_second: 5000,
        }
    }
}

/// `[dns]`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Dns {
    /// Learn answers from DNS responses on the wire (AF_PACKET; needs CAP_NET_RAW at start),
    /// each for the identity of the process that read it.
    pub sniff: bool,
    /// Also resolve policy names in the agent; those addresses count for every
    /// process a rule selects.
    pub resolve: bool,
    /// Nameservers for resolving policy names.
    pub resolv_conf: PathBuf,
    /// Lower bound on how long an answer is kept (seconds).
    pub min_ttl_secs: u32,
    /// Upper bound between refreshes of a policy name (seconds).
    pub max_ttl_secs: u32,
}

impl Default for Dns {
    fn default() -> Self {
        Self {
            sniff: true,
            resolve: true,
            resolv_conf: "/etc/resolv.conf".into(),
            min_ttl_secs: 30,
            max_ttl_secs: 3600,
        }
    }
}

/// `[api]`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Api {
    /// Unix socket for the `nexwarden` CLI (mode 0600).
    pub socket: PathBuf,
}

impl Default for Api {
    fn default() -> Self {
        Self {
            socket: "/run/nexwarden/api.sock".into(),
        }
    }
}

/// `[learn]`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Learn {
    /// Days of observed flows `nexwarden policy generate` / `diff` use by default.
    pub window_days: u32,
}

impl Default for Learn {
    fn default() -> Self {
        Self { window_days: 7 }
    }
}

/// File holding the mode set with `nexwarden mode` (takes precedence over
/// `agent.mode` and `--mode` until `nexwarden mode --reset`).
pub fn mode_override_path(state_dir: &Path) -> PathBuf {
    state_dir.join("mode")
}

/// The mode set with `nexwarden mode`, if any.
pub fn read_mode_override(state_dir: &Path) -> Option<Mode> {
    match std::fs::read_to_string(mode_override_path(state_dir))
        .ok()?
        .trim()
    {
        "learn" => Some(Mode::Learn),
        "audit" => Some(Mode::Audit),
        "enforce" => Some(Mode::Enforce),
        _ => None,
    }
}

impl Config {
    /// Reads and validates `path`; a missing file yields the defaults (`false`).
    pub fn load(path: &Path) -> anyhow::Result<(Self, bool)> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok((Self::default(), false));
            }
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let cfg = Self::parse(&text).with_context(|| format!("in {}", path.display()))?;
        Ok((cfg, true))
    }

    /// Parses and validates TOML text.
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let cfg: Self = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Rejects values the agent cannot run with.
    pub fn validate(&self) -> anyhow::Result<()> {
        let a = &self.agent;
        for (name, p) in [
            ("agent.state_dir", &a.state_dir),
            ("agent.pin_dir", &a.pin_dir),
            ("agent.cgroup", &a.cgroup),
            ("enrich.host_root", &self.enrich.host_root),
            ("policy.path", &self.policy.path),
            ("dns.resolv_conf", &self.dns.resolv_conf),
            ("api.socket", &self.api.socket),
        ] {
            ensure!(
                p.is_absolute(),
                "{name} must be an absolute path, got {}",
                p.display()
            );
        }
        ensure!(
            a.ringbuf_bytes.is_power_of_two() && a.ringbuf_bytes >= 4096,
            "agent.ringbuf_bytes must be a power of two >= 4096, got {}",
            a.ringbuf_bytes
        );
        ensure!(
            (1..=10_000_000).contains(&a.channel_capacity),
            "agent.channel_capacity must be 1..=10000000"
        );
        let e = &self.enrich;
        ensure!(e.max_ancestors <= 16, "enrich.max_ancestors must be <= 16");
        ensure!(
            (1..=4096).contains(&e.max_args),
            "enrich.max_args must be 1..=4096"
        );
        ensure!(
            (8..=65_536).contains(&e.max_arg_len),
            "enrich.max_arg_len must be 8..=65536"
        );
        ensure!(
            e.redact_keys.iter().all(|k| !k.trim().is_empty()),
            "enrich.redact_keys must not contain empty keys"
        );
        ensure!(
            e.process_cache_entries >= 16 && e.hash_cache_entries >= 16,
            "enrich cache sizes must be >= 16"
        );
        ensure!(
            self.flows.ipv4_prefix <= 32,
            "flows.ipv4_prefix must be <= 32"
        );
        ensure!(
            self.flows.ipv6_prefix <= 128,
            "flows.ipv6_prefix must be <= 128"
        );
        ensure!(
            self.flows.max_entries >= 1 && self.decisions.max_entries >= 1,
            "max_entries must be >= 1"
        );
        ensure!(
            self.flows.max_age_days >= 1 && self.decisions.max_age_days >= 1,
            "max_age_days must be >= 1"
        );
        ensure!(
            self.dns.min_ttl_secs >= 1 && self.dns.min_ttl_secs <= self.dns.max_ttl_secs,
            "dns.min_ttl_secs must be >= 1 and <= dns.max_ttl_secs"
        );
        ensure!(
            self.learn.window_days >= 1,
            "learn.window_days must be >= 1"
        );
        let level = log_filter(&self.log.level);
        if let Err(e) = tracing_subscriber::EnvFilter::builder()
            .with_regex(false)
            .parse(&level)
        {
            bail!("log.level {:?} is not a valid filter: {e}", self.log.level);
        }
        self.sink.validate()?;
        ensure!(
            self.metrics.max_identity_labels <= 100_000,
            "metrics.max_identity_labels must be <= 100000"
        );
        ensure!(
            self.metrics.map_usage_interval_secs >= 1,
            "metrics.map_usage_interval_secs must be >= 1"
        );
        for r in &self.alerts.disabled_rules {
            ensure!(
                crate::detect::RULES.contains(&r.as_str()),
                "alerts.disabled_rules: unknown rule {r:?} (known: {})",
                crate::detect::RULES.join(", ")
            );
        }
        if let Err(e) = nexwarden_policy::sign::Keys::parse(&self.policy.trusted_keys) {
            bail!("policy.trusted_keys: {e}");
        }
        if let Some(p) = &self.alerts.threat_intel_file {
            ensure!(
                p.is_absolute(),
                "alerts.threat_intel_file must be an absolute path"
            );
        }
        Ok(())
    }

    /// Settings that a SIGHUP reload cannot change (they need a restart).
    pub fn restart_required(&self, new: &Self) -> Vec<&'static str> {
        let (a, b) = (&self.agent, &new.agent);
        let checks = [
            ("agent.on_exit", a.on_exit != b.on_exit),
            ("agent.state_dir", a.state_dir != b.state_dir),
            ("agent.pin_dir", a.pin_dir != b.pin_dir),
            ("agent.cgroup", a.cgroup != b.cgroup),
            ("agent.ringbuf_bytes", a.ringbuf_bytes != b.ringbuf_bytes),
            (
                "agent.channel_capacity",
                a.channel_capacity != b.channel_capacity,
            ),
            (
                "enrich.host_root",
                self.enrich.host_root != new.enrich.host_root,
            ),
            (
                "enrich.process_cache_entries",
                self.enrich.process_cache_entries != new.enrich.process_cache_entries,
            ),
            (
                "enrich.hash_cache_entries",
                self.enrich.hash_cache_entries != new.enrich.hash_cache_entries,
            ),
            ("log.format", self.log.format != new.log.format),
            ("dns.sniff", self.dns.sniff != new.dns.sniff),
            (
                "dns.resolv_conf",
                self.dns.resolv_conf != new.dns.resolv_conf,
            ),
            ("api.socket", self.api.socket != new.api.socket),
            (
                "tamper.lsm_guard",
                self.tamper.lsm_guard != new.tamper.lsm_guard,
            ),
            (
                "sink (export sinks; stdout_events reloads)",
                self.sink.outputs() != new.sink.outputs(),
            ),
            ("metrics", self.metrics != new.metrics),
        ];
        checks
            .into_iter()
            .filter(|(_, changed)| *changed)
            .map(|(n, _)| n)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The configs the packages and the container image ship are valid and never
    /// start in a mode that blocks traffic (docs/INSTALL.md).
    #[test]
    fn shipped_configs_start_in_learn_mode() {
        for text in [
            include_str!("../../packaging/config.toml"),
            include_str!("../../packaging/container/config.toml"),
        ] {
            let c = Config::parse(text).unwrap();
            assert_eq!(c.agent.mode, Mode::Learn);
            assert_eq!(c.agent.unknown_action, UnknownAction::Allow);
        }
    }

    /// The ```toml block in docs/CONFIG.md must be exactly the defaults.
    #[test]
    fn documented_default_matches_code() {
        let doc = include_str!("../../docs/CONFIG.md");
        let block = doc
            .split("```toml\n")
            .nth(1)
            .and_then(|s| s.split("\n```").next())
            .unwrap();
        assert_eq!(Config::parse(block).unwrap(), Config::default());
        // Equality alone passes when a key is missing (it defaults): every key must be written.
        let toml::Value::Table(all) = toml::Value::try_from(Config::default()).unwrap() else {
            panic!("config is not a table")
        };
        for (section, keys) in all {
            let body = block
                .split(&format!("[{section}]\n"))
                .nth(1)
                .unwrap_or_else(|| panic!("[{section}] missing"));
            let body = body.split("\n[").next().unwrap();
            for key in keys.as_table().unwrap().keys() {
                assert!(
                    body.lines().any(|l| l.starts_with(&format!("{key} ="))),
                    "{section}.{key} is not in the documented default"
                );
            }
        }
    }

    #[test]
    fn empty_file_is_default_and_valid() {
        assert_eq!(Config::parse("").unwrap(), Config::default());
    }

    #[test]
    fn partial_sections_keep_other_defaults() {
        let c = Config::parse("[agent]\nmode = \"enforce\"\n[flows]\nipv4_prefix = 24\n").unwrap();
        assert_eq!(c.agent.mode, Mode::Enforce);
        assert_eq!(c.flows.ipv4_prefix, 24);
        assert_eq!(c.agent.state_dir, Agent::default().state_dir);
    }

    #[test]
    fn rejects_bad_values() {
        for bad in [
            "[agent]\nmodee = \"learn\"",        // unknown key
            "[agent]\nmode = \"block\"",         // unknown enum value
            "[agent]\nringbuf_bytes = 5000",     // not a power of two
            "[agent]\nstate_dir = \"relative\"", // relative path
            "[flows]\nipv4_prefix = 33",
            "[enrich]\nmax_arg_len = 2",
            "[enrich]\nredact_keys = [\"\"]",
            "[log]\nlevel = \"info,[\"",
        ] {
            assert!(Config::parse(bad).is_err(), "accepted: {bad}");
        }
    }

    #[test]
    fn spaced_log_level_with_non_ascii_does_not_panic() {
        // tracing-subscriber 0.3.23 parsed a directive with the offsets of its
        // trimmed form but sliced the untrimmed one (tokio-rs/tracing#3696).
        let spaced = "[log]\nlevel = \"  \u{e9}x=debug\"";
        let cfg = Config::parse(spaced).unwrap();
        assert_eq!(cfg.log.level, "  \u{e9}x=debug");
    }

    #[test]
    fn regex_like_log_level_does_not_oom() {
        // The 2026-12-11 config fuzz run grew past 2 GB on this 193-byte
        // directive: tracing-subscriber compiles a `[span{field=...}]` value
        // as a regex when span matching is enabled. The agent has no spans,
        // so validation parses without regexes and rejects it cheaply.
        let oom = r#"[log]
level = 'i~{{[{{{=.FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFVV.........*........#....................................................?.FFFFVFFFFFFFFFFFFF..}[{[a....      o'
"#;
        assert!(Config::parse(oom).is_err());
    }

    #[test]
    fn restart_required_lists_only_cold_settings() {
        let old = Config::default();
        let mut new = old.clone();
        new.agent.mode = Mode::Enforce;
        new.enrich.max_args = 8;
        assert!(old.restart_required(&new).is_empty());
        new.agent.state_dir = "/srv/nw".into();
        new.log.format = LogFormat::Text;
        assert_eq!(
            old.restart_required(&new),
            ["agent.state_dir", "log.format"]
        );
    }

    #[test]
    fn missing_file_yields_defaults() {
        let (c, found) = Config::load(Path::new("/nonexistent/nexwarden.toml")).unwrap();
        assert!(!found);
        assert_eq!(c, Config::default());
    }
}
