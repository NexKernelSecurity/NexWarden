// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `/etc/nexwarden/config.toml`: schema, defaults, validation and reload rules.
//! The documented default (docs/CONFIG.md) is parsed by a unit test.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail, ensure};
use serde::{Deserialize, Serialize};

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

/// `[sink]`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Sink {
    /// Write every enriched event as a JSON line on stdout.
    pub stdout_events: bool,
}

/// `[policy]`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyCfg {
    /// Policy YAML; a missing file means "no policy" (every identity uncovered,
    /// default allow). Re-read on SIGHUP.
    pub path: PathBuf,
}

impl Default for PolicyCfg {
    fn default() -> Self {
        Self {
            path: "/etc/nexwarden/policy.yaml".into(),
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
        if let Err(e) = tracing_subscriber::EnvFilter::try_new(&self.log.level) {
            bail!("log.level {:?} is not a valid filter: {e}", self.log.level);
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
