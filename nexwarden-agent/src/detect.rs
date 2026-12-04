// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Built-in detections (docs/EVENTS.md#alerts). They run on every network event in
//! userspace, in every mode, and only ever raise alerts: they never block.
//!
//! | Rule | Fires when |
//! |---|---|
//! | `server_first_outbound` | a server binary (nginx, sshd, postgres...) connects to a destination it never connected to before |
//! | `temp_exe_network` | a binary running from /tmp, /var/tmp, /dev/shm or a memfd uses the network |
//! | `deleted_exe_network` | a process whose binary was deleted or replaced after exec uses the network |
//! | `new_listener` | a TCP port starts listening that this identity never listened on before |
//! | `raw_socket` | a raw or packet socket is opened by a binary not on the allow list |
//! | `threat_intel` | the peer is in the threat-intel feed |
//! | `ptrace_network_identity` | a process ptrace-attaches to, or writes the memory of, a process whose identity the policy grants network access |
//! | `io_uring_network` | a process submits network operations (connect, accept, socket, send) through io_uring |
//! | `tamper` | the agent's kernel programs, pins or maps were changed by someone else |

use std::{
    hash::{Hash, Hasher as _},
    net::IpAddr,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

use nexwarden_common::{direction, flags, hook};
use nexwarden_policy::identity::AGENT_IDENTITY;

use crate::{cache::BoundedMap, config};

/// Every rule id.
pub const RULES: &[&str] = &[
    "server_first_outbound",
    "temp_exe_network",
    "new_listener",
    "raw_socket",
    "threat_intel",
    "deleted_exe_network",
    "ptrace_network_identity",
    "io_uring_network",
    "tamper",
];

/// Feed lines kept at most.
const MAX_INTEL: usize = 1_000_000;
/// How often the feed file is checked for changes.
const INTEL_CHECK: Duration = Duration::from_secs(30);
/// Distinct suppressed alerts remembered.
const SUPPRESS_ENTRIES: usize = 16_384;

/// One rule firing.
#[derive(Clone, Debug, PartialEq)]
pub struct Hit {
    /// Rule id.
    pub rule: &'static str,
    /// `low`, `medium`, `high` or `critical`.
    pub severity: &'static str,
    /// One-line description.
    pub summary: String,
    /// The matched indicator (threat intel: the address).
    pub indicator: Option<String>,
}

/// What a rule looks at, taken from one network event.
#[derive(Clone, Debug, Default)]
pub struct Facts<'a> {
    /// `nexwarden_common::hook`.
    pub hook: u8,
    /// `nexwarden_common::direction`.
    pub direction: u8,
    /// `nexwarden_common::flags`.
    pub flags: u16,
    /// Executable path, if known.
    pub exe: Option<&'a str>,
    /// The executable was deleted or replaced after exec (memfds count as deleted).
    pub exe_deleted: bool,
    /// Command name.
    pub comm: &'a str,
    /// Identity id (0 unknown).
    pub identity: u64,
    /// Peer address.
    pub remote: Option<IpAddr>,
    /// Peer port.
    pub remote_port: u16,
    /// Local port (the listening port for `listen`).
    pub local_port: u16,
    /// The flow was never seen before (only set for server binaries' outbound events).
    pub new_flow: bool,
    /// This identity never listened on this port before (only set for `listen`).
    pub new_listener: bool,
}

/// Sorted, merged address ranges of the threat-intel feed (IPv4 as mapped IPv6).
#[derive(Default, Debug)]
pub struct Intel {
    ranges: Vec<(u128, u128)>,
}

impl Intel {
    /// Parses a feed: one address or CIDR per line (first token), `#` comments.
    /// Returns the set and the number of lines that did not parse.
    pub fn parse(text: &str) -> (Self, usize) {
        let mut ranges = Vec::new();
        let mut bad = 0;
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let Some(tok) = line.split([' ', '\t', ',', ';']).find(|t| !t.is_empty()) else {
                continue;
            };
            match range(tok) {
                Some(r) if ranges.len() < MAX_INTEL => ranges.push(r),
                Some(_) => {}
                None => bad += 1,
            }
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
        for (lo, hi) in ranges {
            match merged.last_mut() {
                Some(last) if lo <= last.1.saturating_add(1) => last.1 = last.1.max(hi),
                _ => merged.push((lo, hi)),
            }
        }
        (Self { ranges: merged }, bad)
    }

    /// Whether `ip` is listed.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let x = to_u128(ip);
        let i = self.ranges.partition_point(|(lo, _)| *lo <= x);
        i > 0 && self.ranges[i - 1].1 >= x
    }

    /// Ranges after merging.
    pub fn len(&self) -> usize {
        self.ranges.len()
    }
}

fn to_u128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or_else(|| u128::from(v6), |v4| u128::from(v4.to_ipv6_mapped())),
    }
}

fn range(tok: &str) -> Option<(u128, u128)> {
    let (addr, len) = match tok.split_once('/') {
        Some((a, l)) => (a.parse::<IpAddr>().ok()?, Some(l.parse::<u32>().ok()?)),
        None => (tok.parse::<IpAddr>().ok()?, None),
    };
    let (bits, base) = match addr {
        IpAddr::V4(_) => (len.unwrap_or(32), 96),
        IpAddr::V6(_) => (len.unwrap_or(128), 0),
    };
    let total = base + bits;
    if total > 128 || (base == 96 && bits > 32) {
        return None;
    }
    let lo = to_u128(addr) & u128::MAX.checked_shl(128 - total).unwrap_or(0);
    let hi = lo | u128::MAX.checked_shr(total).unwrap_or(0);
    Some((lo, hi))
}

/// The detections and their state.
pub struct Detector {
    cfg: config::Alerts,
    intel: Intel,
    intel_stamp: Option<(PathBuf, SystemTime, u64)>,
    intel_checked: Option<Instant>,
    suppressed: BoundedMap<u64, u64>,
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// `name` (a basename) or a full path in `list` matches `exe`.
fn listed(list: &[String], exe: Option<&str>, comm: &str) -> bool {
    list.iter().any(|e| match exe {
        Some(x) if e.contains('/') => e == x,
        Some(x) => e == basename(x),
        None => e == comm,
    })
}

impl Detector {
    /// Builds the detector and loads the threat-intel feed.
    pub fn new(cfg: &config::Alerts) -> Self {
        let mut d = Self {
            cfg: cfg.clone(),
            intel: Intel::default(),
            intel_stamp: None,
            intel_checked: None,
            suppressed: BoundedMap::new(SUPPRESS_ENTRIES),
        };
        d.refresh_intel(true);
        d
    }

    /// Applies a reloaded configuration.
    pub fn set_config(&mut self, cfg: &config::Alerts) {
        if *cfg != self.cfg {
            self.cfg = cfg.clone();
            self.refresh_intel(true);
        }
    }

    /// The rule runs (alerts on, rule not disabled).
    pub fn on(&self, rule: &str) -> bool {
        self.cfg.enabled && !self.cfg.disabled_rules.iter().any(|r| r == rule)
    }

    /// Whether `exe` counts as a server binary (the pipeline then works out
    /// whether its outbound flow is new).
    pub fn wants_flow_novelty(&self, f: &Facts) -> bool {
        self.on("server_first_outbound")
            && f.direction == direction::OUTBOUND
            && f.exe.is_some()
            && listed(&self.cfg.server_binaries, f.exe, f.comm)
    }

    /// Whether the pipeline should work out if a `listen` is new.
    pub fn wants_listener_novelty(&self, f: &Facts) -> bool {
        self.on("new_listener") && f.hook == hook::LISTEN
    }

    /// Re-reads the feed if it changed (checked at most every 30 s unless `force`).
    pub fn refresh_intel(&mut self, force: bool) {
        if !force
            && self
                .intel_checked
                .is_some_and(|t| t.elapsed() < INTEL_CHECK)
        {
            return;
        }
        self.intel_checked = Some(Instant::now());
        let Some(path) = self
            .cfg
            .threat_intel_file
            .clone()
            .filter(|_| self.on("threat_intel"))
        else {
            self.intel = Intel::default();
            self.intel_stamp = None;
            return;
        };
        let meta = std::fs::metadata(&path);
        let stamp = meta
            .as_ref()
            .ok()
            .and_then(|m| Some((path.clone(), m.modified().ok()?, m.len())));
        if !force && stamp == self.intel_stamp {
            return;
        }
        self.intel_stamp = stamp;
        match read_feed(&path) {
            Ok((intel, bad)) => {
                tracing::info!(path = %path.display(), ranges = intel.len(), unparsed_lines = bad, "threat-intel feed loaded");
                self.intel = intel;
            }
            Err(e) => {
                tracing::warn!(path = %path.display(), "threat-intel feed not loaded, keeping the previous one: {e}");
            }
        }
    }

    /// Runs the rules on one event; suppressed repeats are left out.
    pub fn check(&mut self, f: &Facts, now_ms: u64) -> Vec<Hit> {
        if !self.cfg.enabled || f.identity == AGENT_IDENTITY {
            return Vec::new();
        }
        let who = f.exe.unwrap_or(f.comm);
        let peer = f.remote.map(|ip| match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            ip => ip,
        });
        let network = !matches!(
            f.hook,
            hook::RECVMSG4 | hook::RECVMSG6 | hook::SOCK_CREATE | hook::PACKET_SOCKET
        );
        let mut hits = Vec::new();
        let mut hit = |rule: &'static str, severity, key: String, summary: String, indicator| {
            hits.push((
                key,
                Hit {
                    rule,
                    severity,
                    summary,
                    indicator,
                },
            ));
        };
        if f.new_flow
            && let Some(ip) = peer
            && self.wants_flow_novelty(f)
        {
            hit(
                "server_first_outbound",
                "high",
                format!("{ip}:{}", f.remote_port),
                format!(
                    "server binary {who} made its first outbound connection to {ip}:{}",
                    f.remote_port
                ),
                None,
            );
        }
        if self.on("temp_exe_network")
            && network
            && let Some(exe) = f.exe
            && (exe.starts_with("/memfd:")
                || self
                    .cfg
                    .temp_paths
                    .iter()
                    .any(|p| exe.starts_with(p.as_str())))
        {
            hit(
                "temp_exe_network",
                "high",
                String::new(),
                format!("{exe} uses the network from a temporary location"),
                None,
            );
        }
        if self.on("deleted_exe_network")
            && network
            && f.exe_deleted
            && let Some(exe) = f.exe
            && !exe.starts_with("/memfd:")
        {
            hit(
                "deleted_exe_network",
                "high",
                String::new(),
                format!(
                    "{exe} uses the network, but its binary was deleted or replaced after it started"
                ),
                None,
            );
        }
        if f.new_listener && self.wants_listener_novelty(f) {
            hit(
                "new_listener",
                "medium",
                f.local_port.to_string(),
                format!("{who} started listening on tcp port {}", f.local_port),
                None,
            );
        }
        if self.on("raw_socket")
            && f.flags & flags::RAW_SOCKET != 0
            && !listed(&self.cfg.raw_socket_allow, f.exe, f.comm)
        {
            hit(
                "raw_socket",
                "medium",
                String::new(),
                format!("{who} opened a raw or packet socket"),
                None,
            );
        }
        if self.on("threat_intel")
            && network
            && let Some(ip) = peer
            && self.intel.contains(ip)
        {
            let dir = if f.direction == direction::INBOUND {
                "from"
            } else {
                "to"
            };
            hit(
                "threat_intel",
                "critical",
                ip.to_string(),
                format!("{who} connection {dir} {ip}, listed in the threat-intel feed"),
                Some(ip.to_string()),
            );
        }
        hits.into_iter()
            .filter(|(key, h)| self.fresh(h.rule, f.identity, f.exe.unwrap_or(f.comm), key, now_ms))
            .map(|(_, h)| h)
            .collect()
    }

    /// The same alert (rule, identity, process, key) fires at most once per
    /// `suppress_secs`.
    fn fresh(&mut self, rule: &str, identity: u64, who: &str, key: &str, now_ms: u64) -> bool {
        let window = self.cfg.suppress_secs.saturating_mul(1000);
        let mut s = std::hash::DefaultHasher::new();
        (rule, identity, who, key).hash(&mut s);
        let k = s.finish();
        let fresh = self
            .suppressed
            .get(&k)
            .is_none_or(|&last| now_ms.saturating_sub(last) >= window);
        if fresh {
            self.suppressed.insert(k, now_ms);
        }
        fresh
    }

    /// A rule fired outside the network checks (security events, self-checks),
    /// with the same on/off switch and suppression as [`check`](Self::check).
    pub fn raise(
        &mut self,
        rule: &'static str,
        severity: &'static str,
        who: (u64, &str),
        key: &str,
        summary: String,
        now_ms: u64,
    ) -> Option<Hit> {
        (self.on(rule) && self.fresh(rule, who.0, who.1, key, now_ms)).then_some(Hit {
            rule,
            severity,
            summary,
            indicator: None,
        })
    }
}

fn read_feed(path: &Path) -> anyhow::Result<(Intel, usize)> {
    const MAX_BYTES: u64 = 256 * 1024 * 1024;
    let len = std::fs::metadata(path)?.len();
    anyhow::ensure!(len <= MAX_BYTES, "larger than {MAX_BYTES} bytes");
    Ok(Intel::parse(&std::fs::read_to_string(path)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connect<'a>(exe: &'a str, ip: &str, port: u16) -> Facts<'a> {
        Facts {
            hook: hook::CONNECT4,
            direction: direction::OUTBOUND,
            exe: Some(exe),
            comm: basename(exe),
            identity: 42,
            remote: Some(ip.parse().unwrap()),
            remote_port: port,
            ..Facts::default()
        }
    }

    fn rules(h: &[Hit]) -> Vec<&str> {
        h.iter().map(|h| h.rule).collect()
    }

    #[test]
    fn intel_matches_hosts_and_prefixes() {
        let (i, bad) = Intel::parse(
            "# feed\n203.0.113.7\n198.51.100.0/24 # c2\n\n2001:db8::/32,botnet\nnot-an-ip\n10.0.0.0/33\n198.51.100.128/25\n",
        );
        assert_eq!(bad, 2);
        assert_eq!(i.len(), 3, "the /25 merges into the /24");
        for (ip, listed) in [
            ("203.0.113.7", true),
            ("203.0.113.8", false),
            ("198.51.100.255", true),
            ("198.51.101.0", false),
            ("::ffff:203.0.113.7", true),
            ("2001:db8:1::5", true),
            ("2001:db9::", false),
        ] {
            assert_eq!(i.contains(ip.parse().unwrap()), listed, "{ip}");
        }
    }

    #[test]
    fn server_binaries_alert_on_new_flows_only() {
        let mut d = Detector::new(&config::Alerts::default());
        let mut f = connect("/usr/sbin/nginx", "203.0.113.7", 4444);
        assert!(d.wants_flow_novelty(&f));
        assert!(d.check(&f, 0).is_empty(), "known flow");
        f.new_flow = true;
        let h = d.check(&f, 0);
        assert_eq!(rules(&h), ["server_first_outbound"]);
        assert_eq!(h[0].severity, "high");
        assert!(
            h[0].summary.contains("203.0.113.7:4444"),
            "{}",
            h[0].summary
        );
        // Not servers, and not outbound: no novelty lookup at all.
        assert!(!d.wants_flow_novelty(&connect("/usr/bin/curl", "1.1.1.1", 443)));
        f.direction = direction::INBOUND;
        assert!(!d.wants_flow_novelty(&f));
    }

    #[test]
    fn temp_and_memfd_binaries() {
        let mut d = Detector::new(&config::Alerts::default());
        for exe in [
            "/tmp/x",
            "/dev/shm/.a",
            "/var/tmp/k (deleted)",
            "/memfd:payload (deleted)",
        ] {
            assert_eq!(
                rules(&d.check(&connect(exe, "1.1.1.1", 443), 0)),
                ["temp_exe_network"],
                "{exe}"
            );
        }
        assert!(
            d.check(&connect("/usr/bin/tmp", "1.1.1.1", 443), 0)
                .is_empty()
        );
        // DNS answers read and plain socket creation are not "using the network".
        let mut f = connect("/tmp/y", "1.1.1.1", 53);
        f.hook = hook::RECVMSG4;
        assert!(d.check(&f, 0).is_empty());
    }

    #[test]
    fn raised_alerts_are_suppressed_and_can_be_disabled() {
        let mut d = Detector::new(&config::Alerts::default());
        let raise = |d: &mut Detector, now| {
            d.raise(
                "tamper",
                "critical",
                (0, "nexwardend"),
                "MODE",
                "x".into(),
                now,
            )
        };
        assert!(raise(&mut d, 0).is_some());
        assert!(raise(&mut d, 1000).is_none(), "suppressed");
        assert!(raise(&mut d, 3_600_000).is_some(), "window over");
        let mut off = Detector::new(&config::Alerts {
            disabled_rules: vec!["tamper".into()],
            ..config::Alerts::default()
        });
        assert!(raise(&mut off, 0).is_none());
    }

    #[test]
    fn deleted_binaries_using_the_network() {
        let mut d = Detector::new(&config::Alerts::default());
        let mut f = connect("/usr/sbin/sshd", "1.1.1.1", 443);
        assert!(d.check(&f, 0).is_empty());
        f.exe_deleted = true;
        let h = d.check(&f, 0);
        assert_eq!(rules(&h), ["deleted_exe_network"]);
        assert!(h[0].summary.contains("/usr/sbin/sshd"), "{}", h[0].summary);
        // A memfd is reported once, as a temporary binary.
        let mut m = connect("/memfd:x", "1.1.1.1", 443);
        m.exe_deleted = true;
        assert_eq!(rules(&d.check(&m, 0)), ["temp_exe_network"]);
    }

    #[test]
    fn listeners_and_raw_sockets() {
        let mut d = Detector::new(&config::Alerts::default());
        let mut f = Facts {
            hook: hook::LISTEN,
            exe: Some("/usr/bin/nc"),
            comm: "nc",
            identity: 9,
            local_port: 4444,
            ..Facts::default()
        };
        assert!(d.wants_listener_novelty(&f));
        assert!(d.check(&f, 0).is_empty(), "known listener");
        f.new_listener = true;
        assert_eq!(rules(&d.check(&f, 0)), ["new_listener"]);

        let raw = |exe: &'static str| Facts {
            hook: hook::SOCK_CREATE,
            flags: flags::RAW_SOCKET,
            exe: Some(exe),
            comm: basename(exe),
            identity: 11,
            ..Facts::default()
        };
        assert_eq!(rules(&d.check(&raw("/opt/x/scanner"), 0)), ["raw_socket"]);
        assert!(d.check(&raw("/usr/bin/ping"), 0).is_empty(), "allow-listed");
    }

    #[test]
    fn threat_intel_from_file_reloads_on_change() {
        let dir = tempfile::tempdir().unwrap();
        let feed = dir.path().join("bad.txt");
        std::fs::write(&feed, "203.0.113.0/24\n").unwrap();
        let cfg = config::Alerts {
            threat_intel_file: Some(feed.clone()),
            ..config::Alerts::default()
        };
        let mut d = Detector::new(&cfg);
        let h = d.check(&connect("/usr/bin/curl", "203.0.113.9", 443), 0);
        assert_eq!(rules(&h), ["threat_intel"]);
        assert_eq!(
            (h[0].severity, h[0].indicator.as_deref()),
            ("critical", Some("203.0.113.9"))
        );
        std::fs::write(&feed, "198.51.100.1\n# changed\n").unwrap();
        d.refresh_intel(true);
        assert!(
            d.check(&connect("/usr/bin/curl", "203.0.113.10", 443), 0)
                .is_empty()
        );
        assert_eq!(
            rules(&d.check(&connect("/usr/bin/curl", "198.51.100.1", 443), 0)),
            ["threat_intel"]
        );
    }

    #[test]
    fn repeats_are_suppressed_per_window_and_rules_can_be_disabled() {
        let mut d = Detector::new(&config::Alerts::default());
        let f = connect("/tmp/x", "1.1.1.1", 443);
        assert_eq!(d.check(&f, 1_000).len(), 1);
        assert!(d.check(&f, 2_000).is_empty(), "suppressed");
        assert_eq!(d.check(&f, 1_000 + 3_600_000).len(), 1, "window over");
        d.set_config(&config::Alerts {
            disabled_rules: vec!["temp_exe_network".into()],
            ..config::Alerts::default()
        });
        assert!(d.check(&f, 10_000_000).is_empty());
        // The agent's own traffic never alerts.
        d.set_config(&config::Alerts::default());
        let mut own = connect("/tmp/x", "1.1.1.1", 443);
        own.identity = AGENT_IDENTITY;
        assert!(d.check(&own, 20_000_000).is_empty());
    }
}
