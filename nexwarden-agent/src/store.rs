// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Local state in a single redb file (`<state_dir>/nexwarden.redb`).
//!
//! Why redb rather than SQLite: it is pure Rust (no C in a root-privileged daemon
//! that stores attacker-influenced strings, and no C cross-toolchain for static or
//! ARM builds), crash-safe (ACID, copy-on-write B-trees) and a single file. The cost
//! is no SQL for ad-hoc inspection; the CLI is the query surface.
//!
//! Tables:
//! - `identities`: identity_id -> JSON { identity, first_seen_ms }
//! - `flows`: FlowKey (29 bytes) -> count, first_seen_ms, last_seen_ms (24 bytes)
//! - `decisions`: (ts_ns << 32 | seq) -> JSON decision record
//! - `names`: address -> last_seen_ms + DNS name
//! - `listeners`: identity + TCP port -> last_seen_ms (the `new_listener` detection)
//! - `ot_assets`: OT peer + protocol + port + direction + identity -> JSON [`OtAsset`](crate::store::OtAsset)
//!
//! Writes are buffered and committed in batches; flows are aggregated in memory
//! between commits, so a burst of identical connections is one row update.

use std::{
    collections::{BTreeSet, HashMap},
    path::Path,
    sync::Arc,
};

use anyhow::Context as _;
use redb::{
    Database, ReadableDatabase as _, ReadableTable as _, ReadableTableMetadata as _,
    TableDefinition,
};

use nexwarden_policy::{
    ProcessIdentity,
    net::{Cidr, Direction},
    observed::{Observed, ObservedFlow, ObservedIdentity, ObservedName},
};

use crate::config;

const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const IDENTITIES: TableDefinition<u64, &[u8]> = TableDefinition::new("identities");
const FLOWS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("flows");
const DECISIONS: TableDefinition<u128, &[u8]> = TableDefinition::new("decisions");
/// DNS answers seen: address (16 bytes) -> last_seen_ms (8 bytes BE) + name.
const NAMES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("names");
/// Ports an identity listened on: identity (8 BE) + port (2 BE) -> last_seen_ms (8 BE).
const LISTENERS: TableDefinition<&[u8], u64> = TableDefinition::new("listeners");
/// OT peers seen: [`OtKey`] (28 bytes) -> JSON [`OtAsset`].
const OT_ASSETS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("ot_assets");
/// OT asset rows kept (least recently seen evicted first).
const MAX_OT_ASSETS: u64 = 10_000;
/// Listeners kept (least recently seen evicted first).
const MAX_LISTENERS: u64 = 100_000;
/// DNS answers kept (least recently seen evicted first).
const MAX_NAMES: u64 = 100_000;
const SCHEMA: u64 = 1;
const DAY_MS: u64 = 86_400_000;
const CACHE_BYTES: usize = 16 * 1024 * 1024;

/// Aggregation key of a flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    /// Identity of the local process.
    pub identity: u64,
    /// `nexwarden_common::direction`.
    pub direction: u8,
    /// IP protocol.
    pub protocol: u8,
    /// Remote address prefix length (IPv4-mapped addresses use 96 + v4 bits).
    pub prefix_len: u8,
    /// Remote address, masked to `prefix_len`.
    pub addr: [u8; 16],
    /// Remote port outbound, local (service) port inbound.
    pub port: u16,
}

impl FlowKey {
    fn bytes(&self) -> [u8; 29] {
        let mut b = [0u8; 29];
        b[..8].copy_from_slice(&self.identity.to_be_bytes());
        b[8] = self.direction;
        b[9] = self.protocol;
        b[10] = self.prefix_len;
        b[11..27].copy_from_slice(&self.addr);
        b[27..].copy_from_slice(&self.port.to_be_bytes());
        b
    }

    /// Decodes a stored key.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let b: &[u8; 29] = b.try_into().ok()?;
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&b[11..27]);
        Some(Self {
            identity: u64::from_be_bytes(b[..8].try_into().ok()?),
            direction: b[8],
            protocol: b[9],
            prefix_len: b[10],
            addr,
            port: u16::from_be_bytes([b[27], b[28]]),
        })
    }
}

/// Aggregated counters of a flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowStats {
    /// Connections seen.
    pub count: u64,
    /// First seen (Unix ms).
    pub first_ms: u64,
    /// Last seen (Unix ms).
    pub last_ms: u64,
}

impl FlowStats {
    fn bytes(&self) -> [u8; 24] {
        let mut b = [0u8; 24];
        b[..8].copy_from_slice(&self.count.to_be_bytes());
        b[8..16].copy_from_slice(&self.first_ms.to_be_bytes());
        b[16..].copy_from_slice(&self.last_ms.to_be_bytes());
        b
    }

    fn from_bytes(b: &[u8]) -> Option<Self> {
        let n = |i: usize| b.get(i..i + 8)?.try_into().ok().map(u64::from_be_bytes);
        Some(Self {
            count: n(0)?,
            first_ms: n(8)?,
            last_ms: n(16)?,
        })
    }

    fn merge(&mut self, o: &Self) {
        self.count = self.count.saturating_add(o.count);
        self.first_ms = self.first_ms.min(o.first_ms);
        self.last_ms = self.last_ms.max(o.last_ms);
    }
}

/// Aggregation key of an OT asset: who talks to which peer, how.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OtKey {
    /// Remote address (IPv4-mapped for IPv4).
    pub peer: [u8; 16],
    /// IP protocol.
    pub protocol: u8,
    /// Server port: the remote port outbound, the local port inbound.
    pub port: u16,
    /// `nexwarden_common::direction`.
    pub direction: u8,
    /// Identity of the local process (0: unknown).
    pub identity: u64,
}

impl OtKey {
    fn bytes(&self) -> [u8; 28] {
        let mut b = [0u8; 28];
        b[..16].copy_from_slice(&self.peer);
        b[16] = self.protocol;
        b[17..19].copy_from_slice(&self.port.to_be_bytes());
        b[19] = self.direction;
        b[20..].copy_from_slice(&self.identity.to_be_bytes());
        b
    }

    fn from_bytes(b: &[u8]) -> Option<Self> {
        let b: &[u8; 28] = b.try_into().ok()?;
        Some(Self {
            peer: b[..16].try_into().ok()?,
            protocol: b[16],
            port: u16::from_be_bytes([b[17], b[18]]),
            direction: b[19],
            identity: u64::from_be_bytes(b[20..].try_into().ok()?),
        })
    }
}

/// What is known about an OT peer for one key.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OtAsset {
    /// Protocol name (an OT pack's guard name, or the well-known one for the port).
    pub name: String,
    /// Connections and inspected frames seen.
    pub count: u64,
    /// First seen (Unix ms).
    pub first_ms: u64,
    /// Last seen (Unix ms).
    pub last_ms: u64,
    /// Modbus unit ids seen.
    #[serde(default)]
    pub units: BTreeSet<u8>,
    /// Modbus function codes seen (requests; exceptions as the plain code).
    #[serde(default)]
    pub functions: BTreeSet<u8>,
}

impl OtAsset {
    fn merge(&mut self, o: &Self) {
        if self.name.is_empty() {
            self.name.clone_from(&o.name);
        }
        self.count = self.count.saturating_add(o.count);
        self.first_ms = self.first_ms.min(o.first_ms);
        self.last_ms = self.last_ms.max(o.last_ms);
        self.units.extend(&o.units);
        self.functions.extend(&o.functions);
    }
}

/// One row of the OT asset inventory, with the local process resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtAssetRow {
    /// The key.
    pub key: OtKey,
    /// The counters.
    pub asset: OtAsset,
    /// Executable of the identity, if stored.
    pub exe: Option<String>,
    /// User of the identity, if stored.
    pub user: Option<String>,
}

/// Result of a prune pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    /// Flows removed.
    pub flows: u64,
    /// Decisions removed.
    pub decisions: u64,
}

/// The local store.
pub struct Store {
    db: Arc<Database>,
    names: HashMap<[u8; 16], (String, u64)>,
    flows: HashMap<FlowKey, FlowStats>,
    decisions: Vec<(u128, Vec<u8>)>,
    identities: Vec<(u64, Vec<u8>)>,
    listeners: HashMap<(u64, u16), u64>,
    ot: HashMap<OtKey, OtAsset>,
    seq: u32,
}

impl Store {
    /// Opens or creates `<dir>/nexwarden.redb`.
    pub fn open(dir: &Path) -> anyhow::Result<Self> {
        Self::open_with_cache(dir, CACHE_BYTES)
    }

    /// Opens with a given page cache size in bytes.
    pub fn open_with_cache(dir: &Path, cache_bytes: usize) -> anyhow::Result<Self> {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let path = dir.join("nexwarden.redb");
        // redb's default page cache is 1 GiB and grows with the file; cap it so the
        // agent's memory stays flat however large the store gets.
        let db = Database::builder()
            .set_cache_size(cache_bytes)
            .create(&path)
            .with_context(|| format!("opening {}", path.display()))?;
        let txn = db.begin_write()?;
        {
            let mut meta = txn.open_table(META)?;
            let found = meta.get("schema")?.map(|v| v.value());
            match found {
                None => {
                    meta.insert("schema", SCHEMA)?;
                }
                Some(SCHEMA) => {}
                Some(v) => anyhow::bail!(
                    "{} has schema {v}, this agent understands {SCHEMA}",
                    path.display()
                ),
            }
            txn.open_table(IDENTITIES)?;
            txn.open_table(FLOWS)?;
            txn.open_table(DECISIONS)?;
            txn.open_table(NAMES)?;
            txn.open_table(LISTENERS)?;
            txn.open_table(OT_ASSETS)?;
        }
        txn.commit()?;
        Ok(Self {
            db: Arc::new(db),
            names: HashMap::new(),
            flows: HashMap::new(),
            decisions: Vec::new(),
            identities: Vec::new(),
            listeners: HashMap::new(),
            ot: HashMap::new(),
            seq: 0,
        })
    }

    /// Records buffered since the last commit.
    pub fn pending(&self) -> usize {
        self.flows.len()
            + self.decisions.len()
            + self.identities.len()
            + self.names.len()
            + self.listeners.len()
            + self.ot.len()
    }

    /// Counts one connection or inspected Modbus frame (`modbus`: unit, function)
    /// towards an OT asset.
    pub fn add_ot(&mut self, key: OtKey, name: &str, modbus: Option<(u8, u8)>, at_ms: u64) {
        let mut one = OtAsset {
            name: name.to_owned(),
            count: 1,
            first_ms: at_ms,
            last_ms: at_ms,
            ..OtAsset::default()
        };
        if let Some((unit, function)) = modbus {
            one.units.insert(unit);
            one.functions.insert(function & 0x7f);
        }
        self.ot
            .entry(key)
            .and_modify(|a| a.merge(&one))
            .or_insert(one);
    }

    /// Records a new identity (kept if already stored).
    pub fn add_identity(&mut self, id: u64, json: Vec<u8>) {
        self.identities.push((id, json));
    }

    /// Counts one connection of a flow.
    pub fn add_flow(&mut self, key: FlowKey, at_ms: u64) {
        let one = FlowStats {
            count: 1,
            first_ms: at_ms,
            last_ms: at_ms,
        };
        self.flows
            .entry(key)
            .and_modify(|s| s.merge(&one))
            .or_insert(one);
    }

    /// Whether a flow was ever counted (pending or stored).
    pub fn knows_flow(&self, key: &FlowKey) -> bool {
        if self.flows.contains_key(key) {
            return true;
        }
        let stored = || -> Result<bool, redb::Error> {
            Ok(self
                .db
                .begin_read()?
                .open_table(FLOWS)?
                .get(key.bytes().as_slice())?
                .is_some())
        };
        stored().unwrap_or(true) // on a read error, assume known: no alert storm
    }

    /// Records that `identity` listens on TCP `port`; true if it never did before.
    pub fn add_listener(&mut self, identity: u64, port: u16, at_ms: u64) -> bool {
        let stored = || -> Result<bool, redb::Error> {
            let k = listener_key(identity, port);
            Ok(self
                .db
                .begin_read()?
                .open_table(LISTENERS)?
                .get(k.as_slice())?
                .is_some())
        };
        let known = self.listeners.contains_key(&(identity, port)) || stored().unwrap_or(true);
        self.listeners.insert((identity, port), at_ms);
        !known
    }

    /// Records that `name` resolved to `addr`.
    pub fn add_name(&mut self, addr: [u8; 16], name: &str, at_ms: u64) {
        self.names.insert(addr, (name.to_owned(), at_ms));
    }

    /// A read-only handle for other threads (the API).
    pub fn reader(&self) -> StoreReader {
        StoreReader {
            db: Arc::clone(&self.db),
        }
    }

    /// Appends a decision record.
    pub fn add_decision(&mut self, unix_ns: u64, json: Vec<u8>) {
        self.seq = self.seq.wrapping_add(1);
        self.decisions
            .push(((u128::from(unix_ns) << 32) | u128::from(self.seq), json));
    }

    /// Commits everything buffered in one transaction.
    pub fn flush(&mut self) -> anyhow::Result<()> {
        if self.pending() == 0 {
            return Ok(());
        }
        let txn = self.db.begin_write()?;
        {
            let mut t = txn.open_table(IDENTITIES)?;
            for (id, json) in self.identities.drain(..) {
                if t.get(id)?.is_none() {
                    t.insert(id, json.as_slice())?;
                }
            }
            let mut t = txn.open_table(FLOWS)?;
            for (k, mut s) in self.flows.drain() {
                let kb = k.bytes();
                let old = t
                    .get(kb.as_slice())?
                    .and_then(|v| FlowStats::from_bytes(v.value()));
                if let Some(old) = old {
                    s.merge(&old);
                }
                t.insert(kb.as_slice(), s.bytes().as_slice())?;
            }
            let mut t = txn.open_table(DECISIONS)?;
            for (k, json) in self.decisions.drain(..) {
                t.insert(k, json.as_slice())?;
            }
            let mut t = txn.open_table(LISTENERS)?;
            for ((id, port), at) in self.listeners.drain() {
                t.insert(listener_key(id, port).as_slice(), at)?;
            }
            let mut t = txn.open_table(NAMES)?;
            for (addr, (name, at)) in self.names.drain() {
                let mut v = at.to_be_bytes().to_vec();
                v.extend_from_slice(name.as_bytes());
                t.insert(addr.as_slice(), v.as_slice())?;
            }
            let mut t = txn.open_table(OT_ASSETS)?;
            for (k, mut a) in self.ot.drain() {
                let kb = k.bytes();
                let old = t
                    .get(kb.as_slice())?
                    .and_then(|v| serde_json::from_slice::<OtAsset>(v.value()).ok());
                if let Some(old) = old {
                    a.merge(&old);
                }
                t.insert(kb.as_slice(), serde_json::to_vec(&a)?.as_slice())?;
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// Applies retention: age limits, then count limits (oldest first).
    pub fn prune(
        &mut self,
        flows: &config::Flows,
        decisions: &config::Decisions,
        now_ms: u64,
    ) -> anyhow::Result<Pruned> {
        let mut pruned = Pruned::default();
        let txn = self.db.begin_write()?;
        {
            let mut t = txn.open_table(FLOWS)?;
            let before = t.len()?;
            let cutoff = now_ms.saturating_sub(u64::from(flows.max_age_days) * DAY_MS);
            t.retain(|_, v| FlowStats::from_bytes(v).is_some_and(|s| s.last_ms >= cutoff))?;
            let len = t.len()?;
            if len > flows.max_entries {
                // Evict the least recently seen flows, down to 90% of the limit so
                // this full scan does not run on every prune.
                let target = flows.max_entries - flows.max_entries / 10;
                let mut by_age: Vec<(u64, Vec<u8>)> = t
                    .iter()?
                    .filter_map(|e| e.ok())
                    .map(|(k, v)| {
                        (
                            FlowStats::from_bytes(v.value()).map_or(0, |s| s.last_ms),
                            k.value().to_vec(),
                        )
                    })
                    .collect();
                by_age.sort_unstable_by_key(|(last, _)| *last);
                for (_, k) in by_age.iter().take((len - target) as usize) {
                    t.remove(k.as_slice())?;
                }
            }
            pruned.flows = before - t.len()?;

            let mut t = txn.open_table(DECISIONS)?;
            let before = t.len()?;
            let cutoff_ns = now_ms
                .saturating_sub(u64::from(decisions.max_age_days) * DAY_MS)
                .saturating_mul(1_000_000);
            t.retain_in(..(u128::from(cutoff_ns) << 32), |_, _| false)?;
            let excess = t.len()?.saturating_sub(decisions.max_entries);
            for _ in 0..excess {
                if t.pop_first()?.is_none() {
                    break;
                }
            }
            pruned.decisions = before - t.len()?;

            // Listeners age out with flows, and are capped.
            let mut t = txn.open_table(LISTENERS)?;
            let cutoff = now_ms.saturating_sub(u64::from(flows.max_age_days) * DAY_MS);
            t.retain(|_, last| last >= cutoff)?;
            let len = t.len()?;
            if len > MAX_LISTENERS {
                let mut by_age: Vec<(u64, Vec<u8>)> = t
                    .iter()?
                    .filter_map(|e| e.ok())
                    .map(|(k, v)| (v.value(), k.value().to_vec()))
                    .collect();
                by_age.sort_unstable_by_key(|(last, _)| *last);
                for (_, k) in by_age.iter().take((len - MAX_LISTENERS) as usize) {
                    t.remove(k.as_slice())?;
                }
            }

            // DNS answers age out with flows, and are capped.
            let mut t = txn.open_table(NAMES)?;
            let cutoff = now_ms.saturating_sub(u64::from(flows.max_age_days) * DAY_MS);
            t.retain(|_, v| name_last(v) >= cutoff)?;
            let len = t.len()?;
            if len > MAX_NAMES {
                let mut by_age: Vec<(u64, Vec<u8>)> = t
                    .iter()?
                    .filter_map(|e| e.ok())
                    .map(|(k, v)| (name_last(v.value()), k.value().to_vec()))
                    .collect();
                by_age.sort_unstable_by_key(|(last, _)| *last);
                for (_, k) in by_age.iter().take((len - MAX_NAMES) as usize) {
                    t.remove(k.as_slice())?;
                }
            }

            // OT assets age out with flows, and are capped.
            let mut t = txn.open_table(OT_ASSETS)?;
            let cutoff = now_ms.saturating_sub(u64::from(flows.max_age_days) * DAY_MS);
            t.retain(|_, v| ot_last(v) >= cutoff)?;
            let len = t.len()?;
            if len > MAX_OT_ASSETS {
                let mut by_age: Vec<(u64, Vec<u8>)> = t
                    .iter()?
                    .filter_map(|e| e.ok())
                    .map(|(k, v)| (ot_last(v.value()), k.value().to_vec()))
                    .collect();
                by_age.sort_unstable_by_key(|(last, _)| *last);
                for (_, k) in by_age.iter().take((len - MAX_OT_ASSETS) as usize) {
                    t.remove(k.as_slice())?;
                }
            }
        }
        txn.commit()?;
        Ok(pruned)
    }

    /// (identities, flows, decisions) currently stored.
    pub fn counts(&self) -> anyhow::Result<(u64, u64, u64)> {
        let txn = self.db.begin_read()?;
        Ok((
            txn.open_table(IDENTITIES)?.len()?,
            txn.open_table(FLOWS)?.len()?,
            txn.open_table(DECISIONS)?.len()?,
        ))
    }

    /// Stored stats of one flow.
    #[cfg(test)]
    pub fn flow(&self, key: &FlowKey) -> anyhow::Result<Option<FlowStats>> {
        let txn = self.db.begin_read()?;
        let t = txn.open_table(FLOWS)?;
        Ok(t.get(key.bytes().as_slice())?
            .and_then(|v| FlowStats::from_bytes(v.value())))
    }
}

fn listener_key(identity: u64, port: u16) -> [u8; 10] {
    let mut k = [0u8; 10];
    k[..8].copy_from_slice(&identity.to_be_bytes());
    k[8..].copy_from_slice(&port.to_be_bytes());
    k
}

fn name_last(v: &[u8]) -> u64 {
    v.get(..8)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u64::from_be_bytes)
}

fn ot_last(v: &[u8]) -> u64 {
    serde_json::from_slice::<OtAsset>(v).map_or(0, |a| a.last_ms)
}

/// Read-only access from other threads (redb allows concurrent readers).
#[derive(Clone)]
pub struct StoreReader {
    db: Arc<Database>,
}

impl StoreReader {
    /// The newest `n` decision records, oldest first.
    pub fn recent_decisions(&self, n: usize) -> anyhow::Result<Vec<serde_json::Value>> {
        let txn = self.db.begin_read()?;
        let mut out = Vec::with_capacity(n);
        for e in txn.open_table(DECISIONS)?.iter()?.rev().take(n) {
            let (_, v) = e?;
            if let Ok(v) = serde_json::from_slice(v.value()) {
                out.push(v);
            }
        }
        out.reverse();
        Ok(out)
    }

    /// OT assets last seen at or after `since_ms`, most recently seen first.
    pub fn ot_assets(&self, since_ms: u64) -> anyhow::Result<Vec<OtAssetRow>> {
        let txn = self.db.begin_read()?;
        let ids = txn.open_table(IDENTITIES)?;
        let mut out = Vec::new();
        for e in txn.open_table(OT_ASSETS)?.iter()? {
            let (k, v) = e?;
            let (Some(key), Ok(asset)) = (
                OtKey::from_bytes(k.value()),
                serde_json::from_slice::<OtAsset>(v.value()),
            ) else {
                continue;
            };
            if asset.last_ms < since_ms {
                continue;
            }
            let ident = ids
                .get(key.identity)?
                .and_then(|r| serde_json::from_slice::<serde_json::Value>(r.value()).ok());
            let field = |f: &str| {
                ident
                    .as_ref()
                    .and_then(|r| r["identity"][f].as_str().map(str::to_owned))
            };
            out.push(OtAssetRow {
                exe: field("exe"),
                user: field("user"),
                key,
                asset,
            });
        }
        out.sort_by_key(|r| std::cmp::Reverse(r.asset.last_ms));
        Ok(out)
    }

    /// Identities, flows last seen at or after `since_ms`, and DNS answers.
    pub fn export(&self, since_ms: u64, now_ms: u64) -> anyhow::Result<Observed> {
        let txn = self.db.begin_read()?;
        let mut out = Observed {
            now_ms,
            ..Observed::default()
        };
        for e in txn.open_table(IDENTITIES)?.iter()? {
            let (k, v) = e?;
            let Ok(row) = serde_json::from_slice::<serde_json::Value>(v.value()) else {
                continue;
            };
            let Ok(identity) = serde_json::from_value::<ProcessIdentity>(row["identity"].clone())
            else {
                continue;
            };
            out.identities.push(ObservedIdentity {
                id: k.value(),
                identity,
                partial: row["identity"]["partial"].as_bool().unwrap_or(false),
                first_seen_ms: row["first_seen_ms"].as_u64().unwrap_or(0),
            });
        }
        for e in txn.open_table(FLOWS)?.iter()? {
            let (k, v) = e?;
            let (Some(key), Some(st)) = (
                FlowKey::from_bytes(k.value()),
                FlowStats::from_bytes(v.value()),
            ) else {
                continue;
            };
            let Some(direction) = Direction::from_kernel(key.direction) else {
                continue;
            };
            if st.last_ms < since_ms {
                continue;
            }
            out.flows.push(ObservedFlow {
                identity: key.identity,
                direction,
                protocol: key.protocol,
                peer: Cidr::new(key.addr, key.prefix_len),
                port: key.port,
                count: st.count,
                first_ms: st.first_ms,
                last_ms: st.last_ms,
            });
        }
        for e in txn.open_table(NAMES)?.iter()? {
            let (k, v) = e?;
            let (Ok(addr), Some(name)) = (<[u8; 16]>::try_from(k.value()), v.value().get(8..))
            else {
                continue;
            };
            out.names.push(ObservedName {
                addr,
                name: String::from_utf8_lossy(name).into_owned(),
                last_ms: name_last(v.value()),
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: u64, last: u8) -> FlowKey {
        FlowKey {
            identity: id,
            direction: 1,
            protocol: 6,
            prefix_len: 128,
            addr: [last; 16],
            port: 443,
        }
    }

    #[test]
    fn flows_aggregate_in_memory_and_across_commits() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Store::open(d.path()).unwrap();
        s.add_flow(key(1, 1), 1000);
        s.add_flow(key(1, 1), 3000);
        assert_eq!(s.pending(), 1);
        s.flush().unwrap();
        s.add_flow(key(1, 1), 2000);
        s.flush().unwrap();
        assert_eq!(
            s.flow(&key(1, 1)).unwrap(),
            Some(FlowStats {
                count: 3,
                first_ms: 1000,
                last_ms: 3000
            })
        );
        assert_eq!(FlowKey::from_bytes(&key(7, 9).bytes()), Some(key(7, 9)));
    }

    #[test]
    fn identities_are_written_once() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Store::open(d.path()).unwrap();
        s.add_identity(5, b"first".to_vec());
        s.add_identity(5, b"second".to_vec());
        s.flush().unwrap();
        assert_eq!(s.counts().unwrap().0, 1);
    }

    #[test]
    fn retention_by_age_and_count() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Store::open(d.path()).unwrap();
        let now = 100 * DAY_MS;
        for i in 0..20u8 {
            s.add_flow(key(1, i), now - u64::from(i) * DAY_MS); // flow i last seen i days ago
            s.add_decision((now - u64::from(i) * DAY_MS) * 1_000_000, vec![i]);
        }
        s.flush().unwrap();
        let flows = config::Flows {
            max_age_days: 15,
            max_entries: 10,
            ..Default::default()
        };
        let decisions = config::Decisions {
            max_age_days: 15,
            max_entries: 5,
            ..Default::default()
        };
        let p = s.prune(&flows, &decisions, now).unwrap();
        // age: drops 16..=19 days (4); count: 16 left > 10 -> down to 9 (newest kept)
        assert_eq!(
            p,
            Pruned {
                flows: 11,
                decisions: 15
            }
        );
        assert_eq!(s.counts().unwrap(), (0, 9, 5));
        assert!(s.flow(&key(1, 0)).unwrap().is_some());
        assert!(s.flow(&key(1, 9)).unwrap().is_none());
    }

    #[test]
    fn export_round_trips_identities_flows_and_names() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Store::open(d.path()).unwrap();
        let ident = ProcessIdentity {
            exe: "/opt/gw".into(),
            sha256: None,
            unit: None,
            container_image: None,
            user: Some("scada".into()),
        };
        let row = serde_json::json!({ "identity": { "exe": "/opt/gw", "sha256": null, "unit": null, "container_image": null, "user": "scada", "id": 9, "partial": true, "inferred": false }, "first_seen_ms": 5 });
        s.add_identity(9, row.to_string().into_bytes());
        s.add_flow(
            FlowKey {
                identity: 9,
                direction: 1,
                protocol: 6,
                prefix_len: 128,
                addr: [7; 16],
                port: 502,
            },
            1000,
        );
        s.add_flow(
            FlowKey {
                identity: 9,
                direction: 1,
                protocol: 6,
                prefix_len: 128,
                addr: [8; 16],
                port: 502,
            },
            10,
        );
        s.add_name([7; 16], "plc.local", 1000);
        s.flush().unwrap();
        let o = s.reader().export(500, 2000).unwrap();
        assert_eq!(o.identities.len(), 1);
        assert_eq!(o.identities[0].identity, ident);
        assert!(o.identities[0].partial);
        assert_eq!(o.flows.len(), 1, "flows older than since_ms are left out");
        assert_eq!((o.flows[0].port, o.flows[0].peer.bits()), (502, 128));
        assert_eq!(
            o.names,
            vec![ObservedName {
                addr: [7; 16],
                name: "plc.local".into(),
                last_ms: 1000
            }]
        );
    }

    #[test]
    fn ot_assets_aggregate_resolve_identities_and_age_out() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Store::open(d.path()).unwrap();
        let row = serde_json::json!({ "identity": { "exe": "/opt/hmi", "user": "scada" }, "first_seen_ms": 1 });
        s.add_identity(9, row.to_string().into_bytes());
        let plc = OtKey {
            peer: [7; 16],
            protocol: 6,
            port: 502,
            direction: 1,
            identity: 9,
        };
        assert_eq!(OtKey::from_bytes(&plc.bytes()), Some(plc));
        s.add_ot(plc, "modbus-tcp", None, 1000);
        s.add_ot(plc, "modbus-tcp", Some((1, 3)), 2000);
        s.flush().unwrap();
        s.add_ot(plc, "modbus-tcp", Some((2, 0x86)), 3000);
        let old = OtKey { port: 102, ..plc };
        s.add_ot(old, "s7comm", None, 10);
        s.flush().unwrap();

        let rows = s.reader().ot_assets(0).unwrap();
        assert_eq!(rows.len(), 2);
        let r = &rows[0];
        assert_eq!(
            (r.key, r.exe.as_deref(), r.user.as_deref()),
            (plc, Some("/opt/hmi"), Some("scada"))
        );
        assert_eq!(
            (r.asset.count, r.asset.first_ms, r.asset.last_ms),
            (3, 1000, 3000)
        );
        assert_eq!(r.asset.units, BTreeSet::from([1, 2]));
        assert_eq!(
            r.asset.functions,
            BTreeSet::from([3, 6]),
            "exception bit masked"
        );
        assert_eq!(s.reader().ot_assets(500).unwrap().len(), 1);

        let flows = config::Flows {
            max_age_days: 1,
            ..Default::default()
        };
        s.prune(&flows, &config::Decisions::default(), DAY_MS + 500)
            .unwrap();
        let left = s.reader().ot_assets(0).unwrap();
        assert_eq!(left.len(), 1, "s7comm row older than a day is pruned");
    }

    #[test]
    fn reopening_keeps_data_and_checks_schema() {
        let d = tempfile::tempdir().unwrap();
        {
            let mut s = Store::open(d.path()).unwrap();
            s.add_flow(key(2, 2), 5);
            s.flush().unwrap();
        }
        assert_eq!(Store::open(d.path()).unwrap().counts().unwrap().1, 1);
    }
}
