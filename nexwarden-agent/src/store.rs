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
//!
//! Writes are buffered and committed in batches; flows are aggregated in memory
//! between commits, so a burst of identical connections is one row update.

use std::{collections::HashMap, path::Path};

use anyhow::Context as _;
use redb::{
    Database, ReadableDatabase as _, ReadableTable as _, ReadableTableMetadata as _,
    TableDefinition,
};

use crate::config;

const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const IDENTITIES: TableDefinition<u64, &[u8]> = TableDefinition::new("identities");
const FLOWS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("flows");
const DECISIONS: TableDefinition<u128, &[u8]> = TableDefinition::new("decisions");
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
    #[cfg(test)]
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
    db: Database,
    flows: HashMap<FlowKey, FlowStats>,
    decisions: Vec<(u128, Vec<u8>)>,
    identities: Vec<(u64, Vec<u8>)>,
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
        }
        txn.commit()?;
        Ok(Self {
            db,
            flows: HashMap::new(),
            decisions: Vec::new(),
            identities: Vec::new(),
            seq: 0,
        })
    }

    /// Records buffered since the last commit.
    pub fn pending(&self) -> usize {
        self.flows.len() + self.decisions.len() + self.identities.len()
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
