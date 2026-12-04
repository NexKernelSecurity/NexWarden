// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Lock-free counters shared by the reader task, the pipeline and the main loop,
//! logged periodically as one structured `metrics` line.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

macro_rules! metrics {
    ($($(#[$doc:meta])* $name:ident),* $(,)?) => {
        /// Agent counters (monotonic unless noted).
        #[derive(Default, Debug)]
        pub struct Metrics {
            $($(#[$doc])* pub $name: AtomicU64,)*
            /// Labelled metrics (Prometheus only).
            pub labeled: Labeled,
        }

        impl Metrics {
            /// All counters as a JSON object.
            pub fn snapshot(&self) -> serde_json::Value {
                let mut m = serde_json::Map::new();
                $(m.insert(stringify!($name).into(), self.$name.load(Relaxed).into());)*
                serde_json::Value::Object(m)
            }
        }
    };
}

metrics! {
    /// Records read from the kernel ring buffer.
    events_read,
    /// Records dropped because the pipeline channel was full.
    channel_dropped,
    /// Records the kernel could not write because the ring buffer was full (gauge).
    kernel_dropped,
    /// Records processed by the pipeline.
    events_processed,
    /// Enriched records that had to fall back to exec-time data.
    enrich_partial,
    /// Binaries hashed (gauge).
    hashes_computed,
    /// Hash cache hits (gauge).
    hash_cache_hits,
    /// IDENTITY map writes (gauge).
    identity_written,
    /// Failed IDENTITY writes (gauge).
    identity_write_errors,
    /// IDENTITY writes undone because the pid was reused (gauge).
    identity_reverted,
    /// New identities stored.
    identities_new,
    /// Connections counted into flows.
    flows_recorded,
    /// Connections without any identity (not counted into flows).
    flows_unattributed,
    /// Decision log entries written.
    decisions_logged,
    /// Store commits.
    store_commits,
    /// Store errors (commit or prune failures).
    store_errors,
    /// Rows removed by retention.
    store_pruned,
    /// Event lines that could not be written to stdout.
    output_errors,
    /// Process cache hits (connections of already classified processes).
    process_cache_hits,
    /// Process cache misses (enrichment and classification ran).
    process_cache_misses,
    /// Events waiting between the ring buffer reader and the pipeline (gauge).
    pipeline_queue,
    /// Denied connections.
    denies,
    /// Connections enforce mode would deny (audit, learn).
    would_denies,
    /// Alerts raised by the built-in detections.
    alerts_raised,
    /// Routine events left out of stdout and the sinks by `[limits] events_per_second`.
    events_sampled,
    /// Self-check failures (tamper alerts, before suppression).
    tamper_detected,
}

/// Event types counted in `nexwarden_events_total`: exec, exit, one per hook,
/// modbus, security, unknown.
pub const EVENT_TYPES: usize = 15;

/// Slot of an exec event.
pub const SLOT_EXEC: usize = 0;
/// Slot of an exit event.
pub const SLOT_EXIT: usize = 1;
/// Slot of an inspected Modbus frame.
pub const SLOT_MODBUS: usize = 12;
/// Slot of a security event.
pub const SLOT_SECURITY: usize = 13;

/// Slot of a network event from `hook`.
pub fn hook_slot(hook: u8) -> usize {
    if (1..=10).contains(&hook) {
        1 + usize::from(hook)
    } else {
        EVENT_TYPES - 1
    }
}

/// Label of a slot.
pub fn slot_name(slot: usize) -> &'static str {
    match slot {
        SLOT_EXEC => "exec",
        SLOT_EXIT => "exit",
        SLOT_MODBUS => "modbus",
        SLOT_SECURITY => "security",
        s if s < SLOT_MODBUS => crate::events::hook_name((s - 1) as u8),
        _ => "unknown",
    }
}

/// Usage of one kernel map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MapUsage {
    /// Map name.
    pub name: &'static str,
    /// Entries in use.
    pub used: u64,
    /// `max_entries`.
    pub capacity: u64,
}

/// Denies per identity, with a bounded number of labels.
#[derive(Debug, Default)]
pub struct Denies {
    by_identity: HashMap<u64, (String, u64, u64)>,
    other: (u64, u64),
}

impl Denies {
    /// Counts one deny (`would`: enforce mode would deny) of `identity`, keeping at
    /// most `max` identities; the rest count as `other`.
    pub fn add(&mut self, identity: u64, exe: &str, would: bool, max: usize) {
        let slot = if self.by_identity.contains_key(&identity) || self.by_identity.len() < max {
            let e = self
                .by_identity
                .entry(identity)
                .or_insert_with(|| (exe.to_owned(), 0, 0));
            (&mut e.1, &mut e.2)
        } else {
            (&mut self.other.0, &mut self.other.1)
        };
        if would {
            *slot.1 += 1;
        } else {
            *slot.0 += 1;
        }
    }

    /// (identity id or "other", exe, denies, would-denies).
    pub fn rows(&self) -> Vec<(String, String, u64, u64)> {
        let mut v: Vec<_> = self
            .by_identity
            .iter()
            .map(|(id, (exe, d, w))| (format!("{id:016x}"), exe.clone(), *d, *w))
            .collect();
        v.sort();
        if self.other != (0, 0) {
            v.push(("other".into(), String::new(), self.other.0, self.other.1));
        }
        v
    }
}

/// Labelled metrics, exposed on the Prometheus endpoint only.
#[derive(Debug, Default)]
pub struct Labeled {
    /// Events by type (see [`slot_name`]).
    pub events: [AtomicU64; EVENT_TYPES],
    /// Denies by identity.
    pub denies: Mutex<Denies>,
    /// Alerts by rule.
    pub alerts: Mutex<BTreeMap<&'static str, u64>>,
    /// Kernel map usage, refreshed periodically by the pipeline.
    pub maps: Mutex<Vec<MapUsage>>,
}

impl Metrics {
    /// Adds 1.
    pub fn inc(c: &AtomicU64) {
        c.fetch_add(1, Relaxed);
    }

    /// Sets a gauge.
    pub fn set(c: &AtomicU64, v: u64) {
        c.store(v, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_lists_every_counter() {
        let m = Metrics::default();
        Metrics::inc(&m.channel_dropped);
        Metrics::set(&m.kernel_dropped, 7);
        let s = m.snapshot();
        assert_eq!(s["channel_dropped"], 1);
        assert_eq!(s["kernel_dropped"], 7);
        assert_eq!(s.as_object().map(|o| o.len()), Some(26));
    }
}
