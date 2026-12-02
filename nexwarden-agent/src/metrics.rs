// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Lock-free counters shared by the reader task, the pipeline and the main loop,
//! logged periodically as one structured `metrics` line.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

macro_rules! metrics {
    ($($(#[$doc:meta])* $name:ident),* $(,)?) => {
        /// Agent counters (monotonic unless noted).
        #[derive(Default, Debug)]
        pub struct Metrics {
            $($(#[$doc])* pub $name: AtomicU64,)*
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
        assert_eq!(s.as_object().map(|o| o.len()), Some(18));
    }
}
