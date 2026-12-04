// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Classify stage: process identity, stable `identity_id`, and publishing
//! `tgid -> identity_id` into the kernel `IDENTITY` map.

use nexwarden_common::{Config as KernelConfig, ModbusSettings};
use nexwarden_policy::{
    ProcessIdentity,
    compile::{Entry, ModbusEntry},
    identity::AGENT_IDENTITY,
};
use serde::Serialize;

use crate::{
    cache::BoundedMap,
    enrich::{Enricher, ProcessRecord, Snapshot, cgroup::stable_unit},
};

/// Identity of an enriched process: executable, hash, long-lived unit, image, user.
pub fn identity_of(r: &ProcessRecord) -> ProcessIdentity {
    ProcessIdentity {
        exe: r.exe.clone().unwrap_or_else(|| format!("comm:{}", r.comm)),
        sha256: r.sha256.clone(),
        unit: r.unit.as_deref().and_then(stable_unit).map(str::to_owned),
        container_image: r.container.as_ref().and_then(|c| c.image.clone()),
        user: Some(r.user.clone().unwrap_or_else(|| r.uid.to_string())),
    }
}

/// Kernel map access needed by the pipeline (aya maps in production, fakes in tests).
pub trait KernelMaps {
    /// `IDENTITY[tgid]`.
    fn identity(&self, tgid: u32) -> Option<u64>;
    /// Writes `IDENTITY[tgid]`.
    fn set_identity(&mut self, tgid: u32, id: u64) -> anyhow::Result<()>;
    /// Deletes `IDENTITY[tgid]`.
    fn clear_identity(&mut self, tgid: u32) -> anyhow::Result<()>;
    /// `PROCESS_TABLE[tgid]` as a snapshot.
    fn process(&self, tgid: u32) -> Option<Snapshot>;
    /// `MODE[0]`.
    fn config(&self) -> anyhow::Result<KernelConfig>;
    /// Writes `MODE[0]` (one array update: atomic for the kernel's 4-byte reads).
    fn set_config(&mut self, c: &KernelConfig) -> anyhow::Result<()>;
    /// Empties the policy bank of `generation`; returns entries removed.
    fn clear_policy_bank(&mut self, generation: u32) -> anyhow::Result<usize>;
    /// Adds one entry to the policy bank of `generation`.
    fn insert_policy(&mut self, generation: u32, e: &Entry) -> anyhow::Result<()>;
    /// Replaces the Modbus bank of `generation`: its allow-lists and settings.
    fn write_modbus_bank(
        &mut self,
        generation: u32,
        settings: &ModbusSettings,
        entries: &[ModbusEntry],
    ) -> anyhow::Result<()>;
    /// Entries in use and capacity of the maps the agent writes (Prometheus).
    fn usage(&self) -> Vec<crate::metrics::MapUsage> {
        Vec::new()
    }
    /// Self-check: what in MODE, the active policy bank or IDENTITY differs from
    /// what the agent wrote (someone else wrote the maps).
    fn verify(&mut self) -> Vec<String> {
        Vec::new()
    }
    /// The process exited: forget what was written for it.
    fn forget(&mut self, _tgid: u32) {}
}

/// Result of classifying one process.
#[derive(Clone, Debug, Serialize)]
pub struct Classified {
    /// The identity.
    #[serde(flatten)]
    pub identity: ProcessIdentity,
    /// Its id.
    pub id: u64,
    /// Built from exec-time data only (no hash).
    pub partial: bool,
    /// Partial record mapped to the last full identity seen for the same executable.
    pub inferred: bool,
}

/// Counters exposed as metrics.
#[derive(Default, Clone, Copy, Debug)]
pub struct ClassifyStats {
    /// IDENTITY writes.
    pub written: u64,
    /// Failed IDENTITY writes.
    pub write_errors: u64,
    /// Writes undone because the pid was reused meanwhile.
    pub reverted: u64,
}

/// Classify stage.
pub struct Classifier {
    by_exe: BoundedMap<String, (u64, ProcessIdentity)>,
    /// The agent's own host pid (if known): mapped to [`AGENT_IDENTITY`].
    agent_pid: Option<u32>,
    /// Counters.
    pub stats: ClassifyStats,
}

impl Classifier {
    /// Remembers the last full identity of up to `entries` executables.
    pub fn new(entries: usize, agent_pid: Option<u32>) -> Self {
        Self {
            by_exe: BoundedMap::new(entries),
            agent_pid,
            stats: ClassifyStats::default(),
        }
    }

    /// Computes the identity of a record.
    pub fn classify(&mut self, r: &ProcessRecord) -> Classified {
        let identity = identity_of(r);
        if Some(r.tgid) == self.agent_pid {
            return Classified {
                identity,
                id: AGENT_IDENTITY,
                partial: false,
                inferred: false,
            };
        }
        if !r.partial && identity.sha256.is_some() {
            let id = identity.id();
            self.by_exe
                .insert(identity.exe.clone(), (id, identity.clone()));
            return Classified {
                identity,
                id,
                partial: false,
                inferred: false,
            };
        }
        match self.by_exe.get(&identity.exe) {
            Some((id, known)) if r.partial => Classified {
                identity: known.clone(),
                id: *id,
                partial: true,
                inferred: true,
            },
            _ => Classified {
                id: identity.id(),
                identity,
                partial: r.partial,
                inferred: false,
            },
        }
    }

    /// Writes `IDENTITY[tgid]` when the kernel should learn it: always after an exec
    /// (`force`, the kernel just cleared it), otherwise only if the kernel has none
    /// (an operator- or fork-provided identity is never overwritten). Partial and
    /// inferred identities are not written: the process is gone or unverified. Nor
    /// is one without a hash (binary too large or unreadable): the kernel never
    /// learns an identity resting on a path or command name alone.
    ///
    /// The write is bracketed by the record's `/proc` start time: if the pid now
    /// belongs to a different process, the write is undone.
    pub fn publish(
        &mut self,
        r: &ProcessRecord,
        c: &Classified,
        force: bool,
        enricher: &Enricher,
        maps: &mut dyn KernelMaps,
    ) {
        if c.partial || c.inferred || r.starttime.is_none() || c.identity.sha256.is_none() {
            return;
        }
        if !force && maps.identity(r.tgid).is_some_and(|k| k != 0) {
            return;
        }
        if let Err(e) = maps.set_identity(r.tgid, c.id) {
            self.stats.write_errors += 1;
            tracing::debug!(tgid = r.tgid, "IDENTITY write failed: {e:#}");
            return;
        }
        self.stats.written += 1;
        if enricher.starttime(r.tgid) != r.starttime {
            self.stats.reverted += 1;
            let _ = maps.clear_identity(r.tgid);
        }
    }
}

#[cfg(test)]
pub mod tests {
    use std::collections::{BTreeMap, HashMap};

    use nexwarden_policy::compile::PolicyKeyOrd;

    use super::*;
    use crate::{config, enrich::testfs::FakeHost};

    /// In-memory stand-in for the kernel maps.
    #[derive(Default)]
    pub struct FakeMaps {
        pub ids: HashMap<u32, u64>,
        pub table: HashMap<u32, Snapshot>,
        pub fail_writes: bool,
        pub cfg: KernelConfig,
        pub banks: [BTreeMap<(u32, PolicyKeyOrd), u32>; 2],
        pub modbus: [(ModbusSettings, Vec<ModbusEntry>); 2],
    }

    impl FakeMaps {
        /// Entries of the bank the kernel currently uses.
        pub fn active(&self) -> &BTreeMap<(u32, PolicyKeyOrd), u32> {
            &self.banks[(self.cfg.policy_gen % 2) as usize]
        }
    }

    impl KernelMaps for FakeMaps {
        fn identity(&self, tgid: u32) -> Option<u64> {
            self.ids.get(&tgid).copied()
        }
        fn set_identity(&mut self, tgid: u32, id: u64) -> anyhow::Result<()> {
            anyhow::ensure!(!self.fail_writes, "map full");
            self.ids.insert(tgid, id);
            Ok(())
        }
        fn clear_identity(&mut self, tgid: u32) -> anyhow::Result<()> {
            self.ids.remove(&tgid);
            Ok(())
        }
        fn process(&self, tgid: u32) -> Option<Snapshot> {
            self.table.get(&tgid).cloned()
        }
        fn config(&self) -> anyhow::Result<KernelConfig> {
            Ok(self.cfg)
        }
        fn set_config(&mut self, c: &KernelConfig) -> anyhow::Result<()> {
            self.cfg = *c;
            Ok(())
        }
        fn clear_policy_bank(&mut self, generation: u32) -> anyhow::Result<usize> {
            let b = &mut self.banks[(generation % 2) as usize];
            let n = b.len();
            b.clear();
            Ok(n)
        }
        fn insert_policy(&mut self, generation: u32, e: &Entry) -> anyhow::Result<()> {
            self.banks[(generation % 2) as usize].insert((e.prefix_len, e.key), e.action);
            Ok(())
        }
        fn write_modbus_bank(
            &mut self,
            generation: u32,
            settings: &ModbusSettings,
            entries: &[ModbusEntry],
        ) -> anyhow::Result<()> {
            self.modbus[(generation % 2) as usize] = (*settings, entries.to_vec());
            Ok(())
        }
    }

    fn setup() -> (FakeHost, Enricher) {
        let h = FakeHost::new();
        h.file("etc/passwd", "root:x:0:0::/root:/bin/sh\n");
        h.process(
            10,
            1,
            "plcd",
            "/usr/bin/plcd",
            &["plcd"],
            0,
            "0::/system.slice/plcd.service\n",
        );
        h.process(
            11,
            1,
            "plcd",
            "/usr/bin/plcd",
            &["plcd"],
            0,
            "0::/user.slice/user-0.slice/session-9.scope\n",
        );
        let e = Enricher::new(
            &config::Enrich {
                host_root: h.root().to_owned(),
                ..Default::default()
            },
            true,
        );
        (h, e)
    }

    #[test]
    fn identity_includes_user_and_stable_unit_only() {
        let (_h, mut e) = setup();
        let mut cl = Classifier::new(16, None);
        let svc = cl.classify(&e.enrich(10, &Snapshot::default()));
        let session = cl.classify(&e.enrich(11, &Snapshot::default()));
        assert_eq!(svc.identity.unit.as_deref(), Some("plcd.service"));
        assert_eq!(session.identity.unit, None);
        assert_eq!(svc.identity.user.as_deref(), Some("root"));
        assert_eq!(svc.identity.sha256, session.identity.sha256);
    }

    #[test]
    fn the_agent_itself_gets_the_reserved_identity() {
        let (_h, mut e) = setup();
        let mut cl = Classifier::new(16, Some(10));
        assert_eq!(
            cl.classify(&e.enrich(10, &Snapshot::default())).id,
            AGENT_IDENTITY
        );
        assert_ne!(
            cl.classify(&e.enrich(11, &Snapshot::default())).id,
            AGENT_IDENTITY
        );
    }

    #[test]
    fn partial_records_inherit_the_last_full_identity_of_their_exe() {
        let (h, mut e) = setup();
        let mut cl = Classifier::new(16, None);
        let full = cl.classify(&e.enrich(10, &Snapshot::default()));
        h.kill(10);
        let exe = h.path("usr/bin/plcd").display().to_string();
        let c = cl.classify(&e.enrich(
            10,
            &Snapshot {
                filename: Some(exe),
                ..Snapshot::default()
            },
        ));
        assert!(c.partial && c.inferred);
        assert_eq!(c.id, full.id);
        let c = cl.classify(&e.enrich(
            99,
            &Snapshot {
                filename: Some("/tmp/x".into()),
                ..Snapshot::default()
            },
        ));
        assert!(c.partial && !c.inferred && c.identity.sha256.is_none());
    }

    #[test]
    fn publish_rules() {
        let (h, mut e) = setup();
        let mut cl = Classifier::new(16, None);
        let mut maps = FakeMaps::default();
        let r = e.enrich(10, &Snapshot::default());
        let c = cl.classify(&r);

        cl.publish(&r, &c, false, &e, &mut maps);
        assert_eq!(maps.ids.get(&10), Some(&c.id));

        // Never overwrite an identity the kernel already has, unless after exec.
        maps.ids.insert(10, 4242);
        cl.publish(&r, &c, false, &e, &mut maps);
        assert_eq!(maps.ids.get(&10), Some(&4242));
        cl.publish(&r, &c, true, &e, &mut maps);
        assert_eq!(maps.ids.get(&10), Some(&c.id));

        // No hash (too large or unreadable): the identity rests on the path alone,
        // so the kernel never learns it.
        maps.ids.clear();
        let mut unhashed = c.clone();
        unhashed.identity.sha256 = None;
        cl.publish(&r, &unhashed, true, &e, &mut maps);
        assert!(!maps.ids.contains_key(&10));

        // Pid reused between enrichment and write: the write is undone.
        maps.ids.clear();
        h.bump_starttime(10);
        cl.publish(&r, &c, true, &e, &mut maps);
        assert!(!maps.ids.contains_key(&10));
        assert_eq!(cl.stats.reverted, 1);

        // Failed writes are counted, not fatal.
        maps.fail_writes = true;
        let r2 = e.enrich(10, &Snapshot::default());
        let c2 = cl.classify(&r2);
        cl.publish(&r2, &c2, true, &e, &mut maps);
        assert_eq!(cl.stats.write_errors, 1);
    }
}
