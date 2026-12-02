// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Classify stage: process identity, stable `identity_id`, and publishing
//! `tgid -> identity_id` into the kernel `IDENTITY` map.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{
    cache::BoundedMap,
    enrich::{Enricher, ProcessRecord, Snapshot, cgroup::stable_unit},
};

/// What makes two processes "the same program" for policy purposes.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessIdentity {
    /// Executable path (`comm:<name>` when unknown).
    pub exe: String,
    /// SHA-256 of the binary (absent for partial records).
    pub sha256: Option<String>,
    /// Long-lived systemd service, if any.
    pub unit: Option<String>,
    /// Container image, if any.
    pub container_image: Option<String>,
}

impl ProcessIdentity {
    /// Identity of an enriched process.
    pub fn of(r: &ProcessRecord) -> Self {
        Self {
            exe: r.exe.clone().unwrap_or_else(|| format!("comm:{}", r.comm)),
            sha256: r.sha256.clone(),
            unit: r.unit.as_deref().and_then(stable_unit).map(str::to_owned),
            container_image: r.container.as_ref().and_then(|c| c.image.clone()),
        }
    }

    /// Stable, non-zero 64-bit id: first 8 bytes of SHA-256 over a
    /// length-prefixed encoding of the fields (versioned, so the encoding can change).
    pub fn id(&self) -> u64 {
        let mut h = Sha256::new();
        h.update(b"nexwarden-identity-v1");
        for f in [
            Some(&self.exe),
            self.sha256.as_ref(),
            self.unit.as_ref(),
            self.container_image.as_ref(),
        ] {
            match f {
                Some(s) => {
                    h.update([1]);
                    h.update((s.len() as u64).to_be_bytes());
                    h.update(s.as_bytes());
                }
                None => h.update([0]),
            }
        }
        let d = h.finalize();
        let mut b = [0u8; 8];
        b.copy_from_slice(&d[..8]);
        u64::from_be_bytes(b).max(1) // 0 means "unknown" in the kernel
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
    /// Counters.
    pub stats: ClassifyStats,
}

impl Classifier {
    /// Remembers the last full identity of up to `entries` executables.
    pub fn new(entries: usize) -> Self {
        Self {
            by_exe: BoundedMap::new(entries),
            stats: ClassifyStats::default(),
        }
    }

    /// Computes the identity of a record.
    pub fn classify(&mut self, r: &ProcessRecord) -> Classified {
        let identity = ProcessIdentity::of(r);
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
    /// inferred identities are not written: the process is gone or unverified.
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
        if c.partial || c.inferred || r.starttime.is_none() {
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
    use std::collections::HashMap;

    use super::*;
    use crate::{config, enrich::testfs::FakeHost};

    /// In-memory stand-in for the kernel maps.
    #[derive(Default)]
    pub struct FakeMaps {
        pub ids: HashMap<u32, u64>,
        pub table: HashMap<u32, Snapshot>,
        pub fail_writes: bool,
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
    }

    fn setup() -> (FakeHost, Enricher) {
        let h = FakeHost::new();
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
    fn identity_is_stable_and_field_sensitive() {
        let a = ProcessIdentity {
            exe: "/usr/bin/plcd".into(),
            sha256: Some("ab".into()),
            unit: None,
            container_image: None,
        };
        assert_eq!(a.id(), a.clone().id());
        let b = ProcessIdentity {
            unit: Some("plcd.service".into()),
            ..a.clone()
        };
        let c = ProcessIdentity {
            sha256: Some("ac".into()),
            ..a.clone()
        };
        assert!(a.id() != b.id() && a.id() != c.id() && a.id() != 0);
        // Length prefixes: moving a byte between fields changes the id.
        let d = ProcessIdentity {
            exe: "/usr/bin/plc".into(),
            sha256: Some("dab".into()),
            ..a.clone()
        };
        assert_ne!(a.id(), d.id());
    }

    #[test]
    fn session_scopes_do_not_split_identities() {
        let (_h, mut e) = setup();
        let mut cl = Classifier::new(16);
        let svc = cl.classify(&e.enrich(10, &Snapshot::default()));
        let session = cl.classify(&e.enrich(11, &Snapshot::default()));
        assert_eq!(svc.identity.unit.as_deref(), Some("plcd.service"));
        assert_eq!(session.identity.unit, None);
        assert_eq!(svc.identity.sha256, session.identity.sha256);
    }

    #[test]
    fn partial_records_inherit_the_last_full_identity_of_their_exe() {
        let (h, mut e) = setup();
        let mut cl = Classifier::new(16);
        let full = cl.classify(&e.enrich(10, &Snapshot::default()));
        h.kill(10);
        let exe = h.path("usr/bin/plcd").display().to_string();
        let gone = e.enrich(
            10,
            &Snapshot {
                filename: Some(exe),
                ..Snapshot::default()
            },
        );
        let c = cl.classify(&gone);
        assert!(c.partial && c.inferred);
        assert_eq!(c.id, full.id);
        // A never-seen binary gets its own partial identity.
        let other = e.enrich(
            99,
            &Snapshot {
                filename: Some("/tmp/x".into()),
                ..Snapshot::default()
            },
        );
        let c = cl.classify(&other);
        assert!(c.partial && !c.inferred && c.identity.sha256.is_none());
    }

    #[test]
    fn publish_rules() {
        let (h, mut e) = setup();
        let mut cl = Classifier::new(16);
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
