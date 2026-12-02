// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! SHA-256 of executables, hashed once per (device, inode, mtime, size).

use std::{
    fs::File,
    io::{self, Read as _},
    os::unix::fs::MetadataExt as _,
    path::Path,
};

use sha2::{Digest as _, Sha256};

use crate::cache::BoundedMap;

/// Identifies one version of one file; any rewrite changes mtime or size.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct FileKey {
    dev: u64,
    ino: u64,
    mtime_ns: i128,
    size: u64,
}

impl FileKey {
    fn of(m: &std::fs::Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            mtime_ns: i128::from(m.mtime()) * 1_000_000_000 + i128::from(m.mtime_nsec()),
            size: m.size(),
        }
    }
}

/// Outcome of hashing one executable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hashed {
    /// Lowercase hex SHA-256.
    Sha256(String),
    /// Larger than `hash_max_bytes`.
    TooLarge,
}

/// Cache of binary hashes.
pub struct HashCache {
    cache: BoundedMap<FileKey, String>,
    /// Hashes computed (cache misses), for metrics.
    pub computed: u64,
    /// Cache hits, for metrics.
    pub hits: u64,
}

impl HashCache {
    /// Cache holding `entries` hashes.
    pub fn new(entries: usize) -> Self {
        Self {
            cache: BoundedMap::new(entries),
            computed: 0,
            hits: 0,
        }
    }

    /// Hashes the file at `path` (typically `/proc/<pid>/exe`, which opens the exact
    /// inode the process runs, even if it was replaced on disk or lives in another
    /// mount namespace).
    pub fn hash(&mut self, path: &Path, max_bytes: u64) -> io::Result<Hashed> {
        let mut f = File::open(path)?;
        let before = FileKey::of(&f.metadata()?);
        if let Some(h) = self.cache.get(&before) {
            self.hits += 1;
            return Ok(Hashed::Sha256(h.clone()));
        }
        if before.size > max_bytes {
            return Ok(Hashed::TooLarge);
        }
        let mut sha = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            sha.update(&buf[..n]);
        }
        let hex = to_hex(&sha.finalize());
        self.computed += 1;
        // Only cache if the file did not change while we read it.
        if FileKey::of(&f.metadata()?) == before {
            self.cache.insert(before, hex.clone());
        }
        Ok(Hashed::Sha256(hex))
    }
}

/// Lowercase hex.
pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrich::testfs::FakeHost;

    // sha256("hello\n")
    const HELLO: &str = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";

    #[test]
    fn hashes_once_per_file_version() {
        let h = FakeHost::new();
        h.file("bin/tool", "hello\n");
        let mut c = HashCache::new(16);
        assert_eq!(
            c.hash(&h.path("bin/tool"), 1 << 20).unwrap(),
            Hashed::Sha256(HELLO.into())
        );
        assert_eq!(
            c.hash(&h.path("bin/tool"), 1 << 20).unwrap(),
            Hashed::Sha256(HELLO.into())
        );
        assert_eq!((c.computed, c.hits), (1, 1));

        // Rewriting the file (new size) is a new version and is hashed again.
        h.file("bin/tool", "hello world\n");
        let Hashed::Sha256(new) = c.hash(&h.path("bin/tool"), 1 << 20).unwrap() else {
            panic!()
        };
        assert_ne!(new, HELLO);
        assert_eq!(c.computed, 2);
    }

    #[test]
    fn follows_proc_exe_links() {
        let h = FakeHost::new();
        h.process(7, 1, "tool", "/bin/tool", &["tool"], 0, "0::/\n");
        h.file("bin/tool", "hello\n");
        let mut c = HashCache::new(16);
        assert_eq!(
            c.hash(&h.path("proc/7/exe"), 1 << 20).unwrap(),
            Hashed::Sha256(HELLO.into())
        );
    }

    #[test]
    fn skips_large_files_and_reports_missing_ones() {
        let h = FakeHost::new();
        h.file("bin/big", vec![0u8; 4096]);
        let mut c = HashCache::new(16);
        assert_eq!(c.hash(&h.path("bin/big"), 1024).unwrap(), Hashed::TooLarge);
        assert!(c.hash(&h.path("bin/missing"), 1024).is_err());
    }
}
