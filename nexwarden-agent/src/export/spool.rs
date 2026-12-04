// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! A sink's disk spool: append-only JSON-lines segments, drained oldest first.
//!
//! While a destination is down, every batch for it goes here (so the order of
//! events is kept), and the sink retries the oldest segment with backoff. The
//! spool is bounded: past `max_bytes` the oldest segments are deleted and their
//! events counted as dropped. Delivery is at least once: a segment is deleted only
//! after all of it was accepted, so a crash mid-drain re-sends part of it.

use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{self, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
};

/// Upper bound of one segment file.
const SEGMENT_BYTES: u64 = 4 * 1024 * 1024;

/// One sink's spool directory.
pub struct Spool {
    dir: PathBuf,
    max_bytes: u64,
    segment_bytes: u64,
    /// Closed and open segments, oldest first: (sequence, bytes).
    segments: VecDeque<(u64, u64)>,
    /// The segment being appended to.
    writer: Option<(u64, File)>,
    next: u64,
}

impl Spool {
    /// Opens (creating) `dir`, picking up segments left by a previous run.
    pub fn open(dir: &Path, max_bytes: u64) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let mut segments: Vec<(u64, u64)> = fs::read_dir(dir)?
            .filter_map(Result::ok)
            .filter_map(|e| {
                let seq = e
                    .file_name()
                    .to_str()?
                    .strip_suffix(".jsonl")?
                    .parse()
                    .ok()?;
                Some((seq, e.metadata().ok()?.len()))
            })
            .collect();
        segments.sort_unstable();
        let next = segments.last().map_or(0, |(s, _)| s + 1);
        Ok(Self {
            dir: dir.to_owned(),
            max_bytes,
            segment_bytes: SEGMENT_BYTES.min(max_bytes / 4).max(4096),
            segments: segments.into_iter().filter(|(_, len)| *len > 0).collect(),
            writer: None,
            next,
        })
    }

    fn path(&self, seq: u64) -> PathBuf {
        self.dir.join(format!("{seq:020}.jsonl"))
    }

    /// Nothing spooled.
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    /// Bytes on disk.
    pub fn bytes(&self) -> u64 {
        self.segments.iter().map(|(_, b)| b).sum()
    }

    /// Appends events (one JSON document each). Returns the number of events
    /// dropped to stay within `max_bytes` (oldest first).
    pub fn append(&mut self, lines: &[String]) -> io::Result<u64> {
        let mut buf = Vec::with_capacity(lines.iter().map(|l| l.len() + 1).sum());
        for l in lines {
            buf.extend_from_slice(l.as_bytes());
            buf.push(b'\n');
        }
        let len = buf.len() as u64;
        let current = self.segments.back().copied();
        let rotate = match (&self.writer, current) {
            (Some((seq, _)), Some((last, bytes))) => {
                *seq != last || bytes + len > self.segment_bytes
            }
            _ => true,
        };
        if rotate {
            let seq = self.next;
            self.next += 1;
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(self.path(seq))?;
            self.writer = Some((seq, f));
            self.segments.push_back((seq, 0));
        }
        if let Some((_, f)) = self.writer.as_mut() {
            f.write_all(&buf)?;
        }
        if let Some(last) = self.segments.back_mut() {
            last.1 += len;
        }
        let mut dropped = 0;
        while self.bytes() > self.max_bytes && self.segments.len() > 1 {
            if let Some((seq, _)) = self.segments.pop_front() {
                dropped += read_lines(&self.path(seq)).map_or(0, |l| l.len() as u64);
                fs::remove_file(self.path(seq))?;
            }
        }
        Ok(dropped)
    }

    /// The oldest segment's events. The segment stops taking appends.
    pub fn oldest(&mut self) -> io::Result<Option<(u64, Vec<String>)>> {
        let Some(&(seq, _)) = self.segments.front() else {
            return Ok(None);
        };
        if self.writer.as_ref().is_some_and(|(w, _)| *w == seq) {
            self.writer = None;
        }
        Ok(Some((seq, read_lines(&self.path(seq))?)))
    }

    /// Deletes a delivered segment.
    pub fn remove(&mut self, seq: u64) -> io::Result<()> {
        self.segments.retain(|(s, _)| *s != seq);
        if self.writer.as_ref().is_some_and(|(w, _)| *w == seq) {
            self.writer = None;
        }
        match fs::remove_file(self.path(seq)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

fn read_lines(p: &Path) -> io::Result<Vec<String>> {
    Ok(fs::read_to_string(p)?
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(r: std::ops::Range<u32>) -> Vec<String> {
        r.map(|i| format!("{{\"n\":{i},\"pad\":\"{}\"}}", "x".repeat(100)))
            .collect()
    }

    #[test]
    fn drains_in_order_and_survives_reopen() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Spool::open(d.path(), 1 << 20).unwrap();
        assert!(s.is_empty());
        for chunk in 0..30 {
            s.append(&lines(chunk * 10..chunk * 10 + 10)).unwrap();
        }
        // A new process finds the same segments.
        drop(s);
        let mut s = Spool::open(d.path(), 1 << 20).unwrap();
        let mut seen = Vec::new();
        while let Some((seq, ls)) = s.oldest().unwrap() {
            seen.extend(ls);
            s.remove(seq).unwrap();
        }
        assert_eq!(seen, lines(0..300));
        assert!(s.is_empty());
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
    }

    #[test]
    fn bounded_drops_oldest_whole_segments() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Spool::open(d.path(), 64 * 1024).unwrap(); // 16 KiB segments
        let mut dropped = 0;
        for chunk in 0..100 {
            dropped += s.append(&lines(chunk * 10..chunk * 10 + 10)).unwrap();
        }
        assert!(s.bytes() <= 64 * 1024);
        let mut kept = Vec::new();
        while let Some((seq, ls)) = s.oldest().unwrap() {
            kept.extend(ls);
            s.remove(seq).unwrap();
        }
        assert_eq!(kept.len() as u64 + dropped, 1000);
        // What is kept is the newest, in order.
        assert_eq!(kept, lines(1000 - kept.len() as u32..1000));
    }

    #[test]
    fn appends_after_oldest_go_to_a_new_segment() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Spool::open(d.path(), 1 << 20).unwrap();
        s.append(&lines(0..2)).unwrap();
        let (seq, first) = s.oldest().unwrap().unwrap();
        s.append(&lines(2..4)).unwrap();
        s.remove(seq).unwrap();
        assert_eq!(first, lines(0..2));
        assert_eq!(s.oldest().unwrap().unwrap().1, lines(2..4));
    }
}
