// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `[[sink.file]]`: one JSON document per line, rotated by size
//! (`path` -> `path.1` -> ... -> `path.<max_files>`, then deleted).

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write as _},
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
};

use serde_json::Value;

use super::{SendError, Sink, SinkStats, schema};
use crate::config;

/// The file sink.
pub struct FileSink {
    path: PathBuf,
    format: schema::Format,
    max_bytes: u64,
    max_files: u32,
    file: Option<File>,
    size: u64,
}

fn rotated(p: &Path, n: u32) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(format!(".{n}"));
    s.into()
}

impl FileSink {
    /// Creates the parent directory (0750) if needed.
    pub fn new(c: &config::FileSink) -> anyhow::Result<Self> {
        if let Some(dir) = c.path.parent()
            && !dir.exists()
        {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o750)
                .create(dir)?;
        }
        Ok(Self {
            path: c.path.clone(),
            format: c.format,
            max_bytes: c.max_bytes,
            max_files: c.max_files,
            file: None,
            size: 0,
        })
    }

    fn open(&mut self) -> io::Result<&mut File> {
        if self.file.is_none() {
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o640)
                .open(&self.path)?;
            self.size = f.metadata()?.len();
            self.file = Some(f);
        }
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("file not open"))
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file = None;
        if self.max_files == 0 {
            return fs::remove_file(&self.path);
        }
        for n in (1..self.max_files).rev() {
            match fs::rename(rotated(&self.path, n), rotated(&self.path, n + 1)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        fs::rename(&self.path, rotated(&self.path, 1))
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<()> {
        self.open()?;
        if self.size > 0 && self.size + buf.len() as u64 > self.max_bytes {
            self.rotate()?;
            self.open()?;
        }
        let f = self.open()?;
        f.write_all(buf)?;
        self.size += buf.len() as u64;
        Ok(())
    }
}

impl Sink for FileSink {
    async fn send(&mut self, batch: &[Value], _: &SinkStats) -> Result<(), SendError> {
        let mut buf = Vec::new();
        for v in batch {
            serde_json::to_writer(&mut buf, &schema::render(self.format, v))
                .map_err(|e| SendError::Reject(e.to_string()))?;
            buf.push(b'\n');
        }
        self.write(&buf).map_err(|e| {
            self.file = None; // reopen next time (deleted, disk full...)
            SendError::Retry(format!("{}: {e}", self.path.display()))
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn writes_lines_and_rotates() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("log/events.jsonl");
        let cfg = config::FileSink {
            path: path.clone(),
            max_bytes: 4096,
            max_files: 2,
            ..config::FileSink::default()
        };
        let mut s = FileSink::new(&cfg).unwrap();
        let stats = SinkStats::default();
        for i in 0..100 {
            let batch: Vec<Value> = (0..5)
                .map(|j| json!({ "event": "exec", "n": i * 5 + j, "pad": "x".repeat(40) }))
                .collect();
            s.send(&batch, &stats).await.unwrap();
        }
        let read = |p: &Path| -> Vec<Value> {
            fs::read_to_string(p)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        };
        let (cur, r1, r2) = (
            read(&path),
            read(&rotated(&path, 1)),
            read(&rotated(&path, 2)),
        );
        assert!(!rotated(&path, 3).exists());
        for f in [&path, &rotated(&path, 1)] {
            assert!(fs::metadata(f).unwrap().len() <= 4096);
        }
        // Newest last, contiguous across the rotated files.
        let all: Vec<u64> = r2
            .iter()
            .chain(&r1)
            .chain(&cur)
            .map(|v| v["n"].as_u64().unwrap())
            .collect();
        assert_eq!(all.last(), Some(&499));
        assert!(all.windows(2).all(|w| w[1] == w[0] + 1));
    }

    #[tokio::test]
    async fn renders_the_chosen_format() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("ocsf.jsonl");
        let cfg = config::FileSink {
            path: path.clone(),
            format: schema::Format::Ocsf,
            ..config::FileSink::default()
        };
        let mut s = FileSink::new(&cfg).unwrap();
        s.send(&[schema::tests::connect()], &SinkStats::default())
            .await
            .unwrap();
        let v: Value = serde_json::from_str(fs::read_to_string(&path).unwrap().trim()).unwrap();
        assert_eq!(v["class_uid"], 4001);
    }
}
