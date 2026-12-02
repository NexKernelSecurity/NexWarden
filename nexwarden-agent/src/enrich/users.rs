// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! uid/gid -> name from the host's `/etc/passwd` and `/etc/group`.
//!
//! Parsed directly instead of `getpwuid`: NSS modules (LDAP, SSSD) can block or call
//! the network from inside a privileged daemon. Users that exist only in a directory
//! service therefore show as numeric ids.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

/// How often the files are checked for changes.
const RECHECK: Duration = Duration::from_secs(5);

#[derive(Default)]
struct Table {
    names: HashMap<u32, String>,
    mtime: Option<SystemTime>,
}

impl Table {
    fn refresh(&mut self, path: &Path) {
        let mtime = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        if mtime.is_some() && mtime == self.mtime {
            return;
        }
        self.mtime = mtime;
        self.names = std::fs::read_to_string(path)
            .map(|s| parse(&s))
            .unwrap_or_default();
    }
}

/// `name:x:id:...` lines -> id -> name (first entry wins, like libc).
fn parse(text: &str) -> HashMap<u32, String> {
    let mut m = HashMap::new();
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let mut f = line.split(':');
        if let (Some(name), Some(_), Some(Ok(id))) = (f.next(), f.next(), f.next().map(str::parse))
        {
            m.entry(id).or_insert_with(|| name.to_owned());
        }
    }
    m
}

/// Cached user and group databases.
pub struct UserDb {
    passwd: (PathBuf, Table),
    group: (PathBuf, Table),
    checked: Option<Instant>,
}

impl UserDb {
    /// Databases under `<root>/etc`.
    pub fn new(root: &Path) -> Self {
        Self {
            passwd: (root.join("etc/passwd"), Table::default()),
            group: (root.join("etc/group"), Table::default()),
            checked: None,
        }
    }

    fn refresh(&mut self) {
        if self.checked.is_some_and(|t| t.elapsed() < RECHECK) {
            return;
        }
        self.checked = Some(Instant::now());
        self.passwd.1.refresh(&self.passwd.0);
        self.group.1.refresh(&self.group.0);
    }

    /// User name for a uid.
    pub fn user(&mut self, uid: u32) -> Option<String> {
        self.refresh();
        self.passwd.1.names.get(&uid).cloned()
    }

    /// Group name for a gid.
    pub fn group(&mut self, gid: u32) -> Option<String> {
        self.refresh();
        self.group.1.names.get(&gid).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrich::testfs::FakeHost;

    #[test]
    fn resolves_users_and_groups() {
        let h = FakeHost::new();
        h.file("etc/passwd", "root:x:0:0:root:/root:/bin/bash\n# comment\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\ndup:x:33:33::/:/bin/false\nbroken line\n");
        h.file("etc/group", "root:x:0:\nscada:x:1200:alice,bob\n");
        let mut db = UserDb::new(h.root());
        assert_eq!(db.user(0).as_deref(), Some("root"));
        assert_eq!(db.user(33).as_deref(), Some("www-data"));
        assert_eq!(db.group(1200).as_deref(), Some("scada"));
        assert_eq!(db.user(4242), None);
    }

    #[test]
    fn missing_files_are_not_fatal() {
        let h = FakeHost::new();
        assert_eq!(UserDb::new(h.root()).user(0), None);
    }
}
