// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Verifies that tracepoint record layouts match the offsets compiled into the eBPF
//! programs, so a kernel with a different layout fails loudly instead of misreading.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};

/// (field name, offset, size) as the eBPF side reads them.
pub type Field = (&'static str, usize, usize);

/// Tracepoints whose fields the eBPF programs read, with the expected layout.
pub const EXPECTED: &[(&str, &str, &[Field])] = &[
    ("sched", "sched_process_exec", &[("filename", 8, 4)]),
    (
        "sched",
        "sched_process_fork",
        &[("child_comm", 28, 16), ("child_pid", 44, 4)],
    ),
    ("sched", "sched_process_exit", &[]),
    (
        "sock",
        "inet_sock_set_state",
        &[
            ("oldstate", 16, 4),
            ("newstate", 20, 4),
            ("sport", 24, 2),
            ("dport", 26, 2),
            ("family", 28, 2),
            ("protocol", 30, 2),
            ("saddr", 32, 4),
            ("daddr", 36, 4),
            ("saddr_v6", 40, 16),
            ("daddr_v6", 56, 16),
        ],
    ),
    (
        "syscalls",
        "sys_enter_socket",
        &[("family", 16, 8), ("protocol", 32, 8)],
    ),
];

/// The tracefs mount, preferring the dedicated one.
pub fn root() -> Option<PathBuf> {
    ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.join("events").is_dir())
}

/// Checks one tracepoint against [`EXPECTED`].
pub fn verify(root: &Path, category: &str, name: &str) -> anyhow::Result<()> {
    let Some((_, _, fields)) = EXPECTED
        .iter()
        .find(|(c, n, _)| *c == category && *n == name)
    else {
        bail!("no expected layout for {category}/{name}");
    };
    let path = root.join("events").join(category).join(name).join("format");
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    check(&text, fields)
        .with_context(|| format!("{category}/{name} layout differs from the compiled eBPF program"))
}

fn check(format: &str, fields: &[Field]) -> anyhow::Result<()> {
    for &(want, off, size) in fields {
        match parse(format).find(|(n, _, _)| *n == want) {
            Some((_, o, s)) if o == off && s == size => {}
            Some((_, o, s)) => {
                bail!("field {want}: offset {o} size {s}, expected offset {off} size {size}")
            }
            None => bail!("field {want} missing"),
        }
    }
    Ok(())
}

/// Yields (name, offset, size) for each `field:` line of a tracefs format file.
fn parse(format: &str) -> impl Iterator<Item = (&str, usize, usize)> {
    format.lines().filter_map(|line| {
        let mut parts = line.trim().split(';').map(str::trim);
        let decl = parts.next()?.strip_prefix("field:")?;
        let name = decl.rsplit(char::is_whitespace).next()?;
        let name = name.split('[').next()?;
        let mut num =
            |key: &str| -> Option<usize> { parts.next()?.strip_prefix(key)?.parse().ok() };
        let offset = num("offset:")?;
        let size = num("size:")?;
        Some((name, offset, size))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISS: &str = "name: inet_sock_set_state
ID: 1420
format:
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
\tfield:const void * skaddr;\toffset:8;\tsize:8;\tsigned:0;
\tfield:int oldstate;\toffset:16;\tsize:4;\tsigned:1;
\tfield:int newstate;\toffset:20;\tsize:4;\tsigned:1;
\tfield:__u16 sport;\toffset:24;\tsize:2;\tsigned:0;
\tfield:__u16 dport;\toffset:26;\tsize:2;\tsigned:0;
\tfield:__u16 family;\toffset:28;\tsize:2;\tsigned:0;
\tfield:__u16 protocol;\toffset:30;\tsize:2;\tsigned:0;
\tfield:__u8 saddr[4];\toffset:32;\tsize:4;\tsigned:0;
\tfield:__u8 daddr[4];\toffset:36;\tsize:4;\tsigned:0;
\tfield:__u8 saddr_v6[16];\toffset:40;\tsize:16;\tsigned:0;
\tfield:__u8 daddr_v6[16];\toffset:56;\tsize:16;\tsigned:0;
";

    fn expected(name: &str) -> &'static [Field] {
        EXPECTED
            .iter()
            .find(|(_, n, _)| *n == name)
            .map(|e| e.2)
            .unwrap()
    }

    #[test]
    fn accepts_matching_layout() {
        check(ISS, expected("inet_sock_set_state")).unwrap();
        let exec = "\tfield:__data_loc char[] filename;\toffset:8;\tsize:4;\tsigned:0;";
        check(exec, expected("sched_process_exec")).unwrap();
    }

    #[test]
    fn rejects_moved_or_missing_fields() {
        let moved = ISS.replace("offset:24;\tsize:2", "offset:26;\tsize:2");
        assert!(check(&moved, expected("inet_sock_set_state")).is_err());
        let missing = ISS.replace("dport", "xport");
        assert!(check(&missing, expected("inet_sock_set_state")).is_err());
    }
}
