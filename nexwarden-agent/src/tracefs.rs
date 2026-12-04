// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Verifies that tracepoint record layouts match the offsets compiled into the eBPF
//! programs, so a kernel with a different layout fails loudly instead of misreading.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};

/// (field name, offset, size) as the eBPF side reads them.
pub type Field = (&'static str, usize, usize);

/// Tracepoints whose fields the eBPF programs read, with upstream's layout. A kernel
/// may move every field of a record by the same amount (RHEL 9's longer common
/// header): [`verify`] measures that, and it goes to the program's `*_SHIFT` global.
pub const EXPECTED: &[(&str, &str, &[Field])] = &[
    ("sched", "sched_process_exec", &[("filename", 8, 4)]),
    // child_pid moved in newer kernels: found at load time with `locate`.
    ("sched", "sched_process_fork", &[]),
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
    (
        "syscalls",
        "sys_enter_ptrace",
        &[("request", 16, 8), ("pid", 24, 8)],
    ),
    ("syscalls", "sys_enter_process_vm_writev", &[("pid", 16, 8)]),
    // opcode moved between kernels (and the event was renamed in 5.18): found at
    // load time with `locate`.
    ("io_uring", "io_uring_submit_req", &[]),
    ("io_uring", "io_uring_submit_sqe", &[]),
];

/// The tracefs mount, preferring the dedicated one.
pub fn root() -> Option<PathBuf> {
    ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.join("events").is_dir())
}

/// The eBPF global holding each record's shift (see [`EXPECTED`]).
pub const SHIFT_GLOBALS: &[(&str, &str)] = &[
    ("sched_process_exec", "EXEC_SHIFT"),
    ("inet_sock_set_state", "ISS_SHIFT"),
    ("sys_enter_socket", "SOCKET_SHIFT"),
    ("sys_enter_ptrace", "PTRACE_SHIFT"),
    ("sys_enter_process_vm_writev", "VM_WRITEV_SHIFT"),
];

/// Checks one tracepoint against [`EXPECTED`] and returns its shift.
pub fn verify(root: &Path, category: &str, name: &str) -> anyhow::Result<u32> {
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

/// The shift of the record's fields from [`EXPECTED`]: measured on the first field,
/// never negative, and the same for every field.
fn check(format: &str, fields: &[Field]) -> anyhow::Result<u32> {
    let mut shift = None;
    for &(want, off, size) in fields {
        let Some((_, o, s)) = parse(format).find(|(n, _, _)| *n == want) else {
            bail!("field {want} missing");
        };
        let d = *shift.get_or_insert(o.saturating_sub(off));
        if s != size || o != off + d {
            bail!(
                "field {want}: offset {o} size {s}, expected offset {} size {size}",
                off + d
            );
        }
    }
    Ok(u32::try_from(shift.unwrap_or(0))?)
}

/// Offset of `field` (which must be `size` bytes) in a tracepoint record, for the
/// few fields whose offset differs between kernels and is passed to the program.
pub fn locate(
    root: &Path,
    category: &str,
    name: &str,
    field: &str,
    size: usize,
) -> anyhow::Result<u32> {
    let path = root.join("events").join(category).join(name).join("format");
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    find(&text, field, size).with_context(|| format!("{category}/{name}"))
}

fn find(format: &str, field: &str, size: usize) -> anyhow::Result<u32> {
    match parse(format).find(|(n, _, _)| *n == field) {
        Some((_, o, s)) if s == size => Ok(u32::try_from(o)?),
        Some((_, _, s)) => bail!("field {field}: size {s}, expected {size}"),
        None => bail!("field {field} missing"),
    }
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
        assert_eq!(check(ISS, expected("inet_sock_set_state")).unwrap(), 0);
        let exec = "\tfield:__data_loc char[] filename;\toffset:8;\tsize:4;\tsigned:0;";
        check(exec, expected("sched_process_exec")).unwrap();
    }

    #[test]
    fn locates_fork_child_pid_in_both_layouts() {
        let old = "	field:char child_comm[16];	offset:28;	size:16;	signed:0;
	field:pid_t child_pid;	offset:44;	size:4;	signed:1;";
        let new = "	field:__data_loc char[] child_comm;	offset:16;	size:4;	signed:0;
	field:pid_t child_pid;	offset:20;	size:4;	signed:1;";
        assert_eq!(find(old, "child_pid", 4).unwrap(), 44);
        assert_eq!(find(new, "child_pid", 4).unwrap(), 20);
        assert!(find(new, "child_pid", 8).is_err());
        assert!(find(new, "parent_pid", 4).is_err());
    }

    #[test]
    fn accepts_a_uniformly_shifted_record() {
        // RHEL 9: 12-byte common header.
        let exec = "	field:__data_loc char[] filename;	offset:12;	size:4;	signed:0;";
        assert_eq!(check(exec, expected("sched_process_exec")).unwrap(), 4);
        let mut iss = String::new();
        for l in ISS.lines() {
            iss.push_str(&match parse(l).next() {
                Some((n, o, _)) if n != "common_type" => {
                    l.replace(&format!("offset:{o};"), &format!("offset:{};", o + 8))
                }
                _ => l.to_owned(),
            });
            iss.push('\n');
        }
        assert_eq!(check(&iss, expected("inet_sock_set_state")).unwrap(), 8);
        // Only some fields moved, or moved backwards: refused.
        let partial = ISS.replace("daddr_v6[16];	offset:56", "daddr_v6[16];	offset:60");
        assert!(check(&partial, expected("inet_sock_set_state")).is_err());
        let back = exec.replace("offset:12", "offset:4");
        assert!(check(&back, expected("sched_process_exec")).is_err());
    }

    #[test]
    fn rejects_moved_or_missing_fields() {
        let moved = ISS.replace("offset:24;\tsize:2", "offset:26;\tsize:2");
        assert!(check(&moved, expected("inet_sock_set_state")).is_err());
        let missing = ISS.replace("dport", "xport");
        assert!(check(&missing, expected("inet_sock_set_state")).is_err());
    }
}
