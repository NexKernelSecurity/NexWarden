// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Decodes ring buffer records and renders them as JSON lines.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    time::{Duration, SystemTime},
};

use nexwarden_common::{
    COMM_LEN, ConnectEvent, EventHeader, ExecEvent, ExitEvent, ProcessInfo, direction, family,
    flags, hook, kind, mode, proto, verdict,
};
use serde::Serialize;

/// A decoded ring buffer record.
pub enum Event {
    /// Successful exec.
    Exec(Box<ExecEvent>),
    /// Thread group leader exit.
    Exit(ExitEvent),
    /// Network decision point.
    Connect(ConnectEvent),
}

/// Copies a `T` out of an untrusted byte record if it is large enough.
fn read<T: Copy>(bytes: &[u8]) -> Option<T> {
    (bytes.len() >= size_of::<T>()).then(|| {
        // SAFETY: length checked above; T is a #[repr(C)] integer/byte-array type
        // (any bit pattern valid) and read_unaligned has no alignment requirement.
        unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) }
    })
}

impl Event {
    /// Decodes one record; `None` for unknown kinds or short records.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        match read::<EventHeader>(bytes)?.kind {
            kind::EXEC => read(bytes).map(|e| Self::Exec(Box::new(e))),
            kind::EXIT => read(bytes).map(Self::Exit),
            kind::CONNECT => read(bytes).map(Self::Connect),
            _ => None,
        }
    }
}

/// Converts kernel CLOCK_MONOTONIC timestamps to wall-clock time.
pub struct Clock {
    wall: SystemTime,
    mono_ns: u64,
}

impl Clock {
    /// Samples both clocks now.
    pub fn new() -> anyhow::Result<Self> {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: valid out-pointer to a timespec; CLOCK_MONOTONIC always exists on Linux.
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
            anyhow::bail!(
                "clock_gettime(CLOCK_MONOTONIC): {}",
                std::io::Error::last_os_error()
            );
        }
        let mono_ns = u64::try_from(ts.tv_sec)? * 1_000_000_000 + u64::try_from(ts.tv_nsec)?;
        Ok(Self {
            wall: SystemTime::now(),
            mono_ns,
        })
    }

    fn format(&self, ts_ns: u64) -> String {
        let t = if ts_ns >= self.mono_ns {
            self.wall + Duration::from_nanos(ts_ns - self.mono_ns)
        } else {
            self.wall - Duration::from_nanos(self.mono_ns - ts_ns)
        };
        match jiff::Timestamp::try_from(t) {
            Ok(ts) => format!("{ts:.6}"),
            Err(_) => format!("mono+{ts_ns}ns"),
        }
    }
}

/// Userspace view of a process, from Exec events or the kernel PROCESS_TABLE.
#[derive(Clone)]
pub struct Proc {
    /// Parent tgid (0 unknown).
    pub ppid: u32,
    /// Executable path, if known.
    pub exe: Option<String>,
}

impl From<&ProcessInfo> for Proc {
    fn from(p: &ProcessInfo) -> Self {
        let exe = cstr(&p.filename);
        Self {
            ppid: p.ppid,
            exe: (!exe.is_empty()).then_some(exe),
        }
    }
}

/// Bytes up to the first NUL, lossily decoded.
pub fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn comm(b: &[u8; COMM_LEN]) -> String {
    cstr(b)
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Out<'a> {
    Exec {
        time: String,
        tgid: u32,
        ppid: u32,
        uid: u32,
        gid: u32,
        cgroup_id: u64,
        comm: String,
        filename: String,
        truncated: bool,
    },
    Exit {
        time: String,
        tgid: u32,
        comm: String,
    },
    Connect {
        time: String,
        hook: &'static str,
        tgid: u32,
        ppid: Option<u32>,
        comm: String,
        exe: Option<&'a str>,
        uid: u32,
        cgroup_id: u64,
        identity_id: u64,
        direction: &'static str,
        family: &'static str,
        protocol: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        local: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        remote: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ethertype: Option<String>,
        verdict: &'static str,
        mode: &'static str,
        flags: Vec<&'static str>,
    },
}

fn hook_name(h: u8) -> &'static str {
    match h {
        hook::CONNECT4 => "connect4",
        hook::CONNECT6 => "connect6",
        hook::SENDMSG4 => "sendmsg4",
        hook::SENDMSG6 => "sendmsg6",
        hook::SOCK_CREATE => "sock_create",
        hook::INET_ACCEPT => "inet_accept",
        hook::PACKET_SOCKET => "packet_socket",
        _ => "unknown",
    }
}

fn protocol_name(p: u8) -> String {
    match p {
        proto::TCP => "tcp".into(),
        proto::UDP => "udp".into(),
        proto::ICMP => "icmp".into(),
        proto::ICMPV6 => "icmpv6".into(),
        0 => "ip".into(),
        n => n.to_string(),
    }
}

fn flag_names(f: u16) -> Vec<&'static str> {
    [
        (flags::UNKNOWN_IDENTITY, "unknown_identity"),
        (flags::WOULD_DENY, "would_deny"),
        (flags::AUDIT_RULE, "audit_rule"),
        (flags::NO_RULE, "no_rule"),
        (flags::RAW_SOCKET, "raw_socket"),
        (flags::OBSERVE_ONLY, "observe_only"),
        (flags::NO_PROCESS, "no_process"),
    ]
    .into_iter()
    .filter(|(bit, _)| f & bit != 0)
    .map(|(_, n)| n)
    .collect()
}

/// `a.b.c.d:port` or `[v6]:port`; IPv4-mapped addresses print as IPv4.
pub fn endpoint(addr: [u8; 16], port: u16) -> String {
    let v6 = Ipv6Addr::from(addr);
    match v6.to_ipv4_mapped() {
        Some(v4) => format!("{v4}:{port}"),
        None => format!("{}", std::net::SocketAddr::new(IpAddr::V6(v6), port)),
    }
}

/// Keeps the process cache and renders events.
pub struct Renderer {
    clock: Clock,
    procs: HashMap<u32, Proc>,
}

impl Renderer {
    /// New renderer with an empty process cache.
    pub fn new(clock: Clock) -> Self {
        Self {
            clock,
            procs: HashMap::new(),
        }
    }

    /// Renders one event as a JSON line. `lookup` resolves processes missing from the
    /// cache (kernel PROCESS_TABLE, then /proc).
    pub fn render(
        &mut self,
        ev: &Event,
        lookup: impl FnOnce(u32) -> Option<Proc>,
    ) -> serde_json::Result<String> {
        let out = match ev {
            Event::Exec(e) => {
                let p = Proc::from(&e.info);
                self.procs.insert(e.hdr.tgid, p);
                Out::Exec {
                    time: self.clock.format(e.hdr.ts_ns),
                    tgid: e.hdr.tgid,
                    ppid: e.info.ppid,
                    uid: e.info.uid,
                    gid: e.info.gid,
                    cgroup_id: e.info.cgroup_id,
                    comm: comm(&e.info.comm),
                    filename: cstr(&e.info.filename),
                    truncated: e.info.flags & flags::TRUNCATED != 0,
                }
            }
            Event::Exit(e) => {
                self.procs.remove(&e.hdr.tgid);
                Out::Exit {
                    time: self.clock.format(e.hdr.ts_ns),
                    tgid: e.hdr.tgid,
                    comm: comm(&e.comm),
                }
            }
            Event::Connect(e) => return self.render_connect(e, lookup),
        };
        serde_json::to_string(&out)
    }

    fn render_connect(
        &mut self,
        e: &ConnectEvent,
        lookup: impl FnOnce(u32) -> Option<Proc>,
    ) -> serde_json::Result<String> {
        let tgid = e.hdr.tgid;
        if tgid != 0
            && !self.procs.contains_key(&tgid)
            && let Some(p) = lookup(tgid)
        {
            self.procs.insert(tgid, p);
        }
        let proc_ = self.procs.get(&tgid).filter(|_| tgid != 0);
        let packet = e.family == family::PACKET;
        let has_addrs = e.direction != direction::NONE;
        let out = Out::Connect {
            time: self.clock.format(e.hdr.ts_ns),
            hook: hook_name(e.hook),
            tgid,
            ppid: proc_.map(|p| p.ppid).filter(|&p| p != 0),
            comm: comm(&e.comm),
            exe: proc_.and_then(|p| p.exe.as_deref()),
            uid: e.uid,
            cgroup_id: e.cgroup_id,
            identity_id: e.identity_id,
            direction: match e.direction {
                direction::OUTBOUND => "outbound",
                direction::INBOUND => "inbound",
                _ => "none",
            },
            family: match e.family {
                family::INET => "inet",
                family::INET6 => "inet6",
                family::PACKET => "packet",
                _ => "other",
            },
            protocol: if packet {
                "-".into()
            } else {
                protocol_name(e.protocol)
            },
            local: has_addrs.then(|| endpoint(e.local_addr, e.local_port)),
            remote: has_addrs.then(|| endpoint(e.remote_addr, e.remote_port)),
            ethertype: packet.then(|| format!("0x{:04x}", e.remote_port)),
            verdict: if e.verdict == verdict::DENY {
                "deny"
            } else {
                "allow"
            },
            mode: mode_name(u32::from(e.mode)),
            flags: flag_names(e.flags),
        };
        serde_json::to_string(&out)
    }
}

/// Human name of a [`mode`] value.
pub fn mode_name(m: u32) -> &'static str {
    match m {
        mode::LEARN => "learn",
        mode::AUDIT => "audit",
        mode::ENFORCE => "enforce",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexwarden_common::ipv4_mapped;

    #[test]
    fn endpoints_print_ipv4_mapped_as_ipv4() {
        assert_eq!(endpoint(ipv4_mapped([1, 1, 1, 1]), 443), "1.1.1.1:443");
        let v6 = "2606:4700::1111".parse::<Ipv6Addr>().unwrap().octets();
        assert_eq!(endpoint(v6, 53), "[2606:4700::1111]:53");
    }

    #[test]
    fn decode_rejects_short_and_unknown_records() {
        assert!(Event::decode(&[0u8; 4]).is_none());
        let mut buf = [0u8; size_of::<ConnectEvent>()];
        buf[..4].copy_from_slice(&kind::CONNECT.to_ne_bytes());
        assert!(matches!(Event::decode(&buf), Some(Event::Connect(_))));
        assert!(Event::decode(&buf[..40]).is_none());
        buf[..4].copy_from_slice(&99u32.to_ne_bytes());
        assert!(Event::decode(&buf).is_none());
    }
}
