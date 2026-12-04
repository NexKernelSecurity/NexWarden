// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Decoding of ring buffer records and the names/formatting shared by the sinks.

use std::{
    net::{IpAddr, Ipv6Addr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use nexwarden_common::{
    COMM_LEN, ConnectEvent, EventHeader, ExecEvent, ExitEvent, ModbusEvent, SecurityEvent, family,
    flags, hook, kind, modbus, mode, proto, security,
};

/// A decoded ring buffer record.
#[derive(Clone, Debug)]
pub enum Event {
    /// Successful exec.
    Exec(Box<ExecEvent>),
    /// Thread group leader exit.
    Exit(ExitEvent),
    /// Network decision point.
    Connect(ConnectEvent),
    /// An inspected Modbus/TCP frame.
    Modbus(ModbusEvent),
    /// A security-relevant action (ptrace, io_uring, refused BPF access).
    Security(SecurityEvent),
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
            kind::MODBUS => read(bytes).map(Self::Modbus),
            kind::SECURITY => read(bytes).map(Self::Security),
            _ => None,
        }
    }
}

/// Name of a [`SecurityEvent::what`].
pub fn security_action_name(what: u8) -> &'static str {
    match what {
        security::PTRACE_ATTACH => "ptrace_attach",
        security::PTRACE_SEIZE => "ptrace_seize",
        security::VM_WRITEV => "process_vm_writev",
        security::IO_URING => "io_uring",
        security::BPF_DENIED => "bpf_denied",
        _ => "unknown",
    }
}

/// Name of a network io_uring opcode.
pub fn io_uring_op_name(op: u8) -> &'static str {
    use security::uring::*;
    match op {
        SENDMSG => "sendmsg",
        ACCEPT => "accept",
        CONNECT => "connect",
        SEND => "send",
        SOCKET => "socket",
        SEND_ZC => "send_zc",
        SENDMSG_ZC => "sendmsg_zc",
        _ => "other",
    }
}

/// Name of a `bpf()` command the LSM guard refuses.
pub fn bpf_cmd_name(cmd: u8) -> &'static str {
    use security::bpf_cmd::*;
    match i32::from(cmd) {
        OBJ_GET => "BPF_OBJ_GET",
        PROG_GET_FD_BY_ID => "BPF_PROG_GET_FD_BY_ID",
        MAP_GET_FD_BY_ID => "BPF_MAP_GET_FD_BY_ID",
        LINK_GET_FD_BY_ID => "BPF_LINK_GET_FD_BY_ID",
        _ => "other",
    }
}

/// Name of a Modbus function code (exception bit masked off).
pub fn modbus_function_name(fc: u8) -> &'static str {
    match fc & 0x7f {
        1 => "read_coils",
        2 => "read_discrete_inputs",
        3 => "read_holding_registers",
        4 => "read_input_registers",
        5 => "write_single_coil",
        6 => "write_single_register",
        7 => "read_exception_status",
        8 => "diagnostics",
        11 => "get_comm_event_counter",
        12 => "get_comm_event_log",
        15 => "write_multiple_coils",
        16 => "write_multiple_registers",
        17 => "report_server_id",
        20 => "read_file_record",
        21 => "write_file_record",
        22 => "mask_write_register",
        23 => "read_write_multiple_registers",
        24 => "read_fifo_queue",
        43 => "encapsulated_interface_transport",
        _ => "other",
    }
}

/// Name of a [`modbus::status`].
pub fn modbus_status_name(s: u8) -> &'static str {
    match s {
        modbus::status::OK => "ok",
        modbus::status::MALFORMED => "malformed",
        _ => "uninspected",
    }
}

/// Name of a [`modbus::message`].
pub fn modbus_message_name(m: u8) -> &'static str {
    if m == modbus::message::RESPONSE {
        "response"
    } else {
        "request"
    }
}

/// Converts kernel CLOCK_MONOTONIC timestamps to wall-clock time.
#[derive(Clone, Copy)]
pub struct Clock {
    wall: SystemTime,
    mono_ns: u64,
}

/// CLOCK_MONOTONIC now, in nanoseconds.
pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: valid out-pointer to a timespec; CLOCK_MONOTONIC always exists on Linux,
    // so the call cannot fail.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    u64::try_from(ts.tv_sec).unwrap_or(0) * 1_000_000_000 + u64::try_from(ts.tv_nsec).unwrap_or(0)
}

impl Clock {
    /// Samples both clocks now.
    pub fn new() -> Self {
        Self {
            wall: SystemTime::now(),
            mono_ns: monotonic_ns(),
        }
    }

    /// Wall time of a kernel timestamp.
    pub fn wall(&self, ts_ns: u64) -> SystemTime {
        if ts_ns >= self.mono_ns {
            self.wall + Duration::from_nanos(ts_ns - self.mono_ns)
        } else {
            self.wall - Duration::from_nanos(self.mono_ns - ts_ns)
        }
    }

    /// RFC 3339 (microseconds) of a kernel timestamp.
    pub fn format(&self, ts_ns: u64) -> String {
        match jiff::Timestamp::try_from(self.wall(ts_ns)) {
            Ok(ts) => format!("{ts:.6}"),
            Err(_) => format!("mono+{ts_ns}ns"),
        }
    }

    /// Unix milliseconds of a kernel timestamp.
    pub fn unix_ms(&self, ts_ns: u64) -> u64 {
        self.wall(ts_ns)
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64)
    }

    /// Unix nanoseconds of a kernel timestamp.
    pub fn unix_ns(&self, ts_ns: u64) -> u64 {
        self.wall(ts_ns)
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64)
    }
}

/// Bytes up to the first NUL, lossily decoded.
pub fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// Command name of an event.
pub fn comm(b: &[u8; COMM_LEN]) -> String {
    cstr(b)
}

/// Name of a [`hook`].
pub fn hook_name(h: u8) -> &'static str {
    match h {
        hook::CONNECT4 => "connect4",
        hook::CONNECT6 => "connect6",
        hook::SENDMSG4 => "sendmsg4",
        hook::SENDMSG6 => "sendmsg6",
        hook::SOCK_CREATE => "sock_create",
        hook::INET_ACCEPT => "inet_accept",
        hook::PACKET_SOCKET => "packet_socket",
        hook::RECVMSG4 => "recvmsg4",
        hook::RECVMSG6 => "recvmsg6",
        hook::LISTEN => "listen",
        _ => "unknown",
    }
}

/// Name of an IP protocol.
pub fn protocol_name(p: u8) -> String {
    match p {
        proto::TCP => "tcp".into(),
        proto::UDP => "udp".into(),
        proto::ICMP => "icmp".into(),
        proto::ICMPV6 => "icmpv6".into(),
        0 => "ip".into(),
        n => n.to_string(),
    }
}

/// Name of an address family.
pub fn family_name(f: u8) -> &'static str {
    match f {
        family::INET => "inet",
        family::INET6 => "inet6",
        family::PACKET => "packet",
        _ => "other",
    }
}

/// Names of the set [`flags`] bits.
pub fn flag_names(f: u16) -> Vec<&'static str> {
    [
        (flags::UNKNOWN_IDENTITY, "unknown_identity"),
        (flags::WOULD_DENY, "would_deny"),
        (flags::AUDIT_RULE, "audit_rule"),
        (flags::NO_RULE, "no_rule"),
        (flags::RAW_SOCKET, "raw_socket"),
        (flags::OBSERVE_ONLY, "observe_only"),
        (flags::NO_PROCESS, "no_process"),
        (flags::UNCOVERED, "uncovered"),
        (flags::OT_GUARD, "ot_guard"),
    ]
    .into_iter()
    .filter(|(bit, _)| f & bit != 0)
    .map(|(_, n)| n)
    .collect()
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

/// `a.b.c.d:port` or `[v6]:port`; IPv4-mapped addresses print as IPv4.
pub fn endpoint(addr: [u8; 16], port: u16) -> String {
    let v6 = Ipv6Addr::from(addr);
    match v6.to_ipv4_mapped() {
        Some(v4) => format!("{v4}:{port}"),
        None => format!("{}", std::net::SocketAddr::new(IpAddr::V6(v6), port)),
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
        let mut sec = [0u8; size_of::<SecurityEvent>()];
        sec[..4].copy_from_slice(&kind::SECURITY.to_ne_bytes());
        assert!(matches!(Event::decode(&sec), Some(Event::Security(_))));
        assert!(Event::decode(&sec[..50]).is_none());
    }

    #[test]
    fn security_names() {
        for w in 1..=5 {
            assert_ne!(security_action_name(w), "unknown");
        }
        assert_eq!(io_uring_op_name(security::uring::CONNECT), "connect");
        assert_eq!(bpf_cmd_name(14), "BPF_MAP_GET_FD_BY_ID");
    }

    #[test]
    fn every_kernel_flag_has_a_name() {
        let all = (0..16)
            .map(|b| 1u16 << b)
            .filter(|b| *b != flags::TRUNCATED)
            .fold(0, |a, b| a | b);
        let defined = flags::UNKNOWN_IDENTITY
            | flags::WOULD_DENY
            | flags::AUDIT_RULE
            | flags::NO_RULE
            | flags::RAW_SOCKET
            | flags::OBSERVE_ONLY
            | flags::NO_PROCESS
            | flags::UNCOVERED
            | flags::OT_GUARD;
        assert_eq!(flag_names(all & defined).len(), 9);
    }

    #[test]
    fn clock_maps_monotonic_to_wall_time() {
        let c = Clock::new();
        let now = monotonic_ns();
        let ms = c.unix_ms(now);
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        assert!(wall.abs_diff(ms) < 1000);
    }
}
