// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! DNS for policies with `dns:` targets.
//!
//! - **Resolver**: names used by the policy are resolved via the nameservers in
//!   `/etc/resolv.conf` (A and AAAA, plain UDP) and refreshed when their TTL runs out.
//! - **Sniffer**: an AF_PACKET socket with a classic BPF filter receives UDP
//!   packets from source port 53 (on every interface, including the loopback hop
//!   from a local stub like systemd-resolved) and records which names resolved to
//!   which addresses, so `dns:` rules follow the answers applications really got.
//!
//! Limits: answers are host-wide, not per process; DNS over TCP, DoT/DoH, IPv6
//! extension headers and fragmented responses are not seen; an application can
//! connect to a fresh answer before the policy is updated (first connection to a
//! new IP of a round-robin name may be denied; retries succeed).

use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr, UdpSocket},
    os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd},
    path::Path,
    sync::{
        Arc, Mutex,
        mpsc::{SyncSender, TrySendError},
    },
    time::{Duration, Instant},
};

use nexwarden_policy::net::{Cidr, addr16};

/// Addresses learned for a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// Lowercase name, no trailing dot.
    pub name: String,
    /// Addresses (16 bytes, IPv4-mapped).
    pub addrs: Vec<[u8; 16]>,
    /// Smallest TTL of the records (seconds).
    pub ttl: u32,
}

/// Where an answer came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Update {
    /// Our own query for a policy name.
    Resolved(Answer),
    /// A response seen on the wire.
    Observed(Answer),
}

// ------------------------------------------------------------------- wire format

/// A DNS query for `name` (`qtype` 1 = A, 28 = AAAA), recursion desired.
pub fn encode_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(name.len() + 18);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len().min(63) as u8);
        q.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *b.get(at)?,
        *b.get(at + 1)?,
        *b.get(at + 2)?,
        *b.get(at + 3)?,
    ]))
}

/// Reads a (possibly compressed) name at `pos`; returns it and the position after
/// it in the original stream.
fn read_name(b: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut end = None;
    for _ in 0..64 {
        let len = *b.get(pos)? as usize;
        match len {
            0 => return Some((out.to_ascii_lowercase(), end.unwrap_or(pos + 1))),
            l if l & 0xc0 == 0xc0 => {
                let ptr = usize::from(be16(b, pos)?) & 0x3fff;
                end.get_or_insert(pos + 2);
                if ptr >= pos {
                    return None; // pointers must go backwards (no loops)
                }
                pos = ptr;
            }
            l if l <= 63 => {
                let label = b.get(pos + 1..pos + 1 + l)?;
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(&String::from_utf8_lossy(label));
                pos += 1 + l;
            }
            _ => return None,
        }
    }
    None
}

/// Parses a DNS response: the question name and its A/AAAA answers (records of
/// CNAME targets in the same answer section are included).
pub fn parse_response(b: &[u8]) -> Option<(u16, Answer)> {
    let id = be16(b, 0)?;
    let flags = be16(b, 2)?;
    if flags & 0x8000 == 0 || flags & 0x000f != 0 {
        return None; // not a response, or an error rcode
    }
    let (qd, an) = (be16(b, 4)?, be16(b, 6)?);
    if qd != 1 {
        return None;
    }
    let (name, mut pos) = read_name(b, 12)?;
    pos += 4;
    let mut addrs = Vec::new();
    let mut ttl = u32::MAX;
    for _ in 0..an.min(64) {
        let (_, p) = read_name(b, pos)?;
        let (rtype, rttl, rdlen) = (be16(b, p)?, be32(b, p + 4)?, usize::from(be16(b, p + 8)?));
        let rdata = b.get(p + 10..p + 10 + rdlen)?;
        match (rtype, rdlen) {
            (1, 4) => addrs.push(addr16(IpAddr::from(<[u8; 4]>::try_from(rdata).ok()?))),
            (28, 16) => addrs.push(<[u8; 16]>::try_from(rdata).ok()?),
            _ => {}
        }
        if matches!(rtype, 1 | 28) {
            ttl = ttl.min(rttl);
        }
        pos = p + 10 + rdlen;
    }
    (!addrs.is_empty()).then_some((id, Answer { name, addrs, ttl }))
}

/// UDP payload of an IPv4/IPv6 packet from source port 53.
fn udp_payload(pkt: &[u8]) -> Option<&[u8]> {
    let (start, proto) = match pkt.first()? >> 4 {
        4 => (usize::from(pkt.first()? & 0x0f) * 4, *pkt.get(9)?),
        6 => (40, *pkt.get(6)?),
        _ => return None,
    };
    if proto != 17 || be16(pkt, start)? != 53 {
        return None;
    }
    pkt.get(start + 8..)
}

// --------------------------------------------------------------------- resolver

/// Nameservers from a resolv.conf (at most three, like libc).
pub fn nameservers(resolv_conf: &Path) -> Vec<IpAddr> {
    std::fs::read_to_string(resolv_conf)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|v| v.trim().parse().ok())
        .take(3)
        .collect()
}

fn query(server: IpAddr, name: &str) -> Option<Answer> {
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().ok()?
    } else {
        "[::]:0".parse().ok()?
    };
    let sock = UdpSocket::bind(bind).ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    sock.connect((server, 53)).ok()?;
    let mut all = Answer {
        name: name.to_owned(),
        addrs: Vec::new(),
        ttl: u32::MAX,
    };
    for (i, qtype) in [1u16, 28].into_iter().enumerate() {
        let id = (std::process::id() as u16)
            .wrapping_add(i as u16)
            .wrapping_mul(31);
        sock.send(&encode_query(id, name, qtype)).ok()?;
        let mut buf = [0u8; 1500];
        for _ in 0..3 {
            let Ok(n) = sock.recv(&mut buf) else { break };
            if let Some((rid, a)) = parse_response(&buf[..n])
                && rid == id
            {
                all.addrs.extend(a.addrs);
                all.ttl = all.ttl.min(a.ttl);
                break;
            }
        }
    }
    (!all.addrs.is_empty()).then_some(all)
}

/// Resolves the shared list of policy names in the background, each again when
/// its TTL (clamped to `min_ttl..=max_ttl`) expires; failures retry after 30 s.
pub fn spawn_resolver(
    names: Arc<Mutex<Vec<String>>>,
    servers: Vec<IpAddr>,
    min_ttl: u32,
    max_ttl: u32,
    tx: SyncSender<Update>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("dns-resolver".into())
        .spawn(move || {
            let mut due: HashMap<String, Instant> = HashMap::new();
            loop {
                let list = names.lock().map(|n| n.clone()).unwrap_or_default();
                due.retain(|n, _| list.contains(n));
                for name in list {
                    if due.get(&name).is_some_and(|t| *t > Instant::now()) {
                        continue;
                    }
                    match servers.iter().find_map(|s| query(*s, &name)) {
                        Some(a) => {
                            due.insert(
                                name,
                                Instant::now()
                                    + Duration::from_secs(u64::from(a.ttl.clamp(min_ttl, max_ttl))),
                            );
                            if matches!(
                                tx.try_send(Update::Resolved(a)),
                                Err(TrySendError::Disconnected(_))
                            ) {
                                return;
                            }
                        }
                        None => {
                            tracing::warn!(name, "could not resolve policy name; retrying in 30s");
                            due.insert(name, Instant::now() + Duration::from_secs(30));
                        }
                    }
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        })
}

// ---------------------------------------------------------------------- sniffer

/// Classic BPF: accept IPv4 (unfragmented) and IPv6 UDP packets with source port
/// 53; offsets are relative to the network header (SOCK_DGRAM packet socket).
const FILTER: [(u16, u8, u8, u32); 17] = [
    (0x30, 0, 0, 0),       // 0  ldb [0]
    (0x74, 0, 0, 4),       // 1  rsh #4            A = IP version
    (0x15, 0, 7, 4),       // 2  jeq #4            -> 3 : 10
    (0x30, 0, 0, 9),       // 3  ldb [9]           IPv4 protocol
    (0x15, 0, 11, 17),     // 4  jeq #17 (UDP)     -> 5 : drop
    (0x28, 0, 0, 6),       // 5  ldh [6]           flags + fragment offset
    (0x45, 9, 0, 0x1fff),  // 6  jset #0x1fff      -> drop : 7
    (0xb1, 0, 0, 0),       // 7  ldxb 4*([0]&0xf)  X = IPv4 header length
    (0x48, 0, 0, 0),       // 8  ldh [x+0]         UDP source port
    (0x15, 5, 6, 53),      // 9  jeq #53           -> accept : drop
    (0x15, 0, 5, 6),       // 10 jeq #6            -> 11 : drop
    (0x30, 0, 0, 6),       // 11 ldb [6]           IPv6 next header
    (0x15, 0, 3, 17),      // 12 jeq #17           -> 13 : drop
    (0x28, 0, 0, 40),      // 13 ldh [40]          UDP source port
    (0x15, 0, 1, 53),      // 14 jeq #53           -> accept : drop
    (0x06, 0, 0, 0x40000), // 15 ret accept (up to 256 KiB)
    (0x06, 0, 0, 0),       // 16 ret drop
];

/// Opens the filtered packet socket (needs CAP_NET_RAW; call before dropping it).
pub fn open_sniffer() -> std::io::Result<OwnedFd> {
    let proto = (libc::ETH_P_ALL as u16).to_be() as i32;
    // SAFETY: plain socket(2) call; the result is checked before use.
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            proto,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is a freshly created, valid descriptor we exclusively own.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut code: Vec<libc::sock_filter> = FILTER
        .iter()
        .map(|&(code, jt, jf, k)| libc::sock_filter { code, jt, jf, k })
        .collect();
    let prog = libc::sock_fprog {
        len: code.len() as u16,
        filter: code.as_mut_ptr(),
    };
    // SAFETY: prog points to `code`, which outlives the call; the kernel copies it.
    let rc = unsafe {
        libc::setsockopt(
            owned.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&raw const prog).cast(),
            size_of::<libc::sock_fprog>() as u32,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let tv = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    // SAFETY: valid fd and a properly sized timeval.
    unsafe {
        libc::setsockopt(
            owned.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast(),
            size_of::<libc::timeval>() as u32,
        )
    };
    Ok(owned)
}

/// Reads DNS responses until the receiving side goes away.
pub fn spawn_sniffer(
    fd: OwnedFd,
    tx: SyncSender<Update>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("dns-sniffer".into())
        .spawn(move || {
            let mut buf = vec![0u8; 65_536];
            loop {
                // SAFETY: buf is valid for buf.len() bytes for the duration of the call.
                let n =
                    unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                if n <= 0 {
                    continue; // timeout or EINTR: loop (and notice a closed channel below)
                }
                let Some(ans) = udp_payload(&buf[..n as usize]).and_then(parse_response) else {
                    continue;
                };
                if matches!(
                    tx.try_send(Update::Observed(ans.1)),
                    Err(TrySendError::Disconnected(_))
                ) {
                    return;
                }
            }
        })
}

// ------------------------------------------------------------------------ cache

/// Current addresses of the names a policy uses.
#[derive(Default)]
pub struct Cache {
    names: HashMap<String, BTreeMap<[u8; 16], u64>>,
}

/// Addresses stay this long after their TTL (applications cache answers longer
/// than they should; existing connections are never affected either way).
const GRACE_MS: u64 = 300_000;
/// Addresses kept per name.
const MAX_ADDRS: usize = 256;

impl Cache {
    /// Records an answer for a name the policy uses; returns whether a new address
    /// appeared.
    pub fn update(&mut self, a: &Answer, now_ms: u64, min_ttl: u32) -> bool {
        let Some(set) = self.names.get_mut(&a.name) else {
            return false;
        };
        let until = now_ms + u64::from(a.ttl.max(min_ttl)) * 1000 + GRACE_MS;
        let mut changed = false;
        for addr in &a.addrs {
            if set.len() >= MAX_ADDRS && !set.contains_key(addr) {
                continue;
            }
            changed |= set.insert(*addr, until).is_none();
        }
        changed
    }

    /// Drops expired addresses; returns whether anything changed.
    pub fn expire(&mut self, now_ms: u64) -> bool {
        let mut changed = false;
        for set in self.names.values_mut() {
            let before = set.len();
            set.retain(|_, until| *until > now_ms);
            changed |= set.len() != before;
        }
        changed
    }

    /// Sets the names to track (keeps what is known about names that stay).
    pub fn track(&mut self, names: &[String]) {
        self.names.retain(|n, _| names.contains(n));
        for n in names {
            self.names.entry(n.clone()).or_default();
        }
    }

    /// Host prefixes of a name.
    pub fn resolve(&self, name: &str) -> Vec<Cidr> {
        self.names
            .get(name)
            .map(|s| s.keys().map(|a| Cidr::host(*a)).collect())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A response for `plc.example.com` with a CNAME and two A records, using
    /// name compression, as a resolver would send it.
    fn response() -> Vec<u8> {
        let mut r = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0];
        r.extend_from_slice(b"\x03plc\x07example\x03com\x00\x00\x01\x00\x01");
        // CNAME plc.example.com -> edge.example.com (pointer to "example.com" at 16)
        r.extend_from_slice(&[
            0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 7, 4, b'e', b'd', b'g', b'e', 0xc0, 16,
        ]);
        // edge -> 10.0.0.7 (ttl 30) and 10.0.0.8 (ttl 120); owner is a pointer to the CNAME target
        r.extend_from_slice(&[0xc0, 0x2d, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 10, 0, 0, 7]);
        r.extend_from_slice(&[0xc0, 0x2d, 0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 10, 0, 0, 8]);
        r
    }

    #[test]
    fn parses_compressed_responses_with_cnames() {
        let (id, a) = parse_response(&response()).unwrap();
        assert_eq!(
            (id, a.name.as_str(), a.ttl),
            (0x1234, "plc.example.com", 30)
        );
        assert_eq!(
            a.addrs,
            [
                addr16("10.0.0.7".parse().unwrap()),
                addr16("10.0.0.8".parse().unwrap())
            ]
        );
    }

    #[test]
    fn rejects_malformed_and_hostile_input() {
        let good = response();
        for n in 0..good.len() {
            let _ = parse_response(&good[..n]); // truncations never panic
        }
        let mut looped = good.clone();
        looped[12] = 0xc0; // question name points at itself
        looped[13] = 12;
        assert!(parse_response(&looped).is_none());
        let mut query = good;
        query[2] = 0x01; // QR bit clear: a query, not a response
        assert!(parse_response(&query).is_none());
        assert!(parse_response(&[0xff; 600]).is_none());
    }

    #[test]
    fn query_encoding_round_trips_through_the_parser_shape() {
        let q = encode_query(7, "plc.example.com.", 28);
        assert_eq!(&q[..2], &[0, 7]);
        assert_eq!(read_name(&q, 12).unwrap().0, "plc.example.com");
        assert_eq!(&q[q.len() - 4..], &[0, 28, 0, 1]);
    }

    #[test]
    fn extracts_udp_payloads_from_ip_packets() {
        let dns = response();
        let mut v4 = vec![
            0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0, 127, 0, 0, 53, 127, 0, 0, 1,
        ];
        v4.extend_from_slice(&[0, 53, 0xd4, 0x31, 0, 0, 0, 0]);
        v4.extend_from_slice(&dns);
        assert_eq!(udp_payload(&v4), Some(&dns[..]));
        let mut v6 = vec![0x60, 0, 0, 0, 0, 0, 17, 64];
        v6.extend_from_slice(&[0u8; 32]);
        v6.extend_from_slice(&[0, 53, 0xd4, 0x31, 0, 0, 0, 0]);
        v6.extend_from_slice(&dns);
        assert_eq!(udp_payload(&v6), Some(&dns[..]));
        v4[21] = 54; // source port 54
        assert_eq!(udp_payload(&v4), None);
    }

    #[test]
    fn filter_jumps_land_on_accept_or_drop() {
        // Every conditional jump target must be inside the program.
        for (i, &(code, jt, jf, _)) in FILTER.iter().enumerate() {
            if code & 0x07 == 0x05 {
                assert!(
                    i + 1 + usize::from(jt) < FILTER.len()
                        && i + 1 + usize::from(jf) < FILTER.len(),
                    "insn {i}"
                );
            }
        }
        assert_eq!(FILTER[15].0, 0x06);
        assert_eq!(FILTER[16], (0x06, 0, 0, 0));
    }

    #[test]
    fn cache_tracks_policy_names_and_expires() {
        let mut c = Cache::default();
        c.track(&["plc.example.com".into()]);
        let (_, a) = parse_response(&response()).unwrap();
        assert!(c.update(&a, 1_000, 30));
        assert!(!c.update(&a, 2_000, 30));
        assert_eq!(c.resolve("plc.example.com").len(), 2);
        let other = Answer {
            name: "untracked.example".into(),
            ..a.clone()
        };
        assert!(!c.update(&other, 0, 30));
        // The second sighting (t=2000) extended the lifetime.
        assert!(!c.expire(2_000 + 30_000 + GRACE_MS - 1));
        assert!(c.expire(2_000 + 30_000 + GRACE_MS + 1));
        assert!(c.resolve("plc.example.com").is_empty());
    }

    #[test]
    fn reads_nameservers() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("resolv.conf");
        std::fs::write(&p, "# c\nnameserver 127.0.0.53\nnameserver ::1\nsearch x\nnameserver 1.1.1.1\nnameserver 9.9.9.9\n").unwrap();
        assert_eq!(nameservers(&p).len(), 3);
    }
}
