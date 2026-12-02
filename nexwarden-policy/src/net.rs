// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Network primitives: CIDR prefixes, ports, protocols and directions.
//!
//! Addresses are 16 bytes; IPv4 is IPv4-mapped (`::ffff:a.b.c.d`), exactly as in
//! the kernel policy trie, so `0.0.0.0/0` covers only IPv4 and `::/0` covers both.

use std::{
    borrow::Cow,
    fmt,
    net::{IpAddr, Ipv6Addr},
    str::FromStr,
};

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

const MAPPED: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

/// An address prefix in the 128-bit (IPv4-mapped) space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cidr {
    addr: [u8; 16],
    len: u8,
}

fn mask(mut a: [u8; 16], bits: u8) -> [u8; 16] {
    for (i, b) in a.iter_mut().enumerate() {
        let keep = (i32::from(bits) - i as i32 * 8).clamp(0, 8);
        *b &= (0xffu16 << (8 - keep)) as u8;
    }
    a
}

impl Cidr {
    /// Prefix of `len` bits (0..=128) of a 16-byte address; host bits are cleared.
    pub fn new(addr: [u8; 16], len: u8) -> Self {
        let len = len.min(128);
        Self {
            addr: mask(addr, len),
            len,
        }
    }

    /// A single host.
    pub fn host(addr: [u8; 16]) -> Self {
        Self::new(addr, 128)
    }

    /// Network address (16 bytes).
    pub fn addr(&self) -> [u8; 16] {
        self.addr
    }

    /// Prefix length in the 128-bit space.
    pub fn bits(&self) -> u8 {
        self.len
    }

    /// Whether this is an IPv4 prefix (inside `::ffff:0:0/96`).
    pub fn is_v4(&self) -> bool {
        self.len >= 96 && self.addr[..12] == MAPPED
    }

    /// Whether this prefix covers every address of its family.
    pub fn is_any(&self) -> bool {
        self.len == 0 || (self.len == 96 && self.addr[..12] == MAPPED)
    }

    /// Whether `a` lies in this prefix.
    pub fn contains(&self, a: &[u8; 16]) -> bool {
        mask(*a, self.len) == self.addr
    }

    /// Whether `other` lies entirely in this prefix.
    pub fn covers(&self, other: &Cidr) -> bool {
        other.len >= self.len && self.contains(&other.addr)
    }

    /// The enclosing prefix of `len` bits (no-op if already shorter).
    pub fn truncate(&self, len: u8) -> Self {
        Self::new(self.addr, len.min(self.len))
    }
}

/// 16-byte form of an IP address.
pub fn addr16(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v6 = Ipv6Addr::from(self.addr);
        match (self.is_v4(), v6.to_ipv4_mapped()) {
            (true, Some(v4)) => write!(f, "{v4}/{}", self.len - 96),
            _ => write!(f, "{v6}/{}", self.len),
        }
    }
}

impl FromStr for Cidr {
    type Err = String;

    /// `a.b.c.d/n`, `x::/n`, or a bare address (a host). Host bits must be zero.
    fn from_str(s: &str) -> Result<Self, String> {
        let (ip, len) = match s.split_once('/') {
            Some((ip, len)) => (
                ip,
                Some(
                    len.parse::<u8>()
                        .map_err(|_| format!("invalid prefix length in {s:?}"))?,
                ),
            ),
            None => (s, None),
        };
        let ip: IpAddr = ip
            .parse()
            .map_err(|_| format!("invalid IP address in {s:?}"))?;
        let (addr, bits) = match ip {
            IpAddr::V4(_) => {
                let l = len.unwrap_or(32);
                if l > 32 {
                    return Err(format!("IPv4 prefix length must be <= 32 in {s:?}"));
                }
                (addr16(ip), 96 + l)
            }
            IpAddr::V6(_) => {
                let l = len.unwrap_or(128);
                if l > 128 {
                    return Err(format!("IPv6 prefix length must be <= 128 in {s:?}"));
                }
                (addr16(ip), l)
            }
        };
        let c = Self::new(addr, bits);
        if c.addr != addr {
            return Err(format!("{s:?} has host bits set; did you mean {c}?"));
        }
        Ok(c)
    }
}

impl Serialize for Cidr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(de::Error::custom)
    }
}

impl JsonSchema for Cidr {
    fn schema_name() -> Cow<'static, str> {
        "Cidr".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "description": "IPv4 or IPv6 address or prefix, e.g. 10.0.0.0/8, 192.168.1.5, 2001:db8::/32. Host bits must be zero.",
            "examples": ["10.20.0.0/16", "192.168.1.5", "2001:db8::/32"]
        })
    }
}

/// Inclusive port range (1..=65535).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PortRange {
    /// First port.
    pub lo: u16,
    /// Last port.
    pub hi: u16,
}

impl PortRange {
    /// Whether `p` is in the range.
    pub fn contains(&self, p: u16) -> bool {
        (self.lo..=self.hi).contains(&p)
    }

    /// Number of ports.
    pub fn width(&self) -> u32 {
        u32::from(self.hi) - u32::from(self.lo) + 1
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.lo == self.hi {
            write!(f, "{}", self.lo)
        } else {
            write!(f, "{}-{}", self.lo, self.hi)
        }
    }
}

impl FromStr for PortRange {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let p = |x: &str| {
            x.trim()
                .parse::<u16>()
                .ok()
                .filter(|&n| n != 0)
                .ok_or_else(|| format!("invalid port {x:?} (1-65535)"))
        };
        let (lo, hi) = match s.split_once('-') {
            Some((a, b)) => (p(a)?, p(b)?),
            None => (p(s)?, p(s)?),
        };
        if lo > hi {
            return Err(format!("port range {s:?} is reversed"));
        }
        Ok(Self { lo, hi })
    }
}

impl Serialize for PortRange {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.lo == self.hi {
            s.serialize_u16(self.lo)
        } else {
            s.collect_str(self)
        }
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl de::Visitor<'_> for V {
            type Value = PortRange;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a port (1-65535) or a range \"lo-hi\"")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<PortRange, E> {
                u16::try_from(v)
                    .ok()
                    .filter(|&p| p != 0)
                    .map(|p| PortRange { lo: p, hi: p })
                    .ok_or_else(|| E::custom(format!("invalid port {v} (1-65535)")))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<PortRange, E> {
                u64::try_from(v)
                    .map_err(|_| E::custom(format!("invalid port {v} (1-65535)")))
                    .and_then(|v| self.visit_u64(v))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<PortRange, E> {
                v.parse().map_err(E::custom)
            }
        }
        d.deserialize_any(V)
    }
}

impl JsonSchema for PortRange {
    fn schema_name() -> Cow<'static, str> {
        "PortRange".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "A port, or an inclusive range written \"lo-hi\".",
            "oneOf": [
                { "type": "integer", "minimum": 1, "maximum": 65535 },
                { "type": "string", "pattern": "^[0-9]{1,5}-[0-9]{1,5}$" }
            ]
        })
    }
}

/// Traffic direction.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    /// This host connects out (`cidr`/`dns` is the remote, `ports` the remote port).
    #[default]
    Outbound,
    /// A peer connects in (`cidr`/`dns` is the peer, `ports` the local service port).
    Inbound,
}

impl Direction {
    /// Kernel `direction` value.
    pub fn kernel(self) -> u8 {
        match self {
            Self::Outbound => nexwarden_common::direction::OUTBOUND,
            Self::Inbound => nexwarden_common::direction::INBOUND,
        }
    }

    /// From a kernel `direction` value.
    pub fn from_kernel(d: u8) -> Option<Self> {
        match d {
            nexwarden_common::direction::OUTBOUND => Some(Self::Outbound),
            nexwarden_common::direction::INBOUND => Some(Self::Inbound),
            _ => None,
        }
    }
}

/// IP protocol of a permission.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// Any protocol (ports, if given, apply to TCP and UDP).
    #[default]
    Any,
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// ICMP (no ports).
    Icmp,
    /// ICMPv6 (no ports).
    Icmpv6,
}

impl Protocol {
    /// Kernel protocol number (0 = any).
    pub fn number(self) -> u8 {
        use nexwarden_common::proto;
        match self {
            Self::Any => proto::ANY,
            Self::Tcp => proto::TCP,
            Self::Udp => proto::UDP,
            Self::Icmp => proto::ICMP,
            Self::Icmpv6 => proto::ICMPV6,
        }
    }

    /// From a kernel protocol number.
    pub fn from_number(n: u8) -> Option<Self> {
        use nexwarden_common::proto;
        match n {
            proto::TCP => Some(Self::Tcp),
            proto::UDP => Some(Self::Udp),
            proto::ICMP => Some(Self::Icmp),
            proto::ICMPV6 => Some(Self::Icmpv6),
            _ => None,
        }
    }

    /// Whether flows of protocol number `n` match.
    pub fn matches(self, n: u8) -> bool {
        self == Self::Any || self.number() == n
    }

    /// Whether the protocol has ports.
    pub fn has_ports(self) -> bool {
        matches!(self, Self::Any | Self::Tcp | Self::Udp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_prints_cidrs() {
        for s in [
            "10.0.0.0/8",
            "192.168.1.5/32",
            "0.0.0.0/0",
            "2001:db8::/32",
            "::/0",
            "fe80::1/128",
        ] {
            assert_eq!(s.parse::<Cidr>().unwrap().to_string(), s);
        }
        assert_eq!(
            "192.168.1.5".parse::<Cidr>().unwrap().to_string(),
            "192.168.1.5/32"
        );
        assert_eq!("2001:db8::1".parse::<Cidr>().unwrap().bits(), 128);
        let e = "10.0.0.1/8".parse::<Cidr>().unwrap_err();
        assert!(e.contains("did you mean 10.0.0.0/8"), "{e}");
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        assert!("plc.local".parse::<Cidr>().is_err());
    }

    #[test]
    fn containment_respects_families() {
        let v4any: Cidr = "0.0.0.0/0".parse().unwrap();
        let all: Cidr = "::/0".parse().unwrap();
        let v6: Cidr = "2001:db8::/32".parse().unwrap();
        let host = addr16("10.1.2.3".parse().unwrap());
        assert!(v4any.contains(&host) && all.contains(&host));
        assert!(!v4any.contains(&v6.addr()) && all.covers(&v6) && all.covers(&v4any));
        assert!(v4any.is_any() && all.is_any() && !v6.is_any());
        let net: Cidr = "10.1.0.0/16".parse().unwrap();
        assert!(net.covers(&Cidr::host(host)) && !Cidr::host(host).covers(&net));
        assert_eq!(
            Cidr::host(host).truncate(96 + 24).to_string(),
            "10.1.2.0/24"
        );
    }

    #[test]
    fn port_ranges() {
        assert_eq!(
            "8000-8100".parse::<PortRange>().unwrap(),
            PortRange { lo: 8000, hi: 8100 }
        );
        assert_eq!("502".parse::<PortRange>().unwrap().width(), 1);
        for bad in ["0", "70000", "9-1", "x"] {
            assert!(bad.parse::<PortRange>().is_err(), "{bad}");
        }
    }
}
