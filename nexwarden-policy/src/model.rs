// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! The YAML policy format (`apiVersion: nexwarden/v1`).
//!
//! ```yaml
//! apiVersion: nexwarden/v1
//! kind: Policy
//! metadata: { name: plant-gateway, author: ot-team, created: "2026-12-02" }
//! defaultAction: deny          # for processes no rule selects
//! include: [packs/dns.yaml]    # RulePack files, relative to this file
//! rules:
//!   - name: modbus-gateway
//!     selector: { exe: /opt/scada/bin/modbus-gw, unit: modbus-gw.service }
//!     network:
//!       - { direction: outbound, protocol: tcp, cidr: 10.20.0.0/16, ports: [502] }
//!       - { protocol: udp, dns: ntp.plant.local, ports: [123] }
//! ```

use std::{borrow::Cow, fmt};

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Deserializer, Serialize, de};

use crate::net::{Cidr, Direction, PortRange, Protocol};

/// `apiVersion`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum ApiVersion {
    /// The only version so far.
    #[default]
    #[serde(rename = "nexwarden/v1")]
    V1,
}

/// `kind` of a policy file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum PolicyKind {
    /// A policy.
    Policy,
}

/// `kind` of a rule pack file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum RulePackKind {
    /// A reusable set of rules for `include`.
    RulePack,
}

/// Action for processes the policy does not select.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum DefaultAction {
    /// Allow everything they do.
    Allow,
    /// Allow, flagged for review (audit_rule).
    Audit,
    /// Deny (in enforce mode).
    Deny,
}

/// What a rule does with traffic its permissions match.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    /// Allow, flagged for review. Weaker than `allow` when both match.
    Audit,
    /// Allow.
    #[default]
    Allow,
}

/// Descriptive metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    /// Name.
    #[serde(deserialize_with = "non_empty")]
    #[schemars(length(min = 1))]
    pub name: String,
    /// Free text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Who wrote it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Creation date (free form, e.g. 2026-12-02).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
}

/// Which processes a rule applies to. Every field given must match (AND); at least
/// one is required. `exe`, `unit` and `image` are globs (`*` within a path
/// segment, `**` across segments, `?` one character).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Selector {
    /// Executable path glob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    /// Exact SHA-256 of the binary (64 hex characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// systemd unit glob (long-lived `.service` units).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Container image glob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// User name (or numeric uid).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

/// A string that must not be empty (checked while parsing, so errors carry a position).
/// A list written as nothing (`network:` with every entry commented out) is empty,
/// as it was before the move to serde-saphyr, which rejects null for a sequence.
fn null_as_empty<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Vec<T>, D::Error> {
    Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
}

fn non_empty<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let s = String::deserialize(d)?;
    if s.trim().is_empty() {
        return Err(de::Error::custom("name must not be empty"));
    }
    Ok(s)
}

/// Wire form of [`Selector`]; validated into it while parsing.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSelector {
    #[serde(default)]
    exe: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    unit: Option<String>,
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    user: Option<String>,
}

impl TryFrom<RawSelector> for Selector {
    type Error = String;
    fn try_from(r: RawSelector) -> Result<Self, String> {
        let s = Self {
            exe: r.exe,
            sha256: r.sha256,
            unit: r.unit,
            image: r.image,
            user: r.user,
        };
        if [&s.exe, &s.sha256, &s.unit, &s.image, &s.user]
            .iter()
            .all(|f| f.as_deref().is_none_or(str::is_empty))
        {
            return Err("a selector needs at least one of exe, sha256, unit, image, user".into());
        }
        if let Some(h) = &s.sha256
            && !(h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(format!("sha256 {h:?} must be 64 hex characters"));
        }
        if let Some(e) = &s.exe
            && !(e.starts_with('/') || e.starts_with("comm:") || e.starts_with('*'))
        {
            return Err(format!(
                "exe {e:?} must be an absolute path, a glob starting with `*`, or comm:<name>"
            ));
        }
        Ok(s)
    }
}

impl<'de> Deserialize<'de> for Selector {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        RawSelector::deserialize(d)?
            .try_into()
            .map_err(de::Error::custom)
    }
}

/// Wire form of [`Permission`]; validated into it while parsing.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(
    title = "Permission",
    description = "Traffic a rule allows. Set exactly one of `cidr` or `dns`; omit `ports` for any port."
)]
struct RawPermission {
    /// `outbound` (default) or `inbound`.
    #[serde(default)]
    direction: Direction,
    /// `any` (default), `tcp`, `udp`, `icmp`, `icmpv6`.
    #[serde(default)]
    protocol: Protocol,
    /// Peer address or prefix.
    #[serde(default)]
    cidr: Option<Cidr>,
    /// Peer DNS name (resolved by the agent; see docs/POLICY.md for limits).
    #[serde(default)]
    dns: Option<String>,
    /// Remote port outbound, local port inbound. Omit for any port.
    #[serde(default)]
    ports: Option<Vec<PortRange>>,
    /// Modbus/TCP function codes these processes may send to these servers, when
    /// a guard with `inspect: modbus` covers the port. Omitted: read-only (1-4).
    #[serde(default)]
    modbus: Option<ModbusPermission>,
}

/// Modbus/TCP function codes a permission allows (see docs/OT-SAFETY.md).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModbusPermission {
    /// Function codes 1..=127, e.g. `[1, 2, 3, 4]` (reads) or `[3, 6, 16]`.
    #[schemars(length(min = 1))]
    pub functions: Vec<u8>,
}

impl<'de> Deserialize<'de> for ModbusPermission {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            functions: Vec<u8>,
        }
        let r = Raw::deserialize(d)?;
        if r.functions.is_empty() {
            return Err(de::Error::custom("modbus.functions must not be empty"));
        }
        if let Some(f) = r.functions.iter().find(|&&f| f == 0 || f > 127) {
            return Err(de::Error::custom(format!(
                "modbus function code {f} is out of range (1-127)"
            )));
        }
        Ok(Self {
            functions: r.functions,
        })
    }
}

/// Deep inspection a guard turns on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Inspect {
    /// Modbus/TCP: function codes are checked against the rules' allow-lists.
    Modbus,
}

/// An OT guard: only processes a rule names for one of these ports, with the
/// port listed explicitly, may connect to it, and only to the addresses that
/// rule gives. Everything else (other processes, broad any-port rules, the
/// default action) is flagged, or denied once the guard is listed in the
/// policy's `enforceGuards` and the agent is in enforce mode.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Guard {
    /// Unique name (by convention the pack's protocol, e.g. `modbus-tcp`).
    #[schemars(length(min = 1))]
    pub name: String,
    /// Free text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Guarded TCP server ports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcp: Vec<PortRange>,
    /// Guarded UDP server ports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub udp: Vec<PortRange>,
    /// Protocol inspection (needs exactly one TCP port).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspect: Option<Inspect>,
}

impl Guard {
    /// Whether the guard covers an outbound flow to `port` over IP protocol `p`.
    pub fn covers(&self, p: u8, port: u16) -> bool {
        let ports = match Protocol::from_number(p) {
            Some(Protocol::Tcp) => &self.tcp,
            Some(Protocol::Udp) => &self.udp,
            _ => return false,
        };
        ports.iter().any(|r| r.contains(port))
    }
}

impl<'de> Deserialize<'de> for Guard {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            #[serde(deserialize_with = "non_empty")]
            name: String,
            #[serde(default)]
            description: Option<String>,
            #[serde(default, deserialize_with = "null_as_empty")]
            tcp: Vec<PortRange>,
            #[serde(default, deserialize_with = "null_as_empty")]
            udp: Vec<PortRange>,
            #[serde(default)]
            inspect: Option<Inspect>,
        }
        let r = Raw::deserialize(d)?;
        if r.tcp.is_empty() && r.udp.is_empty() {
            return Err(de::Error::custom("a guard needs tcp or udp ports"));
        }
        let width: u32 = r.tcp.iter().chain(&r.udp).map(PortRange::width).sum();
        if width > 64 {
            return Err(de::Error::custom(format!(
                "guard {:?} covers {width} ports (max 64)",
                r.name
            )));
        }
        if r.inspect == Some(Inspect::Modbus) && !(r.tcp.len() == 1 && r.tcp[0].width() == 1) {
            return Err(de::Error::custom(
                "inspect: modbus needs exactly one tcp port (e.g. tcp: [502])",
            ));
        }
        Ok(Self {
            name: r.name,
            description: r.description,
            tcp: r.tcp,
            udp: r.udp,
            inspect: r.inspect,
        })
    }
}

/// Peer of a permission.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Target {
    /// Address prefix.
    Cidr(Cidr),
    /// DNS name.
    Dns(String),
}

/// Traffic a rule allows.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Permission {
    /// Direction.
    pub direction: Direction,
    /// Protocol.
    pub protocol: Protocol,
    /// Peer.
    pub target: Target,
    /// Ports (`None` = any).
    pub ports: Option<Vec<PortRange>>,
    /// Modbus function codes (see [`ModbusPermission`]).
    pub modbus: Option<ModbusPermission>,
}

impl Permission {
    /// Whether the permission lists `port` explicitly (not "any port").
    pub fn names_port(&self, port: u16) -> bool {
        self.ports
            .as_ref()
            .is_some_and(|r| r.iter().any(|r| r.contains(port)))
    }
}

/// Whether `name` is a plausible DNS name (letters, digits, `-`, dots, <= 253).
pub fn valid_dns_name(name: &str) -> bool {
    let n = name.strip_suffix('.').unwrap_or(name);
    !n.is_empty()
        && n.len() <= 253
        && n.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

impl TryFrom<RawPermission> for Permission {
    type Error = String;
    fn try_from(r: RawPermission) -> Result<Self, String> {
        let target = match (r.cidr, r.dns) {
            (Some(c), None) => Target::Cidr(c),
            (None, Some(d)) if valid_dns_name(&d) => {
                Target::Dns(d.trim_end_matches('.').to_ascii_lowercase())
            }
            (None, Some(d)) => return Err(format!("dns {d:?} is not a valid host name")),
            (Some(_), Some(_)) => return Err("set either cidr or dns, not both".into()),
            (None, None) => {
                return Err(
                    "a permission needs cidr or dns (use cidr: 0.0.0.0/0 for any IPv4 address)"
                        .into(),
                );
            }
        };
        if let Some(p) = &r.ports {
            if !r.protocol.has_ports() {
                return Err(format!("protocol {:?} has no ports", r.protocol).to_lowercase());
            }
            if p.is_empty() {
                return Err("ports must not be empty (omit it for any port)".into());
            }
        }
        if r.modbus.is_some()
            && (r.ports.is_none()
                || !matches!(r.protocol, Protocol::Tcp | Protocol::Any)
                || r.direction != Direction::Outbound)
        {
            return Err("modbus needs an outbound tcp permission with explicit ports".into());
        }
        Ok(Self {
            direction: r.direction,
            protocol: r.protocol,
            target,
            ports: r.ports,
            modbus: r.modbus,
        })
    }
}

impl<'de> Deserialize<'de> for Permission {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        RawPermission::deserialize(d)?
            .try_into()
            .map_err(de::Error::custom)
    }
}

impl JsonSchema for Permission {
    fn schema_name() -> Cow<'static, str> {
        "Permission".into()
    }
    fn json_schema(g: &mut SchemaGenerator) -> Schema {
        let mut s = RawPermission::json_schema(g);
        if let Some(o) = s.as_object_mut() {
            o.insert(
                "oneOf".into(),
                serde_json::json!([{ "required": ["cidr"] }, { "required": ["dns"] }]),
            );
        }
        s
    }
}

impl Serialize for Permission {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut m = s.serialize_map(None)?;
        m.serialize_entry("direction", &self.direction)?;
        m.serialize_entry("protocol", &self.protocol)?;
        match &self.target {
            Target::Cidr(c) => m.serialize_entry("cidr", c)?,
            Target::Dns(d) => m.serialize_entry("dns", d)?,
        }
        if let Some(p) = &self.ports {
            m.serialize_entry("ports", p)?;
        }
        if let Some(mb) = &self.modbus {
            m.serialize_entry("modbus", mb)?;
        }
        m.end()
    }
}

/// A rule: processes plus the traffic they may have.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Unique name.
    #[serde(deserialize_with = "non_empty")]
    #[schemars(length(min = 1))]
    pub name: String,
    /// Free text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Processes this rule applies to.
    pub selector: Selector,
    /// `allow` (default) or `audit`.
    #[serde(default)]
    pub action: RuleAction,
    /// Allowed traffic. Empty: the selected processes may not use the network.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub network: Vec<Permission>,
}

/// A policy file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PolicyFile {
    /// Must be `nexwarden/v1`.
    pub api_version: ApiVersion,
    /// Must be `Policy`.
    pub kind: PolicyKind,
    /// Metadata.
    pub metadata: Metadata,
    /// Action for processes no rule selects.
    pub default_action: DefaultAction,
    /// RulePack files whose rules are added before this file's rules.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_as_empty"
    )]
    pub include: Vec<String>,
    /// Guards defined here (in addition to the packs').
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_as_empty"
    )]
    pub guards: Vec<Guard>,
    /// Guards that deny in enforce mode. Every other guard only flags (audit).
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_as_empty"
    )]
    pub enforce_guards: Vec<String>,
    /// Rules.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub rules: Vec<Rule>,
}

/// A reusable rule pack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RulePackFile {
    /// Must be `nexwarden/v1`.
    pub api_version: ApiVersion,
    /// Must be `RulePack`.
    pub kind: RulePackKind,
    /// Metadata.
    pub metadata: Metadata,
    /// Further packs.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_as_empty"
    )]
    pub include: Vec<String>,
    /// Guards (audit-only until the policy lists them in `enforceGuards`).
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_as_empty"
    )]
    pub guards: Vec<Guard>,
    /// Rules.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub rules: Vec<Rule>,
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cidr(c) => c.fmt(f),
            Self::Dns(d) => d.fmt(f),
        }
    }
}
