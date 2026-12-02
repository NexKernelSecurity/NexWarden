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
        Ok(Self {
            direction: r.direction,
            protocol: r.protocol,
            target,
            ports: r.ports,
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
    #[serde(default)]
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Rules.
    #[serde(default)]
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Rules.
    #[serde(default)]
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
