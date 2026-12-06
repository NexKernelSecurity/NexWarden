# Policy reference

<!-- Generated from the JSON Schema by `cargo xtask book`; do not edit.
     After changing the policy model: UPDATE_GOLDEN=1 cargo test -p xtask -->

Every field of a policy file (`kind: Policy`) and a rule pack (`kind: RulePack`),
generated from the JSON Schema the agent validates against. Unknown fields are
errors. [Writing policies](../POLICY.md) explains how the fields work together;
`nexwarden policy schema` prints the schema itself, for editors.

## Policy file

A policy file.

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `apiVersion` | [ApiVersion](#apiversion) | yes |  | Must be `nexwarden/v1`. |
| `defaultAction` | [DefaultAction](#defaultaction) | yes |  | Action for processes no rule selects. |
| `enforceGuards` | list of string |  |  | Guards that deny in enforce mode. Every other guard only flags (audit). |
| `guards` | list of [Guard](#guard) |  |  | Guards defined here (in addition to the packs'). |
| `include` | list of string |  |  | RulePack files whose rules are added before this file's rules. |
| `kind` | [PolicyKind](#policykind) | yes |  | Must be `Policy`. |
| `metadata` | [Metadata](#metadata) | yes |  | Metadata. |
| `rules` | list of [Rule](#rule) |  | `[]` | Rules. |

## Rule pack file

A reusable rule pack.

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `apiVersion` | [ApiVersion](#apiversion) | yes |  | Must be `nexwarden/v1`. |
| `guards` | list of [Guard](#guard) |  |  | Guards (audit-only until the policy lists them in `enforceGuards`). |
| `include` | list of string |  |  | Further packs. |
| `kind` | [RulePackKind](#rulepackkind) | yes |  | Must be `RulePack`. |
| `metadata` | [Metadata](#metadata) | yes |  | Metadata. |
| `rules` | list of [Rule](#rule) |  | `[]` | Rules. |

## Types

### ApiVersion

`apiVersion`.

| Value | Meaning |
|---|---|
| `nexwarden/v1` | The only version so far. |

### Cidr

IPv4 or IPv6 address or prefix, e.g. 10.0.0.0/8, 192.168.1.5, 2001:db8::/32. Host bits must be zero.

Type: string.

Examples: `10.20.0.0/16`, `192.168.1.5`, `2001:db8::/32`.

### DefaultAction

Action for processes the policy does not select.

| Value | Meaning |
|---|---|
| `allow` | Allow everything they do. |
| `audit` | Allow, flagged for review (audit_rule). |
| `deny` | Deny (in enforce mode). |

### Direction

Traffic direction.

| Value | Meaning |
|---|---|
| `outbound` | This host connects out (`cidr`/`dns` is the remote, `ports` the remote port). |
| `inbound` | A peer connects in (`cidr`/`dns` is the peer, `ports` the local service port). |

### Guard

An OT guard: only processes a rule names for one of these ports, with the port listed explicitly, may connect to it, and only to the addresses that rule gives. Everything else (other processes, broad any-port rules, the default action) is flagged, or denied once the guard is listed in the policy's `enforceGuards` and the agent is in enforce mode.

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `description` | string |  |  | Free text. |
| `inspect` | [Inspect](#inspect) |  |  | Protocol inspection (needs exactly one TCP port). |
| `name` | string (not empty) | yes |  | Unique name (by convention the pack's protocol, e.g. `modbus-tcp`). |
| `tcp` | list of [PortRange](#portrange) |  |  | Guarded TCP server ports. |
| `udp` | list of [PortRange](#portrange) |  |  | Guarded UDP server ports. |

### Inspect

Deep inspection a guard turns on.

| Value | Meaning |
|---|---|
| `modbus` | Modbus/TCP: function codes are checked against the rules' allow-lists. |

### Metadata

Descriptive metadata.

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `author` | string |  |  | Who wrote it. |
| `created` | string |  |  | Creation date (free form, e.g. 2026-12-02). |
| `description` | string |  |  | Free text. |
| `name` | string (not empty) | yes |  | Name. |

### ModbusPermission

Modbus/TCP function codes a permission allows (see docs/OT-SAFETY.md).

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `functions` | list of integer (0–255) (at least 1) | yes |  | Function codes 1..=127, e.g. `[1, 2, 3, 4]` (reads) or `[3, 6, 16]`. |

### Permission

Traffic a rule allows. Set exactly one of `cidr` or `dns`; omit `ports` for any port.

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `cidr` | [Cidr](#cidr) |  |  | Peer address or prefix. |
| `direction` | [Direction](#direction) |  | `outbound` | `outbound` (default) or `inbound`. |
| `dns` | string |  |  | Peer DNS name (resolved by the agent; see docs/POLICY.md for limits). |
| `modbus` | [ModbusPermission](#modbuspermission) |  |  | Modbus/TCP function codes these processes may send to these servers, when a guard with `inspect: modbus` covers the port. Omitted: read-only (1-4). |
| `ports` | list of [PortRange](#portrange) |  |  | Remote port outbound, local port inbound. Omit for any port. |
| `protocol` | [Protocol](#protocol) |  | `any` | `any` (default), `tcp`, `udp`, `icmp`, `icmpv6`. |

Exactly one of: `cidr`, `dns`.

### PolicyKind

`kind` of a policy file.

| Value | Meaning |
|---|---|
| `Policy` | A policy. |

### PortRange

A port, or an inclusive range written "lo-hi".

Type: integer (1–65535) or string (matching `^[0-9]{1,5}-[0-9]{1,5}$`).

### Protocol

IP protocol of a permission.

| Value | Meaning |
|---|---|
| `any` | Any protocol (ports, if given, apply to TCP and UDP). |
| `tcp` | TCP. |
| `udp` | UDP. |
| `icmp` | ICMP (no ports). |
| `icmpv6` | ICMPv6 (no ports). |

### Rule

A rule: processes plus the traffic they may have.

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `action` | [RuleAction](#ruleaction) |  | `allow` | `allow` (default) or `audit`. |
| `description` | string |  |  | Free text. |
| `name` | string (not empty) | yes |  | Unique name. |
| `network` | list of [Permission](#permission) |  | `[]` | Allowed traffic. Empty: the selected processes may not use the network. |
| `selector` | [Selector](#selector) | yes |  | Processes this rule applies to. |

### RuleAction

What a rule does with traffic its permissions match.

| Value | Meaning |
|---|---|
| `audit` | Allow, flagged for review. Weaker than `allow` when both match. |
| `allow` | Allow. |

### RulePackKind

`kind` of a rule pack file.

| Value | Meaning |
|---|---|
| `RulePack` | A reusable set of rules for `include`. |

### Selector

Which processes a rule applies to. Every field given must match (AND); at least one is required. `exe`, `unit` and `image` are globs (`*` within a path segment, `**` across segments, `?` one character).

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `exe` | string |  |  | Executable path glob. |
| `image` | string |  |  | Container image glob. |
| `sha256` | string |  |  | Exact SHA-256 of the binary (64 hex characters). |
| `unit` | string |  |  | systemd unit glob (long-lived `.service` units). |
| `user` | string |  |  | User name (or numeric uid). |
