# Events

NexWarden emits one JSON object per event: on stdout (`[sink] stdout_events`), on
the API (`nexwarden events`) and to every configured export sink
([EXPORT.md](EXPORT.md)). This page documents the **native schema**, version
`1.2`, and how sinks render it as ECS, OCSF and CEF.

## Versioning

Every exported event carries `schema_version` (`"1.2"`; `1.1` added the `modbus` event and the `ot_guard` flag; `1.2` added the `security` event, the `exe_deleted` and `memfd_exe` flags and the `deleted_exe_network`, `ptrace_network_identity`, `io_uring_network` and `tamper` alerts).

- **Minor** bump (`1.1`): fields added. Consumers must ignore unknown fields.
- **Major** bump (`2.0`): a field renamed, removed or changing type, announced in
  CHANGELOG.md. Route on `schema_version` if you parse fields strictly.
- A field that is `null` or missing means "unknown", never "false" or "0".

The ECS rendering follows ECS `8.17.0` and the OCSF rendering OCSF `1.4.0`; both
versions are inside each rendered event (`ecs.version`, `metadata.version`).

## Event types

| `event` | When |
|---|---|
| `exec` | A process executed a binary (enriched: hash, args, user, unit, container, ancestors). |
| `exit` | A process exited. |
| `connect` | A network event at a kernel hook: connect, accept, send/receive on an unconnected socket, socket creation, listen. |
| `modbus` | A Modbus/TCP request (or exception response) the kernel inspector parsed on a connection to the inspected port of an OT guard ([OT-SAFETY.md](OT-SAFETY.md)). |
| `security` | A process attached to another with `ptrace` or wrote its memory with `process_vm_writev`, submitted an io_uring network operation (first per process and operation), or was denied access to a NexWarden BPF object by the BPF LSM guard ([THREAT-MODEL.md](THREAT-MODEL.md)). |
| `alert` | A built-in detection fired. Carries the triggering event's fields plus the rule's. |

By default sinks receive `alert`, `security` and decision events (a `connect` or `modbus`
that was denied, would be in enforce mode, or broke an audit-only OT guard); see `events` in [EXPORT.md](EXPORT.md).

## Fields

Common to every exported event:

| Field | Type | Description |
|---|---|---|
| `event` | string | `exec`, `exit`, `connect`, `modbus`, `security` or `alert`. |
| `schema_version` | string | `"1.2"`. |
| `id` | string | Unique event id: `<agent run id, 16 hex>-<sequence>`. Stable across retries, so sinks deduplicate on it. |
| `time` | string | RFC 3339 UTC time from the kernel's monotonic clock, microseconds. |
| `host` | string | Host name (the host's when the agent runs in a container). |
| `tgid` | integer | Process id in the host PID namespace. |
| `comm` | string | Kernel task name (15 bytes max). |

Process fields (`exec`, and `connect` and `modbus` when the process is known):

| Field | Type | Description |
|---|---|---|
| `ppid` | integer | Parent process id. |
| `exe` | string | Executable path. `/memfd:<name>` for a memfd, ` (deleted)` suffix stripped. |
| `exe_deleted` | boolean | The binary was deleted after exec (only present when true). |
| `hash_skipped` | string | Why `sha256` is missing: `too_large`, `unreadable`, `process_gone`, `proc_untrusted` (only present when set). |
| `sha256` | string | SHA-256 of the executable (hex). |
| `args` | array of string | Command line (`exec` only; filtered by `[enrich] args`). Redactable. |
| `uid` | integer | Real user id. Redactable. |
| `user` | string | User name. Redactable. |
| `gid` | integer | Real group id (`exec` only). Redactable (with `uid`). |
| `group` | string | Group name (`exec` only). Redactable (with `user`). |
| `unit` | string | systemd unit. |
| `container` | object | `id`, `runtime` (`docker`, `containerd`, `crio`, `podman`, `cri`), `pod_uid`, `pod`. |
| `ancestors` | array | Parent chain (`exec` only): `pid`, `exe`, `args`. |
| `partial` | boolean | Built from exec-time data only (the process exited before enrichment). |
| `identity_id` | integer | Process identity id used by policy (0 = unknown, 1 = the agent). |
| `identity` | object | The identity: `exe`, `sha256`, `unit`, `container_image`, `user`, `id`, `partial`, `inferred`. |

Network fields (`connect`, `modbus`, `alert`):

| Field | Type | Description |
|---|---|---|
| `hook` | string | `connect4`, `connect6`, `sendmsg4`, `sendmsg6`, `recvmsg4`, `recvmsg6`, `inet_accept`, `sock_create`, `packet_socket`, `listen`. |
| `direction` | string | `outbound`, `inbound` or `none`. |
| `family` | string | `inet`, `inet6`, `packet` or `other`. |
| `protocol` | string | `tcp`, `udp`, `icmp`, `icmpv6`, `ip`, a number, or `-` for packet sockets. |
| `local` | string | Local `ip:port` (`[ip]:port` for IPv6). On `listen`: the listening address. |
| `remote` | string | Peer `ip:port`. Absent for `listen` and socket creation. |
| `ethertype` | string | Packet sockets: the ethertype, e.g. `0x0003`. |
| `verdict` | string | `allow` or `deny` (what the kernel did). |
| `mode` | string | Mode the kernel was in: `learn`, `audit` or `enforce`. |
| `flags` | array of string | `unknown_identity`, `would_deny` (enforce mode would deny), `audit_rule`, `no_rule`, `raw_socket`, `observe_only`, `no_process`, `uncovered`, `ot_guard` (an OT guard decided: the port is guarded and no rule names it, or a Modbus function code is not allowed), `exe_deleted` (the binary was deleted or replaced after exec), `memfd_exe` (the binary is a memfd: fileless execution). |

Modbus fields (`modbus`; the request fields only when `modbus_status` is `ok`):

| Field | Type | Description |
|---|---|---|
| `modbus_message` | string | `request` (client to server) or `response` (only exception responses are reported). |
| `modbus_status` | string | `ok`, `malformed` (MBAP protocol id not 0, or length outside 2..254) or `uninspected` (the stream position was lost, or more than 8 frames in one segment). |
| `modbus_transaction` | integer | MBAP transaction id. |
| `modbus_length` | integer | MBAP length field (unit id + PDU bytes). |
| `modbus_unit_id` | integer | MBAP unit id (slave address behind a gateway). |
| `modbus_function_code` | integer | Function code (1..127; the exception bit is removed). |
| `modbus_function` | string | Its name: `read_coils`, `read_holding_registers`, `write_single_coil`, `write_multiple_registers`, `diagnostics`... or `other`. |
| `modbus_exception` | integer | Exception code of an exception response (only present on those). |

Requests are reported once per minute per (connection, unit, function) when
allowed, and at most once per second when they break the allow-list.

Security fields (`security`; also `uid` and `identity_id`, the actor's):

| Field | Type | Description |
|---|---|---|
| `action` | string | `ptrace_attach`, `ptrace_seize`, `process_vm_writev`, `io_uring` or `bpf_denied`. |
| `target` | integer | ptrace and `process_vm_writev`: the target pid. |
| `target_identity_id` | integer | Identity of the target (0 = unknown). |
| `op` | string | `io_uring`: the operation (`connect`, `sendmsg`, `send`, `accept`, `socket`...). `bpf_denied`: the bpf command (`BPF_OBJ_GET`, `BPF_MAP_GET_FD_BY_ID`...). |

Alert fields (`alert`):

| Field | Type | Description |
|---|---|---|
| `rule` | string | Rule id (below). |
| `severity` | string | `low`, `medium`, `high` or `critical`. |
| `summary` | string | One-line description. |
| `indicator` | string | The matched indicator (`threat_intel`: the IP address). |
| `trigger` | string | Hook of the triggering event. |
| `trigger_id` | string | `id` of the triggering event (exported too when a sink takes it). |
| `check` | string | `tamper` alerts raised by a self-check: `pins`, `maps`, `bpf_lsm`, the action aimed at the agent, or the hook whose heartbeat stopped. |

Present on the live API stream only, not exported: `kernel_identity_id` (the
identity the kernel saw, on decision log entries).

## Alerts

Built-in detections run in every mode, including learn. Each `(rule, identity,
key)` alerts at most once per `[alerts] suppress_secs` (default 1 h).

| Rule | Severity | Fires when |
|---|---|---|
| `server_first_outbound` | high | A server binary (`[alerts] server_binaries`: nginx, sshd, postgres...) makes an outbound connection to a destination never seen for its identity. Learned destinations are in the flow store, so this is quiet after learning. |
| `temp_exe_network` | high | A process whose executable is under `[alerts] temp_paths` (`/tmp/`, `/var/tmp/`, `/dev/shm/`) or is a memfd uses the network. |
| `new_listener` | medium | An identity starts listening on a TCP port it never listened on before. |
| `raw_socket` | medium | A raw or packet socket is opened by a process not in `[alerts] raw_socket_allow`. |
| `deleted_exe_network` | high | A process whose binary was deleted or replaced after it started uses the network (memfds are `temp_exe_network`). |
| `ptrace_network_identity` | high | A process used `ptrace` (attach or seize) or `process_vm_writev` on a process whose identity a policy rule grants network access: code injection into an allowed process. |
| `io_uring_network` | medium | A process submitted an io_uring network operation (once per process and operation in the kernel, then suppressed like any alert). The connection itself still passes the cgroup hooks. |
| `tamper` | critical | A self-check failed: a hook stopped reporting the agent's heartbeat, a pin was replaced, MODE, the active policy bank or IDENTITY changed behind the agent's back, a process used ptrace or `process_vm_writev` on the agent, or the BPF LSM guard denied access to a NexWarden object. |
| `threat_intel` | critical | A connection to or from an address in `[alerts] threat_intel_file` (one IP or CIDR per line, `#` comments; reloaded when the file changes). |

Disable rules with `[alerts] disabled_rules`, or all with `enabled = false`.

## ECS mapping

`format = "ecs"`. Fields without an ECS equivalent go under `nexwarden.*`.

| Native | ECS |
|---|---|
| `time` | `@timestamp` |
| `id` | `event.id` |
| `event` | `event.kind` (`alert` / `event`), `event.category`, `event.type`, `event.action` |
| `host` | `host.name`, `host.hostname` |
| `tgid`, `ppid`, `comm`, `exe`, `sha256` | `process.pid`, `process.parent.pid`, `process.name`, `process.executable`, `process.hash.sha256` |
| `args` | `process.args`, `process.args_count`, `process.command_line` |
| `uid`, `user`, `gid`, `group` | `user.id`, `user.name`, `group.id`, `group.name` |
| `container` | `container.id`, `container.runtime`, `orchestrator.resource.name` (pod) |
| `direction` | `network.direction` (`egress` / `ingress`) |
| `protocol` | `network.transport` |
| `local` / `remote` | `source.*` / `destination.*` (the initiator is the source: swapped for inbound); `server.*` for `listen` |
| `family` | `network.type` (`ipv4` / `ipv6`); also `nexwarden.family` |
| `verdict` | `event.outcome` (`deny` = `failure`), `event.type` includes `denied` |
| `rule`, `summary`, `severity` | `rule.id`, `rule.name`, `rule.description`, `event.severity` (syslog scale) |
| `indicator` | `threat.indicator.ip` |
| `event` = `modbus` | `network.protocol` `modbus`, `event.action` `modbus`; the `modbus_*` fields under `nexwarden.*` |
| `event` = `security` | `event.category` `process`, `event.type` `access`, `event.action` = `action`; `target` also as `process.target.pid` |
| everything else | `nexwarden.<field>` |

`related.ip`, `related.user` and `related.hash` are filled for pivoting.
`event.module` is `nexwarden`, `event.dataset` is `nexwarden.events`.

## OCSF mapping

`format = "ocsf"`.

| Native event | OCSF class | Activity |
|---|---|---|
| `connect` with a peer | Network Activity (4001) | Open (1), or Refuse (5) when denied |
| `connect`, `hook = listen` | Network Activity (4001) | Listen (7) |
| `connect` without a peer (socket creation) | Network Activity (4001) | Other (99) |
| `modbus` | Network Activity (4001) | Open (1), or Refuse (5) when denied; `modbus_*` under `unmapped.nexwarden` |
| `exec` / `exit` | Process Activity (1007) | Launch (1) / Terminate (2) |
| `security` with a `target` | Process Activity (1007) | Inject (4) |
| `security` without a target | Process Activity (1007) | Other (99) |
| `alert` | Detection Finding (2004) | Create (1) |

`type_uid` is `class_uid * 100 + activity_id`; `time` is Unix milliseconds. The
process is `actor.process` (network) or `process` (process activity), with
`file.hashes` (SHA-256, `algorithm_id` 3). Endpoints are `src_endpoint` /
`dst_endpoint`, direction is `connection_info.direction_id` (1 inbound, 2
outbound). A deny sets `action_id` 2 (Denied) and `disposition_id` 2 (Blocked).
Alerts put the rule in `finding_info` and the network/process context in
`evidences`. NexWarden-specific fields go under `unmapped.nexwarden`.

## CEF

`format = "cef"` on syslog sinks:
`CEF:0|NEXKERNEL|NexWarden|<version>|<signature>|<name>|<severity>|<extension>`.
Signatures are `net:<hook>`, `ot:modbus:<function>`, `proc:exec`, `proc:exit`, `sec:<action>` or the alert rule id.
Extension keys: `rt`, `src`, `spt`, `dst`, `dpt`, `proto`, `deviceDirection`, `act`,
`dvchost`, `spid`, `sproc`, `suid`, `suser`, `filePath`, `fileHash`, `externalId`,
`msg`, `cs1` (identity id), `cs2` (systemd unit), `cs3` (flags), `cs4` (Modbus unit id), `cn1` (Modbus function code). Severity: 10
critical, 8 high (also Modbus violations), 5 medium (also denies), 3 low, 1 informational.

## Example

```json
{"event":"alert","schema_version":"1.2","id":"5f0c1d2e3a4b5c6d-1842","time":"2026-12-04T10:00:00.123456Z",
 "host":"hmi-01","hook":"connect4","tgid":4242,"ppid":1,"comm":"nginx","exe":"/usr/sbin/nginx",
 "sha256":"…","uid":33,"user":"www-data","unit":"nginx.service","container":null,"partial":false,
 "identity_id":77,"identity":{"exe":"/usr/sbin/nginx","id":77,"…":"…"},"direction":"outbound","family":"inet",
 "protocol":"tcp","verdict":"allow","mode":"audit","flags":["would_deny","no_rule"],
 "local":"10.0.0.5:51000","remote":"203.0.113.7:4444","rule":"server_first_outbound","severity":"high",
 "summary":"server binary /usr/sbin/nginx made its first outbound connection to 203.0.113.7:4444",
 "trigger":"connect4","trigger_id":"5f0c1d2e3a4b5c6d-1841"}
```
