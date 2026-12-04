# NexWarden architecture

Status:
- **Kernel side:** implemented. That covers process tracking, socket hooks, the in-kernel decision and event transport.
- **Daemon (`nexwardend`):** implemented. It enriches, classifies (writing `IDENTITY`), aggregates flows, keeps a decision log, and handles reload, watchdog and fail-open.
- **Policy:** implemented. YAML policies (docs/POLICY.md) are compiled into the kernel atomically, `dns:` names are resolved and learned, and the `nexwarden` CLI validates, generates and diffs policies through the agent's local API.
- **Integration:** implemented. Built-in detections raise alerts in every mode; events and alerts are exported to SIEMs and log pipelines through per-sink queues with a disk spool (docs/EXPORT.md, schema in docs/EVENTS.md), and a Prometheus endpoint exposes metrics.
- **Still to come:** a management plane.

```mermaid
flowchart LR
    subgraph Kernel["Kernel (nexwarden-ebpf)"]
        TP["sched_process_exec / fork / exit"]
        CG["cgroup connect4/6, sendmsg4/6<br/>(root cgroup = whole host)"]
        SC["cgroup sock_create<br/>sys_enter_socket (AF_PACKET)"]
        IN["sock:inet_sock_set_state<br/>(listen + accepted TCP)"]
        PT[("PROCESS_TABLE")]
        DEC{{"decide()<br/>MODE · IDENTITY · POLICY"}}
        RB[["EVENTS ring buffer<br/>+ DROPS counter"]]
        TP --> PT
        TP --> RB
        CG --> DEC
        IN --> DEC
        DEC -- "allow / EPERM" --> CG
        DEC --> RB
        SC --> RB
    end

    subgraph Agent["nexwardend (nexwarden-agent)"]
        direction LR
        RD["reader task<br/>drop + count when full"]
        ENR["Enrich<br/>/proc, SHA-256, tree,<br/>users, unit, container"]
        CLS["Classify<br/>identity_id, writes IDENTITY"]
        EVA["Evaluate<br/>flow key, decision?"]
        DET["Detect<br/>built-in alert rules"]
        SNK["Sink<br/>redb store, stdout JSON"]
        EXS["Export sinks<br/>queue → batch → spool"]
        RD -- "bounded channel" --> ENR --> CLS --> DET --> EVA --> SNK
        SNK -- "try_send" --> EXS
    end

    RB --> RD
    CLS -- "IDENTITY" --> DEC
    EXP --> API["local API"]
    API <--> CLI["nexwarden CLI"]
```

## Kernel programs

| Program | Hook | Can deny | Emits |
|---|---|---|---|
| `nw_exec` | tracepoint `sched/sched_process_exec` | — | Exec |
| `nw_fork` | tracepoint `sched/sched_process_fork` | — | — (child inherits parent entry and identity) |
| `nw_exit` | tracepoint `sched/sched_process_exit` | — | Exit (thread group leader only) |
| `nw_connect4`, `nw_connect6` | cgroup `connect4`/`connect6` | yes (EPERM) | Connect |
| `nw_sendmsg4`, `nw_sendmsg6` | cgroup `sendmsg4`/`sendmsg6` (unconnected UDP) | yes (EPERM) | Connect |
| `nw_recvmsg4`, `nw_recvmsg6` | cgroup `recvmsg4`/`recvmsg6`, UDP from port 53 only | no (never rewrites the address) | Connect (`hook=recvmsg4/6`: the process reading a DNS answer, server and local port) |
| `nw_sock_create` | cgroup `sock_create` (AF_INET/AF_INET6) | no | Connect (`hook=sock_create`, flags `raw_socket` for SOCK_RAW) |
| `nw_socket` | tracepoint `syscalls/sys_enter_socket`, AF_PACKET only | no | Connect (`hook=packet_socket`) |
| `nw_inet_state` | tracepoint `sock/inet_sock_set_state` | no | Connect (`hook=inet_accept`; `hook=listen` with the listening address on CLOSE → LISTEN) |
| `nw_modbus_out` | `cgroup_skb/egress` | yes (drops the segment) | Modbus (requests on tracked connections to the inspected port) |
| `nw_modbus_in` | `cgroup_skb/ingress` | no | Modbus (exception responses) |
| `nw_ptrace` | tracepoint `syscalls/sys_enter_ptrace`, attach and seize only (optional) | no | Security (`ptrace_attach`, `ptrace_seize`, with the target pid) |
| `nw_vm_writev` | tracepoint `syscalls/sys_enter_process_vm_writev` (optional) | no | Security (`process_vm_writev`) |
| `nw_io_uring` | tracepoint `io_uring/io_uring_submit_req` (5.18+) or `io_uring_submit_sqe`, network opcodes only, first per (process, opcode) (optional) | no (the cgroup hooks still decide the connection) | Security (`io_uring`) |
| `nw_bpf_guard` | BPF LSM `bpf` hook (only with `tamper.lsm_guard` and `lsm=...,bpf`) | yes (EPERM on another process's `BPF_*_GET_FD_BY_ID`/`BPF_OBJ_GET` for the agent's objects) | Security (`bpf_denied`) |

Self-protection (heartbeat, pin and map checks, the LSM guard) is described in docs/THREAT-MODEL.md.

The cgroup programs attach to `/sys/fs/cgroup` (the cgroup v2 root) through BPF links, so they cover every process on the host, containers included, and coexist with programs others attach (systemd, container runtimes).

AF_PACKET needs its own hook because only `inet_create` runs the cgroup `sock_create` hook.

Inbound attribution: the SYN_RECV → ESTABLISHED transition runs in softirq context, where `current` is arbitrary. The CLOSE → LISTEN transition runs inside `listen()`, so it records `LISTENERS[local port] = listener`. Accepted connections are attributed through that table.

## Maps

| Map | Type | Key → value | Writer |
|---|---|---|---|
| `EVENTS` | ring buffer, 16 MiB default (`--ringbuf-bytes`) | — | kernel |
| `DROPS` | per-CPU array[1] | — → u64 events lost to a full ring buffer | kernel |
| `PROCESS_TABLE` | LRU hash, 64 Ki | tgid → `ProcessInfo` | kernel |
| `IDENTITY` | hash, 128 Ki (not LRU: eviction would change verdicts) | tgid → identity_id | userspace; kernel copies it on fork and clears it on exec and exit |
| `POLICY_0`, `POLICY_1` | LPM tries, 64 Ki each (two banks) | `PolicyKey` → action | userspace (the inactive bank only) |
| `MODE` | array[1] | `Config { mode, unknown_action, policy_gen }` | userspace |
| `LISTENERS` | LRU hash, 16 Ki | TCP port → `ListenerInfo` | kernel |
| `SCRATCH` | per-CPU array[1] | `ProcessInfo` build buffer (too big for the stack) | kernel |
| `MODBUS_SETTINGS` | array[2], indexed by `policy_gen % 2` | `ModbusSettings { port, flags }` (port 0: inspection off) | userspace (with the policy bank) |
| `MODBUS_0`, `MODBUS_1` | LPM tries, 16 Ki each | `ModbusKey { identity, server address }` → `ModbusAllow` (256-bit function-code set) | userspace (inactive bank only) |
| `MODBUS_FLOWS` | LRU hash, 16 Ki | socket cookie → `ModbusFlow` (identity, process, next expected frame sequence number, state) | kernel (`connect4/6` adds, `cgroup_skb` updates) |
| `MODBUS_SEEN` | LRU hash, 16 Ki | (cookie, frame kind) → last report time (event deduplication) | kernel |
| `PROTECTED` | hash, 128 | (bpf command, object id) → 1: what the LSM guard denies to other processes | userspace (once, before the guard attaches) |
| `URING_SEEN` | LRU hash, 4 Ki | tgid << 8 \| opcode → 1 (io_uring event deduplication) | kernel |

All shared types live in `nexwarden-common` with size, alignment and offset asserts.

## Decision

`nexwarden_common::decide` is shared by the kernel and the host unit tests:

1. If there's no `IDENTITY` entry, use `Config::unknown_action` (default allow) and flag the event `unknown_identity`.
2. Otherwise do LPM lookups, in the bank `policy_gen` selects, in this order: (protocol, port), then (protocol, any port), then (any protocol, any port). Within each, the longest address prefix wins.
3. If nothing matches, look up the identity's coverage marker (reserved protocol 255). If it exists, the policy covers this identity but doesn't permit the flow: deny, flagged `no_rule`. If it doesn't, the policy doesn't cover the identity: the bank's default action, flagged `uncovered`. The default action is stored in the bank itself, as the marker of the reserved identity 0 (no entry: allow).
4. `would_deny` is flagged whenever the policy says deny. The verdict is deny only in `enforce` mode, and only on hooks that can enforce (connect and sendmsg). `learn` and `audit` always allow.

`PolicyKey` is `identity (8 bytes BE) | protocol | direction | port (BE) | address (16 bytes)`: byte arrays only, so there's no padding after the LPM `prefixlen`. IPv4 is stored IPv4-mapped (`::ffff:a.b.c.d`), so an IPv4 /24 rule has prefix length `96 + 96 + 24`. Direction is part of the key so inbound and outbound rules never collide. The port is the remote port for outbound and the local (service) port for inbound.

Zeroed `MODE` (learn, unknown = allow, uncovered = allow, bank 0) is fail-open by design.

### OT guards and Modbus inspection

A guard (docs/OT-SAFETY.md) compiles to one entry per guarded (protocol, port) with
identity 0 and an any-address prefix, valued `deny` when the policy enforces it and
`audit` otherwise. `decide` consults it only when the exact (protocol, port) lookup
for the identity missed, so only permissions that name the port pass; the guard
then decides (also for unknown and uncovered identities) and flags `ot_guard`.

A connect to the inspected Modbus port that was allowed is recorded in
`MODBUS_FLOWS` under its socket cookie. `nw_modbus_out` parses IPv4/IPv6 and TCP,
finds the first frame boundary in the segment from the tracked sequence number,
and walks up to 8 MBAP frames (`nexwarden_common::modbus::walk`). Each function
code is checked against the identity's allow-list for the server address
(`modbus::decide`). A denied frame drops the segment without advancing the
sequence number, so its retransmissions are dropped too. A segment that cannot be
inspected (split header, lost position, malformed frame) is dropped when the guard
is enforced, and ends inspection of that connection when it is audit-only.

## Policy installation (atomic updates)

`nexwardend` compiles the YAML policy (`nexwarden-policy`) for every identity it has seen and installs it in four steps:
1. Empty the inactive bank.
2. Fill it, default action included.
3. Write `MODE` once, changing only `policy_gen` to `policy_gen + 1`.
4. Leave the old bank untouched until the next install empties it.

A decision reads `MODE` once and uses one bank throughout, so it sees either the whole old policy or the whole new one.

**Why two banks and a generation, not a map of maps.** aya-ebpf has no map-of-maps type, and an outer-map swap also needs inner-map lifetime handling. Everything a policy decides lives in its bank, so the switch is one 4-byte field; every `MODE` write changes a single field (mode changes keep `policy_gen`, installs keep the mode), and a 4-byte read never sees a torn value, and works on every supported kernel. The cost: up to twice the entries while switching, and a stray decision on the old bank right at the flip (the result is the old policy, which is exactly what it was until then).

**Compilation.** The YAML semantics are "any matching permission of the covering rules allows; allow beats audit". The kernel lookup, by contrast, stops at the first bucket with a hit. So the compiler gives each bucket the narrower prefixes contributed by the less specific buckets, and gives every entry the strongest action of all permissions covering it. A property test checks this against the reference semantics (`nexwarden_policy::eval`) on 10,000 random policies. The test was itself checked by planting compiler bugs, which it caught.

**New identities.** A newly classified identity that the policy selects triggers a reinstall before its `IDENTITY` entry is written. The startup scan collects everything first and installs once.

**DNS.** `dns:` targets come from the agent's own lookups (`dns.resolve`: resolv.conf nameservers, TTL-driven refresh), valid for every identity a rule selects, and, with `dns.sniff`, from DNS responses seen through a BPF-filtered AF_PACKET socket. A sniffed answer counts only for the identity that read it: the pipeline pairs it (server address, client port, within 3 s, oldest first) with the `recvmsg` event of the process reading it. Unpaired answers go to the store for `policy generate` only. The compiler asks for a name's addresses per identity (`eval::Resolve`). A new address schedules a reinstall, debounced to at most one per second. Limits are in docs/POLICY.md.

## Control plane (API and CLI)

`nexwardend` serves the gRPC service `nexwarden.v1.Agent` (crate `nexwarden-api`, tonic; the `.proto` is compiled by protox, so builds need no `protoc`) on the unix socket `api.socket`. The socket is bound before capabilities are dropped, as `0660 root:nexwarden`. Each call is authorised by the caller's `SO_PEERCRED` credentials: read-only calls need root or the `nexwarden` group (primary, or supplementary from `/proc/<pid>/status`); mutating calls need root and are appended to `<state_dir>/audit.log`, denied attempts included. Commands, output formats and exit codes: docs/CLI.md.

How the API reaches the rest of the agent:
- **Kernel features** in `status` are detected at start on the running kernel, never inferred from its version: a BPF helper, map type, attach type or command is available if the kernel's BTF (`/sys/kernel/btf/vmlinux`) declares its enumerator (`BPF_FUNC_loop`, `BPF_MAP_TYPE_USER_RINGBUF`, `BPF_TCX_INGRESS`, ...), which also catches distribution backports.
- **Reads** go to the redb store directly (`StoreReader`; redb allows readers alongside the pipeline's writer) and to shared status (policy status, metrics, start-up facts: kernel release, detected features, attached programs).
- **Events:** the pipeline publishes each connect event to a bounded broadcast channel when someone follows (`nexwarden events --follow`); a subscriber that falls behind skips events, the pipeline never waits. Recent events come from the decision log.
- **Policy apply / rollback:** the API stores the version in `<state_dir>/policies` (`versions.rs`: one self-contained YAML per version plus metadata, the last 10 kept, `current` replaced atomically), then asks the pipeline thread over a bounded command channel to reload. The engine loads the current version (or `policy.path` if none was ever applied) and installs it through the inactive bank as usual. If the install fails, the API switches `current` back, reloads the previous version and deletes the failed one (so nobody rolls back to a version that never ran).
- **Mode:** the API writes `<state_dir>/mode` and triggers the same configuration reload as SIGHUP; the override wins over `agent.mode`. The kernel MODE write happens in the pipeline as for any reload.

## Events (JSON lines on stdout)

The exported schema (every field, versioning, ECS and OCSF mappings) is in docs/EVENTS.md. This section is about the raw records.

Every record starts with `EventHeader { kind, tgid, ts_ns }`. The agent decodes the fixed-size record, then adds wall time, `exe` and `ppid`:

```json
{"event":"connect","hook":"connect4","tgid":1914,"ppid":1913,"comm":"curl","exe":"/usr/bin/curl",
 "uid":1000,"cgroup_id":6333,"identity_id":0,"direction":"outbound","family":"inet","protocol":"tcp",
 "local":"0.0.0.0:0","remote":"172.66.147.243:443","verdict":"allow","mode":"audit","flags":["unknown_identity"]}
```

Plus `exec` (tgid, ppid, uid, gid, cgroup_id, comm, filename), `exit` (tgid, comm) and a first `agent_ready` line.

Notes for consumers:
- `tgid`/`ppid` are host (initial PID namespace) PIDs. In a container, or under WSL2, the agent's own `/proc` numbers PIDs differently. The agent detects this, warns, and doesn't use `/proc` for enrichment.
- `local` is usually `0.0.0.0:0` at connect time, because the kernel picks the ephemeral port after the hook runs.
- glibc's `getaddrinfo` sorts addresses by connecting UDP sockets to each candidate (RFC 6724) without sending anything. That's why `curl https://host` shows `udp …:443` connects before the real `tcp …:443`.

## Userspace pipeline (nexwardend)

**Threads.** The tokio main task handles signals (SIGHUP reload, SIGTERM/SIGINT shutdown), the systemd watchdog and metrics. The ring buffer reader is an async task: it decodes records and `try_send`s them into a bounded channel (`agent.channel_capacity`). When that channel is full it drops the record and counts it in `channel_dropped`, so the reader never waits. The kernel counts its own losses (`DROPS` → `kernel_dropped`). The pipeline runs on its own OS thread, because enrichment does blocking file I/O and hashing.

**Stages** (`nexwarden-agent/src/`):

| Stage | Module | Does |
|---|---|---|
| Enrich | `enrich/` | `/proc/<pid>`: exe link, SHA-256 of the running binary (cached per device, inode, mtime and size), args (truncated and redacted), uid/gid names from `/etc/passwd` and `/etc/group`, cgroup → systemd unit / container (docker, containerd, CRI-O, podman) / Kubernetes pod, and a parent chain up to 5 levels. If `/proc/<pid>` is gone (short-lived process), the record falls back to the exec-time kernel data and is marked `partial`. |
| Classify | `identity.rs` | `ProcessIdentity` = (exe, sha256, long-lived `.service` unit, container image); `identity_id` = the first 8 bytes of SHA-256 over a versioned encoding. Writes `IDENTITY[tgid]` after every exec, or on first sight when the kernel has none, and never overwrites an identity that came from an operator or a fork. The write is bracketed by the `/proc` start time, so a reused PID never keeps another process's identity. Partial records reuse the last full identity of the same exe (`inferred`). |
| Evaluate | `pipeline.rs` | Each connection becomes a flow key: (identity, direction, protocol, remote prefix, port), with the prefix set by `flows.ipv4_prefix`/`ipv6_prefix`. Denies, would-denies and audit-rule matches go to the decision log. |
| Detect | `detect.rs` | Built-in alert rules (docs/EVENTS.md, "Alerts") on every network event, in every mode: first outbound destination of a server binary and new listening ports (novelty from the store), executables in temporary paths or memfds, raw sockets, and a threat-intel IP/CIDR file. Repeats are suppressed per (rule, identity, key) in a bounded map. |
| Sink | `store.rs`, `pipeline.rs` | redb store: identities, flows aggregated in memory between commits, and the decision log, with count/age retention. Plus optional JSON lines on stdout. Every event is stamped with `schema_version`, a unique `id` and `host`, then offered to the export sinks. |

**Caches.** Every cache is a `BoundedMap` with a fixed size (processes, hashes, identities by exe, container metadata), and the store's page cache is capped at 16 MiB. `cargo xtask soak` replays 1.5M warm-up events plus 1M measured events; RSS is checked to be flat (it measured 27,356 KiB at all 11 checkpoints).

**Start-up.**
1. Check capabilities (docs/PRIVILEGES.md).
2. Load the programs, write `MODE`, pin maps and attach.
3. Drop the capabilities only needed for attaching.
4. Scan `/proc` to classify processes that are already running.
5. Send `READY=1`.

**Shutdown and fail-open (`agent.on_exit`).** On graceful shutdown the reader stops, the pipeline drains and commits, then:
- `detach` (default): link fds close, so the kernel detaches every program, and the map pins are removed. A crash has the same effect, since the kernel closes the fds.
- `keep`: every link is pinned under `<pin_dir>/links`, so programs stay attached in their last mode across crashes and restarts. A restarted agent attaches new links before releasing the old pins, so there is no unprotected gap.

**Trust of `/proc`.** Event tgids are host PIDs. If `<host_root>/proc` belongs to another PID namespace (containers, WSL2), enrichment uses only kernel data, and `IDENTITY` is never written from it.

## Export and metrics

See docs/EXPORT.md. `export/` holds one module per destination behind the `Sink` trait (`send(batch) -> Ok | Retry | Reject`). The pipeline calls `Exporter::publish`, which filters by event type, applies the sink's redaction and `try_send`s into the sink's own bounded queue (full: drop and count). A `Runner` task per sink batches, sends, and on `Retry` appends the batch to a disk spool (`<state_dir>/spool/<sink>`, bounded segments) that it drains oldest first with exponential backoff; while the spool is non-empty new batches go behind it, so order is kept. Sinks that fail to start are skipped: export never stops enforcement.

`prom.rs` serves `GET /metrics` (hand-written HTTP/1.1, loopback by default) from the shared `Metrics` counters, labelled metrics (events by type, denies by identity with a label cap, alerts by rule, kernel map usage) and per-sink stats.

## Portability (one object, 5.15+)

- **No kernel struct offsets are compiled in.** Data comes from helpers, the stable `bpf_sock`/`bpf_sock_addr` context ABI, and tracepoint records.
- **Tracepoint layouts are checked at load.** `nexwardend` reads `/sys/kernel/tracing/events/*/format` and refuses to attach a program whose fields moved (`nexwarden-agent/src/tracefs.rs`). A record whose fields all moved by the same amount, as on RHEL 9 with its 4 bytes longer common header, is accepted: the shift is written into the program's `*_SHIFT` global before loading. Optional programs (`sys_enter_socket`) only warn.
- **Helpers stay within 5.15.** Every helper used is available on 5.15 for its program type. Checked against the v5.15 sources: `get_current_pid_tgid`, `comm`, `cgroup_id` and `ringbuf_*` in sock_addr and sock programs.
- **No 6.x-only feature is used**, so nothing needs a runtime probe yet. Any future one gets probed and listed in CLAUDE.md.
- **Tested on 5.15 and 6.6.** The integration test passes on 5.15.0-203-generic (Ubuntu 22.04 cloud image under QEMU, `cargo xtask vm-test`) and on 6.6 (WSL2). Other kernels can be checked with `vm-test --image <cloud image URL>`.

## Known gaps

These sit between "every connection attributed" and what the current hooks can see:

- **Pre-existing state:** sockets connected, listeners opened and processes started before the agent loads produce no events (listeners show `no_process`; processes have no exe or ppid in the kernel table). Seeding from `/proc` at startup is future work.
- **Bypasses:** raw and AF_PACKET sockets bypass connect/sendmsg. They're flagged `raw_socket` at creation, not enforced. Code injected into an allowed process keeps its identity; ptrace and `process_vm_writev` are reported, `/proc/<pid>/mem` writes and library preloading are not (docs/THREAT-MODEL.md).
- **Inbound enforcement:** inbound is observe-only (tracepoint). Enforcing it needs cgroup_skb ingress or sock_ops.
- **No process to attribute:** kernel-originated traffic (NFS, in-kernel WireGuard, kernel threads) has no process and no hook here.
- **Threads:** the fork tracepoint can't tell threads from processes, so threads get tid-keyed entries that are removed when the thread exits. If the leader exits while other threads live, the process entry goes away early.
- **Shared listening ports:** `LISTENERS` is keyed by port, so SO_REUSEPORT groups and per-address listeners on one port resolve to the last `listen()`.
- **Event loss:** a full ring buffer drops events (`kernel_dropped`), and so does a full pipeline channel (`channel_dropped`). Both appear in the periodic `metrics` log line. The decision itself never depends on either.
- **First-time hashing:** the first sight of a large binary is hashed inline on the pipeline thread. A burst of new, large binaries can therefore fill the channel. Later sightings are cache hits.
- **Short-lived processes:** those that exit before enrichment are `partial`, with no hash or container. Their identity is inferred from an earlier full sighting of the same executable, if there was one.
- **Container metadata:** podman images aren't resolved, and pod names and namespaces come from runtime state files, not the Kubernetes API.
- **Retention cadence:** retention runs every 60 s or every 64 commits. Between passes, the store can briefly exceed `max_entries`.
- **Modbus inspection:** see docs/OT-SAFETY.md for what is and isn't inspected (data after the function code, inbound requests, more than one inspected port, IPv6 extension headers, connections made before the policy was installed). A dropped request is not answered with a TCP reset: the client times out.
