# NexWarden architecture

Status: the kernel side (process tracking, socket hooks, in-kernel decision, event transport) is implemented. Userspace currently loads it, sets the mode and streams events as JSON. Learning, classification (writing `IDENTITY`), policy generation and export are still to come.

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
        ENR["enrich<br/>exe, ppid (kernel table / /proc)"]
        LE["learn / evaluate<br/>(nexwarden-policy)"]
        ENF["enforce<br/>writes MODE, IDENTITY, POLICY"]
        EXP["export<br/>JSON lines today"]
        ENR --> LE --> ENF --> EXP
    end

    RB --> ENR
    ENF -- update --> DEC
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
| `nw_sock_create` | cgroup `sock_create` (AF_INET/AF_INET6) | no | Connect (`hook=sock_create`, flags `raw_socket` for SOCK_RAW) |
| `nw_socket` | tracepoint `syscalls/sys_enter_socket`, AF_PACKET only | no | Connect (`hook=packet_socket`) |
| `nw_inet_state` | tracepoint `sock/inet_sock_set_state` | no | Connect (`hook=inet_accept`) |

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
| `POLICY` | LPM trie, 64 Ki | `PolicyKey` → action | userspace |
| `MODE` | array[1] | `Config { mode, unknown_action }` | userspace |
| `LISTENERS` | LRU hash, 16 Ki | TCP port → `ListenerInfo` | kernel |
| `SCRATCH` | per-CPU array[1] | `ProcessInfo` build buffer (too big for the stack) | kernel |

All shared types live in `nexwarden-common` with size, alignment and offset asserts.

## Decision

`nexwarden_common::decide` is shared by the kernel and the host unit tests:

1. If there's no `IDENTITY` entry, use `Config::unknown_action` (default allow) and flag the event `unknown_identity`.
2. Otherwise do LPM lookups in this order: (protocol, port), then (protocol, any port), then (any protocol, any port). Within each, the longest address prefix wins. If nothing matches, the result is an implicit deny, flagged `no_rule`.
3. `would_deny` is flagged whenever the policy says deny. The verdict is deny only in `enforce` mode, and only on hooks that can enforce (connect and sendmsg). `learn` and `audit` always allow.

`PolicyKey` is `identity (8 bytes BE) | protocol | direction | port (BE) | address (16 bytes)`: byte arrays only, so there's no padding after the LPM `prefixlen`. IPv4 is stored IPv4-mapped (`::ffff:a.b.c.d`), so an IPv4 /24 rule has prefix length `96 + 96 + 24`. Direction is part of the key so inbound and outbound rules never collide. The port is the remote port for outbound and the local (service) port for inbound.

Zeroed `MODE` (learn, unknown = allow) is fail-open by design.

## Events (JSON lines on stdout)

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

## Portability (one object, 5.15+)

- **No kernel struct offsets are compiled in.** Data comes from helpers, the stable `bpf_sock`/`bpf_sock_addr` context ABI, and tracepoint records.
- **Tracepoint layouts are checked at load.** `nexwardend` reads `/sys/kernel/tracing/events/*/format` and refuses to attach a program whose fields moved (`nexwarden-agent/src/tracefs.rs`). Optional programs (`sys_enter_socket`) only warn.
- **Helpers stay within 5.15.** Every helper used is available on 5.15 for its program type. Checked against the v5.15 sources: `get_current_pid_tgid`, `comm`, `cgroup_id` and `ringbuf_*` in sock_addr and sock programs.
- **No 6.x-only feature is used**, so nothing needs a runtime probe yet. Any future one gets probed and listed in CLAUDE.md.
- **Tested on 5.15 and 6.6.** The integration test passes on 5.15.0-203-generic (Ubuntu 22.04 cloud image under QEMU, `cargo xtask vm-test`) and on 6.6 (WSL2). Other kernels can be checked with `vm-test --image <cloud image URL>`.

## Known gaps

These sit between "every connection attributed" and what the current hooks can see:

- **Pre-existing state:** sockets connected, listeners opened and processes started before the agent loads produce no events (listeners show `no_process`; processes have no exe or ppid in the kernel table). Seeding from `/proc` at startup is future work.
- **Bypasses:** raw and AF_PACKET sockets bypass connect/sendmsg. They're flagged `raw_socket` at creation, not enforced.
- **Inbound enforcement:** inbound is observe-only (tracepoint). Enforcing it needs cgroup_skb ingress or sock_ops.
- **No process to attribute:** kernel-originated traffic (NFS, in-kernel WireGuard, kernel threads) has no process and no hook here.
- **Threads:** the fork tracepoint can't tell threads from processes, so threads get tid-keyed entries that are removed when the thread exits. If the leader exits while other threads live, the process entry goes away early.
- **Shared listening ports:** `LISTENERS` is keyed by port, so SO_REUSEPORT groups and per-address listeners on one port resolve to the last `listen()`.
- **Event loss:** a full ring buffer drops events. The kernel counts them in `DROPS` and the agent logs the loss every 5 s. The decision itself never depends on the ring buffer.
