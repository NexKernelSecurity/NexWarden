# Threat model

NexWarden decides which process may use the network, so an attacker on the host
wants to blind it, switch it off or borrow the identity of a process it allows.
This page lists what it defends against, with STRIDE categories (Spoofing,
Tampering, Repudiation, Information disclosure, Denial of service, Elevation of
privilege), and says plainly what it does not.

Each threat is marked:

- **Prevented**: blocked, given the stated configuration.
- **Detected**: allowed, but reported (an event and, where noted, an alert).
- **Partly**: some variants are prevented or detected, others are not.
- **Out of scope**: not handled. Use another control.

## Assets and trust boundaries

| Asset | Where |
|---|---|
| Kernel programs, links and maps (MODE, POLICY_0/1, IDENTITY, PROCESS_TABLE...) | Kernel; maps and links pinned under `agent.pin_dir` (`/sys/fs/bpf/nexwarden`) |
| The policy | `policy.path`, or versions in `<state_dir>/policies/` |
| The agent process (`nexwardend`) and its config | `/etc/nexwarden/config.toml`, systemd unit |
| Event stream and audit log | stdout/journal, export sinks, `<state_dir>/audit.log` |
| Control plane | unix socket `api.sock` (root for changes, group `nexwarden` for reads) |

Boundaries: kernel ↔ agent (ring buffer records, map writes), agent ↔ operator
(API socket, config and policy files), agent → SIEM (export sinks, outbound only).
The agent opens no network listener except the optional Prometheus endpoint
(loopback by default).

## Summary

| Threat | Verdict |
|---|---|
| Local attacker with root | Partly detected. Root can always win; NexWarden makes it loud. |
| Local attacker without root | Prevented for network policy bypass through the hooked paths; evasion attempts are detected (below). |
| Malicious policy file | Prevented with signed policies; otherwise bounded (parser fuzzed, compile limits). |
| Compromised SIEM endpoint | Prevented from reaching the agent; it can read what it receives (use redaction). |
| Event flooding (DoS) | Prevented from affecting enforcement; event loss is counted, never silent. |
| Fileless exec (`memfd_create`) | Detected (`memfd_exe` flag, `temp_exe_network` alert); its own identity, by hash. |
| `LD_PRELOAD` / library injection at start | Out of scope (not detected). Scope rules by unit and user. |
| Process name spoofing (`comm`, `argv[0]`) | Prevented: identity is the executable's path and SHA-256, never the name. |
| Binary replaced on disk | Detected (`exe_deleted` flag, `deleted_exe_network` alert); prevented with `--pin-sha256` selectors. |
| ptrace injection into an allowed process | Detected (`security` event; `ptrace_network_identity` alert when the target may use the network). |
| `process_vm_writev` injection | Detected, as ptrace. |
| `/proc/<pid>/mem` writes, `pidfd_getfd` socket theft | Out of scope (not detected). |
| Raw sockets (`SOCK_RAW`, `AF_PACKET`) | Detected (`raw_socket` flag and alert), not prevented. Needs `CAP_NET_RAW`. |
| io_uring network operations | Prevented as any other connection (same cgroup hooks); also reported (`io_uring_network`). |
| Connections from kernel threads | Out of scope (no process to attribute). |
| Tampered release download or mirror | Prevented: `install.sh` refuses unless the checksums are signed by the release workflow and match (below). |
| Compromised build dependency or CI action | Reduced: pinned by hash, reviewed through Dependabot PRs, release built twice and compared; not prevented (below). |

## Local attacker with root

Root (or `CAP_SYS_ADMIN`/`CAP_BPF` plus write access to bpffs) controls the
kernel. NexWarden cannot stop such an attacker; it aims to make every quiet
route visible.

| STRIDE | Attack | Verdict | How |
|---|---|---|---|
| T | Detach a cgroup program (`BPF_LINK_GET_FD_BY_ID` + `BPF_LINK_DETACH`) or replace a pinned link | Detected; prevented with the LSM guard | Heartbeat: every `tamper.check_interval_secs` (10 s) the agent sends UDP datagrams to a random loopback port through `sock_create`, `connect4/6` and `sendmsg4/6`. A hook that stops reporting them for 3 intervals raises a critical `tamper` alert. Pins are re-read and compared with the ids the agent pinned (`check_pins`), including the program each pinned link runs. |
| T | Write MODE (switch to learn), the active policy bank or IDENTITY entries (move a process into an allowed identity) | Detected; prevented with the LSM guard | Each interval the agent compares MODE with what it wrote, recomputes a fingerprint of the active policy bank, and checks every IDENTITY entry against the ids it wrote (a mismatch seen twice in a row is reported, so a write racing an exec is not). |
| T | Open the agent's maps or programs to change them (`BPF_*_GET_FD_BY_ID`, `BPF_OBJ_GET` on a pin) | Prevented with `tamper.lsm_guard = true` on a kernel booted with `lsm=...,bpf`; detected otherwise (above) | The `bpf` LSM hook (`nw_bpf_guard`) denies those commands to every process but the agent, for the agent's map, program and link ids and for paths under `pin_dir`, and reports each denial (`security` event `bpf_denied`, critical `tamper` alert). |
| T | Kill or stop `nexwardend` | Partly | systemd restarts it (`Restart=on-failure`, watchdog). With `on_exit = "keep"` the programs stay attached and enforcing while it is down; with `detach` (default) they go with it (fail open, by design for OT). An attacker who stops the unit is visible only from outside: alert on a missing Prometheus target or on the absence of the agent's events in the SIEM. |
| T | ptrace or `process_vm_writev` into `nexwardend` | Detected | Reported as a critical `tamper` alert (needs the agent's host pid, i.e. a host PID namespace). |
| T | Edit the policy file or the config | Prevented for policies with `policy.trusted_keys` (signed policies); config changes are not signed | See "Malicious policy file". Config edits take effect only on reload and are logged. |
| T | Unload the LSM guard, load a kernel module, attach their own BPF program that rewrites decisions, or reboot without `lsm=bpf` | Out of scope | Kernel-level root. Use Secure Boot, module signing, lockdown mode and a measured boot. |
| R | Delete the audit log or journal | Out of scope | Ship events and the journal to a SIEM in real time (docs/EXPORT.md). |
| D | Fill IDENTITY or PROCESS_TABLE with processes | Partly | PROCESS_TABLE is LRU; IDENTITY entries leave with their process, and a full IDENTITY makes new processes "unknown" (`agent.unknown_action`, allow by default). |

Known gaps of the LSM guard: it protects by object id and by bpffs path under
`pin_dir`. A bind mount of bpffs elsewhere, a file descriptor the agent's
objects were never exposed through, or a descriptor inherited or stolen from the
agent (`pidfd_getfd` needs ptrace rights over it, which is itself reported) are
not covered.

## Local attacker without root

| STRIDE | Attack | Verdict | How |
|---|---|---|---|
| S | Run an allowed program's name (`prctl(PR_SET_NAME)`, `argv[0]`, a symlink named like it) | Prevented | Identity is the executable's resolved path and SHA-256 (`/proc/<pid>/exe`), plus unit, image and user. The kernel IDENTITY map is only written for processes whose binary was hashed; `comm` is never an identity. |
| S | Copy an allowed binary elsewhere, or run it under another user | Prevented when rules select by path, unit or user | A copy has another path (and `/tmp`, `/var/tmp`, `/dev/shm` raise `temp_exe_network`). A rule scoped with `unit:` or `user:` does not match the attacker's session. A rule that selects only by `sha256` matches every copy: scope it. |
| E | Execute from memory (`memfd_create` + `fexecve`) | Detected | The identity is the memfd's content hash, so no existing rule selects it unless a rule matches `/memfd:*`. Its network events carry `memfd_exe` and raise `temp_exe_network` (high). |
| E | Run an allowed binary with `LD_PRELOAD`, `LD_LIBRARY_PATH` or a modified library | Out of scope | Library code runs as the allowed binary's identity. Scope rules by unit and user so the attacker's own processes do not match; protect library directories with file permissions (and IMA where available). |
| E | Inject into an allowed process (ptrace attach/seize, `process_vm_writev`) | Detected | `nw_ptrace` and `nw_vm_writev` report every attach and remote write (`security` event, exported by default). If the target's identity has network permissions in the policy, a high `ptrace_network_identity` alert fires. Yama `ptrace_scope` ≥ 1 also prevents most of it. |
| E | Write `/proc/<pid>/mem` of a process of the same user | Out of scope | Not hooked. Use Yama `ptrace_scope` ≥ 2 (same access checks as ptrace) on hosts that do not need debugging. |
| E | Use the network through io_uring (`IORING_OP_CONNECT`, `SENDMSG`, `SEND`...) | Prevented | io_uring requests reach the same socket code, so the cgroup `connect`/`sendmsg` hooks decide exactly as for syscalls, attributed to the submitting process (io-wq workers share its tgid). The `io_uring_submit_req` (5.18+) or `io_uring_submit_sqe` tracepoint also reports the first network opcode per process (`io_uring_network`, medium). |
| E | Raw or packet sockets | Detected | Needs `CAP_NET_RAW`, so not available without root or a capability grant. Creation is reported (`raw_socket` flag and alert); traffic on them bypasses the connect/sendmsg hooks. |
| E | Connect before the agent classifies a new process | Prevented or allowed per `agent.unknown_action` | A new process is "unknown" for milliseconds. With `deny`, its first connections are refused until classified; with `allow` (default, fail open), they pass and are flagged `unknown_identity`. |
| I | Read events or the policy through the API | Prevented | The socket is `0660 root:nexwarden`; reads need the group, changes need root, and every change is audited. |
| D | Flood events (many short processes, connections, DNS answers) | Prevented from affecting enforcement | See "Event flooding". |

## Malicious policy file

| STRIDE | Attack | Verdict | How |
|---|---|---|---|
| T | Replace the policy with one that allows everything | Prevented with signed policies | With `policy.trusted_keys`, the agent installs only policies (and included files) with a valid minisign Ed25519 signature by one of the keys, at load, at reload, through the API and on rollback. Without keys, anyone who can write `policy.path` or call the API as root changes the policy (audited). |
| D | A policy that makes the compiler or parser use unbounded CPU or memory | Prevented | Port lists expand to at most 4096 ports per rule; the policy is compiled for a bounded set of identities; the parser, linter and compiler are fuzzed (`fuzz/`, target `policy`). A policy that fails to compile is not installed and the previous one stays. |
| I | `include:` paths pointing at sensitive files | Partly | Policies loaded from `policy.path` may include any file the agent can read; parse errors quote the offending line. Only root can write `policy.path`. Policies sent through the API cannot use `include:`. |

## Compromised SIEM endpoint

The agent only connects out to sinks; nothing a sink returns can change the
agent's state.

| STRIDE | Attack | Verdict | How |
|---|---|---|---|
| S | Impersonate the SIEM | Prevented with TLS | Certificates are always verified (system CAs plus `ca_file`); there is no "insecure" switch. Plain UDP/TCP syslog has no authentication: use it only on trusted networks. |
| T | Send crafted or huge responses | Prevented | Response bodies are read up to 8 MiB (then the batch is retried later), and only their status is used, plus Elasticsearch's per-item status. |
| I | Read the events | Out of scope (it is the receiver) | Events contain command lines, users and peers. `redact` per sink removes fields (docs/EXPORT.md). Credentials are read from files, never put in events. |
| D | Never answer, or answer slowly | Prevented from affecting the agent | Each sink has its own bounded queue and a size-capped disk spool; a full queue drops and counts (`nexwarden_export_dropped_total`). `Exporter::publish` never waits, so the pipeline and enforcement continue. |

## Event flooding (DoS)

Enforcement happens in the kernel and never waits for userspace. Under a storm
the agent loses visibility in a counted, reported way:

| Layer | Bound | When full |
|---|---|---|
| Ring buffer | `agent.ringbuf_bytes` (16 MiB) | The kernel drops the record and counts it (`kernel_dropped`); the decision was already made. |
| Pipeline channel | `agent.channel_capacity` (65 536 events) | The reader drops and counts (`channel_dropped`); it never blocks. |
| Routine events written | `limits.events_per_second` (5000) | Exec, exit and allowed connections past the budget are counted (`events_sampled`, `nexwarden_events_sampled_total`) and summarized in a warning each second. Decisions (denies, would-denies, OT guard violations), alerts and security events are never sampled. The flow store and the policy engine still see every event. |
| Kernel-side deduplication | Modbus: one event per (connection, unit, function) per minute when allowed; io_uring: one per (process, opcode) (4096-entry LRU) | Repeats are not emitted. |
| Alerts | One per (rule, identity, key) per `alerts.suppress_secs` | Repeats are suppressed. |
| Caches and store | Every cache is bounded (`BoundedMap`); the store has retention limits | Least recently used entries go first. |
| Process memory and CPU | systemd `MemoryHigh=384M`, `MemoryMax=512M`, `CPUQuota=100%`, `TasksMax=512` | Past `MemoryMax` the agent is killed and restarted; with `on_exit = "detach"` it fails open meanwhile. |

Kernel map sizes (fixed at load):

| Map | Type | Entries |
|---|---|---|
| `PROCESS_TABLE` | LRU hash | 65 536 |
| `IDENTITY` | hash | 131 072 |
| `POLICY_0`, `POLICY_1` | LPM trie | 65 536 each |
| `LISTENERS` | LRU hash | 16 384 |
| `MODBUS_0/1`, `MODBUS_FLOWS`, `MODBUS_SEEN` | LPM trie / LRU hash | 16 384 each |
| `URING_SEEN` | LRU hash | 4 096 |
| `PROTECTED` | hash | 128 |
| `EVENTS` | ring buffer | `agent.ringbuf_bytes` |

## Tamper resistance in practice

| Check | Interval | Needs |
|---|---|---|
| Heartbeat through `connect4`, `sendmsg4` (required) and `sock_create`, `connect6`, `sendmsg6` (once seen) | `tamper.check_interval_secs` (10 s); silent after 3 intervals | Nothing (`sock_create` needs the host PID namespace) |
| Pinned maps and links still the agent's objects; pinned links still run the agent's programs | same | `pin_dir` on bpffs |
| MODE, active policy bank and IDENTITY match what the agent wrote | same | Nothing |
| ptrace / `process_vm_writev` aimed at the agent | event-driven | Host PID namespace |
| BPF LSM guard denies other processes access to the agent's objects | event-driven | `tamper.lsm_guard = true`, kernel with `CONFIG_BPF_LSM` and `lsm=...,bpf` at boot |

Every failure is logged at error level (`TAMPERING DETECTED: ...`) at every
interval while it lasts, counted (`nexwarden_tamper_detected_total`) and raised
as a critical `tamper` alert (Wazuh rule 100719), which is exported to every sink
that takes alerts.

## Systemd sandbox

`packaging/nexwardend.service` runs the agent as root (bpffs pins and the state
directory are root's) but with a bounded capability set, which the agent reduces
further once attached (docs/PRIVILEGES.md), and with:
`NoNewPrivileges`, `ProtectSystem=strict` (writable: the state, runtime and log
directories and `/sys/fs/bpf`), `ProtectHome=read-only` (binaries in home
directories stay hashable), `PrivateTmp`, `PrivateDevices`, `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectControlGroups`, `ProtectClock`,
`ProtectHostname`, `PrivateIPC`, `RestrictNamespaces`, `RestrictSUIDSGID`,
`MemoryDenyWriteExecute`, `LockPersonality`, `RestrictAddressFamilies=AF_UNIX
AF_INET AF_INET6 AF_PACKET`, and `SystemCallFilter=@system-service bpf
perf_event_open` minus `@mount @swap @reboot @raw-io @module @obsolete
@cpu-emulation`. `ProtectKernelTunables` is not set: it makes all of `/sys`
read-only, bpffs included, so the agent could not pin its maps and links.

`systemd-analyze security nexwardend` (systemd 259): **3.5 OK**, down from 4.9
before this hardening, without `CAP_SYS_ADMIN` in the bounding set. The unit now
lists it, which `systemd-analyze` scores as a large exposure: Debian kernels
default to `kernel.perf_event_paranoid=3`, where attaching tracepoints needs
`CAP_SYS_ADMIN`. The agent drops it right after parsing its config when paranoid ≤ 2,
and otherwise right after attaching (`ops::drop_unless_needed`, `drop_caps`).
So config parsing always runs with it, and on Debian so do the store, program
loading and attach: about a second in which a bug in startup code runs with
`CAP_SYS_ADMIN`. Attaching through
raw tracepoints, which needs no `perf_event_open`, would remove it. The remaining exposure is inherent: root (bpffs), `CAP_BPF`,
`CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` (reading `/proc/<pid>/exe` of every
process), `CAP_NET_ADMIN` (cgroup attach), `AF_PACKET` (DNS sniffing, optional),
the host network and the full process tree. `cargo xtask vm-test` prints the
score from the guest's systemd.

## Supply chain and installation

What a user installs is the output of `release.yml` ([RELEASING.md](RELEASING.md)),
and [VERIFY.md](VERIFY.md) is how they check it.

- **Tampered downloads.** Every release file and the image are signed with cosign
  keyless. The signer identity is the release workflow at the release tag, so a
  signature from any other workflow, branch, fork or person fails verification.
  `install.sh` verifies the signed `SHA256SUMS` and the package checksum before
  installing, and installs nothing if either fails. The cosign binary it may
  download is checked against a SHA-256 in the script. The script itself is
  fetched over HTTPS from the repository; read it before running it, since it
  cannot verify itself.
- **Compromised build inputs.** Actions are pinned by commit SHA and the base
  image by digest; crates are locked by `Cargo.lock` and checked by `cargo deny`
  and `cargo audit`; downloaded tools are hash-checked. This narrows, but does
  not remove, the risk of a malicious upstream release that a maintainer then
  merges. The SBOMs record exactly which crate versions went in.
- **Compromised CI run.** The release job does not use the build cache. Two
  independent runners must produce bit-identical artifacts before anything is
  published. Provenance comes from the isolated SLSA generator, so a build step
  cannot forge it. Workflows have read-only tokens by default; only the jobs that
  sign or publish get `id-token`, `packages` or `contents: write`.
- **Moved tags or unprotected `main`.** These are repository settings
  (RELEASING.md, "Repository settings"), reported by OpenSSF Scorecard
  (`scorecard.yml`) but not enforced by files in the repository.

### The privileged container

On Kubernetes the agent runs as a privileged DaemonSet with the host PID and
network namespaces, and the node's root filesystem mounted read-only
([INSTALL.md](INSTALL.md)). That is equivalent to root on the node, like the
systemd service, but the capability bounding set and the systemd sandbox
(`ProtectSystem`, `SystemCallFilter`, ...) do not apply. The remaining
protections are:
- the agent's own drop to its runtime capability set after attaching;
- a read-only root filesystem;
- no Kubernetes API token mounted;
- a distroless image (no shell or package manager for an attacker to use).

Whoever can create pods in the agent's namespace, or `exec` into them, has root
on every node. Restrict that namespace accordingly; the Pod Security Admission
label `privileged` is needed there and nowhere else.

## What NexWarden does not protect against

- A kernel compromise, or root that disables the BPF LSM, loads modules or
  reboots the host into another configuration.
- Code that runs inside an allowed process without ptrace (library preloading,
  `/proc/<pid>/mem`, an exploit in the allowed program itself). The process keeps
  its identity, so only what its rules allow is reachable.
- Traffic without a process: kernel threads, in-kernel tunnels (WireGuard), NFS,
  traffic forwarded or routed by the host.
- Inbound connections (observed, not enforced).
- Data sent on a connection that was allowed (NexWarden decides at connect and
  sendmsg, then inspects only Modbus function codes on the inspected port).
