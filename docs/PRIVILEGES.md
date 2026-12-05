# Privileges

`nexwardend` runs as uid 0 with a reduced capability set. Uid 0 is there to own the bpffs pins and `/var/lib/nexwarden`, not to bypass permission checks. At startup it checks that each capability it needs is in its effective set and exits with the list below if one is missing. Once the kernel programs are attached, it drops everything not needed at runtime.

## Kernel 5.8 and later (all supported kernels: minimum is 5.15)

| Capability | Needed for | Kept after attach |
|---|---|---|
| `CAP_BPF` | Creating maps and loading programs. Also every later `bpf()` call: reading and writing `IDENTITY`, `MODE` and `PROCESS_TABLE`. With `kernel.unprivileged_bpf_disabled` set (the default everywhere), every `bpf()` command requires it. | yes |
| `CAP_PERFMON` | Loading tracing programs (tracepoints using `bpf_probe_read_kernel*`) and attaching tracepoints through `perf_event_open`. | no |
| `CAP_SYS_ADMIN` (only with `kernel.perf_event_paranoid` > 2) | Attaching tracepoints. Debian's kernel adds a paranoid level 3 (its default) at which `perf_event_open` requires `CAP_SYS_ADMIN`, not `CAP_PERFMON`. On every other host (paranoid ≤ 2) the agent drops it as soon as it has parsed its config, before it opens the store or loads any program. | no |
| `CAP_NET_ADMIN` | Loading `cgroup/sock_addr` and `cgroup/sock_create` programs and linking them to the root cgroup. | no |
| `CAP_SYS_PTRACE` | Reading `/proc/<pid>/exe` of processes owned by other users or holding capabilities the agent lacks. The kernel applies a ptrace-read check to that link. Opening it to hash the running binary goes through the same check. | yes |
| `CAP_DAC_READ_SEARCH` | Hashing binaries the agent's uid cannot read (for example `0700` programs owned by service users), and reading container runtime state (`/var/lib/docker`, `/run/containerd`) on hosts that restrict it. | yes |
| `CAP_CHOWN` (optional) | Giving the API socket to the `nexwarden` group, so its members can use the read-only CLI commands. Only needed at start. Without it the socket stays root-only. | no |
| `CAP_NET_RAW` (optional) | Opening the AF_PACKET socket that learns DNS answers for `dns:` rules (`dns.sniff`). It's only needed to create the socket. Without it the agent starts anyway and `dns:` rules rely on its own lookups. | no |

So the runtime set is `CAP_BPF`, `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`. The startup log line `capabilities reduced to the runtime set` lists what was dropped.

## Not needed

- **`CAP_SYS_ADMIN`**, apart from the Debian case above, is only needed before Linux 5.8, which split `CAP_BPF` and `CAP_PERFMON` out of it. The check would require it on such a kernel, but 5.15 is the supported minimum.
- **`CAP_SYS_RESOURCE`** is only needed before 5.11. Those kernels charge BPF memory to `RLIMIT_MEMLOCK`, which the agent then raises (`setrlimit`). From 5.11, BPF memory is charged to the memory cgroup instead. On 5.8–5.10 the check requires it; on 5.15+ it doesn't.
- **`CAP_DAC_OVERRIDE`** isn't needed: everything the agent writes (`/var/lib/nexwarden`, `/sys/fs/bpf/nexwarden`) is owned by uid 0.
- **Other network capabilities** aren't needed: the agent only makes plain DNS queries to the configured nameservers (to resolve `dns:` rule names) and listens on a local unix socket for the CLI.

The optional BPF LSM guard (`tamper.lsm_guard`) needs no extra capability:
loading an LSM program needs `CAP_BPF` and `CAP_PERFMON`, and it is attached
before `CAP_PERFMON` is dropped. It also needs a kernel with `CONFIG_BPF_LSM`
booted with `bpf` in `lsm=`, and the host PID namespace (it exempts the agent by
host pid). While it is attached, other processes, root included, cannot open the
agent's maps, programs, links or pins: tools such as `bpftool map dump pinned
/sys/fs/bpf/nexwarden/...` are denied (and reported as tampering).

## systemd unit

`packaging/nexwardend.service` sets:
- `CapabilityBoundingSet` to exactly the eight capabilities above, an empty `AmbientCapabilities`, and `NoNewPrivileges=yes`.
- `ProtectSystem=strict`, with writes allowed only to `/sys/fs/bpf` and the state, runtime and logs directories; `ProtectHome=read-only` (binaries under `/home` stay hashable).
- `SystemCallFilter=@system-service bpf perf_event_open` minus `@mount @swap @reboot @raw-io @module @obsolete @cpu-emulation`, failing with `EPERM`.
- `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectControlGroups`, `PrivateDevices`, `PrivateIPC`, `PrivateTmp`, `MemoryDenyWriteExecute` and related sandboxing.
- Resource limits: `MemoryHigh=384M`, `MemoryMax=512M`, `CPUQuota=100%`, `TasksMax=512`.
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_PACKET`: sd_notify and the CLI socket, DNS lookups for `dns:` rules, and the DNS sniffer.

`systemd-analyze security nexwardend` rates it worse than the 3.5 (OK) it had before `CAP_SYS_ADMIN` was added, because it only looks at the declared bounding set; it cannot see that the agent drops `CAP_SYS_ADMIN` at startup wherever it is not needed. The remaining exposure is explained in docs/THREAT-MODEL.md.
- `RuntimeDirectory=nexwarden` (mode 0700), holding the CLI socket (mode 0600).
- `Type=notify` with `WatchdogSec=30`.

The agent sends the watchdog ping only while the pipeline thread is making progress and the ring buffer reader is alive. A wedged pipeline is therefore restarted by systemd instead of silently dropping events.

## Container and Kubernetes

The container image runs as an unprivileged user by default, which is enough for
the CLI. The agent's DaemonSet (deploy/helm/nexwarden,
deploy/kubernetes/nexwarden.yaml) runs it as uid 0 with `privileged: true`,
`hostPID` and `hostNetwork`. A pod with only the capabilities listed above can
work on some runtimes, but whether `bpf()` and `perf_event_open` get through
depends on the runtime's default seccomp and AppArmor profiles, so the chart uses
`privileged` to work on every runtime. The agent's capability check and its drop to the
runtime set work the same way inside the pod, but the systemd sandbox below does
not apply. [INSTALL.md](INSTALL.md) explains each host mount, and
[THREAT-MODEL.md](THREAT-MODEL.md) covers what that exposes.

## What the agent can and cannot do

**Can:**
- load and attach BPF programs and update their maps;
- read any process's executable and command line;
- read most files on the host.

Arguments are redacted (`enrich.redact_keys`) before they are logged or stored.

**Cannot**, after attach:
- load new programs or attach new hooks: it has no `CAP_PERFMON` or `CAP_NET_ADMIN` left;
- change file ownership or override write permissions on files it doesn't own;
- open network connections other than DNS queries to the configured nameservers. While a policy is installed, the kernel enforces that too: the agent's reserved identity is allowed only DNS to those nameservers.
