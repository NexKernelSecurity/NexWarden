# NexWarden

**Process-aware network enforcement for Linux: learn which programs talk to whom, then let only them.**

[![CI](https://github.com/NexKernelSecurity/NexWarden/actions/workflows/ci.yml/badge.svg)](https://github.com/NexKernelSecurity/NexWarden/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/NexKernelSecurity/NexWarden?sort=semver)](https://github.com/NexKernelSecurity/NexWarden/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0%20%28eBPF%3A%20GPL--2.0%20OR%20MIT%29-blue)](#license)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/NexKernelSecurity/NexWarden/badge)](https://securityscorecards.dev/viewer/?uri=github.com/NexKernelSecurity/NexWarden)

[Documentation](https://nexkernelsecurity.github.io/NexWarden/) · [Install](docs/INSTALL.md) · [Policy reference](docs/POLICY.md) · [OT/ICS guide](docs/OT-SAFETY.md) · [العربية](docs/ar/README.md)

<!--
  Demo: render docs/demo.tape with vhs (https://github.com/charmbracelet/vhs) to
  docs/demo.gif, then replace this comment and the line below with
  ![NexWarden in 20 seconds](docs/demo.gif)
-->
> A 20-second terminal demo is on its way ([`docs/demo.tape`](docs/demo.tape)).

NexWarden attributes every network connection on a Linux host to the process that
made it: executable path, SHA-256 of the binary, parent, user, systemd unit and
container. It learns what each program normally does, writes an allow-policy
from it, and enforces that policy in the kernel with eBPF. A web server that only
ever talks to its database can then talk only to its database, even after it
has been exploited.

## Why NexWarden

Most eBPF security tools are built for Kubernetes, and most of them detect
rather than prevent. [Falco](https://falco.org) raises alerts; [Tetragon](https://tetragon.io)
enforces with hand-written tracing policies, mostly managed as Kubernetes
resources. Host firewalls such as nftables enforce, but they see addresses and
ports, not programs.

NexWarden fills the gap between them:

- **Enforcement, per program.** A `connect()` or `sendto()` that the policy
  doesn't allow fails with `EPERM` in the kernel, before a packet leaves. The
  decision uses the program's identity, not just its address.
- **Plain Linux first.** One static binary and a systemd unit, on servers, edge
  gateways and OT/ICS jump hosts and HMIs, from Linux 5.15. Kubernetes is
  supported (Helm chart), not required.
- **Nobody writes policies by hand.** In learn mode the agent records flows per
  program. `nexwarden policy generate` turns a week of them into a small,
  commented policy; `policy diff` replays history against it; audit mode logs
  what enforce would block. Only then do you enforce.
- **Safe for fragile hosts.** It starts in learn mode and never blocks anything
  until an operator chooses enforce. When the agent stops, its programs detach:
  it fails open. Policy updates are atomic and can be rolled back.
- **Industrial protocols.** Guards for Modbus/TCP, DNP3, S7comm, OPC UA,
  EtherNet/IP, BACnet, IEC 60870-5-104 and MQTT, Modbus function-code
  allow-lists checked in the kernel, and a passive OT asset inventory.

## Quick start: from install to the first blocked connection in 5 minutes

Use a **test VM**: in step 4 every program you exercised in step 2 is limited to
what it did then. You need Linux 5.15 or later with BTF (`ls /sys/kernel/btf/vmlinux`),
on Debian, Ubuntu, RHEL, Rocky, Alma, Fedora or SUSE, x86_64 or aarch64.

**1. Install** (verifies the release signature and checksum before installing;
the agent starts in learn mode and blocks nothing):

```sh
curl -sSfLO https://raw.githubusercontent.com/NexKernelSecurity/NexWarden/main/install.sh
less install.sh
sudo sh install.sh
sudo nexwarden doctor
```

**2. Give it something to learn.** In a second terminal, start a Python REPL as
your "application" and leave it open:

```console
$ python3 -q
>>> import socket
>>> socket.create_connection(("example.com", 80)).close()
```

**3. Generate a policy** from what the agent saw (wait a few seconds after step 2):

```sh
sudo nexwarden procs                                   # identities seen so far
sudo nexwarden policy generate --since-days 1 --default-action allow -o policy.yaml
less policy.yaml                                       # one commented rule per program
sudo nexwarden policy diff policy.yaml --days 1        # "nothing would be blocked"
```

`--default-action allow` leaves programs that were not seen alone. Without it
the generated policy denies them, which is what you want on a host you have
learned for a week, not after one minute.

**4. Enforce:**

```sh
sudo nexwarden policy apply policy.yaml
sudo nexwarden mode enforce
```

**5. Watch it block.** Back in the REPL, the learned connection still works and a
new destination is refused by the kernel:

```console
>>> socket.create_connection(("example.com", 80)).close()
>>> socket.create_connection(("1.1.1.1", 80))
PermissionError: [Errno 1] Operation not permitted
```

```sh
sudo nexwarden events --verdict deny --recent 5        # who, what, which rule
sudo nexwarden mode learn                              # back to blocking nothing
```

On a real host, learn for a week or more, review the generated policy, and run
in audit mode before enforcing: [Getting started](docs/book/src/getting-started.md)
walks through it.

## Features

| Area | What you get |
|---|---|
| Attribution | Every TCP/UDP/ICMP connection, inbound and outbound, tied to executable, SHA-256, parent, user, cgroup, container image and systemd unit. Deleted and memfd executables are flagged. |
| Policy | YAML (`nexwarden/v1`) with selectors on exe, hash, unit, user and image; CIDR or DNS peers; ports and ranges; rule packs and includes; JSON Schema; strict validation with `file:line:column`; lint; minisign signatures. |
| Learning | Flows aggregated per identity; `policy generate` with port ranges, prefix collapsing and DNS names; `policy diff` replays history against a policy. |
| Modes | `learn` (record), `audit` (log would-be blocks), `enforce` (block), with dry runs. Atomic policy and mode switches, version history, rollback. |
| OT/ICS | Guards for 8 industrial protocols, Modbus/TCP function-code allow-lists per process and PLC, passive asset inventory, fail-open/fail-closed rules documented per case. |
| Detection | Built-in alerts in every mode: new outbound from server binaries, raw sockets, ptrace and `process_vm_writev` into networked processes, io_uring networking, deleted executables, threat-intel matches, tampering. |
| Export | JSON lines, syslog (RFC 5424, CEF), Wazuh, Elasticsearch/OpenSearch, Splunk HEC, OpenTelemetry, signed webhooks; per-sink queues with a disk spool; Prometheus metrics and a Grafana dashboard. |
| Self-protection | Hardened systemd unit, capabilities dropped after start-up, tamper detection of programs, maps and pins, optional BPF LSM guard. |
| Operations | `nexwarden doctor`, gRPC API over a unix socket with group-based access and an audit log, hot reload, watchdog. |
| Supply chain | Static musl binaries, .deb, .rpm, container image, Helm chart; reproducible builds, SBOMs, cosign signatures, SLSA level 3 provenance. |
| Kernels | 5.15 LTS and later with BTF, tested in CI on upstream 5.15, 6.1, 6.6, 6.12 and stable, Ubuntu 22.04 and 24.04, Debian 12 and Rocky 9 ([results](docs/COMPATIBILITY.md)). |

## How it compares

All of these are good tools that solve different problems, and several combine
well with NexWarden. This table reflects our reading of their documentation in
December 2026; corrections are welcome as issues or pull requests.

| | NexWarden | Falco | Tetragon | OpenSnitch | nftables |
|---|---|---|---|---|---|
| Primary purpose | Per-program network allow-listing | Runtime threat detection | Security observability and runtime enforcement | Interactive application firewall | Packet filtering |
| Blocks traffic | Yes (`connect`/`sendto` return `EPERM`) | No; it alerts (responses via separate tools such as Falco Talon) | Yes (signal the process or override the return value of a hooked call) | Yes | Yes |
| Decides by program identity | Exe, SHA-256, unit, user, image | Rules can match process fields (detection) | Policy selectors on binary, namespace, labels | Exe path and more, per rule | No (uid, gid and cgroup matches, no executable) |
| Writes policies for you | Yes: learn mode, `policy generate`, `policy diff` | No | No | Rules created from interactive prompts | No |
| Kubernetes | Optional (Helm chart) | Optional | Kubernetes-first; also runs on plain Linux | No | No |
| Headless servers and OT hosts | Designed for them | Yes | Yes | Mostly desktop (GUI prompts) | Yes |
| Industrial protocols | Guards for 8 protocols, Modbus function codes | Via custom rules | Via custom policies | No | Ports only |
| Scope beyond networking | Network, plus security events that matter to it | Broad (files, processes, syscalls, audit logs) | Broad (process, file, network, syscalls) | Network | Network |
| License | Apache-2.0; eBPF GPL-2.0 OR MIT | Apache-2.0 | Apache-2.0 | GPL-3.0 | GPL-2.0 |

In short: use Falco or Tetragon for broad detection and Kubernetes-native
security, nftables for the network perimeter of a host, and NexWarden when you
want each program on a Linux host limited to the connections it needs, learned
rather than written by hand.

## Documentation

The [documentation site](https://nexkernelsecurity.github.io/NexWarden/) covers
everything below in one place.

- [Installing](docs/INSTALL.md) and [verifying releases](docs/VERIFY.md)
- [Policies](docs/POLICY.md): format, semantics, rollout from learn to enforce
- [OT/ICS guide](docs/OT-SAFETY.md) and the [OT lab](examples/ot-lab/README.md)
- [CLI](docs/CLI.md), [configuration](docs/CONFIG.md), [events](docs/EVENTS.md), [export and metrics](docs/EXPORT.md)
- [Architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT-MODEL.md), [privileges](docs/PRIVILEGES.md)
- [Performance](docs/PERFORMANCE.md), [kernel compatibility](docs/COMPATIBILITY.md), [testing](docs/TESTING.md)
- [Example policies](examples/policies/README.md) for nginx, PostgreSQL, sshd and a Python web app
- Arabic: [README](docs/ar/README.md), [getting started](docs/ar/getting-started.md)

## Community

- Questions and help: [SUPPORT.md](SUPPORT.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md); look for [good first issues](https://github.com/NexKernelSecurity/NexWarden/labels/good%20first%20issue)
- Security issues: report privately, see [SECURITY.md](SECURITY.md)
- [Roadmap](ROADMAP.md), [governance](GOVERNANCE.md), [code of conduct](CODE_OF_CONDUCT.md), [changelog](CHANGELOG.md)

## License

The userspace crates are licensed under the [Apache License 2.0](LICENSE-APACHE).
The eBPF programs (`nexwarden-ebpf`) are dual-licensed under
[GPL-2.0-only](LICENSE-GPL2) or [MIT](LICENSE-MIT), as the kernel requires for
the helpers they use.

---

Built by [NEXKERNEL](https://nexkernel.com), a cybersecurity and AI company in
Jordan focused on OT/ICS security.
