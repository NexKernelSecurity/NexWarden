# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Fixed

- The agent no longer panics when `log.level` has whitespace around a directive followed by a non-ASCII character. `tracing-subscriber` 0.3.23 slices a directive at byte offsets computed on its trimmed form (tokio-rs/tracing#3696); the filter is normalized before parsing, and an invalid directive is rejected with an error. This was the crash the `config` fuzz target found.
- The agent no longer exhausts memory when `log.level` has a `[span{...}]` field filter whose value is a pathological regular expression. `tracing-subscriber` compiles those values as regexes; the agent has no spans, so filters are parsed with regex matching disabled. This was the out-of-memory crash the `config` fuzz target found on 2026-12-11.

## [0.1.1] - 2026-12-06

### Added

- Open-source release material:
  - `README.md` with a quick start (from install to the first blocked connection), a feature table and a comparison with Falco, Tetragon, OpenSnitch and nftables; `docs/demo.tape` scripts the demo GIF.
  - A documentation site (mdBook, `docs/book/`, `cargo xtask book`) published to GitHub Pages by `docs.yml`: getting started, concepts, a policy reference generated from the JSON Schema (a test keeps it current), the OT/ICS guide, integrations, upgrades and troubleshooting, architecture and the security model.
  - Arabic documentation: the README and Getting started in `docs/ar/`.
  - Example policies for nginx, PostgreSQL, sshd and a Python web application in `examples/policies/`.
  - Community files: CONTRIBUTING (with DCO sign-off, checked by `dco.yml` on pull requests), CODE_OF_CONDUCT (Contributor Covenant 2.1), GOVERNANCE, MAINTAINERS, SUPPORT and ROADMAP; issue forms, a pull request template, CODEOWNERS, labels and good first issues (`.github/seed.py`).

### Changed

- YAML is parsed and written with serde-saphyr (pure Rust, maintained) instead of serde_yaml_ng, which depended on the unmaintained `unsafe-libyaml` (RUSTSEC-2024-0449). Every policy in the repository and the fuzz corpus loads to the same result, with two differences:
  - a port with a leading zero (`ports: [061]`) is now rejected instead of read as 61, since YAML 1.1 reads it as octal;
  - a parse error now points at the exact value (line and column) and no longer starts with the field path (`rules[0]:`).

  CLI YAML output (`-o yaml`) now quotes strings with double quotes (`""`, `"2026-11-30T00:53:21Z"`).

- Packaging scripts and Dockerfiles carry SPDX license headers, like the rest of the source.

### Fixed

- `policy generate` no longer learns a UDP reply as a single port. Outbound UDP to a port of 32768 or above, such as systemd-resolved answering a client's random source port, now allows UDP to that peer on any port. Before, the next reply went to a different port and was denied in enforce mode, which broke DNS for every program on hosts that resolve through `127.0.0.53` (Ubuntu's default). Regenerate policies learned with 0.1.0.
- `install.sh` no longer says the agent is running when the package did not start it (no systemd, or enforce mode already selected); it says how to start it instead.

## [0.1.0] - 2026-12-05

### Added

- Installation and supply chain (docs/INSTALL.md, docs/VERIFY.md, docs/RELEASING.md):
  - **Release builds** (`cargo xtask dist`): fully static musl binaries for x86_64 and aarch64, cross-compiled with cargo-zigbuild, with the eBPF object embedded in `nexwardend`. The same binaries go into a tarball, a .deb and an .rpm. The builds are reproducible: commit timestamps, a locked dependency graph, a deterministic tarball.
  - **Packages** (cargo-deb, cargo-generate-rpm) install:
    - both binaries, the systemd unit, the `nexwarden` group (sysusers);
    - a learn-mode default config, kept on upgrade;
    - man pages, shell completions and docs.

    On a fresh install, the agent starts in learn mode. If an earlier config or a persisted mode says enforce, the agent is enabled but not started. Removing the package stops the agent and removes its pins, so no program stays attached. `packaging/test-packages.sh` tests install, upgrade, remove and purge on Debian 12, Ubuntu 22.04 and Rocky 9.
  - **Container image** `ghcr.io/nexkernelsecurity/nexwarden`: distroless/static base pinned by digest, non-root by default, amd64 and arm64.
  - **Kubernetes:** a Helm chart (`deploy/helm/nexwarden`, mode validated by its schema, learn by default) and a privileged DaemonSet manifest rendered from it (`deploy/kubernetes/nexwarden.yaml`). Every host mount is documented.
  - **`release.yml`** runs on version tags:
    - builds twice on separate runners and requires identical output;
    - tests the packages on both architectures;
    - generates CycloneDX and SPDX SBOMs with syft;
    - signs every file, `SHA256SUMS` and the image with cosign keyless (GitHub OIDC);
    - publishes SLSA level 3 provenance with slsa-github-generator.
  - **`install.sh`** detects the distribution and architecture, and verifies the cosign signature of `SHA256SUMS` (identity: the release workflow at that tag) and the package checksum. It refuses to install if either check fails.
  - **OpenSSF Scorecard** (`scorecard.yml`). Every action is pinned by commit SHA. Every workflow has least-privilege token permissions. Dependabot updates cargo, actions and the base image. The bpf-linker download is checked against its SHA-256. docs/RELEASING.md gives the branch-protection settings.
  - CI: `packages` and `helm` jobs on every PR.
- CI and testing (docs/TESTING.md):
  - `cargo xtask test --all` runs every CI check locally: static checks, unit tests, soak, coverage, fuzzing, the kernel matrix, the OT lab and the benchmark. It ends with a summary. Every CI job calls an xtask command.
  - **Kernel matrix** (`kernel-matrix.yml`, `cargo xtask kernel-test <target>`): the integration suite runs in VMs on the following kernels. Results are published to docs/COMPATIBILITY.md (`cargo xtask compat-report`).
    - Upstream, via little-vm-helper images: Linux 5.15, 6.1, 6.6 and 6.12 LTS, and 7.2 stable.
    - Distro, from their own cloud images, also checking the systemd unit: Ubuntu 22.04 and 24.04, Debian 12, Rocky Linux 9.
  - `integration-test` takes `--phase`, and `--report` writes per-phase results with the kernel features the agent detected. A failing phase no longer stops the later ones.
  - **Benchmark** (`bench/`, `cargo xtask bench`, docs/PERFORMANCE.md): connect() p50/p99 with and without the agent; agent and in-kernel CPU at 1k, 10k and 50k connections/s; event and drop counters; memory. On every PR the base branch's agent is measured interleaved on the same runner, and CI fails on a regression over 10% (above a small noise floor).
  - **Coverage** (`cargo xtask coverage`, cargo-llvm-cov) for the userspace crates, uploaded as a CI artifact. nexwarden-policy must stay at 80% or more (94% today).
  - **Workflows:**
    - `ci.yml` adds `cargo audit`, an explicit eBPF build, a documentation build with warnings denied, a fuzz-target build and a CHANGELOG check (`cargo xtask changelog-check`; `no-changelog` PR label).
    - `fuzz.yml` runs each fuzz target for 15 minutes nightly, keeping corpora.
    - `e2e.yml` runs the OT lab and learn -> generate -> enforce.
  - `vm-test` verifies images against SHA256SUMS, SHA512SUMS or CHECKSUM files, so Debian and Rocky images work.
- Hardening (docs/THREAT-MODEL.md, SECURITY.md):
  - **Threat model** (STRIDE) for a local attacker with and without root, malicious policies, a compromised SIEM endpoint, event floods and evasion techniques, each marked prevented, detected or out of scope.
  - **Identity:** the kernel IDENTITY map is only written for processes whose binary was hashed, never from `comm` or path alone. Network events carry the flags `exe_deleted` and `memfd_exe`; new alert `deleted_exe_network`.
  - **Security events** (`event = "security"`, exported by default): ptrace attach/seize and `process_vm_writev` (new tracepoint programs), with a `ptrace_network_identity` alert when the target's identity has network permissions; io_uring network operations (`io_uring_submit_req`/`_sqe` tracepoint; the cgroup hooks still enforce them) with an `io_uring_network` alert.
  - **Tamper detection** (`[tamper]`): a heartbeat through the socket hooks detects detached programs; pinned maps and links are checked against the ids the agent pinned; MODE, the active policy bank and IDENTITY are compared with what the agent wrote. Optional **BPF LSM guard** (`tamper.lsm_guard`, needs `lsm=...,bpf`) denies other processes access to the agent's maps, programs, links and pins. Every finding is logged at error level, counted (`nexwarden_tamper_detected_total`) and raised as a critical `tamper` alert (Wazuh rule 100719).
  - **Signed policies:** with `policy.trusted_keys` (minisign Ed25519 public keys), `policy.path`, its includes and `nexwarden policy apply` need a valid `<file>.minisig`; unsigned policies are rejected and audited. Signatures are stored with policy versions and re-verified on reload and rollback. API: `ApplyPolicyRequest.signature`.
  - **Event storms:** `[limits] events_per_second` (default 5000) caps routine events written per second; the rest are counted (`nexwarden_events_sampled_total`) and summarized in a warning, never silently dropped. Decisions, alerts and security events are never sampled.
  - **Systemd:** `SystemCallFilter`, `ProtectControlGroups`, `PrivateIPC`, `RemoveIPC`, `KeyringMode=private`, `DevicePolicy=closed`, empty `AmbientCapabilities`, `MemoryHigh`/`MemoryMax`, `CPUQuota`, `TasksMax`. `systemd-analyze security` exposure 4.9 → 3.5; vm-test prints it.
  - **Fuzzing:** cargo-fuzz targets for the policy parser (with lint and compile), the kernel event decoder and the config parser, run in CI (10-minute local runs: no crashes in 208k policy, 29.5M event and 157k config executions). `nexwarden-agent` is now a library plus the `nexwardend` binary so the fuzz targets can reach its parsers.
  - **SECURITY.md:** supported versions, private reporting, response times and disclosure policy.

- OT/ICS protection (docs/OT-SAFETY.md):
  - **OT rule packs** in `policies/packs/ot/` for Modbus/TCP, DNP3, S7comm, OPC UA, EtherNet/IP (CIP), BACnet/IP, IEC 60870-5-104 and MQTT. Each defines a **guard**: only permissions that name the protocol's port open it, so only the processes a rule names may talk the protocol, and only to that rule's addresses. Guards also apply to unknown and uncovered processes, whatever `defaultAction` says. New policy keys `guards` and `enforceGuards`; a guard is audit-only (flag `ot_guard`) unless the policy lists it in `enforceGuards`, and blocks only in enforce mode.
  - **Modbus/TCP function-code allow-lists:** `modbus: { functions: [...] }` on permissions to the inspected port (default read-only 1-4). Two `cgroup_skb` programs parse the MBAP header and function code of every request on tracked connections (up to 8 frames per segment, frame boundaries tracked by TCP sequence number) and drop disallowed requests when enforced. New `modbus` event with unit id, function code, transaction, status and exception code; verifier-bounded parser shared with userspace in `nexwarden_common::modbus`.
  - **Passive asset inventory:** `nexwarden ot assets` (API `OtAssets`) lists OT peers by protocol with the local process, counts, first/last seen, and Modbus units and function codes.
  - **Event schema 1.1:** `modbus` events and the `ot_guard` flag; ECS, OCSF and CEF mappings; `modbus` export filter (`decision` includes Modbus violations); Wazuh rules 100720-100723.
  - `examples/ot-lab/`: docker-compose lab with a simulated PLC, an HMI and an attacker, plus `cargo xtask ot-lab-test`; a cargo-fuzz target for the MBAP parser (`fuzz/`).
- Security-stack integration (docs/EXPORT.md, docs/EVENTS.md):
  - **Event export:** `[[sink.<type>]]` sinks for JSON lines files (rotation), syslog (RFC 5424 or CEF over UDP/TCP/TLS), Wazuh (decoder and rules in `deploy/wazuh/`), Elasticsearch/OpenSearch (`_bulk`, ECS documents, idempotent by event id), Splunk HEC, OpenTelemetry logs (OTLP/gRPC) and HMAC-SHA256-signed webhooks. Each sink has its own bounded queue, batching, retry with exponential backoff and a bounded disk spool that keeps order and survives restarts; delivery is at least once. A sink that cannot start is skipped, never stopping the agent.
  - **Event schema 1.0:** every exported event carries `schema_version`, a unique `id` and `host`; all fields are documented, with ECS 8.17 and OCSF 1.4 (Network Activity, Process Activity, Detection Finding) renderings and CEF.
  - **Alerts:** built-in detections in every mode: first outbound destination of a server binary, network use from `/tmp`, `/dev/shm` or a memfd, new listening ports, raw sockets, and an optional threat-intel IP/CIDR file (`[alerts]`). Alerts are events (`event = "alert"`) with suppression of repeats.
  - **Redaction:** per-sink `redact` of command-line args, user and group names, uid/gid and host.
  - **Metrics:** Prometheus endpoint (`[metrics]`, off by default, `127.0.0.1:9475`): events by type, denies by identity, alerts by rule, ring buffer and pipeline drops, queue depth, enrichment cache hits, policy generation, kernel map usage and per-sink delivery. Grafana dashboard in `deploy/grafana/nexwarden.json`.
  - Kernel: a `listen` event (hook 10) on the TCP CLOSE → LISTEN transition, with the listening address. The store remembers listening ports per identity.
  - Packaging: `LogsDirectory=nexwarden` (0750) so the default file sink path is writable under `ProtectSystem=strict`.
  - **Tests:** every sink against a mock server (HTTP for Elasticsearch, Splunk and webhooks, a tonic OTLP collector, TCP/UDP syslog listeners); the spool by killing the destination mid-stream and by restarting the agent; docs coverage of every emitted field and config key; and an `integration-test` phase on a real kernel where all five detections fire from real processes, alerts reach a file sink and a signed webhook, and `/metrics` counts events, alerts, sink deliveries and map usage.
- Control plane (docs/CLI.md):
  - **API:** gRPC `nexwarden.v1` (new crate `nexwarden-api`, tonic, `.proto` compiled by protox) on `api.socket`, `0660 root:nexwarden`. Calls are authorised by peer credentials: read-only for root and the `nexwarden` group, mutating for root only. Every mutating call is appended to `<state_dir>/audit.log`, including denied and failed ones.
  - **Policy versions:** `policy apply` stores self-contained versions in `<state_dir>/policies` and keeps the last 10; `policy rollback` returns to the previous one (or `--to V`); a failed install switches back. `policy list` shows them.
  - **Mode:** `nexwarden mode learn|audit|enforce [--dry-run]` persists the choice in `<state_dir>/mode` (it wins over the config file until `--reset`); for enforce it shows recent traffic the policy would block.
  - **CLI:** `status` (mode, kernel features, programs, event loss, uptime, policy), `events [--follow] [--process] [--verdict]`, `procs`, `flows --identity`, `policy lint`, `doctor` (kernel, BTF, cgroup v2, BPF LSM, capabilities, clock, disk, agent, with fixes). Human tables, `--json`/`--yaml` everywhere, colour only on a terminal, documented exit codes. Shell completions and man pages are generated at build time.
  - **Robustness:** a failed install (e.g. the compiler rejects the policy) keeps the previous version installed and drops the failed one; tested with a fake pipeline and, in vm-test, with a policy the real compiler rejects. Kernel features are detected from the running kernel's BTF, not its version. `doctor` checks the running agent's effective and bounding capabilities (or the installed unit's `CapabilityBoundingSet=`). Errors are JSON/YAML objects with `--json`/`--yaml`, and `policy generate --json` prints the policy as JSON.
  - **Tests:** CLI snapshot tests (insta) against a mock API server; API tests over a real socket (apply, rollback, read/write authorisation, audit); an `integration-test` phase for apply -> apply -> rollback, the group's read-only access, root-only mutations, mode and the audit log.
- Packaging: `CAP_CHOWN` (start-up only) in the unit's bounding set, `RuntimeDirectoryMode=0755`, and `packaging/nexwarden.sysusers.conf` for the `nexwarden` group.

### Changed

- Tracepoint records whose fields are all shifted by the same amount are accepted, with the shift passed to the eBPF programs. RHEL 9 / Rocky 9 kernels (a longer common header) previously failed at start with `sched_process_exec layout differs`.
- `nexwarden doctor` warns instead of failing on RHEL 9 kernels (5.14 with backports), which the kernel matrix tests.
- The systemd unit grants `CAP_SYS_ADMIN`, needed to attach tracepoints when `kernel.perf_event_paranoid` > 2 (Debian's default). The agent drops it at startup on every other host, and right after attaching on Debian. Previously the unit failed to start on Debian 12.
- Event schema 1.2: `security` event, `exe_deleted`/`memfd_exe` flags, four new alert rules (a minor bump: fields added). Sinks receive `security` events by default.
- Export sinks read at most 8 MiB of a response body.
- `AYA_BUILD_SKIP=1` now leaves an empty placeholder eBPF object, so the agent crate compiles without bpf-linker.
- The JSON-lines API socket is replaced by the gRPC API. `policy diff` now exits 6 (not 2) when something would be blocked: 2 is reserved for usage errors.
- `nw_fork` finds `sched_process_fork` `child_pid` in the running kernel's format file at load time, so the agent also starts on kernels where the comm fields became `__data_loc` strings (it refused to start there); the child's comm is taken from the parent.

- Policies (`nexwarden-policy`, docs/POLICY.md):
  - **Format:** YAML `nexwarden/v1` with process selectors (exe/unit/image globs, sha256, user), permissions (direction, protocol, CIDR or DNS name, ports and ranges) and `include` of rule packs.
  - **Validation:** strict parsing with `file:line:column` errors, a JSON Schema generated from the Rust types, and a lint pass (any-address allows, shadowed and overlapping rules).
  - **Compiler:** compiles to the kernel policy trie, proven equal to the reference semantics by a property test.
- Kernel: two policy banks selected by `MODE.policy_gen` (atomic installs: the default action for identities no rule covers lives in the bank, flag `uncovered`, so the switch is one field), per-identity coverage markers.
- Kernel: cgroup `recvmsg4`/`recvmsg6` hooks report which process reads a DNS answer (observe-only, UDP from port 53).
- `nexwardend`: policy engine (load on start and on SIGHUP, install into the inactive bank, reinstall for newly seen covered identities), `dns:` resolution with TTL refresh (`dns.resolve`), per-process learning of DNS answers (AF_PACKET + classic BPF filter, paired with the recvmsg hooks; an answer counts only for the identity that read it), a stored DNS-name table, and a local API socket.
- Identities now include the user. The agent uses a reserved identity, allowed DNS to its nameservers.
- `nexwarden` CLI: `policy validate`, `policy schema`, `policy generate` (minimal readable policy from learned flows: port ranges, prefix collapsing, DNS names, first/last-seen comments; golden-file tested), `policy diff` (what a policy would block, from the last N days; exit 2 if anything), `status`.
- End-to-end tests in `integration-test`/`vm-test`: learn 60 s, generate, validate, diff, enforce (learned traffic passes, a new destination from the same binary gets EPERM); `dns:` rules on a real kernel (nothing allowed before an answer, allowed after the process's own answer, still denied for another identity under the same rule, allowed for it once the agent resolves the name).

- `nexwardend` daemon pipeline:
  - **Reader:** a ring buffer reader task feeds a bounded channel; when it's full, events are dropped and counted, never waited on.
  - **Enrich:** exe, SHA-256 (cached per device/inode/mtime/size), args with truncation and redaction, users and groups, systemd unit, container (docker/containerd/CRI-O/podman) and Kubernetes pod, and a 5-level parent chain. Short-lived processes fall back to exec-time data, marked partial.
  - **Classify:** stable `identity_id` from (exe, sha256, unit, container image), written to the kernel `IDENTITY` map with PID-reuse protection.
  - **Evaluate and Sink:** flow aggregation and a decision log in a redb store with retention, plus optional JSON event lines on stdout.
- Configuration file `/etc/nexwarden/config.toml` with validation, SIGHUP hot reload, and a documented default (docs/CONFIG.md, checked by a test).
- Operations:
  - graceful shutdown;
  - `on_exit = detach | keep` fail-open setting (keep pins every link);
  - systemd `Type=notify`, watchdog and reload;
  - structured JSON logs;
  - start-up scan of running processes;
  - periodic metrics.
- Least privilege: capability check per kernel version, then the attach-only capabilities are dropped. See docs/PRIVILEGES.md and `packaging/nexwardend.service`.
- Tests: fake-`/proc` unit tests for every enrichment step, plus `cargo xtask soak` (1M measured events, flat RSS). `vm-test` now also exercises the systemd unit.

- `cargo xtask vm-test`: boots a cloud image under QEMU (default Ubuntu 22.04, kernel 5.15; KVM when available) and runs `integration-test` inside it using static musl builds. The image is downloaded once and SHA256-verified, and the guest console is kept in `<target>/vm/console.log`. Passes on 5.15.0-203-generic.
- CI job `vm-test`: runs `cargo xtask vm-test` on GitHub's KVM-enabled runners after `check`.
- CI runs `cargo xtask soak` in the `check` job.

- Kernel side: process tracking (`sched_process_exec/fork/exit` → `PROCESS_TABLE`), cgroup `connect4/6`, `sendmsg4/6` and `sock_create` hooks on the root cgroup, AF_PACKET via `sys_enter_socket`, and accepted inbound TCP via `inet_sock_set_state` with listener attribution.
- In-kernel decision: `MODE` (learn/audit/enforce + unknown-process action), `IDENTITY` (tgid → identity) and `POLICY` LPM trie keyed by (identity, protocol, direction, port, address prefix). Enforce mode returns EPERM from connect/sendmsg.
- Single ring buffer (configurable, default 16 MiB) with a per-CPU `DROPS` counter; `nexwardend` reports loss.
- `nexwardend`: `--mode`, `--unknown`, `--ringbuf-bytes`, `--cgroup`, `--pin-dir`; streams events as JSON lines. It verifies tracepoint layouts at load and detects non-initial PID namespaces.
- `nexwarden-common` layout asserts and decision unit tests; `cargo xtask integration-test` (attribution of curl/nc, enforce/audit decisions).

### Removed

- The bootstrap exec-logging tracepoint and the aya-log dependency (events now go through the ring buffer).

- Cargo workspace (Aya): `nexwarden-ebpf`, `nexwarden-common`, `nexwarden-agent` (`nexwardend`), `nexwarden-cli` (`nexwarden`), `nexwarden-policy`, `xtask`.
- Bootstrap eBPF tracepoint on `sched/sched_process_exec`, logged through aya-log into `tracing` by `nexwardend`.
- eBPF nightly pinned (`NEXWARDEN_EBPF_TOOLCHAIN` in `.cargo/config.toml`), matched to bpf-linker 0.13.0 (LLVM 23).
- Licensing (Apache-2.0; eBPF crate GPL-2.0-only OR MIT), rustfmt/clippy/cargo-deny config, CI, CLAUDE.md, docs/ARCHITECTURE.md.
