# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Added

- `cargo xtask vm-test`: boots a cloud image under QEMU (default Ubuntu 22.04, kernel 5.15; KVM when available) and runs `integration-test` inside it using static musl builds. The image is downloaded once and SHA256-verified, and the guest console is kept in `<target>/vm/console.log`. Passes on 5.15.0-203-generic.
- CI job `vm-test`: runs `cargo xtask vm-test` on GitHub's KVM-enabled runners after `check`.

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
