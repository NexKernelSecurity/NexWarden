# NexWarden

## Mission

NexWarden is an open-source project by NEXKERNEL (a cybersecurity and AI company in Jordan focused on OT/ICS security). It is a process-aware network defense agent for Linux. eBPF programs in the kernel attribute every network connection to the process that made it: executable path, SHA-256 of the binary, parent process, user, cgroup/container and systemd unit. A userspace daemon learns normal behaviour, generates allow-policies and enforces them in the kernel, in audit, dry-run or enforce mode.

Target users: Linux servers, edge gateways and OT/ICS jump hosts/HMIs, not only Kubernetes. Later versions add moving target defense and human-approved virtual patching.

Operating context: OT hosts are fragile and long-lived. Never ship anything that can block traffic without an explicit operator choice of enforce mode, and prefer fail-open in audit/dry-run.

## Crate map

| Crate | Kind | License | Purpose |
|---|---|---|---|
| `nexwarden-ebpf` | `#![no_std]` bin `nexwarden-ebpf`, `bpfel-unknown-none` | GPL-2.0-only OR MIT | Kernel-side programs. Declares `"Dual MIT/GPL"` in the `license` section. |
| `nexwarden-common` | `no_std` lib, `user` feature | Apache-2.0 | `#[repr(C)]` types shared by kernel and userspace. `user` enables `aya::Pod` impls. |
| `nexwarden-agent` | lib + bin `nexwardend` (the lib exists for `nexwardend` and the fuzz targets; not a stable API) | Apache-2.0 | Daemon: loads and attaches programs (`kernel.rs`), self-checks against tampering (`tamper.rs`, docs/THREAT-MODEL.md), runs the reader and the Enrich → Classify → Detect → Evaluate → Sink pipeline (`enrich/`, `identity.rs`, `detect.rs`, `pipeline.rs`, `store.rs`), exports events to SIEM sinks with per-sink queues and a disk spool (`export/`, docs/EXPORT.md) and serves Prometheus metrics (`prom.rs`), keeps the OT asset inventory (`ot.rs`, `store.rs`), handles config, reload, watchdog and capabilities (`config.rs`, `ops.rs`), and serves the control plane (`api.rs`, `versions.rs`, `audit.rs`). `build.rs` compiles and embeds the eBPF object via `aya-build`. |
| `nexwarden-api` | lib | Apache-2.0 | Control plane API: `proto/nexwarden/v1/agent.proto` (gRPC package `nexwarden.v1`, compiled by protox in `build.rs`, no `protoc`), generated tonic client/server, and the unix-socket client `connect`. |
| `nexwarden-cli` | bin `nexwarden` | Apache-2.0 | Operator CLI (docs/CLI.md): `status`, `mode`, `events`, `procs`, `flows`, `ot assets`, `policy generate/validate/lint/diff/apply/rollback/list/schema`, `doctor`. Commands live in `src/cli.rs` (clap + std only: `build.rs` includes it to generate completions and man pages). Snapshot tests (insta) against a mock API server. |
| `nexwarden-policy` | lib | Apache-2.0 | Policy model (YAML `nexwarden/v1`, docs/POLICY.md), loading with includes and minisign signatures (`sign.rs`), JSON Schema, lint, reference semantics (`eval`), compiler to kernel entries, generator, diff, `ProcessIdentity`. Pure Rust, **no eBPF/aya dependency**. |
| `xtask` | bin | Apache-2.0 | Dev tasks: `cargo xtask build-ebpf | build | run | test [--all] | integration-test | vm-test | kernel-test | compat-report | bench | coverage | fuzz | changelog-check | ot-lab-test | dist | book`. Every CI job is one of these (docs/TESTING.md); the kernel matrix is defined in `src/matrix.rs`. |
| `nexwarden-bench` (`bench/`) | bin | Apache-2.0 | Performance harness: connect() latency, CPU and memory with and without the agent, head vs base comparison (docs/PERFORMANCE.md). Run through `cargo xtask bench`. |

Kernel programs, maps, the decision rules and known gaps are described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); what NexWarden defends against, and what not, in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md). Keep the threat model honest when adding features or finding gaps.

Every `.rs` file starts with an SPDX header (`// SPDX-License-Identifier: ...`) matching its crate license.

## Toolchain setup (Linux only)

```sh
# stable (pinned by rust-toolchain.toml) is installed automatically by rustup
rustup toolchain install nightly-2026-12-02 --profile minimal --component rust-src   # eBPF needs -Z build-std
# bpf-linker: use the release binary (cargo install needs a system LLVM matching rustc nightly's)
curl -sSfLO https://github.com/aya-rs/bpf-linker/releases/download/v0.13.0/bpf-linker-x86_64-unknown-linux-musl.tar.zst
mkdir -p ~/.local/bin && tar --zstd -xf bpf-linker-x86_64-unknown-linux-musl.tar.zst -C ~/.local/bin
# or: cargo binstall bpf-linker
```

The eBPF nightly is pinned once, as `NEXWARDEN_EBPF_TOOLCHAIN` in `.cargo/config.toml`; `build.rs`, xtask and CI all read it. Its LLVM major (`rustc +<toolchain> -vV`) must match bpf-linker's (0.13.0 = LLVM 23), so bump the two together.

On Windows, develop inside WSL2 (kernel 6.6 has BTF and works for loading programs).

## Build and test

```sh
cargo build                              # userspace; builds + embeds the eBPF object
cargo xtask build-ebpf                   # eBPF object only (fast kernel-side check)
cargo xtask run                          # build, then sudo -E nexwardend
RUST_LOG=debug cargo xtask run           # more logging
cargo test                               # unit tests (== cargo xtask test)
cargo xtask test --all                   # every CI check locally: static, unit, coverage, fuzz, kernel matrix, e2e, bench (docs/TESTING.md)
cargo xtask soak                         # 1M-event pipeline soak (after 1.5M warm-up): memory must stay flat (CI runs it)
cargo xtask integration-test             # root + real kernel, VM/container only (briefly enforces host-wide)
NW_IT_VERBOSE=1 cargo xtask integration-test   # also print every event the test skips
cargo xtask vm-test                      # integration-test inside a QEMU guest, Ubuntu 22.04 = kernel 5.15
cargo xtask vm-test --image <url>        # another cloud image (its directory must serve SHA256SUMS, SHA512SUMS or CHECKSUM)
cargo xtask kernel-test linux-6.12       # one row of the kernel matrix (xtask/src/matrix.rs) in a VM, report in <target>/compat/
cargo xtask integration-test --phase dns --report r.json   # selected phases, JSON report for docs/COMPATIBILITY.md
cargo xtask bench [--base origin/main]   # root; docs/PERFORMANCE.md; --modes audit on WSL2
cargo xtask coverage                     # cargo-llvm-cov; fails if nexwarden-policy < 80%
cargo xtask fuzz --secs 60 [target]      # seeds the corpora, runs the cargo-fuzz targets
cargo xtask changelog-check              # user-visible change without a CHANGELOG.md entry fails
cargo xtask dist [<target>...]           # release binaries, tarball, .deb, .rpm in <target>/dist/ (docs/RELEASING.md)
cargo xtask book                         # docs site (docs/book, needs mdbook); regenerates its policy reference
packaging/test-packages.sh "$PWD/target/dist" x86_64   # install/upgrade/remove the packages in Docker
cargo clippy --all-targets -- -D warnings
cargo fmt --all
cargo deny check
AYA_BUILD_SKIP=1 cargo clippy ...        # skip eBPF compile when bpf-linker is unavailable (empty placeholder object)
cd fuzz && AYA_BUILD_SKIP=1 cargo +nightly-2026-12-02 fuzz run <mbap|policy|event|config>   # fuzz targets
```

`vm-test` needs `qemu-system-x86`, `qemu-utils`, `genisoimage` and `musl-tools` (apt names; ring, the export sinks' TLS, compiles C for the static musl build), plus read/write access to `/dev/kvm` (join the `kvm` group); without KVM it falls back to slow emulation. The first run downloads the cloud image (about 700 MB, checksum-verified) into `<target>/vm/`. Guest binaries are static musl builds, which is why `rust-toolchain.toml` lists the musl target. The full serial console of the last run is in `<target>/vm/console.log`. CI (`.github/workflows/`):
- `ci.yml`, on every PR: checks, supply chain, CHANGELOG, coverage, fuzz build, and the benchmark gate.
- `kernel-matrix.yml`: `kernel-test` for every target. The table for docs/COMPATIBILITY.md is the run's `compatibility` artifact; `main`'s ruleset (`.github/rulesets/`) refuses the workflow's commit, so it reaches `main` through a pull request.
- `fuzz.yml`, nightly: 15 minutes per target.
- `e2e.yml`: the OT lab, plus learn -> generate -> enforce on the runner's kernel.
- `release.yml`, on a `v*` tag: reproducible build checked by a second build, package tests, image, SBOMs (syft), cosign keyless signatures, SLSA provenance (docs/RELEASING.md, docs/VERIFY.md).
- `docs.yml`: builds the mdBook site on PRs that touch it and deploys it to GitHub Pages from `main`.
- `dco.yml`: every commit in a PR is signed off (DCO, CONTRIBUTING.md).
- `scorecard.yml`: OpenSSF Scorecard. `.github/dependabot.yml` updates cargo, actions and the base image.

Images are cached per month, and the console is uploaded as an artifact on failure. Upstream kernels in the matrix need the `lvh` CLI and `zstd` (docs/TESTING.md).

`nexwarden-ebpf` is not a default member; never build it for the host target directly.

## Packaging rules

- Install paths: [docs/INSTALL.md](docs/INSTALL.md). Release binaries are static musl builds from `cargo xtask dist` (zigbuild). The tarball, .deb, .rpm and image all carry the same bytes.
- Package maintainer scripts (`packaging/scripts/`, shared by deb and rpm) never start the agent in enforce mode; a fresh install starts it in learn mode. `packaging/test-packages.sh` checks this and must stay green.
- The shipped configs (`packaging/config.toml`, `packaging/container/config.toml`, the Helm chart's `config`) default to learn; a unit test checks the first two, and the chart's schema restricts the mode.
- `deploy/kubernetes/nexwarden.yaml` is generated by `deploy/kubernetes/render.sh` from the chart (CI diffs it). Edit the chart.
- Workflows: actions pinned by full commit SHA with a `# vX.Y.Z` comment, top-level `permissions` read-only or empty, more only per job. Downloaded binaries get a SHA-256 check.

## Coding rules

- No `unwrap`/`expect`/`panic!` in agent code paths (clippy denies them workspace-wide; tests are exempt via `clippy.toml`). Propagate errors.
- Library crates use `thiserror` for error types. `anyhow` only in binaries (`nexwarden-agent`, `nexwarden-cli`, `xtask`).
- Log with `tracing`, never `println!`/`log` directly in userspace. aya-log records are bridged into `tracing`.
- Every eBPF map access is bounds-checked (`get` returns `Option`, index with checked bounds, never trust sizes from the kernel or user).
- Keep eBPF programs small and verifier-friendly: no `core::str::from_utf8`, no unbounded loops, stack under 512 bytes; use per-CPU array scratch maps for large buffers.
- Every public item is documented (`missing_docs` is on). Every `unsafe` block has a `// SAFETY:` comment.
- `nexwarden-policy` stays free of eBPF/aya dependencies.
- Shared kernel/user types live in `nexwarden-common`, are `#[repr(C)]`, have explicit padding, and implement `aya::Pod` behind `user`. Every new type gets a size/offset assert there.
- No compiled-in kernel struct offsets in eBPF code (aya has no CO-RE field relocations). Use helpers, the `bpf_sock*` context ABI, or tracepoint fields. Every tracepoint field read must be listed in `nexwarden-agent/src/tracefs.rs` `EXPECTED`, so the layout is verified before attaching; a field that moves between kernels is instead found with `tracefs::locate` and passed to the program as a global before loading (`sched_process_fork` `child_pid`). Kernels that move a whole record (RHEL 9's longer common header) are handled by the record's `*_SHIFT` global (`tracefs::SHIFT_GLOBALS`): every field must move by the same amount, or the program is refused.
- Decision logic lives in `nexwarden_common::decide` (host-testable), not inline in programs.
- Policy semantics live in `nexwarden_policy::eval`. The compiler must agree with them: keep the proptest `compiled_map_agrees_with_policy` green, and add a targeted test for any case it took long to find.
- Policy changes reach the kernel only through the inactive bank plus a `policy_gen` flip (`policy::Engine::install`). Never write the active bank.
- The book's policy reference (`docs/book/src/reference/policy.md`) is generated from the JSON Schema; after changing the policy model, `UPDATE_GOLDEN=1 cargo test -p xtask`. Docs pages outside `docs/book/src/` are included into the book, so link to files outside `docs/` with absolute GitHub URLs.
- Generator output is covered by golden files (`nexwarden-policy/testdata`; `UPDATE_GOLDEN=1` to accept changes after reviewing them).
- Event tgids are host-PID-namespace PIDs. Never resolve them through `/proc` unless the agent runs in the initial PID namespace.
- Fail open: a zeroed `MODE` must mean learn / allow.
- The ring buffer reader never blocks: hand off with `try_send`, and count drops.
- Every in-memory cache is a `BoundedMap` (or otherwise hard-bounded). Anything stored gets a retention limit. `cargo xtask soak` must stay flat.
- Exported event fields are documented in docs/EVENTS.md (a test checks every emitted field). Adding a field is a minor `schema::SCHEMA_VERSION` bump; renaming, removing or retyping one is a major bump with a CHANGELOG note. Keep the ECS/OCSF mappings in `export/schema.rs` and the Wazuh rules in deploy/wazuh/ in step.
- Export never blocks the pipeline or enforcement: `Exporter::publish` only `try_send`s, and a sink that fails to start is logged and skipped. Sinks are tested against mock servers (`export/tests.rs`); new metrics the Grafana dashboard uses must exist (`prom::tests`).
- Enrichment that touches the filesystem takes the host root as a parameter, so it can be tested against `enrich::testfs::FakeHost`.
- Never write `IDENTITY` from data you can't tie to the current holder of the pid (check the `/proc` start time). Never overwrite a non-zero identity except right after an exec.
- New config keys go into `config.rs` *and* the ```toml block in docs/CONFIG.md; a unit test compares the two. (Export sinks are `[[sink.<type>]]` lists, documented in docs/EXPORT.md instead.) Mark settings that need a restart in `Config::restart_required`.
- Capability changes are reflected in `ops::required`, docs/PRIVILEGES.md and `packaging/nexwardend.service`.
- API changes are backwards compatible within `nexwarden.v1` (new fields and calls only; never renumber or reuse a field). Every call authorises first: read-only calls `Access::Read`, anything that changes the agent `Access::Write` plus an audit record (also when denied or failing).
- CLI output changes update the insta snapshots (`INSTA_UPDATE=always cargo test -p nexwarden-cli`, then review the diff). Exit codes are documented in docs/CLI.md; don't change their meaning.

## Kernel support

Minimum: **Linux 5.15 LTS with BTF** (`CONFIG_DEBUG_INFO_BTF=y`, `/sys/kernel/btf/vmlinux` present). The baseline gives tracepoints, kprobes/fentry, BPF ring buffer (5.8), cgroup `connect4/6`/`sendmsg` and `cgroup_skb` hooks, BPF LSM (5.7, needs `lsm=...,bpf` at boot) and `bpf_d_path` (5.10).

The current programs use only features available on 5.15: cgroup sock_addr, sock_create and skb links (`cgroup_skb` Modbus inspection, `bpf_get_socket_cookie`), tracepoints, ring buffer, LRU hash, LPM trie, and `get_current_*` helpers in sock_addr/sock programs. `cargo xtask integration-test` passes on 5.15.0-203-generic (Ubuntu 22.04, via `cargo xtask vm-test`); on 6.6 (WSL2) the kernel phases pass, but the policy phases need a VM, since WSL2's /proc is not the host PID namespace and identities stay partial. The kernel matrix (upstream 5.15/6.1/6.6/6.12 LTS and stable, Ubuntu 22.04/24.04, Debian 12, Rocky 9) records per-kernel results in docs/COMPATIBILITY.md; Rocky/RHEL 9 ships a 5.14 kernel with backports, below the 5.15 baseline, and is tested as-is.

Features that need newer kernels must detect support at runtime and degrade cleanly:

| Feature | Kernel |
|---|---|
| BPF LSM `bpf` hook (`tamper.lsm_guard`; also needs `lsm=...,bpf` at boot) | 5.7 |
| `bpf_loop` helper | 5.17 |
| `io_uring_submit_req` tracepoint (older kernels: `io_uring_submit_sqe`, found at load time) | 5.18 |
| `bpf_ima_file_hash` (in-kernel binary hash) | 5.18 |
| User ring buffer, ring buffer dynptrs | 6.1 |
| `tcx` link-based TC attach | 6.6 |
| `netkit` devices | 6.7 |
| BPF token (delegated, unprivileged loading) | 6.9 |

Document any new kernel requirement in this table.

## Definition of done

- [ ] `cargo build` succeeds (including the embedded eBPF object)
- [ ] `cargo clippy --all-targets -- -D warnings` clean; `cargo fmt --all --check` clean
- [ ] `cargo test` passes; new logic has tests (programs that load are checked on a real kernel)
- [ ] `cargo deny check` passes
- [ ] Docs updated (rustdoc, CLAUDE.md, docs/ARCHITECTURE.md as relevant)
- [ ] CHANGELOG.md entry under `[Unreleased]` (`cargo xtask changelog-check`)
- [ ] Kernel-facing changes: the kernel matrix passes (`cargo xtask kernel-test <target>`, or CI)
