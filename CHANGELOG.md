# Changelog

All notable changes to this project are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Added

- Cargo workspace (Aya): `nexwarden-ebpf`, `nexwarden-common`, `nexwarden-agent` (`nexwardend`), `nexwarden-cli` (`nexwarden`), `nexwarden-policy`, `xtask`.
- Bootstrap eBPF tracepoint on `sched/sched_process_exec`, logged through aya-log into `tracing` by `nexwardend`.
- Licensing (Apache-2.0; eBPF crate GPL-2.0 OR MIT), rustfmt/clippy/cargo-deny config, CI, CLAUDE.md, docs/ARCHITECTURE.md.
