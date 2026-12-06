# Contributing to NexWarden

Thank you for helping. NexWarden runs as root in the network path of servers and
industrial hosts, so we review carefully and ask for tests; in return we try to
answer every issue and pull request within a few working days.

- **Questions:** see [SUPPORT.md](SUPPORT.md).
- **Bugs and features:** open an issue with the forms provided. For a larger
  change, open the issue first so we can agree on the approach before you write
  the code.
- **Security vulnerabilities:** never in public. See [SECURITY.md](SECURITY.md).
- **First contribution?** Issues labelled
  [`good first issue`](https://github.com/NexKernelSecurity/NexWarden/labels/good%20first%20issue)
  are scoped, explained and come with pointers to the code.

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

NexWarden builds and runs on **Linux** (on Windows, use WSL2; on macOS, a Linux
VM). You need:

```sh
# Rust: rustup installs the pinned stable toolchain (rust-toolchain.toml) on first use.
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# The eBPF programs need a pinned nightly with rust-src (its name is in .cargo/config.toml).
rustup toolchain install nightly-2026-12-02 --profile minimal --component rust-src

# bpf-linker: the release binary (its LLVM must match the nightly's).
curl -sSfLO https://github.com/aya-rs/bpf-linker/releases/download/v0.13.0/bpf-linker-x86_64-unknown-linux-musl.tar.zst
mkdir -p ~/.local/bin && tar --zstd -xf bpf-linker-x86_64-unknown-linux-musl.tar.zst -C ~/.local/bin
```

Then:

```sh
cargo build                     # userspace; builds and embeds the eBPF object
cargo xtask run                 # build, then run the agent with sudo (learn mode)
RUST_LOG=debug cargo xtask run
```

Working only on userspace code (policy, CLI, docs) without bpf-linker? Set
`AYA_BUILD_SKIP=1`: the agent then embeds an empty placeholder object, which is
enough to compile, lint and run the unit tests.

Repository layout:

| Path | What |
|---|---|
| `nexwarden-ebpf/` | Kernel programs (`no_std`, eBPF target) |
| `nexwarden-common/` | Types shared by kernel and userspace, and the decision logic |
| `nexwarden-agent/` | The daemon `nexwardend` |
| `nexwarden-policy/` | Policy model, compiler, generator (pure Rust, no eBPF dependency) |
| `nexwarden-api/`, `nexwarden-cli/` | gRPC API and the `nexwarden` CLI |
| `xtask/` | Developer tasks: `cargo xtask <task>` |
| `docs/` | Documentation; `docs/book/` is the site |

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains how the pieces fit.

## Tests

```sh
cargo test                                   # unit tests (no root needed)
cargo clippy --all-targets -- -D warnings
cargo fmt --all
cargo deny check                             # licenses and advisories
cargo xtask integration-test                 # root and a real kernel: use a VM
cargo xtask vm-test                          # the integration test in a QEMU VM (kernel 5.15)
cargo xtask test --all                       # every CI check, locally
```

[docs/TESTING.md](docs/TESTING.md) describes every suite. In short:

- New logic comes with unit tests. Decision logic lives in
  `nexwarden_common::decide` and policy semantics in `nexwarden_policy::eval`,
  where they are testable on any host.
- Kernel-facing changes are tested on a real kernel (`integration-test` or
  `vm-test`); CI runs them on the whole kernel matrix.
- CLI output changes update the snapshots: `INSTA_UPDATE=always cargo test -p
  nexwarden-cli`, then review the diff.
- Generator changes update the golden files: `UPDATE_GOLDEN=1 cargo test`, then
  review the diff.
- `cargo xtask book` builds the documentation site (needs `mdbook`).

## Coding rules

The full list is in [CLAUDE.md](CLAUDE.md), "Coding rules"; the ones reviews
catch most often:

- Every `.rs` file starts with an SPDX header matching its crate's license.
- No `unwrap`, `expect` or `panic!` outside tests: propagate errors (`thiserror`
  in libraries, `anyhow` in binaries).
- Log with `tracing`, never `println!`.
- Every public item is documented; every `unsafe` block has a `// SAFETY:`
  comment.
- eBPF code: bounds-check every map access, no unbounded loops, stack under 512
  bytes, no compiled-in kernel struct offsets.
- Fail open: nothing may block traffic unless the operator chose enforce mode.
- New config keys go into `config.rs` and docs/CONFIG.md; new event fields into
  docs/EVENTS.md.
- User-visible changes get a CHANGELOG.md entry under `[Unreleased]`.

## Commits

**Sign off every commit** under the
[Developer Certificate of Origin](https://developercertificate.org/) (DCO). By
signing off, you certify that you wrote the change or otherwise have the right to
submit it under the project's licenses. Add the line with `git commit -s`:

```text
Signed-off-by: Your Name <you@example.com>
```

The name and email must match the commit's author. A CI check rejects pull
requests with commits that lack it. Forgot? `git commit --amend -s` for the last
commit, or `git rebase --signoff main` for all of them, then force-push your
branch.

The requirement started with v0.1.1 (December 2026). Earlier commits, all by
the project's founding maintainer, predate it and were not rewritten.

**Commit style:**

- A summary line in the imperative, up to about 72 characters, saying what the
  change does: `Add an icmpv6 permission type`, `install.sh: say the agent is
  running only when it is`. An area prefix (`bench gate:`, `docs:`) is welcome
  when it helps.
- A blank line, then a body that explains *why*: the problem, the decision, and
  anything a reviewer or a future reader should know. Wrap at 72 characters.
- One logical change per commit. Pull requests are squash-merged, so the PR title
  and description become the final commit: write them with the same care.

## Pull requests

1. Fork, branch from `main`, make the change with its tests and docs.
2. Run `cargo test`, `cargo clippy --all-targets -- -D warnings` and `cargo fmt
   --all --check`.
3. Open the pull request and fill in the template's checklist.
4. A maintainer reviews. CI must pass, including the kernel matrix for
   kernel-facing changes and the benchmark gate.

Small, focused pull requests are reviewed fastest. Draft pull requests are
welcome for early feedback.

## License

By contributing, you agree that your contributions are licensed under the
project's licenses: Apache-2.0 for the userspace crates, and GPL-2.0-only OR MIT
for `nexwarden-ebpf` (see [README.md](README.md#license)).
