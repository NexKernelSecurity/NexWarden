# Testing

Every check CI runs is an xtask command, so any failure reproduces locally with the
same command. One command runs all of them:

```sh
cargo xtask test --all                          # everything below, then a summary
cargo xtask test --all --skip kernels,bench     # leave out groups
cargo xtask test --all --kernels linux-6.1,debian-12 --fuzz-secs 30
```

`test --all` runs every group, keeps going after a failure, and exits non-zero if
any step failed. A missing tool fails its step with the command that installs it.

| Group | Steps | CI workflow |
|---|---|---|
| `static` | `cargo fmt --check`, `clippy -D warnings`, `cargo doc` (warnings denied), `cargo xtask build-ebpf`, `cargo deny check`, `cargo audit`, `cargo xtask changelog-check` | `ci.yml` |
| `unit` | `cargo test`, `cargo xtask soak` | `ci.yml` |
| `coverage` | `cargo xtask coverage` (fails under 80% for nexwarden-policy) | `ci.yml` |
| `fuzz` | `cargo xtask fuzz --secs N` (every target) | `ci.yml` builds them; `fuzz.yml` runs 15 min each nightly |
| `kernels` | `cargo xtask kernel-test <target>` for the whole matrix, then `compat-report` | `kernel-matrix.yml` |
| `e2e` | `cargo xtask ot-lab-test` | `e2e.yml` (also learn -> generate -> enforce on the runner's kernel) |
| `bench` | `cargo xtask bench --base origin/main` (fails on a regression over 10%) | `ci.yml` |

Packaging is checked outside `test --all`, because it needs Docker and the release
tools (docs/RELEASING.md):

| CI job | Commands | Workflow |
|---|---|---|
| `packages` | `cargo xtask dist x86_64-unknown-linux-musl`, `packaging/test-packages.sh`, then the container image starts and attaches | `ci.yml`; `release.yml` for both architectures |
| `helm` | `helm lint --strict`, `deploy/kubernetes/render.sh` (the committed manifest must match) | `ci.yml` |

## What each part needs

- **static, unit:**
  - the toolchains in CLAUDE.md;
  - `cargo install cargo-deny cargo-audit --locked`.
- **coverage:**
  - `cargo install cargo-llvm-cov --locked && rustup component add llvm-tools-preview`;
  - reports go to `<target>/coverage/` (`lcov.info`, `html/index.html`, `summary.md`).
  - On WSL2, keep the target directory on the Linux filesystem
    (`CARGO_TARGET_DIR=~/nw-target`). On `/mnt/c` every file looks executable,
    and llvm-cov then tries to read the generated shell completions as binaries.
- **fuzz:**
  - `cargo install cargo-fuzz --locked` and the pinned nightly;
  - the corpora are seeded from `policies/`, `nexwarden-policy/testdata/` and the
    config reference in docs/CONFIG.md;
  - crashes are in `fuzz/artifacts/<target>/`.
- **kernels:**
  - for distro images: QEMU with KVM, `qemu-utils`, `genisoimage`, `musl-tools`;
  - for upstream kernels: `zstd` and the `lvh` CLI
    (`docker cp $(docker create quay.io/lvh-images/lvh:v0.0.35):/usr/bin/lvh ~/.local/bin/`);
  - sudo;
  - images are cached in `<target>/vm/` and `<target>/lvh/`;
  - see [COMPATIBILITY.md](COMPATIBILITY.md).
- **e2e:**
  - root and docker with compose;
  - switches the host to enforce mode with the lab policy (default allow) while it
    runs.
- **bench:**
  - root (it loads the agent on the host);
  - on WSL2 or in a container, pass `--modes audit`;
  - see [PERFORMANCE.md](PERFORMANCE.md).

The integration suite itself (`cargo xtask integration-test`) enforces host-wide
for short windows, so run it in a VM (`kernel-test`, `vm-test`) or a disposable
machine. Pick phases with `--phase`:
- `attribution`
- `alerts`
- `enforcement`
- `learn-generate-enforce`
- `dns`
- `control-plane`

Pass `--report <file>` to write the JSON the compatibility table is built from.

## The kernel matrix

The targets live in `xtask/src/matrix.rs`. The workflow lists the same names, and
a unit test keeps the two in step.
- **Upstream** (5.15, 6.1, 6.6 and 6.12 LTS, plus the latest stable): these boot
  [little-vm-helper](https://github.com/cilium/little-vm-helper) images, which
  carry vanilla kernels with BTF.
- **Distro** (Ubuntu 22.04 and 24.04, Debian 12, Rocky Linux 9): these boot the
  distro's cloud image with its own kernel and systemd, then also run the
  packaged unit.

On `main`, weekly and on demand, the workflow commits the results to
docs/COMPATIBILITY.md. On PRs that touch kernel-facing code it runs and attaches
the table to the job summary.

## CHANGELOG check

`cargo xtask changelog-check --base origin/main` fails when a change touches what
users run without a CHANGELOG.md entry. That covers the agent, the CLI, the
policy crate, the API, the kernel programs, packaging, `deploy/` and `policies/`;
tests and test data don't count. If a change really is invisible to users, label
the PR `no-changelog` (locally: `NW_SKIP_CHANGELOG=1`).
