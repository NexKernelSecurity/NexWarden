# Releasing

## Cutting a release

1. On `main`, set the version in `Cargo.toml` (`[workspace.package]`, shared by
   every crate), in `deploy/helm/nexwarden/Chart.yaml` (`version` and `appVersion`),
   and in `deploy/kubernetes/nexwarden.yaml` (`deploy/kubernetes/render.sh`).
   Run `cargo update -w`, and the same in `fuzz/` (its own lockfile lists the
   workspace crates). Move the `[Unreleased]` CHANGELOG entries under the new version.
2. Merge that through a PR (CI runs the `packages` and `helm` jobs).
3. Tag the merge commit and push the tag:
   ```sh
   git tag -s v0.2.0 -m "NexWarden v0.2.0" && git push origin v0.2.0
   ```

`release.yml` then runs:

| Job | What |
|---|---|
| `build` (x86_64, aarch64) | Checks the tag matches the crate version. Runs `cargo xtask dist`: static musl binaries, tarball, .deb, .rpm. Tests the packages on Debian 12, Ubuntu 22.04 and Rocky 9 (`packaging/test-packages.sh`; aarch64 under QEMU). |
| `reproduce` | Builds again on a fresh runner; every file must be bit-identical. |
| `image` | Multi-arch image from the same binaries, pushed to GHCR. Signs it with cosign keyless and attests its CycloneDX SBOM. |
| `release` | Writes the SBOMs (syft: CycloneDX and SPDX), `SHA256SUMS` and a cosign bundle per file, then creates the GitHub release. |
| `provenance`, `image-provenance` | SLSA level 3 provenance (slsa-github-generator) for the files and the image. |

Nothing is published unless the packages pass their tests and the rebuild matches.
The release build does not use the build cache, so nothing cached by a PR run can
reach a release. Users verify releases with [VERIFY.md](VERIFY.md).

## Building release artifacts locally

```sh
# once: zig 0.15.2 on PATH, then
cargo install --locked cargo-zigbuild@0.24.1 cargo-deb@3.8.0 cargo-generate-rpm@0.21.1
rustup target add aarch64-unknown-linux-musl     # listed in rust-toolchain.toml
cargo xtask dist                                 # both targets, into <target>/dist/
cargo xtask dist x86_64-unknown-linux-musl       # one target
packaging/test-packages.sh "$PWD/target/dist" x86_64   # Docker: install, upgrade, remove
```

Packaging metadata lives in `nexwarden-agent/Cargo.toml`
(`[package.metadata.deb]`, `[package.metadata.generate-rpm]`). The maintainer
scripts in `packaging/scripts/` are shared by both formats and must never start
the agent in enforce mode ([INSTALL.md](INSTALL.md) lists what they do).

## Repository settings

These are settings, not files, so OpenSSF Scorecard (`scorecard.yml`) can only
report them. Set them on GitHub:

**Rulesets.** Import both files in `.github/rulesets/` (Settings → Rules →
Rulesets → New ruleset → Import a ruleset):

- `main.json`, for `main`: pull requests required (0 approvals while there is one
  maintainer; raise it to 1 with a second), the checks that run on every pull
  request (`ci.yml`, `dco.yml`, `codeql.yml`, `e2e.yml`; not the kernel matrix,
  which runs only for kernel-facing paths), signed commits, linear history, no
  force pushes or deletion. Nobody bypasses it: a repository owned by a personal
  account cannot list GitHub Actions as a bypass actor. So `kernel-matrix.yml`
  cannot commit `docs/COMPATIBILITY.md` to `main`. It leaves a notice and the
  table as the run's `compatibility` artifact: copy it into a pull request, for
  example with each release.
- `release-tags.json`, for `refs/tags/v*`: tags can be created but never moved or
  deleted. A release tag is the signing identity (VERIFY.md).

When a required check is renamed or added, update `main.json` and re-import it.

**Actions:**
- Settings → Actions → General → Workflow permissions: **Read repository
  contents** (the workflows ask for more per job).
- Do not allow Actions to create or approve pull requests.
- Require approval for workflows from outside collaborators.

**Packages:** after the first release, make the `nexwarden` GHCR package public
and link it to the repository.

**Scorecard's branch-protection check** needs a fine-grained token with read
access to Administration, stored as the `SCORECARD_TOKEN` secret. Without it that
check is skipped. Results appear under Security → Code scanning and are
published to the Scorecard API. While the repository is private the workflow
skips the analysis: the workflow token cannot read a private repository for
Scorecard, and code scanning is off.

## Supply-chain conventions

- Every action is pinned by commit SHA with its version in a comment. Dependabot
  (`.github/dependabot.yml`) updates the SHA and the comment together, weekly,
  for cargo (workspace and `fuzz/`), GitHub Actions (workflows and the composite
  setup action), the container base images and the OT lab's pip packages.
- One exception: the SLSA generator's reusable workflows are referenced by tag
  (`@v2.1.0`), because slsa-verifier identifies the builder by that tag.
  Scorecard reports it; that is expected.
- Every workflow starts from `permissions: contents: read` (or none), and jobs
  request more only where needed: `id-token: write` to sign, `packages: write`
  to push the image, `contents: write` to publish the release.
- Downloaded tools are checked against a pinned SHA-256 (bpf-linker in the setup
  action, cosign in `install.sh`) or installed from crates.io with `--locked` at
  a fixed version.
- Container base images (`packaging/container`, `examples/ot-lab`) are pinned
  by digest, and the OT lab's pip packages by hash (`--require-hashes`).
- CodeQL (`codeql.yml`) analyses the Rust workspace, the workflows and the OT
  lab's Python on every PR and push to `main`.
