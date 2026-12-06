# Verifying a release

Every NexWarden release is built by the `release.yml` workflow from a version tag,
on GitHub-hosted runners, and nothing else signs it. For each release:

| What | Files |
|---|---|
| Artifacts | `nexwarden_<v>-1_<arch>.deb`, `nexwarden-<v>-1.<arch>.rpm`, `nexwarden-<v>-<arch>-linux.tar.gz`, `nexwardend-<v>-<arch>-linux`, `nexwarden-<v>-<arch>-linux` |
| SBOMs of the source's dependency graph | `nexwarden-v<v>.cdx.json` (CycloneDX), `nexwarden-v<v>.spdx.json` (SPDX) |
| Checksums | `SHA256SUMS` (every file above) |
| Signatures | `<file>.sigstore.json` for every file, `SHA256SUMS` included: cosign keyless bundles (certificate, signature, Rekor transparency log entry) |
| Provenance | `nexwarden-v<v>.intoto.jsonl`: SLSA level 3, from slsa-github-generator |
| Container image | `ghcr.io/nexkernelsecurity/nexwarden:v<v>`: cosign signature, CycloneDX SBOM attestation, SLSA provenance |

The signing identity is the workflow itself, through GitHub's OIDC token. No
long-lived key exists that could leak. A valid signature proves the file was
produced by `.github/workflows/release.yml` of `NexKernelSecurity/NexWarden`,
running for that exact tag.

Tools: [cosign](https://github.com/sigstore/cosign) 3.0 or later (the
`.sigstore.json` bundle format), [slsa-verifier](https://github.com/slsa-framework/slsa-verifier) 2.6
or later, and `sha256sum`. [`install.sh`](https://github.com/NexKernelSecurity/NexWarden/blob/main/install.sh) does steps 1 and 2
automatically.

In the commands below, set the tag first:

```sh
TAG=v0.1.0
ID="https://github.com/NexKernelSecurity/NexWarden/.github/workflows/release.yml@refs/tags/$TAG"
ISSUER=https://token.actions.githubusercontent.com
```

## 1. The checksums are signed by the release workflow

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" SHA256SUMS
```

`Verified OK` is the only acceptable output. A different identity, such as
another workflow, another repository, a branch instead of the tag, or a fork,
fails here.

## 2. The files match the checksums

```sh
sha256sum --ignore-missing -c SHA256SUMS
```

Each file you downloaded must say `OK`. A single file can also be checked against
its own bundle, without `SHA256SUMS`:

```sh
cosign verify-blob --bundle nexwarden_0.1.0-1_amd64.deb.sigstore.json \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" nexwarden_0.1.0-1_amd64.deb
```

## 3. Provenance: built from this repository, at this tag, by GitHub Actions

```sh
slsa-verifier verify-artifact nexwarden_0.1.0-1_amd64.deb \
  --provenance-path nexwarden-$TAG.intoto.jsonl \
  --source-uri github.com/NexKernelSecurity/NexWarden --source-tag "$TAG"
```

This checks that the file's hash is a subject of provenance signed by the
isolated SLSA generator, and that the build ran from the repository and tag you
expect.

## 4. The container image

Use the digest from the release notes and refer to the image by it, not by tag:

```sh
IMG=ghcr.io/nexkernelsecurity/nexwarden@sha256:<digest>
cosign verify "$IMG" --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER"
cosign verify-attestation "$IMG" --type cyclonedx \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" > /dev/null
slsa-verifier verify-image "$IMG" \
  --source-uri github.com/NexKernelSecurity/NexWarden --source-tag "$TAG"
```

The image's SBOM is the attestation's predicate:

```sh
cosign verify-attestation "$IMG" --type cyclonedx --certificate-identity "$ID" \
  --certificate-oidc-issuer "$ISSUER" | jq -r '.payload' | base64 -d | jq '.predicate'
```

To enforce this in a cluster, use an admission policy (for example Sigstore
policy-controller or Kyverno `verifyImages`) with the same identity and issuer.

## 5. SBOMs

The SBOMs list every crate in `Cargo.lock`, with versions and licenses, in two
formats. Check them for known vulnerabilities with any scanner that reads them,
for example `grype sbom:nexwarden-$TAG.cdx.json`. They are signed like every other
file (step 2).

## Rebuilding a release yourself

The build is reproducible. In CI, a second independent build of each target must
produce bit-identical files before the release is published (the `reproduce` job).
To check it yourself:

```sh
git clone https://github.com/NexKernelSecurity/NexWarden /home/runner/work/NexWarden/NexWarden
cd /home/runner/work/NexWarden/NexWarden && git checkout "$TAG"
# toolchains: rust-toolchain.toml, NEXWARDEN_EBPF_TOOLCHAIN, bpf-linker (CLAUDE.md),
# zig 0.15.2, cargo-zigbuild 0.24.1, cargo-deb 3.8.0, cargo-generate-rpm 0.21.1 (docs/RELEASING.md)
cargo xtask dist x86_64-unknown-linux-musl
(cd target/dist && sha256sum --ignore-missing -c /path/to/release/SHA256SUMS)
```

What makes it reproducible:
- every timestamp is `SOURCE_DATE_EPOCH`, the commit time;
- `Cargo.lock` is enforced (`--locked`) and toolchains are pinned;
- the tarball is sorted with fixed owners and modes, and gzip omits names and times.

The one environmental input is the path. The eBPF object's BTF records absolute
source paths, and the Rust toolchain embeds its own. A bit-identical rebuild
therefore needs the checkout at the runner's path (as above) and rustup's default
home (`$HOME/.rustup`, `$HOME/.cargo` for user `runner`, or the same paths by
symlink). Builds at other paths differ only in those strings, and still work.
