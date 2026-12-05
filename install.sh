#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NEXKERNEL
#
# Installs the NexWarden .deb or .rpm for this machine from a GitHub release,
# after verifying it (docs/INSTALL.md, docs/VERIFY.md):
#   1. SHA256SUMS is signed by this repository's release workflow for that tag
#      (cosign keyless, Sigstore); any other signer is refused.
#   2. The package's SHA-256 matches its line in SHA256SUMS.
# If either check fails, nothing is installed. The agent starts in learn mode:
# nothing is blocked until an operator chooses enforce.
#
#   curl -sSfLO https://raw.githubusercontent.com/NexKernelSecurity/NexWarden/main/install.sh
#   less install.sh && sudo sh install.sh [--version vX.Y.Z]
#
# Environment: NEXWARDEN_VERSION (instead of --version), NEXWARDEN_BASE_URL (a
# mirror of the release files; the signature is still checked against GitHub's).
set -eu

REPO=NexKernelSecurity/NexWarden
ISSUER=https://token.actions.githubusercontent.com
COSIGN_VERSION=v3.1.6

die() { echo "install.sh: $*" >&2; exit 1; }
say() { echo "==> $*"; }

version=${NEXWARDEN_VERSION:-}
while [ $# -gt 0 ]; do
  case $1 in
    --version) [ $# -ge 2 ] || die "--version needs a tag"; version=$2; shift 2 ;;
    --version=*) version=${1#*=}; shift ;;
    -h|--help) sed -n '2,/^set -eu/p' "$0" | sed 's/^# \{0,1\}//; /^set -eu/d'; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[ "$(id -u)" = 0 ] || die "run as root (sudo sh install.sh)"
[ "$(uname -s)" = Linux ] || die "NexWarden runs on Linux only"
for t in curl sha256sum; do
  command -v "$t" >/dev/null 2>&1 || die "$t is required"
done

case $(uname -m) in
  # cosign_sha256: the SHA-256 of cosign-linux-<arch> from COSIGN_VERSION's release.
  x86_64|amd64) arch=x86_64 deb_arch=amd64 go_arch=amd64
    cosign_sha256=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6 ;;
  aarch64|arm64) arch=aarch64 deb_arch=arm64 go_arch=arm64
    cosign_sha256=bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334 ;;
  *) die "unsupported architecture $(uname -m): x86_64 and aarch64 only" ;;
esac

[ -r /etc/os-release ] || die "cannot detect the distribution (/etc/os-release missing)"
# shellcheck disable=SC1091
. /etc/os-release
kind=
for id in ${ID:-} ${ID_LIKE:-}; do
  case $id in
    debian|ubuntu) kind=deb; break ;;
    rhel|fedora|centos|rocky|almalinux|ol|amzn|suse|opensuse|sles) kind=rpm; break ;;
  esac
done
[ -n "$kind" ] || die "unsupported distribution ${PRETTY_NAME:-$ID}: install the tarball by hand (docs/INSTALL.md)"

if [ -z "$version" ]; then
  url=$(curl -sSfLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest") \
    || die "cannot find the latest release (pass --version)"
  version=${url##*/}
fi
case $version in v[0-9]*) ;; *) die "bad version '$version' (expected vX.Y.Z)" ;; esac
v=${version#v}
base=${NEXWARDEN_BASE_URL:-https://github.com/$REPO/releases/download/$version}
if [ "$kind" = deb ]; then pkg=nexwarden_${v}-1_${deb_arch}.deb; else pkg=nexwarden-${v}-1.${arch}.rpm; fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fetch() { curl -sSfL --proto '=https,file' --retry 3 -o "$tmp/$2" "$1" || die "download failed: $1"; }

say "NexWarden $version, $pkg (${PRETTY_NAME:-$ID}, $arch)"
fetch "$base/$pkg" "$pkg"
fetch "$base/SHA256SUMS" SHA256SUMS
fetch "$base/SHA256SUMS.sigstore.json" SHA256SUMS.sigstore.json

cosign=$(command -v cosign || true)
if [ -z "$cosign" ]; then
  say "cosign not found: fetching $COSIGN_VERSION and checking its pinned SHA-256"
  fetch "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-$go_arch" cosign
  echo "$cosign_sha256  $tmp/cosign" | sha256sum -c - >/dev/null 2>&1 || die "cosign binary checksum mismatch: refusing to continue"
  chmod 0755 "$tmp/cosign"
  cosign=$tmp/cosign
fi

say "verifying the signature of SHA256SUMS"
"$cosign" verify-blob \
  --bundle "$tmp/SHA256SUMS.sigstore.json" \
  --certificate-identity "https://github.com/$REPO/.github/workflows/release.yml@refs/tags/$version" \
  --certificate-oidc-issuer "$ISSUER" \
  "$tmp/SHA256SUMS" >/dev/null 2>&1 \
  || die "signature verification FAILED for SHA256SUMS: not installing"

say "verifying the checksum of $pkg"
line=$(grep -E "^[0-9a-f]{64}  $pkg\$" "$tmp/SHA256SUMS" || true)
[ -n "$line" ] || die "$pkg is not listed in SHA256SUMS: not installing"
(cd "$tmp" && echo "$line" | sha256sum -c - >/dev/null 2>&1) || die "checksum mismatch for $pkg: not installing"

say "installing $pkg"
if [ "$kind" = deb ]; then
  if command -v apt-get >/dev/null 2>&1; then apt-get install -y "$tmp/$pkg"; else dpkg -i "$tmp/$pkg"; fi
elif command -v dnf >/dev/null 2>&1; then dnf install -y "$tmp/$pkg"
elif command -v yum >/dev/null 2>&1; then yum install -y "$tmp/$pkg"
elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive install "$tmp/$pkg"
else rpm -Uvh "$tmp/$pkg"
fi

# The package only starts the agent under systemd, and never in enforce mode.
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet nexwardend 2>/dev/null; then
    cat <<'MSG'

NexWarden is installed and running in learn mode: it records which processes use
the network and blocks nothing.
MSG
else
    cat <<'MSG'

NexWarden is installed but not running: either there is no systemd here, or
enforce mode is already selected on this host (see the messages above).
Start it with: systemctl start nexwardend
MSG
fi
cat <<'MSG'
  nexwarden status           # agent health (members of the nexwarden group, or root)
  nexwarden doctor           # kernel feature check
  nexwarden policy generate  # after learning, a policy to review (docs/POLICY.md)
Configuration: /etc/nexwarden/config.toml (docs/CONFIG.md).
MSG
