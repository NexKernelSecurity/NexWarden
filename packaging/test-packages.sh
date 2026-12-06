#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NEXKERNEL
# Installs the .deb and .rpm from `cargo xtask dist` in clean distro containers
# and checks what they put on disk (docs/RELEASING.md). Needs docker.
#   packaging/test-packages.sh <dist dir> [x86_64|aarch64]
# No systemd runs in the containers, so this checks the files, the group and the
# scripts' paths without systemd; the kernel matrix tests the running agent.
set -eu

dist=${1:?usage: $0 <absolute dist dir> [arch]}
arch=${2:-x86_64}
case "$arch" in
    x86_64) deb_arch=amd64 platform=linux/amd64 ;;
    aarch64) deb_arch=arm64 platform=linux/arm64 ;;
    *) echo "unknown arch $arch" >&2; exit 2 ;;
esac
deb=$(cd "$dist" && ls nexwarden_*_"$deb_arch".deb)
rpm=$(cd "$dist" && ls nexwarden-*."$arch".rpm)

check='
test -x /usr/sbin/nexwardend && test -x /usr/bin/nexwarden
nexwardend --version
nexwarden --version
test -f /usr/lib/systemd/system/nexwardend.service
test -f /usr/lib/sysusers.d/nexwarden.conf
grep -q "^mode = \"learn\"" /etc/nexwarden/config.toml
getent group nexwarden
# (container images skip docs on purpose: dpkg path-exclude, dnf tsflags=nodocs)
test -f /usr/share/man/man1/nexwarden.1 || cat /etc/dpkg/dpkg.cfg.d/* /etc/dnf/dnf.conf 2>/dev/null | grep -Eq "path-exclude=/usr/share/man|nodocs"
nexwarden policy schema >/dev/null
'

# The maintainer scripts' systemd side, with a systemctl that only records its
# calls: a fresh install starts the agent (learn mode), a host that already
# selects enforce mode is not started, an upgrade only restarts a running agent,
# and a removal stops it and unpins kept kernel programs.
fake_systemd='
mkdir -p /run/systemd/system /sys/fs/bpf/nexwarden/links
printf "%s\n" "#!/bin/sh" "echo \"\$*\" >> /tmp/systemctl.log" > /usr/bin/systemctl
chmod +x /usr/bin/systemctl
'
scripts() { # install command, reinstall-as-upgrade command, remove command
    printf '%s\n' "$fake_systemd" "$1" \
        'grep -qx "enable --now nexwardend.service" /tmp/systemctl.log' \
        ': > /tmp/systemctl.log' "$2" \
        'grep -qx "try-restart nexwardend.service" /tmp/systemctl.log' \
        '! grep -q -- "--now" /tmp/systemctl.log' \
        ': > /tmp/systemctl.log' "$3" \
        'grep -qx "disable --now nexwardend.service" /tmp/systemctl.log' \
        'test ! -e /sys/fs/bpf/nexwarden' \
        'mkdir -p /var/lib/nexwarden && echo enforce > /var/lib/nexwarden/mode' \
        ': > /tmp/systemctl.log' "$1" \
        '! grep -q -- "--now" /tmp/systemctl.log' \
        'grep -qx "enable nexwardend.service" /tmp/systemctl.log'
}

run() { # image, install command
    echo "== $1"
    # AppArmor's docker-default profile denies writes under /sys/fs/ (tmpfs included),
    # where the maintainer scripts test creates and removes fake pins.
    docker run --rm --platform "$platform" --security-opt apparmor=unconfined --tmpfs /sys/fs/bpf -v "$dist:/dist:ro" "$1" sh -c "set -eux
$2
$check
$3"
}

run debian:12 "apt-get install -y -qq /dist/$deb >/dev/null" \
    "apt-get remove -y -qq nexwarden >/dev/null && test ! -e /usr/sbin/nexwardend && test -f /etc/nexwarden/config.toml && apt-get purge -y -qq nexwarden >/dev/null && test ! -e /etc/nexwarden/config.toml"
run ubuntu:22.04 "apt-get install -y -qq /dist/$deb >/dev/null" "true"
run rockylinux:9 "dnf install -y -q /dist/$rpm >/dev/null" \
    "rpm -q --scripts nexwarden | grep -q 'learn mode' && dnf remove -y -q nexwarden >/dev/null && test ! -e /usr/sbin/nexwardend"
run debian:12 "$(scripts "apt-get install -y -qq /dist/$deb >/dev/null"     "apt-get install -y -qq --reinstall /dist/$deb >/dev/null"     "apt-get purge -y -qq nexwarden >/dev/null")" "true"
run rockylinux:9 "$(scripts "dnf install -y -q /dist/$rpm >/dev/null"     "rpm -U --force --replacepkgs /dist/$rpm"     "dnf remove -y -q nexwarden >/dev/null")" "true"
echo "packages OK ($arch)"
