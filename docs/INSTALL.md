# Installing NexWarden

Every way of installing starts the agent in **learn mode**: it records which
processes use the network and blocks nothing. Enforcement only starts when an
operator chooses it (`nexwarden mode enforce`, or `mode = "enforce"` in the
config), after reviewing a policy. Before installing, check the kernel: Linux
5.15 or later with BTF (`ls /sys/kernel/btf/vmlinux`); `nexwarden doctor` checks
the rest after installing.

| Host | Use |
|---|---|
| Debian, Ubuntu, RHEL, Rocky, Alma, Fedora, SUSE (x86_64, aarch64) | [`install.sh`](#install-script) or the [packages](#packages) |
| Other distributions | the [tarball](#tarball) |
| Kubernetes | the [Helm chart](#kubernetes) or the plain [DaemonSet manifest](#kubernetes) |
| A container runtime, no orchestrator | the [container image](#container-image) |

Every release file is signed and has SLSA provenance: [VERIFY.md](VERIFY.md)
shows how to check them by hand.

## Install script

```sh
curl -sSfLO https://raw.githubusercontent.com/NexKernelSecurity/NexWarden/main/install.sh
less install.sh                     # read it first
sudo sh install.sh                  # latest release; or --version vX.Y.Z
```

[`install.sh`](../install.sh) detects the distribution family (deb or rpm) and the
architecture, downloads the package, `SHA256SUMS` and its signature bundle, and:

1. verifies with cosign that `SHA256SUMS` was signed by this repository's
   `release.yml` workflow for that tag (Sigstore keyless; any other signer fails);
2. checks the package's SHA-256 against its line in `SHA256SUMS`;
3. installs it with apt, dnf, yum, zypper or rpm.

If either check fails, it stops and installs nothing. If cosign is not installed,
it downloads a pinned cosign release and checks that binary's SHA-256, which is
written in the script, before using it. `NEXWARDEN_BASE_URL` points it at a mirror
of the release files; the signature check is the same.

While the repository is private, release downloads need GitHub authentication, so
the script works only once the repository is public. Until then, download the
files with `gh release download` and follow [VERIFY.md](VERIFY.md).

## Packages

Each release has `nexwarden_<version>-1_<amd64|arm64>.deb` and
`nexwarden-<version>-1.<x86_64|aarch64>.rpm`. Verify them ([VERIFY.md](VERIFY.md)),
then:

```sh
sudo apt install ./nexwarden_0.1.0-1_amd64.deb        # Debian, Ubuntu
sudo dnf install ./nexwarden-0.1.0-1.x86_64.rpm       # RHEL, Rocky, Alma, Fedora
```

They have no dependencies (the binaries are static) and install:

| Path | What |
|---|---|
| `/usr/sbin/nexwardend` | the agent, with its eBPF object embedded |
| `/usr/bin/nexwarden` | the CLI ([CLI.md](CLI.md)) |
| `/usr/lib/systemd/system/nexwardend.service` | the hardened unit ([PRIVILEGES.md](PRIVILEGES.md)) |
| `/usr/lib/sysusers.d/nexwarden.conf` | the `nexwarden` group (read-only CLI access) |
| `/etc/nexwarden/config.toml` | the default config, learn mode (a conffile: kept on upgrade and remove) |
| `/usr/share/man/man1/nexwarden*.1` | man pages |
| bash, zsh and fish completions, `/usr/share/doc/nexwarden/` | |

What the package scripts do:

| Event | Effect |
|---|---|
| First install | Creates the `nexwarden` group, then enables and starts `nexwardend` in learn mode. If the config or a persisted mode (`/var/lib/nexwarden/mode`) already says enforce, for example from an earlier install, the unit is only enabled, not started, and the script says so: enforcement never starts as a side effect of installing. |
| Upgrade | Restarts the agent if it is running (`try-restart`); otherwise leaves it stopped. Config, mode and learned data are kept. |
| Remove | Stops and disables the agent, and removes its pins under `/sys/fs/bpf/nexwarden`, so no program stays attached (fail open). The config and `/var/lib/nexwarden` are kept. |
| Purge (Debian) | Also removes `/etc/nexwarden`, `/var/lib/nexwarden` and `/var/log/nexwarden`. |
| No systemd running (containers, chroots) | Files and the group are installed; nothing is started. |

Add operators to the group for read-only CLI access: `sudo usermod -aG nexwarden alice`.

## Tarball

`nexwarden-<version>-<x86_64|aarch64>-linux.tar.gz` holds the same files:
`bin/`, `systemd/` (unit and sysusers file), `config.toml`, `man/`, `completions/`
and the licenses. After verifying it:

```sh
tar -xzf nexwarden-0.1.0-x86_64-linux.tar.gz && cd nexwarden-0.1.0-x86_64-linux
sudo install -m 0755 bin/nexwardend /usr/sbin/ && sudo install -m 0755 bin/nexwarden /usr/bin/
sudo install -Dm 0640 config.toml /etc/nexwarden/config.toml
sudo install -m 0644 systemd/nexwardend.service /usr/lib/systemd/system/
sudo install -m 0644 systemd/nexwarden.sysusers.conf /usr/lib/sysusers.d/nexwarden.conf
sudo systemd-sysusers && sudo systemctl daemon-reload && sudo systemctl enable --now nexwardend
```

The bare binaries are also release files (`nexwardend-<version>-<arch>-linux`,
`nexwarden-<version>-<arch>-linux`), for example to run the CLI on a workstation.

## Container image

`ghcr.io/nexkernelsecurity/nexwarden:<tag>`, for linux/amd64 and linux/arm64. It
is [distroless/static](https://github.com/GoogleContainerTools/distroless) (CA
certificates, tzdata and a passwd file; no shell, no package manager) plus the two
static binaries and a learn-mode config (`packaging/container/config.toml`). It
runs as the unprivileged `nonroot` user (65532) by default, which is enough for
the CLI:

```sh
docker run --rm -v "$PWD:/p:ro" --entrypoint nexwarden ghcr.io/nexkernelsecurity/nexwarden:v0.1.0 policy lint /p/policy.yaml
```

The agent itself needs root and the host's kernel interfaces; that is what the
Kubernetes DaemonSet below sets up. On a plain container host:

```sh
docker run -d --name nexwardend --restart unless-stopped \
  --user 0 --privileged --pid host --network host --cgroupns host --read-only \
  -v /:/host:ro -v /sys/fs/bpf:/sys/fs/bpf -v /sys/fs/cgroup:/sys/fs/cgroup \
  -v /sys/kernel/tracing:/sys/kernel/tracing -v /sys/kernel/debug:/sys/kernel/debug \
  -v /var/lib/nexwarden:/var/lib/nexwarden --tmpfs /run/nexwarden \
  ghcr.io/nexkernelsecurity/nexwarden:v0.1.0
docker exec nexwardend nexwarden status
```

Prefer pinning the image by digest (the release notes give it) and verify it
first ([VERIFY.md](VERIFY.md)).

## Kubernetes

One agent per node, as a privileged DaemonSet. With Helm:

```sh
kubectl create namespace nexwarden
kubectl label namespace nexwarden pod-security.kubernetes.io/enforce=privileged
helm install nexwarden deploy/helm/nexwarden -n nexwarden
kubectl -n nexwarden exec ds/nexwarden -- nexwarden status
```

Without Helm, [`deploy/kubernetes/nexwarden.yaml`](../deploy/kubernetes/nexwarden.yaml)
is the chart rendered with its defaults (namespace included):
`kubectl apply -f deploy/kubernetes/nexwarden.yaml`. CI checks that it matches the
chart.

**Why privileged.** The agent loads eBPF programs into each node's kernel and
attaches them to the root cgroup, so it protects every process on the node, not
only pods. That needs:

| Setting | Why |
|---|---|
| `privileged: true`, uid 0 | `bpf()`, tracepoint attach, cgroup attach and reading other processes' `/proc/<pid>/exe` ([PRIVILEGES.md](PRIVILEGES.md)). The agent still drops to its runtime capability set after attaching. |
| `hostPID` | Event pids are host pids; identities are read from the host's `/proc`. Without it, identities stay partial and enforcement cannot apply. |
| `hostNetwork` | The DNS sniffer learns answers from the node's DNS traffic. |
| `/host` (node `/`, read-only) | User names, binaries to hash, container runtime state (`enrich.host_root`). |
| `/sys/fs/bpf` (Bidirectional) | Pins are made in the node's bpffs. |
| `/sys/fs/cgroup`, `/sys/kernel/tracing`, `/sys/kernel/debug`, `/sys/kernel/security` | Root cgroup, tracepoint formats, LSM detection. |
| `/var/lib/nexwarden` (hostPath) | Learned identities, flows, decisions and a persisted mode survive pod restarts. |

The root filesystem is read-only, the service account token is not mounted (the
agent does not use the Kubernetes API), and `on_exit = "detach"`: when the pod
stops, its programs go with it (fail open).

**Configuration.** `values.yaml` `config` is rendered to `config.toml`; any key
from [CONFIG.md](CONFIG.md) can be set there. `config.agent.mode` is validated
(`learn`, `audit` or `enforce`) and defaults to learn. A policy can be given as
`policy` (YAML text, [POLICY.md](POLICY.md)). A mode set with `nexwarden mode`
inside a pod is persisted on that node and wins over the chart's value until
`nexwarden mode --reset` ([CLI.md](CLI.md)).

Uninstall with `helm uninstall nexwarden -n nexwarden` (or `kubectl delete -f`);
the hostPath `/var/lib/nexwarden` stays on each node.

## Why static musl binaries

Release binaries are built for `x86_64-unknown-linux-musl` and
`aarch64-unknown-linux-musl` and are fully static (`cargo xtask dist`, cross-compiled
with `cargo zigbuild`).

- **One binary for every distribution.** OT jump hosts and HMIs often run old
  distributions for years. A glibc build only runs on hosts with at least the
  glibc it was linked against; a static musl build has no runtime dependency at
  all, from RHEL 8 to the newest Ubuntu.
- **The same bytes everywhere.** The tarball, the .deb, the .rpm and the
  container image carry the identical binaries, so one checksum and one
  signature identify them, and the image needs no libc (distroless/static).
- **Nothing the agent needs is missing from musl.** It reads users from
  `/etc/passwd` and `/etc/group` directly (never NSS, which could block on
  LDAP), and resolves policy names with its own resolver settings.

The trade-off is musl's allocator, which is slower than glibc's. Measured
side by side ([PERFORMANCE.md](PERFORMANCE.md), "musl release build versus glibc"):
- `connect()` latency is the same;
- the musl agent uses up to about 10% more CPU (4 points of one core at 10,000
  connections/s, less at the other rates);
- it uses about 4 MiB less memory.

glibc is the fallback for a target where musl does not work: `cargo xtask dist
x86_64-unknown-linux-gnu.2.28` builds against glibc 2.28 (the version in RHEL 8),
so the binary runs on that glibc and newer. No release target needs it today.
