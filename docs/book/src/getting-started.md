# Getting started

This guide takes one host from installation to enforcement the way you would do
it in production: learn, generate, review, audit, enforce. The calendar time is
mostly the learning period; your own time is under an hour.

For a five-minute demo on a throwaway VM, see the quick start in the
[README](https://github.com/NexKernelSecurity/NexWarden#quick-start-from-install-to-the-first-blocked-connection-in-5-minutes).

## 1. Check the host

You need:

- Linux 5.15 or later with BTF: `ls /sys/kernel/btf/vmlinux` must exist. Every
  major distribution since 2021 has it (Ubuntu 22.04+, Debian 12, RHEL/Rocky 9,
  current Fedora and SUSE).
- cgroup v2, the default on those distributions.
- x86_64 or aarch64.
- root, to install and to switch modes.

Results per kernel are in [Kernel compatibility](COMPATIBILITY.md).

## 2. Install

On Debian, Ubuntu, RHEL, Rocky, Alma, Fedora and SUSE:

```sh
curl -sSfLO https://raw.githubusercontent.com/NexKernelSecurity/NexWarden/main/install.sh
less install.sh                  # read it first
sudo sh install.sh               # latest release; or --version vX.Y.Z
```

The script verifies the release's cosign signature and the package checksum,
and installs nothing if either check fails. Other ways to install (packages,
tarball, container, Helm) are in [Installing](INSTALL.md).

The package starts `nexwardend` under systemd in **learn mode**: it records
which programs use the network and blocks nothing.

Check the host and the agent:

```console
$ sudo nexwarden doctor
CHECK               RESULT  DETAIL
kernel              ok      Linux 6.8.0-49-generic
btf                 ok      /sys/kernel/btf/vmlinux present
cgroup_v2           ok      unified hierarchy at /sys/fs/cgroup
...
$ sudo nexwarden status
```

Every check that fails comes with a fix. To use the CLI without `sudo` for
read-only commands, add yourself to the `nexwarden` group and log in again:
`sudo usermod -aG nexwarden "$USER"`.

## 3. Learn

Leave the host running its normal workload. Learning should cover everything
the host does: daily jobs, weekly backups, monthly reports, certificate renewals,
patching. A week is the default window (`learn.window_days`); on hosts with
monthly cycles, learn longer.

While it learns, look at what it sees:

```sh
nexwarden procs                       # programs (identities) that used the network
nexwarden flows --identity nginx      # what one of them talked to
nexwarden events --follow             # live connections
```

An *identity* is a program as the policy sees it: its executable, binary hash,
systemd unit, container image and user ([Identities](concepts/identities.md)).

## 4. Generate a policy

```sh
nexwarden policy generate -o policy.yaml
```

The result has one rule per identity that used the network, with ports merged
into ranges, neighbouring hosts collapsed into prefixes, DNS names where the
agent saw them resolved, and comments with counts and first/last seen. Its
`defaultAction` is `deny`: a program that never used the network during
learning may not use it in enforce mode either.

Review it like code:

- Remove what should not be there: a one-off `curl` you ran, a tool that is
  being retired.
- Widen what is too narrow: a backup target that changes, a DNS name instead of
  an address that may move.
- Decide on `defaultAction`. `deny` is the strong choice for a server with a
  known workload; `allow` restricts only the programs the policy names.
- Optionally sign it ([Signed policies](POLICY.md#signed-policies)).

Then check it:

```sh
nexwarden policy lint policy.yaml           # shadowed or overly broad permissions
nexwarden policy diff policy.yaml --days 7  # what enforce mode would have blocked
```

`policy diff` replays the traffic of the last days against the policy. Fix the
policy until it reports nothing you want to keep, or until what it reports is
traffic you want blocked.

The [policy concepts](concepts/policies.md) and [Writing policies](POLICY.md)
explain the format; [Example policies](examples.md) has starting points for
common services.

## 5. Audit

Install the policy and switch to audit mode. Nothing is blocked; every
connection the policy would block is logged as a *would-deny*:

```sh
sudo nexwarden policy apply policy.yaml
sudo nexwarden mode audit
nexwarden events --verdict deny             # would-be blocks, newest first
```

Export events to your SIEM to watch would-denies centrally ([Export and
metrics](EXPORT.md)). Stay in audit for at least one full cycle of the host's
workload. Every would-deny is either a gap in the policy (fix it and `policy
apply` again) or traffic you want blocked.

## 6. Enforce

```sh
sudo nexwarden mode enforce --dry-run       # recent traffic the policy would block
sudo nexwarden mode enforce
```

From now on, a `connect()` or `sendto()` that the policy does not allow fails
with `EPERM` (`Operation not permitted`) in the calling program. Mode and policy
changes are atomic and need no restart.

If something breaks:

```sh
sudo nexwarden mode audit                   # stop blocking at once, keep logging
sudo nexwarden policy rollback              # or go back to the previous policy
nexwarden events --verdict deny --recent 50 # what was blocked, by which program
```

Stopping the agent also stops enforcement: its programs detach with it
(`agent.on_exit = "detach"`, the default).

## 7. Keep it running

- **Changes.** A new program, destination or port needs a policy change.
  Generate a new policy from recent traffic and diff it against the installed
  one, or edit the YAML. `nexwarden policy list` shows the installed versions.
- **Upgrades** of the agent keep the config, mode, policy versions and learned
  data ([Upgrades](operations/upgrades.md)). Upgrades of *your* programs keep
  their identity unless the policy pins binary hashes (`--pin-sha256`).
- **Monitoring.** Alerts (new outbound destinations of server programs, raw
  sockets, tampering and more) are raised in every mode ([Events and
  alerts](EVENTS.md)). Prometheus metrics include denies per identity and event
  loss ([Export and metrics](EXPORT.md)).
- **Problems:** [Troubleshooting](operations/troubleshooting.md).

On OT/ICS hosts, read the [OT/ICS guide](OT-SAFETY.md) before step 5: it covers
the industrial protocol guards, Modbus function codes, and which failures fail
open or closed.
