# Upgrades

Three kinds of upgrade touch NexWarden: the agent itself, the kernel, and the
programs it protects.

## Upgrading NexWarden

NexWarden follows [semantic versioning](https://semver.org/). Before 1.0, a
minor release (0.x) can change behaviour; the
[CHANGELOG](https://github.com/NexKernelSecurity/NexWarden/blob/main/CHANGELOG.md)
lists every user-visible change and calls out anything that needs action. Read
it before upgrading.

**With the install script**, which verifies the new release like the first one:

```sh
sudo sh install.sh --version vX.Y.Z
```

**With the packages**, after verifying them ([Verifying releases](../VERIFY.md)):

```sh
sudo apt install ./nexwarden_X.Y.Z-1_amd64.deb      # Debian, Ubuntu
sudo dnf install ./nexwarden-X.Y.Z-1.x86_64.rpm     # RHEL, Rocky, Alma, Fedora
```

What a package upgrade does:

- restarts the agent if it was running (`systemctl try-restart`), and leaves it
  stopped otherwise;
- keeps `/etc/nexwarden/config.toml` (a conffile), the persisted mode, the
  applied policy versions and everything learned in `/var/lib/nexwarden`.

**On Kubernetes**, `helm upgrade` with the new chart version. Each node's state
stays in its hostPath `/var/lib/nexwarden`.

### The restart gap

With `agent.on_exit = "detach"` (the default), the kernel programs detach while
the agent restarts, so for a few seconds nothing is enforced. With `on_exit =
"keep"`, the programs stay attached in their last mode, and the new agent
attaches its links before releasing the old ones: there is no gap.

### After upgrading

```sh
nexwarden status        # version, mode, installed policy, attached programs
sudo nexwarden doctor
```

`status` should show the new version, the same mode and the same policy
version as before.

### Going back

Install the previous package version (`apt install ./nexwarden_<old>.deb`, or
`dnf downgrade`). The config and state stay in place. If a release notes a change
to the state format, it also says whether a downgrade is possible.

## Upgrading the kernel

The eBPF programs use no compiled-in kernel structure offsets. At start-up the
agent reads the layout of every tracepoint it uses from the running kernel and
refuses to attach a program whose fields moved in a way it doesn't understand,
rather than read the wrong data. After a kernel upgrade:

```sh
sudo nexwarden doctor   # kernel features
nexwarden status        # attached programs; compare with the list before
```

A kernel in the tested matrix ([Kernel compatibility](../COMPATIBILITY.md)) is
known to work. If a program fails to attach on a new kernel, the agent logs
which one and why: please report it as an issue with the `doctor` output.

## Upgrading the programs you protect

A new version of a protected program keeps its identity when the policy selects
it by executable, unit, user or image: nothing to do.

A policy generated with `--pin-sha256` selects exact binaries, so every upgrade
of a pinned program changes its identity. Before upgrading such a program,
generate and apply a policy with the new hash, or switch to audit mode for the
upgrade window.

New behaviour (a new destination after an upgrade, a new backup target) needs a
policy change in any case. Audit mode and `nexwarden policy diff` show what
would be blocked before it is.
