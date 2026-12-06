# Identities

A firewall rule says "10.0.1.5 may reach 10.0.2.10 on port 5432". A NexWarden
rule says "the application server, running as user `webapp` from
`webapp.service`, may reach 10.0.2.10 on port 5432", and nothing else on the
host gets that permission by being on the same machine.

## What an identity is

When a process starts (`exec`), `nexwardend` reads it from `/proc` and builds
its **identity** from:

| Attribute | Where it comes from | In a selector |
|---|---|---|
| Executable | the `/proc/<pid>/exe` link: the real binary, after symlinks | `exe:` (glob) |
| Binary hash | SHA-256 of that file, cached by device, inode, size and mtime | `sha256:` |
| systemd unit | the process's cgroup, for long-lived `.service` units | `unit:` (glob) |
| Container image | the container runtime's state (docker, containerd, CRI-O) | `image:` (glob) |
| User | the process's uid, named from `/etc/passwd` | `user:` |

The agent writes a short identity id for the process into a kernel map. From
then on the kernel knows what the process is at every `connect()`, without
asking userspace.

Recorded with each event, but not part of the identity: the parent chain, the
command line (truncated, with secrets redacted), the cgroup and, for containers,
the pod.

## Rules that keep identities honest

- **Exec resets, fork inherits.** A child that forks without exec'ing keeps its
  parent's identity; an `exec` clears it until the new program is classified. A
  shell started by a web server is a different identity from the web server.
- **No identity from names alone.** The kernel entry is only written for a
  process whose binary was hashed and whose `/proc` entry is proven to belong to
  the same process (by its start time), so a reused PID never inherits someone
  else's identity.
- **Deleted and in-memory binaries are flagged.** A process running from a
  deleted file or a memfd gets `exe_deleted` or `memfd_exe` on its network
  events and raises an alert.

## Choosing selectors

- **Executable** (`exe: /usr/sbin/nginx`) fits most services.
- **Unit and user** fit interpreted languages: every Python or Java program on
  the host is the same executable. `unit: webapp.service, user: webapp` selects
  only your application.
- **Image** fits containers: `image: registry.local/gateway:*`.
- **Hash** (`sha256:`) pins one exact build. It is the strictest selector, and
  every upgrade of that program needs a policy change. `policy generate
  --pin-sha256` adds it to every rule.

All fields given in one selector must match.

## Not yet classified

For a few milliseconds after it starts, a process has no identity. Its
connections then get `agent.unknown_action`: `allow` by default (fail open), or
`deny` for the strictest setting, where a new program's first connection can
fail and its retry succeeds. On ports guarded for an industrial protocol, the
guard decides instead ([OT/ICS guide](../OT-SAFETY.md)).

## Limits

An identity is as trustworthy as the program behind it. Code injected into an
allowed process (through a vulnerability, `ptrace` or `LD_PRELOAD`) runs with
that process's identity. NexWarden reports `ptrace` and `process_vm_writev`
against networked processes, and limits what a compromised process can reach,
but it does not stop the compromise. The [threat model](../THREAT-MODEL.md)
lists what is detected and what is not.
