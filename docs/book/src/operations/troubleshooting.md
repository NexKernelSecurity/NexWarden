# Troubleshooting

Start with `nexwarden doctor`. It checks the host and the agent and prints a
fix for every problem. It works without a running agent.

```console
$ sudo nexwarden doctor
CHECK               RESULT  DETAIL
kernel              ok      Linux 5.15.0-203-generic
btf                 ok      /sys/kernel/btf/vmlinux present
cgroup_v2           ok      unified hierarchy at /sys/fs/cgroup
bpf_lsm             ok      active LSMs: lockdown,capability,yama,apparmor,bpf
capabilities        ok      all needed capabilities are available
agent_capabilities  ok      nexwardend (pid 4242) has its runtime capabilities, and a restart can get the start-up ones
clock               ok      system clock synchronised
disk                ok      8192 MiB free for /var/lib/nexwarden
```

On a host that cannot run the agent, it says why and what to do:

```console
CHECK               RESULT  DETAIL
kernel              fail    Linux 5.10.0-28-amd64 is older than 5.15
btf                 fail    /sys/kernel/btf/vmlinux missing
...
Fixes:
  kernel: upgrade to Linux 5.15 LTS or newer
  btf: use a kernel built with CONFIG_DEBUG_INFO_BTF=y (all major distributions since 2021)
```

`doctor` exits 6 when a check fails, so it can gate automation.

## The agent does not start

```sh
systemctl status nexwardend
journalctl -u nexwardend -n 50 --no-pager
```

| What the log says | Cause | Fix |
|---|---|---|
| a capability is missing (the message lists which) | the unit's `CapabilityBoundingSet` was changed, or the agent runs in a container without them | use `packaging/nexwardend.service` as shipped; in a container, run it privileged ([Privileges](../PRIVILEGES.md)) |
| a tracepoint field moved, program refused | an unusual kernel | report it with `uname -r` and the log line |
| invalid configuration | a typo or an unknown key in `config.toml` (the message gives the key) | fix the key; [Configuration](../CONFIG.md) lists them all |
| `/sys/fs/bpf` is not a bpffs | bpffs not mounted | `mount -t bpf bpf /sys/fs/bpf` (systemd normally mounts it) |

The package never starts the agent in enforce mode. If the installer said the
agent was enabled but not started, enforce was already selected on this host:
check the mode with `nexwarden status` after `systemctl start nexwardend`, or
reset it with `nexwarden mode --reset`.

## The CLI cannot reach the agent

| Exit code | Meaning | Fix |
|---|---|---|
| 3 | no agent at the socket | `systemctl start nexwardend`; check `api.socket` in the config |
| 4 | permission denied | read-only commands need root or the `nexwarden` group (log in again after `usermod -aG`); changes need root |

## A program is blocked that should not be

```sh
nexwarden events --verdict deny --recent 20         # who was blocked, where to, why
nexwarden events --process myapp --follow           # watch one program live
```

Each event carries flags that say why:

| Flag | Meaning | Fix |
|---|---|---|
| `no_rule` | the policy covers this program but no permission matches the connection | add the permission, or generate a new policy from recent traffic |
| `uncovered` | no rule selects this program; `defaultAction` applied | add a rule for it, or set `defaultAction: allow` |
| `unknown_identity` | the process was not classified yet (milliseconds after it started) | usually harmless; with `unknown_action = "deny"`, the retry succeeds |
| `ot_guard` | an industrial protocol port, and no rule names it | add a permission that lists that port explicitly ([OT/ICS guide](../OT-SAFETY.md)) |

To stop blocking at once while you investigate: `sudo nexwarden mode audit`.
Nothing is blocked in audit mode, and every would-be block is still logged.
To go back to the previous policy: `sudo nexwarden policy rollback`.

## A `dns:` rule does not allow a name

The agent allows the addresses a name resolves to, learned from DNS answers the
program read and from its own lookups. It cannot see DNS over TLS or HTTPS, DNS
over TCP, or answers from resolvers that read with `recv()` on a connected
socket (Go's built-in resolver). The first connection to a brand-new address of
a round-robin name can race the policy update. Prefer `cidr:` where addresses
are stable; [Writing policies](../POLICY.md#dns-names) lists every limit.

## Events are missing

Check the counters in `nexwarden status` or the periodic `metrics` log line:

- `kernel_dropped`: the ring buffer was full. Raise `agent.ringbuf_bytes`.
- `channel_dropped`: the pipeline could not keep up. Raise
  `agent.channel_capacity`, or find what produces the burst
  (`nexwarden procs`).
- `events_sampled`: routine events above `limits.events_per_second` are counted
  but not written. Decisions, alerts and security events are never sampled.

Decisions in the kernel never depend on events reaching userspace.

## Identities are partial or missing

`nexwarden status` reports the host PID namespace check. In a container without
`hostPID`, or under WSL2, the agent's `/proc` does not match the kernel's PIDs,
so enrichment and enforcement by identity are disabled; it warns at start.
Short-lived processes that exit before they are read are marked `partial` and
take the identity of an earlier full sighting of the same executable.

## Getting help

If none of this helps, open an issue with the output of `nexwarden doctor`,
`nexwarden status --json` and the relevant log lines (see
[SUPPORT.md](https://github.com/NexKernelSecurity/NexWarden/blob/main/SUPPORT.md)).
Report security problems privately
([SECURITY.md](https://github.com/NexKernelSecurity/NexWarden/blob/main/SECURITY.md)).
