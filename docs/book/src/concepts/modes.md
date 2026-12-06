# Modes

The agent runs in one of three modes. The mode applies to the whole host.

| Mode | Policy evaluated | Blocks | Use it to |
|---|---|---|---|
| `learn` | if one is installed | never | record which programs talk to whom, to generate a policy |
| `audit` | yes | never | see what enforce mode would block (*would-deny*), before it does |
| `enforce` | yes | yes | block connections the policy does not allow |

In every mode the agent attributes connections, stores flows, runs the built-in
detections and exports events. Only the verdict differs.

## Switching

```sh
sudo nexwarden mode audit
sudo nexwarden mode enforce --dry-run   # recent traffic the policy would block
sudo nexwarden mode enforce
sudo nexwarden mode learn
```

A switch takes effect in the kernel at once, with one write, and needs no
restart. The choice is stored in the agent's state directory, so it survives
reloads and restarts, and wins over `agent.mode` in the config file until
`nexwarden mode --reset`.

Only root can switch modes, and every switch is written to the audit log
(`/var/lib/nexwarden/audit.log`), denied attempts included.

## Enforce is always an operator's choice

- A fresh install starts in learn mode. The package scripts never start the
  agent in enforce mode: if an earlier install left enforce selected, the agent
  is enabled but not started, and the installer says so.
- The default config, the container image's config and the Helm chart all
  default to learn.

## What happens when the agent stops

With `agent.on_exit = "detach"` (the default), the kernel programs detach when
the agent exits, also when it crashes: **nothing is enforced while the agent is
down**, and no stale policy can block anything. This is fail-open.

With `on_exit = "keep"`, the programs stay attached in their last mode while the
agent restarts. Choose it once the policy is trusted and a gap in enforcement
matters more than a gap in classification: while the agent is down, new
programs are not classified and get `agent.unknown_action`.

A zeroed kernel configuration means learn mode with everything allowed, so a
failure while starting up fails open too.

## Exceptions that fail closed

On OT hosts, an industrial protocol guard that you list in `enforceGuards` is
enforced even for processes the agent has not classified yet. That is on
purpose: an unknown process writing to a PLC is what the guard exists for. The
[OT/ICS guide](../OT-SAFETY.md#fail-open-and-fail-closed) lists every case.
