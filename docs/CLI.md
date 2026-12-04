# The `nexwarden` CLI

`nexwarden` controls a running `nexwardend` through its API: gRPC, package `nexwarden.v1` (`nexwarden-api/proto/nexwarden/v1/agent.proto`), over the unix socket `api.socket` (default `/run/nexwarden/api.sock`, override with `--socket`).

## Access

The socket is `0660 root:nexwarden`, and the agent checks every call against the caller's peer credentials (`SO_PEERCRED`):

| Caller | Read-only calls (`status`, `events`, `procs`, `flows`, `policy list/generate/diff`, dry runs) | Mutating calls (`mode`, `policy apply`, `policy rollback`) |
|---|---|---|
| root | yes | yes |
| member of the `nexwarden` group (primary or supplementary) | yes | no (exit 4) |
| anyone else | no: cannot connect (exit 4) | no |

Create the group before starting the agent (`packaging/nexwarden.sysusers.conf`, or `groupadd nexwarden`) and add operators to it. Without the group the socket is root-only.

Every mutating call is appended to `<state_dir>/audit.log` (one JSON object per line: time, uid, gid, pid, call, arguments, result `ok` / `denied` / `error`, detail), including denied and failed attempts. The log rotates to `audit.log.1` at 10 MiB.

## Commands

| Command | What it does |
|---|---|
| `nexwarden status` | Version, uptime, mode and where it comes from, installed policy (version, generation, kernel entries, identities covered, DNS addresses), event loss, attached programs, and kernel features detected on the running kernel: BPF helpers, map types, attach types and commands from the kernel's own BTF (so backports count), BTF, cgroup v2 and the active LSMs from sysfs. |
| `nexwarden mode learn\|audit\|enforce [--dry-run]` | Switches the mode. The choice is stored in `<state_dir>/mode` and wins over `agent.mode` and `--mode` across reloads and restarts. For `enforce`, prints recently observed traffic the installed policy would block. `--dry-run` only reports. |
| `nexwarden mode --reset` | Drops the stored mode: `agent.mode` from the config file applies again. |
| `nexwarden events [--follow] [--process X] [--verdict allow\|deny] [--recent N]` | The newest N decisions from the agent's decision log (default 20), then with `--follow` live connection events as they happen. `--process` matches the process name or executable path. |
| `nexwarden procs [--since-days N]` | Identities (executable, user, unit or image) with their flow and connection counts, busiest first. |
| `nexwarden flows --identity X [--since-days N]` | Aggregated flows of an identity: `X` is an identity_id or part of an executable path. |
| `nexwarden ot assets [--since-days N]` | The passive OT asset inventory: every peer the host talked to over an OT protocol (by guard or well-known port), with the local process, connection/frame count, Modbus unit ids and function codes, first and last seen; most recently seen first (docs/OT-SAFETY.md). |
| `nexwarden policy generate` | A policy from observed traffic (docs/POLICY.md). |
| `nexwarden policy validate FILE` | Parses the policy and its includes. |
| `nexwarden policy lint FILE` | Validates, then reports lint findings. |
| `nexwarden policy diff FILE [--days N]` | Replays recently observed flows against a policy: what enforce mode would block. |
| `nexwarden policy apply FILE [--dry-run]` | Installs a policy. Includes are resolved by the CLI and the agent stores one self-contained file per version; it keeps the last 10. An applied version wins over `policy.path` from then on. `--dry-run` validates on the agent without installing. If installing fails (for example the compiler rejects it), the previous version stays installed and the failed one is not kept; exit 1. |
| `nexwarden policy rollback [--to V]` | Goes back to the previous version (or version V). Audited like apply. |
| `nexwarden policy list` | Applied versions, newest first, with who applied them, from where, and their SHA-256; `*` marks the one in use. |
| `nexwarden policy schema [--pack]` | JSON Schema of policy (or rule pack) files. |
| `nexwarden doctor` | Checks the host: kernel version (5.15+), BTF, cgroup v2, BPF LSM, capabilities, clock synchronisation, free space for the state directory, and whether the agent answers. Capabilities are checked twice: whether a root process here can get them (this shell's bounding set; run as root), and for the agent itself: if nexwardend runs, its effective set (what it uses now) and bounding set (whether a restart would work); otherwise the `CapabilityBoundingSet=` of the installed `nexwardend.service`. Prints a fix for every problem. |

`validate`, `lint`, `schema` and `doctor` work without the agent.

## Output

- Human-readable tables and sentences by default.
- `--json` or `--yaml` on any command prints the full response for automation. Streams (`events`) print one JSON object per line (JSON Lines), or one YAML document per event. `policy generate` prints the policy itself: YAML (with its explanatory comments) by default and with `--yaml`, the same policy as a JSON object with `--json`.
- Errors go to stderr: `error: <message>`, or with `--json` / `--yaml` an object `{"error": "<message>", "exit_code": N}` in that format.
- Colour only when stdout is a terminal, and never when `NO_COLOR` is set.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success. |
| 1 | Any other error (including "not found", such as an unknown identity). |
| 2 | Bad command line. |
| 3 | `nexwardend` is not reachable (not running, or no socket). |
| 4 | Permission denied: by the socket's permissions, or by the agent (mutating calls need root; with `policy.trusted_keys`, `policy apply` needs a valid signature). |
| 5 | Invalid policy or argument (the message carries `file:line:column`). |
| 6 | The command worked and found something: `policy diff` would block traffic, `policy lint` found warnings, `doctor` found a failing check, `mode enforce --dry-run` would block traffic. |

## Shell completions and man pages

They are generated at build time from the command definition (`nexwarden-cli/src/cli.rs`) into `target/<profile>/completions/` (bash, zsh, fish, elvish, PowerShell) and `target/<profile>/man/` (one page per command). For example:

```sh
install -Dm644 target/release/completions/nexwarden.bash /usr/share/bash-completion/completions/nexwarden
install -Dm644 -t /usr/share/man/man1 target/release/man/*.1
```
