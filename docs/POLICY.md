# Policies

A policy says which network traffic each program may have. `nexwardend` compiles it into the kernel, where `connect()` and unconnected `sendto()` calls that the policy doesn't allow fail with `EPERM` in enforce mode.

## Format (`apiVersion: nexwarden/v1`)

```yaml
apiVersion: nexwarden/v1
kind: Policy
metadata:
  name: plant-gateway
  description: Modbus gateway and historian on the jump host
  author: ot-security
  created: "2026-12-03"
defaultAction: deny           # processes no rule selects: allow | audit | deny
include:                      # RulePack files, relative to this file
  - packs/base.yaml
rules:
  - name: modbus-gateway
    selector:                 # all given fields must match
      exe: /opt/scada/bin/modbus-gw      # glob: * within a path segment, ** across, ? one char
      unit: modbus-gw.service            # glob; long-lived .service units only
      user: scada                        # user name (or numeric uid)
      # sha256: <64 hex>                 # exact binary
      # image: registry.local/gw:*       # container image glob
    action: allow             # allow (default) | audit (allowed, flagged for review)
    network:
      - { direction: outbound, protocol: tcp, cidr: 10.20.1.0/24, ports: [502] }
      - { protocol: udp, dns: ntp.plant.local, ports: [123] }
      - { direction: inbound, protocol: tcp, cidr: 10.30.0.0/24, ports: ["4840-4841"] }
```

A permission has:
- `direction`: `outbound` (default) or `inbound`.
- `protocol`: `any` (default), `tcp`, `udp`, `icmp` or `icmpv6`.
- **Exactly one** peer: `cidr` (an address or prefix; host bits must be zero) or `dns` (a host name).
- `ports`: optional, for any port when left out. For outbound it is the remote port; for inbound, the local service port. `icmp` permissions take no ports; `any` with ports means TCP and UDP.

A `kind: RulePack` file has the same `metadata`, `include` and `rules`, but no `defaultAction`. Its rules are added before the including file's rules. Includes may nest up to 8 levels, and cycles are rejected.

### OT guards

A pack or policy can define **guards**: ports where an industrial protocol runs
(`policies/packs/ot/` ships one per protocol).

```yaml
guards:
  - name: modbus-tcp
    tcp: [502]
    inspect: modbus           # optional, one guard, one TCP port
enforceGuards: [modbus-tcp]   # policy files only; other guards are audit-only
```

An outbound connection to a guarded port is allowed only by a permission that
names the port explicitly. Otherwise the guard decides, whatever `defaultAction`
or the process's other rules say: flagged `ot_guard`, and blocked in enforce mode
only if the guard is in `enforceGuards`. On the inspected Modbus port, a
permission may add `modbus: { functions: [1, 2, 3, 4, 6] }` (default: read-only
1, 2, 3, 4). Guard names must be unique and guards must not share ports. Rollout
and what is inspected: [OT-SAFETY.md](OT-SAFETY.md).

`nexwarden policy schema` prints the JSON Schema (`--pack` for rule packs). Editors that support YAML schemas can use it for completion and checking.

## Semantics

For a connection from a process with identity *I* (executable, SHA-256, long-lived unit, container image, user):
1. The rules whose selector matches *I* **cover** it. If none does, `defaultAction` applies.
2. Otherwise the connection is allowed if **any** permission of those rules matches it. `allow` beats `audit`, and there are no deny rules. If no permission matches, it is denied.

The kernel resolves lookups differently: (protocol, port), then (protocol, any port), then (any protocol), with the longest address prefix winning within each. The compiler adds the entries needed to make the two agree. A property test (10,000 random policies) checks that the compiled map and these semantics give the same verdict and flags for every flow.

Processes the agent hasn't classified yet (no identity) get `agent.unknown_action` instead, which is set in the agent config, not the policy.

## Validation

`nexwarden policy validate policy.yaml` parses strictly: unknown keys are errors, and every error carries `file:line:column`. Value checks (selectors, names, CIDRs, ports, DNS names) run while parsing; a duplicate rule name points at its second definition, and include problems (missing file, cycle, nesting deeper than 8) point at the `include` entry. It then runs a lint pass:
- **warning:** an allow for any address (`0.0.0.0/0`, `::/0`).
- **warning:** a permission shadowed by a broader one (same or broader selector, at least as strong an action), which therefore has no effect.
- **info:** rules that can select the same process with overlapping permissions.
- **info:** rules that allow no traffic.

## DNS names

A `dns:` target allows the addresses the name resolves to, from two sources:

- **Learned per process** (`dns.sniff`, default on): the agent sees DNS responses on the wire through an AF_PACKET socket that a classic BPF filter limits to UDP source port 53 (so it also sees what a local stub such as systemd-resolved hands to programs), and the kernel reports which process read each answer (cgroup `recvmsg4`/`recvmsg6` hooks, matched on server and local port). An address learned this way is allowed only for the identity of the process that read it: if `/opt/gw` resolved `historian.plant.local`, another program selected by the same rule doesn't get that address from it.
- **Resolved by the agent** (`dns.resolve`, default on): the agent resolves the policy's names itself through the nameservers in `/etc/resolv.conf`, honouring TTLs (`dns.min_ttl_secs`, `dns.max_ttl_secs`). These addresses are allowed for every identity the rule selects. Turn it off for the strictest setting: then only answers a process really read open anything for it.

Each new address installs a new policy generation (at most one per second). Addresses stay for their TTL plus 5 minutes, and existing connections are never cut.

Limits:
- **Unattributed answers:** answers read without asking for the source address (`recv()` on a connected socket, as Go's built-in resolver does) can't be tied to a process, so they don't extend the policy. With `dns.resolve` on, such programs still get the agent's own resolution.
- **Not visible:** DNS over TCP, DoT/DoH, responses carried with IPv6 extension headers, and fragmented responses are not seen.
- **`policy diff`** matches `dns:` targets against every answer seen on the host, so it can under-report what enforce mode would block.
- **Race on new addresses:** an application can connect to a brand-new answer (round-robin or CDN names) before the policy update lands. That first connection is denied in enforce mode; a retry succeeds.
- **Prefer CIDRs:** on OT networks, with static addresses, `cidr:` is simpler and stricter.

## Rollout: learn → audit → enforce

1. **Learn.** Run with `agent.mode = "learn"`. The agent aggregates connections per identity into flows. These are identity, direction, protocol, remote prefix and port, with first/last seen and a count, kept for `flows.max_age_days`.
2. **Generate.** `nexwarden policy generate --since-days 7 -o policy.yaml` writes a minimal, readable policy, one rule per identity that used the network:
   - ports are merged into ranges; outbound UDP to a port of 32768 or above (a server answering a client's random source port, like systemd-resolved on 127.0.0.53) allows every UDP port of that peer (a range would exceed the 4096-port limit of a port list);
   - 4 or more hosts of one /24 (or /64) on the same ports collapse into the prefix (`--collapse`);
   - peers whose DNS name was observed are written as `dns:`;
   - comments carry counts and first/last seen.

   Selectors use exe, unit, image and user; `--pin-sha256` adds the binary hash, after which upgrades need a new policy.
3. **Review and diff.** `nexwarden policy diff policy.yaml --days 7` replays the observed traffic of the last N days against the policy. It lists what would be blocked and what only an audit rule allows, and exits 6 if anything would be blocked (exit codes: docs/CLI.md).
4. **Audit.** `nexwarden policy apply policy.yaml` and `nexwarden mode audit`. Would-be denies are logged (decision log, `would_deny` flag; `nexwarden events --verdict deny` or `--follow`) but allowed.
5. **Enforce.** `nexwarden mode enforce --dry-run` shows what recent traffic would be blocked; then `nexwarden mode enforce`. Policy and mode changes take effect atomically, without restarting the agent; `nexwarden policy rollback` returns to the previous version.

Instead of the CLI, the policy can live at `policy.path` with `agent.mode` in the config file and `systemctl reload nexwardend`. Once a version has been applied with `policy apply`, it takes precedence over `policy.path`; likewise `nexwarden mode` over `agent.mode` (until `nexwarden mode --reset`).

## Signed policies

A policy can be signed with [minisign](https://jedisct1.github.io/minisign/)
(Ed25519). With `policy.trusted_keys` set in the agent config (docs/CONFIG.md),
nothing unsigned is installed:

- `policy.path` and every file it includes need a `<file>.minisig` made by one of
  the trusted keys, over the file's exact bytes;
- `nexwarden policy apply <file>` sends `<file>.minisig` along with the file. The
  agent verifies it before anything else (an unsigned or badly signed policy is
  refused with exit code 4 and recorded as `denied` in the audit log) and stores
  it next to the version, so reloads and `policy rollback` verify it again;
- a signed file applied through the API is sent as is, so it cannot use
  `include:` (sign a single file, or install a policy with includes through
  `policy.path`).

```sh
minisign -G -p nexwarden.pub -s nexwarden.key   # once, on an offline machine
minisign -Sm policy.yaml -s nexwarden.key        # writes policy.yaml.minisig
nexwarden policy apply policy.yaml               # sends both
```

```toml
[policy]
trusted_keys = ["RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"]  # the key line of nexwarden.pub, or the whole file
```

Signing keeps a compromised management account, or anyone who can write
`policy.path` but not sign, from loosening the policy. Keep the secret key off
the hosts the agent protects. Without `trusted_keys`, signatures are ignored.

## How a policy reaches the kernel

`nexwardend` compiles the policy for every identity it has seen and writes the result, including the default action, into the inactive one of two kernel policy maps. It then flips `MODE.policy_gen` with a single array write that changes nothing else. A decision reads the generation once, so it sees the old policy or the new one, never a mix. Generation and map choice are explained in docs/ARCHITECTURE.md.

A newly seen program that the policy selects gets its entries installed before its identity is published to the kernel, so it is never briefly treated as not covered. The agent's own DNS lookups use a reserved identity that the compiler always allows to reach the configured nameservers on port 53.
