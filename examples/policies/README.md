# Example policies

Starting points for common services. Each file is a complete policy that
restricts one service and leaves the rest of the host alone (`defaultAction:
allow`), so you can try one without learning the whole host first.

| File | Service | What enforcing it stops |
|---|---|---|
| [`nginx.yaml`](nginx.yaml) | nginx reverse proxy | An exploited worker reaching anything but its upstreams |
| [`postgres.yaml`](postgres.yaml) | PostgreSQL primary, pgBackRest | `COPY ... TO PROGRAM`, extensions or dblink opening outbound connections |
| [`sshd.yaml`](sshd.yaml) | OpenSSH server | TCP forwarding and `ProxyJump` through the host (pivoting) |
| [`python-webapp.yaml`](python-webapp.yaml) | gunicorn/uvicorn app under systemd | Reverse shells, metadata-service access, data exfiltration after an RCE |
| [`../ot-lab/policy.yaml`](../ot-lab/policy.yaml) | OT lab: HMI and PLC | Any process but the HMI talking Modbus, and any Modbus write ([OT lab](../ot-lab/README.md)) |

The addresses are examples: change them to yours. Then check a policy against
what the host really did before enforcing it:

```sh
nexwarden policy lint nginx.yaml           # syntax, shadowed or overly broad permissions
nexwarden policy diff nginx.yaml --days 7  # what enforce mode would have blocked
sudo nexwarden policy apply nginx.yaml
sudo nexwarden mode audit                  # log would-be blocks, block nothing
sudo nexwarden mode enforce                # after a quiet audit period
```

Inbound permissions are recorded and checked in audit, but not blocked: the
kernel hooks enforce outbound connections (docs/ARCHITECTURE.md, "Known gaps").
They still document what the service accepts and flag the rest.

**One policy per host.** The agent installs one policy. To combine several of
these, change `kind: Policy` to `kind: RulePack`, remove `defaultAction`, and
include them from a host policy:

```yaml
apiVersion: nexwarden/v1
kind: Policy
metadata: { name: web-01 }
defaultAction: allow
include: [nginx.yaml, python-webapp.yaml, sshd.yaml]
```

Or let the agent write the policy: run it in learn mode for a week, then
`nexwarden policy generate` (docs/POLICY.md, "Rollout").
