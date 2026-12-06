# Example policies

Starting points for common services, in
[`examples/policies/`](https://github.com/NexKernelSecurity/NexWarden/tree/main/examples/policies).
Each is a complete policy that restricts one service and leaves the rest of the
host alone (`defaultAction: allow`), so you can try one before learning the
whole host. Each file's header comments explain what it stops and what to adapt.

| Policy | Service | What enforcing it stops |
|---|---|---|
| [`nginx.yaml`](https://github.com/NexKernelSecurity/NexWarden/blob/main/examples/policies/nginx.yaml) | nginx reverse proxy | An exploited worker reaching anything but its upstreams |
| [`postgres.yaml`](https://github.com/NexKernelSecurity/NexWarden/blob/main/examples/policies/postgres.yaml) | PostgreSQL primary and pgBackRest | `COPY ... TO PROGRAM`, extensions or dblink opening outbound connections |
| [`sshd.yaml`](https://github.com/NexKernelSecurity/NexWarden/blob/main/examples/policies/sshd.yaml) | OpenSSH server | TCP forwarding and `ProxyJump` through the host (pivoting) |
| [`python-webapp.yaml`](https://github.com/NexKernelSecurity/NexWarden/blob/main/examples/policies/python-webapp.yaml) | gunicorn or uvicorn app under systemd | Reverse shells, cloud metadata access and exfiltration after an RCE |
| [`ot-lab/policy.yaml`](https://github.com/NexKernelSecurity/NexWarden/blob/main/examples/ot-lab/policy.yaml) | OT lab: HMI and PLC | Any process but the HMI talking Modbus, and any Modbus write ([OT lab](ot-lab.md)) |
| [`ot-jump-host.yaml`](https://github.com/NexKernelSecurity/NexWarden/blob/main/policies/examples/ot-jump-host.yaml) | OT jump host or HMI | Unexpected industrial protocol traffic, with Modbus enforced |

Here is the Python web application policy in full:

```yaml
{{#include ../../../examples/policies/python-webapp.yaml:16:}}
```

## Using one

Change the addresses to yours, then check the policy against what the host
really did before enforcing it:

```sh
nexwarden policy lint python-webapp.yaml
nexwarden policy diff python-webapp.yaml --days 7
sudo nexwarden policy apply python-webapp.yaml
sudo nexwarden mode audit
```

The agent installs one policy per host. To combine several, change their `kind`
to `RulePack`, remove `defaultAction`, and include them from a host policy:

```yaml
apiVersion: nexwarden/v1
kind: Policy
metadata: { name: web-01 }
defaultAction: allow
include: [nginx.yaml, python-webapp.yaml, sshd.yaml]
```

Inbound permissions in these examples are recorded and checked in audit, not
blocked: the kernel hooks enforce outbound connections.
