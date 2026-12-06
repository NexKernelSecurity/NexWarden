# NexWarden

NexWarden is a process-aware network defense agent for Linux. eBPF programs in
the kernel attribute every network connection to the process that made it: its
executable, the SHA-256 of the binary, its parent, user, systemd unit and
container. A userspace daemon, `nexwardend`, learns what each program normally
does, turns that into an allow-policy, and enforces the policy in the kernel.

It is built for hosts that are not, or not only, Kubernetes nodes: Linux
servers, edge gateways, and OT/ICS jump hosts, HMIs and engineering
workstations, where a false block can stop a production line. So it starts in
learn mode, blocks nothing until an operator chooses enforce, and fails open.

**What you can do with it**

- See which program talks to whom: `nexwarden procs`, `nexwarden flows`, and
  events exported to your SIEM.
- Generate a policy from a week of observed traffic instead of writing one, and
  check it against history before enforcing it.
- Enforce it: connections a program has no permission for fail with `EPERM`
  before a packet is sent.
- On OT hosts, restrict who may speak Modbus, DNP3, S7comm, OPC UA and other
  industrial protocols, down to Modbus function codes per PLC.

**Where to start**

- [Getting started](getting-started.md): install, learn, generate, audit, enforce.
- [Concepts](concepts/index.md): identities, modes and policies in a few pages.
- [OT/ICS guide](OT-SAFETY.md) if you protect industrial hosts.
- [Architecture](ARCHITECTURE.md) and [Security model](security-model.md) if
  you want to know how it works and what it does not protect against.

This documentation is also on GitHub, next to the code:
[NexKernelSecurity/NexWarden](https://github.com/NexKernelSecurity/NexWarden).
An Arabic translation of the README and of Getting started is in
[`docs/ar/`](https://github.com/NexKernelSecurity/NexWarden/tree/main/docs/ar).

NexWarden is open source (Apache-2.0; the eBPF programs GPL-2.0 OR MIT) and
built by [NEXKERNEL](https://nexkernel.com).
