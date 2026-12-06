# Concepts

Three ideas carry everything else:

- **[Identities](identities.md).** NexWarden decides per program, not per
  address. An identity is what a program is: its executable, the hash of its
  binary, its systemd unit, its container image and its user.
- **[Modes](modes.md).** `learn` records, `audit` logs what would be blocked,
  `enforce` blocks. Only `enforce` ever blocks, and only an operator selects it.
- **[Policies](policies.md).** A YAML file of rules: each selects identities and
  lists the connections they may make. Generated from learned traffic, reviewed
  by a person, compiled into the kernel atomically.

One connection, start to finish:

1. A program calls `connect()` (or `sendto()` on an unconnected UDP socket).
2. A cgroup eBPF program attached to the root cgroup runs before the kernel
   sends anything. It looks up the calling process's identity, then the policy.
3. The verdict is *allow*, *would deny* (logged, allowed: learn and audit) or
   *deny* (the call returns `EPERM`: enforce only).
4. An event with the process, the destination and the verdict goes through a ring
   buffer to `nexwardend`, which enriches it, stores the flow, runs the built-in
   detections and exports it.

The decision itself is made in the kernel and never waits for userspace.
