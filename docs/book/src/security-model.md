# Security model

NexWarden runs as root in the kernel's networking path, so it has to be careful
about what it trusts and honest about what it can do. This chapter summarizes;
the pages below have the details.

## What it defends against

A program on the host that should not reach the network, or should reach only
certain peers, and tries anyway: an exploited service opening a reverse shell,
malware calling home, a compromised process scanning or pivoting, a tool writing
to a PLC it has no business with. In enforce mode those connections fail in the
kernel before a packet is sent.

## What it trusts

- **The kernel.** Decisions are made by eBPF programs attached to the root
  cgroup; a kernel compromise is out of scope.
- **Root, mostly.** A local root user can stop the agent. NexWarden makes that
  visible rather than impossible: tamper checks every 10 seconds on its programs,
  pins and maps, an optional BPF LSM guard that keeps other processes away from
  its BPF objects, and an audit log of every change made through its API.
- **The policy's author.** With `policy.trusted_keys`, only policies signed with
  minisign are installed, so an account that can reach the API but not the
  signing key cannot loosen the policy.

## How it limits its own risk

- **Fail open.** Learn mode by default; the kernel programs detach when the agent
  stops; a zeroed kernel configuration allows everything.
- **Least privilege.** It starts with the capabilities it needs to attach, then
  keeps three: `CAP_BPF`, `CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH`. The systemd
  unit adds a sandbox: a read-only system, no new privileges, a system call
  filter ([Privileges](PRIVILEGES.md)).
- **No remote attack surface.** The API is a unix socket, `0660
  root:nexwarden`; mutating calls need root. The metrics endpoint is on loopback
  unless you move it. Export connections are outbound only.
- **Bounded everything.** Every cache and queue has a fixed size; a flood of
  events is dropped and counted, never allowed to stall the kernel or the
  decisions.
- **Verifiable releases.** Reproducible static builds, SBOMs, cosign signatures
  and SLSA provenance; `install.sh` refuses to install anything it cannot verify
  ([Verifying releases](VERIFY.md)).

## What it does not do

It does not stop code from running: an exploit inside an allowed program keeps
that program's identity and permissions. Inbound connections are observed, not
blocked. Raw and packet sockets are flagged, not enforced. Kernel-originated
traffic (NFS, in-kernel WireGuard) has no process to attribute. The [threat
model](THREAT-MODEL.md) goes through each attacker and technique and marks it
prevented, detected or out of scope.

## Reporting a vulnerability

Please report privately, as described in
[SECURITY.md](https://github.com/NexKernelSecurity/NexWarden/blob/main/SECURITY.md).
