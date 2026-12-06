# Roadmap

Where NexWarden is going. This is a plan, not a promise: priorities change with
what users need and what we learn from deployments. Each milestone is tracked
with a GitHub milestone, and significant design decisions go through a public
`proposal` issue first ([GOVERNANCE.md](GOVERNANCE.md)). Comments and help are
welcome on all of it.

Two rules hold for every release: nothing blocks traffic without an operator's
explicit choice of enforce mode, and every new capability starts in a mode that
only observes.

## Released

**v0.1** (December 2026): process attribution and enforcement in the kernel;
learn, audit and enforce modes; policy generation, diff, signing and rollback;
guards for eight industrial protocols with Modbus/TCP function-code inspection;
passive OT asset inventory; built-in detections; SIEM export and Prometheus
metrics; tamper detection; static packages, container image and Helm chart with
signed, reproducible releases. See the [CHANGELOG](CHANGELOG.md).

## v0.2: OT protocol parsers

Today only Modbus/TCP is inspected beyond its port. v0.2 brings the same depth
to the other industrial protocols the guards already know:

- **In-kernel parsers** for DNP3, S7comm (and S7comm-plus identification), IEC
  60870-5-104, EtherNet/IP with CIP and OPC UA binary, verifier-friendly and
  bounded like the Modbus parser.
- **Operation-level allow-lists** in policies: read versus write, control and
  file operations, per process and per device (for example "the HMI may read
  from this RTU but never send a direct operate").
- **Richer asset inventory:** device identities from the protocol (vendor,
  model, firmware where the protocol exposes them), station addresses, observed
  operations per peer.
- **Learning for OT:** `policy generate` writes operation-level permissions from
  observed traffic.
- **An OT lab per protocol** in `examples/`, with end-to-end tests in CI.

## v0.3: moving target defense

Make reconnaissance and lateral movement expensive on hosts whose services
cannot be patched quickly:

- **Port and address rotation** for internal services, coordinated with the
  policy, so that only identities the policy allows learn the current endpoint.
- **Deceptive endpoints:** decoy ports and services whose first contact raises a
  high-confidence alert and identifies the probing process.
- **Scheduling and safety:** rotations only in maintenance windows an operator
  defines, never on guarded industrial ports by default, with instant rollback.
- **Measurement:** what an attacker's scan sees before and after, documented in
  a reproducible lab.

## v0.4: human-approved virtual patching

Protect a vulnerable program until it can be patched, without trusting an
automatic system to change production behaviour:

- **Proposals, not actions:** the agent proposes a narrowly scoped mitigation for
  a known vulnerability (for example, deny one protocol operation or one
  destination to one identity), with the evidence for it.
- **Human approval:** a person reviews each proposal, sees its impact on
  observed traffic (the same replay as `policy diff`), and approves it with a
  signature. Nothing unapproved is enforced.
- **Expiry and audit:** every virtual patch has an owner, a reason, an expiry
  date and a record in the audit log, and is removed when the program is
  patched.
- **Inputs:** advisories for the protocols and products NexWarden understands,
  starting with industrial ones.

## Later, and under consideration

- Inbound enforcement (today inbound connections are observed, not blocked).
- A management plane for fleets: central policy distribution, approval and
  reporting.
- Use of newer kernel features where available, detected at runtime: BPF
  tokens for delegated loading, `tcx` and `netkit` attachment.
- More translations of the documentation.

Missing something you need? Open a feature request, or comment on a proposal.
