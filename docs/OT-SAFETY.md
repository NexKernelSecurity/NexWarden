# OT/ICS safety

NexWarden runs on OT hosts: HMIs, engineering workstations, jump hosts, edge
gateways and SCADA servers. A false block on these hosts can stop a production
line, a pump or a substation. This page explains what the OT protection does,
what it inspects and what it does not, and how to roll it out without putting the
physical process at risk.

## What it gives you

1. **OT rule packs** (`policies/packs/ot/`): one guard per industrial protocol.
   A guard says "only processes a rule names may talk this protocol, and only to
   the addresses that rule gives".

   | Pack | Guard | Ports |
   |---|---|---|
   | `modbus-tcp.yaml` | `modbus-tcp` | 502/tcp, with function-code inspection |
   | `dnp3.yaml` | `dnp3` | 20000/tcp, 20000/udp |
   | `s7comm.yaml` | `s7comm` | 102/tcp |
   | `opc-ua.yaml` | `opc-ua` | 4840/tcp, 4843/tcp |
   | `ethernet-ip.yaml` | `ethernet-ip` | 44818/tcp, 44818/udp, 2222/udp |
   | `bacnet.yaml` | `bacnet` | 47808/udp |
   | `iec-104.yaml` | `iec-104` | 2404/tcp |
   | `mqtt.yaml` | `mqtt` | 1883/tcp, 8883/tcp |

2. **Modbus/TCP function-code allow-lists** per process identity and PLC
   address, checked in the kernel on every request
   ([Modbus inspection](#modbus-inspection)).

3. **A passive asset inventory**: `nexwarden ot assets` lists every OT peer the
   host talked to, by protocol, with the local process, first and last seen,
   and for Modbus the unit ids and function codes used. Nothing is sent on the
   network to build it.

## Zones and conduits (IEC 62443)

IEC 62443-3-2 splits a plant into **zones** (assets with the same security
requirements, such as a cell or a control room) and **conduits** (the
communication paths between zones). Each conduit is supposed to carry only the
flows it is documented for.

NexWarden enforces that at the end point of a conduit, per process:

- A host in a zone (an HMI in a cell, a jump host between the supervisory zone
  and the cell) installs the packs for the protocols that cross its conduits.
- The rules of its policy are the conduit's documented flows: *which program*
  may talk *which protocol* to *which devices*, and for Modbus *which function
  codes*. "The HMI binary may read PLCs 10.20.3.0/24 and write registers on
  10.20.3.10 only" is one rule.
- Everything else on those ports is a violation: an unexpected tool, a script,
  a compromised process or a misconfigured historian.

A network firewall on the conduit sees addresses and ports. NexWarden also sees
the program, its hash, its user and its systemd unit, so a compromised process on
an allowed host is still stopped. Use both: NexWarden does not replace the
conduit's firewall or data diode, it narrows what an allowed host can do.

## Fail-open and fail-closed

An OT control has two ways to fail:

- **Fail-open** (allow when unsure): a fault in the control lets traffic
  through. The risk is a missed attack.
- **Fail-closed** (block when unsure): a fault blocks traffic. The risk is lost
  visibility or control of the physical process: an operator who can't see a
  tank level, a PLC that misses a setpoint, a safety function that loses its
  communication path.

For most industrial processes, availability and safety come before
confidentiality (IEC 62443's ordering, and the reverse of IT). NexWarden
therefore fails open everywhere except where an operator has chosen otherwise,
explicitly and per pack:

| Situation | Behaviour |
|---|---|
| Agent not running, crashed or being upgraded | Kernel state is zeroed or left as installed. A zeroed `MODE` means learn: allow. |
| Process not classified yet (milliseconds after it starts) | On a guarded port the guard decides: flagged if audit-only, refused if enforced (the client's retry, after classification, succeeds). Elsewhere `agent.unknown_action` (default allow). |
| A pack is included but not in `enforceGuards` | **Audit only**: violations are allowed and flagged `ot_guard`. This is the default for every pack. |
| `enforceGuards` lists the pack, agent mode `learn` or `audit` | Allowed, flagged `would_deny`. |
| `enforceGuards` lists the pack, agent mode `enforce` | Violations are blocked. |
| Modbus frame that can't be inspected, guard audit-only | Allowed. Inspection of that connection stops (fail-open) and one `uninspected` event is reported. |
| Modbus frame that can't be inspected, guard enforced | **Blocked** (fail-closed). See below. |

Enforcement needs two independent choices: the guard in `enforceGuards` in the
policy, and the agent in `enforce` mode (`nexwarden mode enforce`, which first
prints what would be blocked).

### Why an enforced Modbus guard fails closed

Under enforcement, a Modbus segment the inspector can't check is dropped. If it
let such segments through, an attacker could hide a write by splitting the
header across two TCP segments or by packing more than 8 frames into one.
Legitimate Modbus clients send one request per segment and wait for the
response, so they don't hit this. A client that does (some gateways pipeline
many requests) will stall: its connection times out instead of carrying writes
the policy forbids. Audit first and check for `uninspected` events before you
enforce.

### Effects of a block on the process

- A blocked `connect()` fails at once with `EPERM`. HMIs and SCADA drivers
  normally show the device as offline and retry.
- A dropped Modbus request is silent: no TCP reset is sent. The client waits for
  its response timeout (often 1 to 5 s), then usually retries or reconnects.
  The other requests on the connection are delayed while TCP retransmits the
  dropped segment. If your HMI marks a device as failed after one timeout,
  expect alarms on the HMI for each blocked write.
- **Start-up race.** A process is unknown to the agent until its exec is
  classified, which usually takes well under a second. An enforced guard refuses
  unknown processes, so a client that connects right after it starts can get
  `EPERM` even when a rule allows it. The connection succeeds once the process is
  classified.
  - Clients that keep running and retry (most HMIs and SCADA drivers) recover on
    their next attempt.
  - One-shot tools and scripts that connect once and exit fail. Examples are a
    historian export job or an engineering tool's upload command. Make them
    retry a refused connect (the lab's `CONNECT_RETRIES` does this), or start
    them early enough to be classified first.
  - In the audit phase, look for `ot_guard` events from processes that a rule
    selects. These are what this race would refuse once the guard is enforced.

Never enforce a guard on a path that carries a **safety function** (SIS, trip
signals, interlocks) without the plant's process-safety sign-off. Keep those
guards audit-only, or leave the protocol's pack out of that host's policy.

## Rollout

1. **Inventory.** Run the agent in `learn` mode with no policy for a full
   production cycle (shifts, batch changes, maintenance windows, the monthly
   report job). `nexwarden ot assets` shows who talks to which device, and which
   Modbus functions they use.
2. **Write the conduit rules.** Include the packs and write one rule per
   legitimate client. `nexwarden policy generate` gives a starting point from
   the observed flows. Add `modbus: { functions: [...] }` where a client needs
   more than read access, scoped to the PLCs that need it.
3. **Audit.** Apply the policy with no `enforceGuards`, in `audit` mode. Every
   violation is an event (`flags` contains `ot_guard`; Modbus events have
   `event = "modbus"`), exported to your SIEM (docs/EXPORT.md; Wazuh rules
   100720-100723). Run it through at least one more full production cycle.
4. **Enforce one pack at a time.** Add the cleanest pack to `enforceGuards`
   during a maintenance window with operations on site, then switch the agent to
   `enforce`. `nexwarden policy rollback` and `nexwarden mode audit` undo either
   step in under a second.

## Policy syntax

```yaml
include: [../packs/ot/modbus-tcp.yaml, ../packs/ot/s7comm.yaml]
enforceGuards: [modbus-tcp]      # s7comm stays audit-only
rules:
  - name: hmi
    selector: { exe: /opt/scada/bin/hmi, user: scada }
    network:
      - { protocol: tcp, cidr: 10.20.3.0/24, ports: [502] }      # read-only (default)
      - { protocol: tcp, cidr: 10.20.3.10/32, ports: [502], modbus: { functions: [1, 2, 3, 4, 6] } }
```

- A guard (`guards:` in a pack or policy) has a `name`, `tcp` and/or `udp`
  ports, and optionally `inspect: modbus` (one guard, one TCP port).
- An outbound connection to a guarded port is allowed only by a permission that
  names that port explicitly (`ports: [502]` or a range containing it). A rule
  allowing "any port" to the PLC subnet does not open Modbus.
- Processes that no rule selects are subject to guards too, as are unknown
  processes: `defaultAction: allow` does not open a guarded port.
- `modbus.functions` lists the allowed function codes (1..127). Without it, a
  permission to the Modbus port allows the read-only set 1, 2, 3, 4. Several
  permissions covering the same PLC add up.
- Guards cover outbound connections (this host as the client). Inbound
  connections to a local Modbus server or outstation are governed by ordinary
  inbound rules.

## Modbus inspection

Two `cgroup_skb` programs (`nw_modbus_out` on egress, `nw_modbus_in` on ingress)
watch connections to the inspected port. A connection is tracked from the
`connect()` the policy allowed, with the identity of the process that made it.

**Inspected:**

- Every request the local client sends: the 7-byte MBAP header (transaction id,
  protocol id, length, unit id) and the function code of each frame, up to 8
  frames per TCP segment, from the first payload byte of the connection. Frame
  boundaries are tracked across segments by TCP sequence number.
- IPv4 and IPv6 (without extension headers).
- Exception responses from the server (function code with bit 7 set), on
  the first frame of each segment, reported with their exception code.

**Checked:**

- The protocol id must be 0 and the length 2..254; otherwise the frame is
  `malformed`.
- The function code must be in the allow-list of the identity for that server
  address (the longest matching prefix of the rule's `cidr`).

**Not inspected:**

- Data after the function code: register addresses, values, coil states,
  sub-functions of function 8 and the MEI type of function 43. An allowed write
  function may write any register.
- Unit ids are reported, but allow-lists don't depend on them.
- Normal responses (only exceptions are reported).
- Modbus on any port other than the inspected guard's single TCP port, Modbus
  RTU over serial, and Modbus over UDP.
- Inbound requests to a Modbus server on this host.
- TLS (Modbus/TCP Security, port 802): the payload is encrypted.
- Connections made before the agent attached, or before the policy with the
  Modbus guard was installed.

**Bounds:** at most 8 frames per segment and one fixed-size header load per
frame; no other loops over packet data. Each kernel map is bounded (16 Ki tracked
connections, LRU). Events are deduplicated per (connection, unit, function):
at most one per minute when allowed, one per second when a request breaks the
allow-list. The parser is shared with userspace (`nexwarden_common::modbus`),
unit-tested and fuzzed (`fuzz/`).

## Asset inventory

`nexwarden ot assets [--since-days N]` (or `--json`) lists every
(peer, protocol, port, direction, local identity) the host was seen using an OT
protocol with: the guard name, or the well-known protocol for the port. It shows
connection and frame counts, first and last seen, and for Modbus the unit ids and
function codes. Rows age out with `[flows] max_age_days` and are capped at 10,000
(the least recently seen go first). Recognition is by port, so a non-OT service
on an OT port shows up too, and an OT protocol on a non-standard port doesn't
unless a guard covers that port.

## Try it

`examples/ot-lab/` is a docker-compose lab with a simulated PLC, an HMI that
reads it, and an attacker that writes to it. It shows the HMI's reads allowed and
the write blocked in under 5 minutes.
