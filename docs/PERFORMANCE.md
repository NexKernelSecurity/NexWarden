# Performance

What NexWarden costs on a host: extra `connect()` latency, CPU and memory. The
harness lives in [`bench/`](../bench/src/main.rs) and runs with one command:

```sh
cargo xtask bench                        # measure (root: it loads the agent)
cargo xtask bench --base origin/main     # also measure main's agent, interleaved, and compare
cargo xtask bench --modes audit          # WSL2 / containers: enforce needs the initial PID namespace
```

Results land in `target/bench/results.json` and `results.md`.

## Method

Everything runs on loopback with a generator process that starts *after* the
agent, so the agent classifies it from its exec like any other process.

- **Configurations.** `none` (no agent), then each agent in `audit` mode and in
  `enforce` mode. The agent runs with its default configuration, apart from paths,
  `dns.resolve = false` and the metrics endpoint. In both modes a policy covers the
  generator: `defaultAction: allow` plus one rule allowing TCP to and from
  127.0.0.1 on the bench port. In enforce mode the generator first waits until a
  port outside the rule fails with `EPERM`, so the measurement really runs under
  enforcement.
- **Latency.** 20,000 sequential `TcpStream::connect` calls (socket + connect +
  handshake on loopback) against a local listener, each closed with RST
  (`SO_LINGER 0`, so there is no TIME_WAIT). p50, p99 and mean are taken per run.
  Three rounds run `none` → audit → enforce interleaved, and the table shows the
  median of the rounds. The overhead is the difference from `none` in the same run.
- **Load.** 4 threads pace TCP connections at 1,000, 10,000 and 50,000 per second
  for 10 s per step, in the same interleaved rounds as the latency runs, and each figure is the median over the rounds. The listener has a 4096-entry backlog and 4 accept threads.
  - *Agent CPU* is the utime + stime of `nexwardend` over the step, as % of one core.
  - *Generator CPU* is the generator process's own CPU. It includes the eBPF
    programs, which run in the connecting thread's context, so the difference from
    `none` at the same rate is the in-kernel cost.
  - *Events*, *sampled*, *ring buffer drops* and *pipeline drops* are read from the
    agent's `/metrics` before and after the step.
  - *RSS* is `VmRSS` at the end of the step. The regression check also compares
    the peak RSS (`VmHWM`).
- **Regression gate (CI).** On every PR the `bench` job in `ci.yml` builds the
  base branch's agent and the PR's, measures both interleaved on the same runner,
  and fails if any of these is worse by more than 10%:
  - latency overhead p50/p99 in audit and enforce mode;
  - agent CPU at each rate;
  - agent peak RSS.

  Each metric also has a noise floor, and a change smaller than the floor never
  fails the gate: 2 µs for p50 latency and 5 µs for p99 (the tail jitters more), 2 CPU percentage points, 2 MiB of RSS. Shared
  runners jitter by about that much. Both agents running on one machine in one job
  is what makes a 10% gate workable on shared hardware.

Each connection produces several events: socket creation on both ends, the
outbound connect, the accept. At 50,000 connections/s the agent processes about
150,000 events/s.

Events are sampled only on their way to an output (stdout or a sink: `[limits]
events_per_second`). With the default configuration there is no output, so the
sampled counter stays 0. Every event is still classified, counted and aggregated
into flows. Decisions and alerts are never sampled.

## Results

### Developer laptop, WSL2 (audit mode)

**Hardware and environment.**
- Machine: Intel Core i5-10400H (6 cores / 12 threads, 2.6 GHz base), Windows 11 Pro.
- VM: the WSL2 VM gets 8 vCPUs and 7.6 GiB RAM, running kernel
  6.6.114.1-microsoft-standard-WSL2 and Ubuntu 26.04.1 LTS.

**Build and date.**
- Rust 1.100.1, release build of `nexwarden-agent` 0.1.0 from the `ci-matrix`
  branch (based on `8d97aa1`).
- Measured 2026-12-04.

**Command:** `nexwarden-bench run --agent head=target/release/nexwardend --modes audit`, with the defaults: 3 rounds,
20,000 samples, 10 s steps.

Enforce mode is not measured here. WSL2's `/proc` is not the host PID namespace, so
the agent cannot write identities, and enforcement itself needs the initial PID
namespace (see CLAUDE.md, "Kernel support"). The CI runner measures both modes.

#### connect() latency (µs)

| Configuration | p50 | p99 | mean | p50 overhead | p99 overhead |
|---|---|---|---|---|---|
| none | 31.0 | 56.2 | 32.9 | - | - |
| audit | 54.4 | 113.2 | 58.7 | +23.4 | +57.0 |

#### Load

| Configuration | Target /s | Achieved /s | Agent CPU % | Generator CPU % | Agent RSS MiB | Events | Sampled | Ring buffer drops | Pipeline drops |
|---|---|---|---|---|---|---|---|---|---|
| none | 1,000 | 1,000 | - | 9.0 | - | - | - | - | - |
| audit | 1,000 | 1,000 | 4.5 | 12.2 | 51.5 | 30,015 | 0 | 0 | 0 |
| none | 10,000 | 10,000 | - | 75.7 | - | - | - | - | - |
| audit | 10,000 | 10,000 | 39.7 | 102.3 | 51.6 | 300,019 | 0 | 0 | 0 |
| none | 50,000 | 49,997 | - | 416.3 | - | - | - | - | - |
| audit | 50,000 | 49,997 | 79.9 | 455.5 | 51.7 | 1,500,014 | 0 | 0 | 0 |

**Reading it.**
- **Throughput.** The agent keeps up with 150,000 events/s on 0.8 of a core, with
  no ring buffer or pipeline loss.
- **Memory.** It stays flat at about 52 MiB across the rates.
- **Latency.** Each connection pays about 23 µs at p50 on this machine. That covers
  the hooks on both ends of a loopback connection, which a remote connection would
  only partly pay, plus contention with the agent itself for the same vCPUs.
- **Kernel-side CPU.** The in-kernel cost is the generator's extra CPU: about 27
  percentage points at 10,000 connections/s, which is roughly 2.7 µs of CPU per
  connection.
- **Caveat.** WSL2 adds a hypervisor and a shared host. Use these figures for
  order of magnitude, not as a bare-metal number.

### GitHub Actions runner (audit and enforce)

The `bench` job in `ci.yml` measures both modes on every PR and push to `main`.
The tables are in the job summary and in the `bench` artifact. The runner is a
4-vCPU `ubuntu-latest` VM, and its exact CPU model is printed in the results.
Copy a representative run here when the numbers move.
