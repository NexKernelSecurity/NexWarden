# Performance

What NexWarden costs on a host: extra `connect()` latency, CPU and memory. The
harness lives in [`bench/`](https://github.com/NexKernelSecurity/NexWarden/blob/main/bench/src/main.rs) and runs with one command:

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
  fails the gate: 2 µs for p50 latency and 5 µs for p99 (the tail jitters more), 5 CPU percentage points (at 10,000/s an unchanged agent
  measured 2-3 points apart from itself), 2 MiB of RSS. Shared runners jitter by
  about that much. Both agents running on one machine in one job
  is what makes a 10% gate workable on shared hardware.

  On public GitHub runners even the medians are not enough: in one run the
  unchanged base agent's p50 overhead was 12% apart between audit and enforce. So
  the gate runs 5 rounds instead of 3, and a metric fails only if, in addition,
  every round of the PR's agent is worse than every round of the base's (for
  latency, each round's overhead over that round's `none`). An unchanged agent
  lands in that order by chance 1 time in 252; a real regression does every
  round. The compare output marks a metric that passed only for this reason as
  `noise (rounds overlap)`.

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

### musl release build versus glibc

Release binaries are static musl builds ([INSTALL.md](INSTALL.md)), while every
other table on this page measures a glibc `cargo build --release`.

**How it was measured.** Both builds of the same source were run side by side,
interleaved in the same rounds:
- machine: the WSL2 laptop above;
- date: 2026-12-05;
- command: `nexwarden-bench run --agent glibc=<target>/release/nexwardend
  --agent musl=<target>/x86_64-unknown-linux-musl/release/nexwardend --modes audit`
  (the musl binary is the one from `cargo xtask dist`);
- defaults: 3 rounds, 20,000 samples, 10 s steps.

connect() latency (µs):

| Configuration | p50 | p99 | mean | p50 overhead | p99 overhead |
|---|---|---|---|---|---|
| none | 31.1 | 47.7 | 32.1 | - | - |
| glibc/audit | 54.3 | 98.8 | 57.1 | +23.2 | +51.1 |
| musl/audit | 54.3 | 96.6 | 56.3 | +23.2 | +48.9 |

Load:

| Configuration | Target /s | Agent CPU % | Generator CPU % | Agent RSS MiB | Events | Drops |
|---|---|---|---|---|---|---|
| glibc/audit | 1,000 | 3.8 | 11.7 | 52.3 | 30,016 | 0 |
| musl/audit | 1,000 | 4.2 | 11.5 | 48.6 | 30,021 | 0 |
| glibc/audit | 10,000 | 40.4 | 102.1 | 52.3 | 300,015 | 0 |
| musl/audit | 10,000 | 44.5 | 106.0 | 48.6 | 300,015 | 0 |
| glibc/audit | 50,000 | 79.7 | 452.8 | 52.4 | 1,500,025 | 0 |
| musl/audit | 50,000 | 81.1 | 452.0 | 48.6 | 1,500,014 | 0 |

**Reading it.**
- **Latency is unaffected.** The eBPF programs, which the connecting process
  pays for, are the same object in both builds.
- **CPU.** The musl agent uses up to about 10% more CPU in userspace, from musl's
  slower allocator: +4.1 points of one core at 10,000 connections/s, and +0.4
  and +1.4 points at the other rates.
- **Memory.** It uses about 4 MiB less.
- **No loss** at any rate in either build.

If the CPU difference ever matters, a faster allocator (for example mimalloc as
`#[global_allocator]`) closes it, at the cost of a C dependency.

### GitHub Actions runner (audit and enforce)

The `bench` job in `ci.yml` measures both modes on every PR and push to `main`.
The tables are in the job summary and in the `bench` artifact, and the results
start with the runner's CPU model. `ubuntu-latest` is a 2-vCPU, 7.7 GiB Azure VM,
but its CPU model varies between runs, and so do the absolute numbers. Below are
two runs of the same agent code, a day apart, that landed on different CPUs.
Only the head agent's rows are shown; the base rows are `main`'s agent, used by
the regression gate.

**Common to both runs.**
- Runner: `ubuntu-latest`, 2 vCPUs, 7.7 GiB RAM, kernel 7.0.0-1020-azure.
- Build: release build of `nexwarden-agent` 0.1.0 from the `ci-matrix` branch, with the
  pinned toolchains (`rust-toolchain.toml`, `.cargo/config.toml`). The agent code is
  the same in both runs (`5c9632f` only changed the bench and the docs).
- Command: `cargo xtask bench --base origin/main --max-regression 10`, with the
  defaults: 3 rounds, 20,000 samples, 10 s steps, audit and enforce.

#### Run 1: Intel Xeon Platinum 8573C

[Run 47434836747](https://github.com/NexKernelSecurity/NexWarden/actions/runs/47434836747), commit `a3eb433`, 2026-12-04.

connect() latency (µs):

| Configuration | p50 | p99 | mean | p50 overhead | p99 overhead |
|---|---|---|---|---|---|
| none | 23.7 | 42.1 | 21.3 | - | - |
| audit | 24.8 | 49.2 | 25.7 | +1.1 | +7.1 |
| enforce | 24.9 | 48.7 | 25.7 | +1.2 | +6.6 |

Load:

| Configuration | Target /s | Achieved /s | Agent CPU % | Generator CPU % | Agent RSS MiB | Events | Ring buffer drops | Pipeline drops |
|---|---|---|---|---|---|---|---|---|
| none | 1,000 | 1,000 | - | 3.0 | - | - | - | - |
| audit | 1,000 | 1,000 | 3.0 | 5.2 | 53.0 | 30,030 | 0 | 0 |
| enforce | 1,000 | 1,000 | 3.1 | 5.5 | 53.1 | 30,048 | 0 | 0 |
| none | 10,000 | 10,000 | - | 29.5 | - | - | - | - |
| audit | 10,000 | 9,999 | 26.6 | 48.3 | 52.9 | 300,031 | 0 | 0 |
| enforce | 10,000 | 10,000 | 25.6 | 47.4 | 53.0 | 300,051 | 0 | 0 |
| none | 50,000 | 49,998 | - | 134.4 | - | - | - | - |
| audit | 50,000 | 48,132 | 40.7 | 155.9 | 53.0 | 1,499,965 | 0 | 0 |
| enforce | 50,000 | 49,027 | 40.5 | 157.0 | 53.1 | 1,500,012 | 0 | 0 |

#### Run 2: AMD EPYC 7763

[Run 47439373788](https://github.com/NexKernelSecurity/NexWarden/actions/runs/47439373788), commit `5c9632f`, 2026-12-04.

connect() latency (µs):

| Configuration | p50 | p99 | mean | p50 overhead | p99 overhead |
|---|---|---|---|---|---|
| none | 38.7 | 71.8 | 40.9 | - | - |
| audit | 90.2 | 148.7 | 89.2 | +51.5 | +76.9 |
| enforce | 89.9 | 142.2 | 87.1 | +51.2 | +70.4 |

Load:

| Configuration | Target /s | Achieved /s | Agent CPU % | Generator CPU % | Agent RSS MiB | Events | Ring buffer drops | Pipeline drops |
|---|---|---|---|---|---|---|---|---|
| none | 1,000 | 1,000 | - | 8.8 | - | - | - | - |
| audit | 1,000 | 1,000 | 5.8 | 14.2 | 53.2 | 30,052 | 0 | 0 |
| enforce | 1,000 | 1,000 | 6.2 | 13.7 | 53.2 | 30,055 | 0 | 0 |
| none | 10,000 | 9,999 | - | 83.9 | - | - | - | - |
| audit | 10,000 | 9,999 | 41.3 | 127.0 | 53.2 | 300,048 | 0 | 0 |
| enforce | 10,000 | 9,999 | 37.8 | 124.7 | 53.2 | 300,048 | 0 | 0 |
| none | 50,000 | 29,413 | - | 196.2 | - | - | - | - |
| audit | 50,000 | 17,767 | 32.0 | 163.4 | 53.2 | 1,500,110 | 0 | 0 |
| enforce | 50,000 | 17,817 | 32.4 | 163.0 | 53.3 | 1,500,112 | 0 | 0 |

**Reading it.**
- **Hardware dominates the absolute numbers.** The same agent adds about 1 µs at
  p50 on the Xeon runner and about 51 µs on the EPYC runner. This is why the
  regression gate never compares against stored numbers: it measures the base and
  head agents interleaved on the same runner in the same job.
- **Enforce costs the same as audit.** On both runners the two modes are within
  noise of each other. Audit mode already evaluates the policy in the same hooks
  (that is how it reports `would_deny`); enforce only acts on the verdict.
- **50,000/s exceeds what a 2-vCPU runner can generate on the EPYC CPUs.** The
  generator makes every connection of a step and simply takes longer when it falls
  behind, so all 500,000 connections happened (about 1.5 million events), but over
  about 17 s without the agent and 28 s with it. Achieved rate and agent CPU are
  averaged over that longer time. On the Xeon runner the step stays close to
  50,000/s.
- **No loss, flat memory.** No ring buffer or pipeline drops at any rate on either
  runner, and the agent's RSS stays at about 53 MiB.
