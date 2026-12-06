# Good first issues

Ten scoped issues for first-time contributors. Each `## ` section below is one
issue: its heading is the title, the `Labels:` line its labels, the rest its body.
Create them (and the labels in `labels.yml`) with:

    python3 .github/seed.py            # dry run: prints what it would create
    python3 .github/seed.py --apply    # creates labels and issues with gh

Delete this file, or the sections already created, once they are on GitHub.

## nexwarden doctor: check that bpffs is mounted at /sys/fs/bpf

Labels: good first issue, area/cli

**Why.** The agent pins its maps and links under `/sys/fs/bpf/nexwarden`. If no
BPF filesystem is mounted at `/sys/fs/bpf` (some minimal images and containers),
the agent fails at start-up with an error that is hard to connect to the cause.
`nexwarden doctor` should catch it first.

**What to do.**
- Add a `bpffs` check to `run()` in `nexwarden-cli/src/doctor.rs`: read
  `<root>/proc/mounts` and look for a mount of type `bpf` at `/sys/fs/bpf`.
  Result `ok` if found, `fail` otherwise, with the fix
  `mount -t bpf bpf /sys/fs/bpf` (or a `sys-fs-bpf.mount` unit).
- Use the `root` parameter like the other checks, so tests can use a fake host.
- Extend the `host(good)` fixture in the tests with a `proc/mounts` file for both
  cases.
- Update the snapshots: `INSTA_UPDATE=always cargo test -p nexwarden-cli`, then
  review the diff.
- Mention the new check in docs/CLI.md (`nexwarden doctor` row).

**Done when** `doctor` reports the check on a real host and in the good and bad
snapshots, and `cargo test -p nexwarden-cli` passes.

## Grafana dashboard: show tamper detections

Labels: good first issue, help wanted

**Why.** `nexwarden_tamper_detected_total` counts self-protection findings (a
detached program, a replaced map, a changed policy bank: docs/THREAT-MODEL.md).
It is the most important counter to watch, and the dashboard in
`deploy/grafana/nexwarden.json` doesn't show it.

**What to do.**
- Add a query `sum(increase(nexwarden_tamper_detected_total{instance=~"$instance"}[$__range]))`
  to the "Health" stat panel (id 7), legend "tamper", with a red threshold above 0.
- Keep the JSON formatting of the file.
- The test in `nexwarden-agent/src/prom.rs` checks that every metric the
  dashboard uses exists: run `cargo test -p nexwarden-agent prom` (use
  `AYA_BUILD_SKIP=1` if you have no bpf-linker).

**Done when** the panel shows tamper findings (a screenshot in the PR helps) and
the tests pass.

## Example policy: Redis

Labels: good first issue, area/policy

**Why.** `examples/policies/` has starting points for nginx, PostgreSQL, sshd and
a Python web app. Redis is on many of the same hosts, and a compromised Redis
(for example through `MODULE LOAD` or a replication attack with `REPLICAOF`) is a
classic pivot.

**What to do.**
- Add `examples/policies/redis.yaml` in the style of the others: a header
  comment saying what it stops and what to adapt, `defaultAction: allow`, a rule
  selecting `/usr/bin/redis-server`, inbound 6379 from an application subnet, and
  outbound only to a replica's primary (commented, as in `postgres.yaml`).
- Add it to the tables in `examples/policies/README.md` and
  `docs/book/src/examples.md`.
- The test `shipped_ot_packs_load` (in `nexwarden-policy/src/tests.rs`) counts the
  examples: update the count.
- Check it: `nexwarden policy lint examples/policies/redis.yaml` reports no
  warnings.

**Done when** the policy loads, lints clean and is listed in both tables.

## Example policy: Mosquitto MQTT broker on an edge gateway

Labels: good first issue, area/ot, area/policy

**Why.** Edge gateways often run Mosquitto, bridging plant telemetry to a cloud
broker. The `mqtt` pack (`policies/packs/ot/mqtt.yaml`) guards MQTT ports, but
there is no example showing how a broker and its bridge fit into a policy.

**What to do.**
- Add `examples/policies/mosquitto.yaml`: include the `mqtt` pack, a rule for
  `/usr/sbin/mosquitto` allowing inbound 1883 from the plant network and
  outbound 8883 to the cloud broker (`dns:`), and `enforceGuards: [mqtt]` with a
  comment explaining what that adds (only named programs may speak MQTT at all).
- Explain in the header why a bridge is an outbound connection from the broker.
- List it in `examples/policies/README.md` and `docs/book/src/examples.md`, and
  update the example count in `nexwarden-policy/src/tests.rs`.

**Done when** it loads, lints clean, and the header explains the design.

## OT pack: Omron FINS

Labels: good first issue, area/ot

**Why.** NexWarden ships guards for eight industrial protocols
(`policies/packs/ot/`). Omron FINS, common on Omron PLCs, is missing.

**What to do.**
- Add `policies/packs/ot/omron-fins.yaml` modelled on `s7comm.yaml`: a guard
  named `omron-fins` on 9600/udp and 9600/tcp, with a description of the
  protocol and the risk (memory area writes, run/stop commands).
- Guards must not share ports with other packs: check the existing ones.
- Update the pack count in `shipped_ot_packs_load` (`nexwarden-policy/src/tests.rs`)
  and the pack table in `docs/OT-SAFETY.md`.
- Add it to the includes of `policies/examples/ot-jump-host.yaml`.

**Done when** `cargo test -p nexwarden-policy` passes and the docs list the pack.

## Lint: note rules that select by user only

Labels: good first issue, area/policy

**Why.** A selector with only `user:` (for example `user: www-data`) matches
every program that user runs: the web server, but also a shell or a downloaded
binary started under that account. That is sometimes intended, but usually a
mistake: `exe:` or `unit:` should narrow it.

**What to do.**
- In `nexwarden-policy/src/lint.rs`, add an **info** finding for rules whose
  selector sets `user` and none of `exe`, `unit`, `image`, `sha256`. Message,
  for example: "selects every program running as user \"www-data\"; add exe or
  unit to narrow it".
- Add a test next to the others, using the `lint_text` helper.
- Document the new finding in docs/POLICY.md, "Validation".

**Done when** the finding appears for user-only selectors, not for others, and
`cargo test -p nexwarden-policy` passes.

## Publish the policy JSON Schema on the documentation site

Labels: good first issue, area/policy, area/docs

**Why.** Editors such as VS Code (with the Red Hat YAML extension) give
completion and validation for YAML files that reference a JSON Schema by URL.
`nexwarden policy schema` prints the schema, but there is no stable URL to point
at.

**What to do.**
- In `xtask/src/book.rs`, after `mdbook build`, write
  `nexwarden_policy::policy_schema()` and `rule_pack_schema()` as pretty JSON to
  `docs/book/book/schema/policy.json` and `docs/book/book/schema/rule-pack.json`.
- Document in docs/POLICY.md how to use them, with the first line of a policy
  file:
  `# yaml-language-server: $schema=https://nexkernelsecurity.github.io/NexWarden/schema/policy.json`
- Add that line to the example policies in `examples/policies/`.

**Done when** `cargo xtask book` produces both files and the docs explain the
editor setup.

## Record the README demo GIF

Labels: good first issue, area/docs

**Why.** The README has a placeholder for a 20-second terminal demo. The script
for it is ready in `docs/demo.tape` (for [vhs](https://github.com/charmbracelet/vhs));
it needs someone with a test VM to record it.

**What to do.**
- On a disposable VM (Ubuntu 24.04 is fine) with NexWarden installed in learn
  mode, `tmux` and `vhs` installed, run `sudo vhs docs/demo.tape`.
- Check the GIF: under 20 seconds, readable, under about 2 MB (tune `Set
  FontSize`, `Width`, `Height` or the sleeps in the tape if needed, and commit
  those changes too).
- Commit `docs/demo.gif` and replace the placeholder block in README.md with the
  image, as the comment there describes.

**Done when** the README shows the demo.

## Translate the Concepts chapters into Arabic

Labels: good first issue, area/docs

**Why.** `docs/ar/` has the README and Getting started in Arabic. Few eBPF
security documents exist in Arabic; the Concepts chapters
(`docs/book/src/concepts/`: identities, modes, policies) are the next most
useful pages.

**What to do.**
- Translate the four files into `docs/ar/concepts.md` (one page), following the
  conventions of `docs/ar/getting-started.md`: prose inside
  `<div dir="rtl" lang="ar">`, code blocks outside it, and each technical term in
  English in parentheses the first time it appears.
- Link it from `docs/ar/README.md` and `docs/ar/getting-started.md`.

**Done when** a native Arabic speaker has reviewed the translation in the PR.

## install.sh: add --verify-only

Labels: good first issue, help wanted

**Why.** `install.sh` downloads a release, verifies its signature and checksum,
then installs it. Some operators want only the first half: verify a release on a
workstation, then move the package to an air-gapped OT host by hand.

**What to do.**
- Add a `--verify-only` flag to `install.sh`: run every download and check as
  today, then copy the verified package and `SHA256SUMS` to the current directory
  instead of installing, and print their paths.
- With `--verify-only`, don't require root.
- Update the help text at the top of the script and docs/INSTALL.md.
- Run `shellcheck install.sh`; test both paths against the latest release in a
  container (`docker run --rm -it ubuntu:24.04`).

**Done when** `sh install.sh --verify-only` leaves a verified package in the
current directory, and a tampered `SHA256SUMS` still makes it fail.
