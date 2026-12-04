#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NEXKERNEL
#
# Runs nexwardend for the OT lab (README.md): enforce mode with policy.yaml,
# Modbus events and decisions written to /tmp/nexwarden-otlab/events.jsonl.
# NEXWARDEND overrides the binary (default: target/release/nexwardend).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
agent=${NEXWARDEND:-$here/../../target/release/nexwardend}
lab=/tmp/nexwarden-otlab
mkdir -p "$lab"
cat > "$lab/config.toml" <<EOF
[agent]
mode = "enforce"
state_dir = "$lab/state"
pin_dir = "/sys/fs/bpf/nexwarden-otlab"
[policy]
path = "$here/policy.yaml"
[api]
socket = "$lab/api.sock"
[[sink.file]]
name = "ot-lab"
path = "$lab/events.jsonl"
events = ["modbus", "decision"]
flush_ms = 100
EOF
echo "nexwardend: enforce mode, policy $here/policy.yaml"
echo "events:     tail -f $lab/events.jsonl"
echo "inventory:  sudo nexwarden --socket $lab/api.sock ot assets"
exec sudo "$agent" --config "$lab/config.toml"
