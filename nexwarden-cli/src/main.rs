// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `nexwarden`: operator CLI for the NexWarden agent. No subcommands yet.

use clap::Parser;

/// Operator CLI for the NexWarden agent.
#[derive(Parser)]
#[command(version, about)]
struct Cli {}

fn main() {
    let _cli = Cli::parse();
}
