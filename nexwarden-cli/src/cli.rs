// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

// Command-line definition of `nexwarden`. Depends on clap and std only: build.rs
// includes this file to generate shell completions and man pages.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

/// NexWarden operator CLI: talks to nexwardend over its API socket.
///
/// Read-only commands need root or membership of the `nexwarden` group; commands
/// that change the agent (mode, policy apply, policy rollback) need root and are
/// recorded in the agent's audit log. Exit codes are listed in docs/CLI.md.
#[derive(Parser)]
#[command(
    name = "nexwarden",
    version,
    about,
    long_about,
    propagate_version = true,
    disable_help_subcommand = true
)]
pub struct Cli {
    /// nexwardend API socket.
    #[arg(long, global = true, default_value = "/run/nexwarden/api.sock")]
    pub socket: PathBuf,
    /// Print JSON (JSON Lines for event streams).
    #[arg(long, global = true, conflicts_with = "yaml")]
    pub json: bool,
    /// Print YAML.
    #[arg(long, global = true)]
    pub yaml: bool,
    /// The command.
    #[command(subcommand)]
    pub cmd: Cmd,
}

/// Commands.
#[derive(Subcommand)]
pub enum Cmd {
    /// Mode, kernel features, attached programs, event loss, uptime, policy.
    Status,
    /// Switch the mode (root). Persists until `--reset`.
    Mode {
        /// New mode.
        #[arg(value_enum, required_unless_present = "reset")]
        mode: Option<ModeArg>,
        /// Only show what would change (for enforce: what recent traffic would be blocked).
        #[arg(long)]
        dry_run: bool,
        /// Go back to agent.mode from the config file.
        #[arg(long, conflicts_with = "mode")]
        reset: bool,
    },
    /// Recent decisions, and with --follow live connection events.
    Events {
        /// Keep printing live events.
        #[arg(short, long)]
        follow: bool,
        /// Only events whose process name or executable contains this.
        #[arg(long, value_name = "X")]
        process: Option<String>,
        /// Only this verdict.
        #[arg(long, value_enum)]
        verdict: Option<VerdictArg>,
        /// Recent decisions to show first.
        #[arg(long, default_value_t = 20)]
        recent: u32,
    },
    /// Identities with their connection counts.
    Procs {
        /// Only connections seen in the last N days.
        #[arg(long)]
        since_days: Option<u32>,
    },
    /// Flows of one identity.
    Flows {
        /// identity_id, or part of the executable path.
        #[arg(long, value_name = "X")]
        identity: String,
        /// Only flows seen in the last N days.
        #[arg(long)]
        since_days: Option<u32>,
    },
    /// Policies: generate, check, apply, roll back.
    #[command(subcommand)]
    Policy(PolicyCmd),
    /// OT/ICS: the passive asset inventory.
    #[command(subcommand)]
    Ot(OtCmd),
    /// Check that this host can run nexwardend, and print fixes.
    Doctor {
        /// State directory whose free space is checked.
        #[arg(long, default_value = "/var/lib/nexwarden")]
        state_dir: PathBuf,
        /// Host root (for testing).
        #[arg(long, default_value = "/", hide = true)]
        root: PathBuf,
    },
}

/// Modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ModeArg {
    /// Allow everything, learn.
    Learn,
    /// Allow everything, flag what the policy would deny.
    Audit,
    /// Deny what the policy does not allow.
    Enforce,
}

/// Verdicts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum VerdictArg {
    /// Allowed.
    Allow,
    /// Denied.
    Deny,
}

/// defaultAction values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum DefaultArg {
    /// Allow.
    Allow,
    /// Allow and flag.
    Audit,
    /// Deny.
    Deny,
}

/// OT commands.
#[derive(Subcommand)]
pub enum OtCmd {
    /// OT peers this host talked to (PLCs, RTUs, brokers): protocol, local
    /// process, first/last seen, Modbus units and function codes.
    Assets {
        /// Only assets seen in the last N days.
        #[arg(long)]
        since_days: Option<u32>,
    },
}

/// Policy commands.
#[derive(Subcommand)]
pub enum PolicyCmd {
    /// Generate a policy from the traffic the agent observed.
    Generate {
        /// Use flows seen in the last N days (default: the agent's learn.window_days).
        #[arg(long)]
        since_days: Option<u32>,
        /// metadata.name.
        #[arg(long, default_value = "learned")]
        name: String,
        /// Hosts of one /24 (or /64) that collapse into the prefix.
        #[arg(long, default_value_t = 4)]
        collapse: usize,
        /// Put each binary's sha256 into its selector (upgrades then need a new policy).
        #[arg(long)]
        pin_sha256: bool,
        /// defaultAction for processes the policy does not select.
        #[arg(long, value_enum, default_value_t = DefaultArg::Deny)]
        default_action: DefaultArg,
        /// Write here instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Parse a policy and its includes (exit 5 if invalid).
    Validate {
        /// Policy file.
        file: PathBuf,
    },
    /// Validate, then report lint findings (exit 6 on warnings).
    Lint {
        /// Policy file.
        file: PathBuf,
    },
    /// Show what a policy would block, replaying recently observed traffic (exit 6 if anything).
    Diff {
        /// Policy file.
        file: PathBuf,
        /// Replay flows seen in the last N days (default: the agent's learn.window_days).
        #[arg(long)]
        days: Option<u32>,
        /// Lines to print per section.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Install a policy (root). The agent keeps the last 10 versions.
    Apply {
        /// Policy file (includes are resolved here).
        file: PathBuf,
        /// Validate on the agent without installing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Go back to the previous applied version, or to --to (root).
    Rollback {
        /// Version to go back to.
        #[arg(long)]
        to: Option<u64>,
    },
    /// Applied versions, newest first.
    List,
    /// Print the JSON Schema of the policy format.
    Schema {
        /// Schema of rule pack files instead.
        #[arg(long)]
        pack: bool,
    },
}
