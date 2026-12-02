// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `nexwarden`: operator CLI.
//!
//! ```text
//! nexwarden policy validate policy.yaml     parse + lint (exit 1 on errors)
//! nexwarden policy schema [--pack]          JSON Schema of policy / rule pack files
//! nexwarden policy generate [-o FILE]       policy from observed traffic (agent API)
//! nexwarden policy diff policy.yaml         what it would block, from observed traffic
//! nexwarden status                          mode, installed policy, metrics
//! ```
//!
//! `generate`, `diff` and `status` ask the running nexwardend over its unix socket.

use std::{
    io::{BufRead as _, BufReader, Write as _},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::ExitCode,
};

use anyhow::{Context as _, bail};
use clap::{Parser, Subcommand, ValueEnum};
use nexwarden_policy::{
    diff::diff,
    generate::{Options, generate, rfc3339},
    lint::{Level, lint},
    model::DefaultAction,
    net::{Direction, Protocol},
    observed::Observed,
};
use serde_json::{Value, json};

const DAY_MS: u64 = 86_400_000;

/// NexWarden operator CLI.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// nexwardend API socket.
    #[arg(long, global = true, default_value = "/run/nexwarden/api.sock")]
    socket: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Policy files.
    #[command(subcommand)]
    Policy(PolicyCmd),
    /// Mode, installed policy and agent metrics.
    Status,
}

#[derive(Clone, Copy, ValueEnum)]
enum Default {
    Allow,
    Audit,
    Deny,
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Parse a policy (and its includes) and run the lint pass.
    Validate {
        /// Policy file.
        file: PathBuf,
    },
    /// Print the JSON Schema of the policy format.
    Schema {
        /// Schema of rule pack files instead.
        #[arg(long)]
        pack: bool,
    },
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
        #[arg(long, value_enum, default_value_t = Default::Deny)]
        default_action: Default,
        /// Write here instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Show what a policy would block, replaying recently observed traffic.
    /// Exits 2 when something would be blocked.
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
}

fn api(socket: &Path, req: &Value) -> anyhow::Result<Value> {
    let mut s = UnixStream::connect(socket).with_context(|| {
        format!(
            "connecting to nexwardend at {} (is it running? are you root?)",
            socket.display()
        )
    })?;
    writeln!(s, "{req}")?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line)?;
    let v: Value = serde_json::from_str(&line).context("bad answer from nexwardend")?;
    if v["ok"] != json!(true) {
        bail!(
            "nexwardend: {}",
            v["error"].as_str().unwrap_or("unknown error")
        );
    }
    Ok(v["data"].clone())
}

fn export(socket: &Path, days: Option<u32>) -> anyhow::Result<Observed> {
    let mut req = json!({ "cmd": "export" });
    if let Some(d) = days {
        req["since_days"] = d.into();
    }
    Ok(serde_json::from_value(api(socket, &req)?)?)
}

fn row(out: &mut impl std::io::Write, c: [&str; 8]) -> std::io::Result<()> {
    writeln!(
        out,
        "  {:>8}  {:<20}  {:<32} {:<10} {:<4} {:<6} {:<28} {}",
        c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]
    )
}

fn proto_name(p: u8) -> String {
    Protocol::from_number(p).map_or_else(|| p.to_string(), |p| format!("{p:?}").to_lowercase())
}

fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    let mut out = std::io::stdout().lock();
    match cli.cmd {
        Cmd::Status => {
            writeln!(
                out,
                "{}",
                serde_json::to_string_pretty(&api(&cli.socket, &json!({ "cmd": "status" }))?)?
            )?;
        }
        Cmd::Policy(PolicyCmd::Schema { pack }) => {
            let s = if pack {
                nexwarden_policy::rule_pack_schema()
            } else {
                nexwarden_policy::policy_schema()
            };
            writeln!(out, "{}", serde_json::to_string_pretty(&s)?)?;
        }
        Cmd::Policy(PolicyCmd::Validate { file }) => {
            let p = match nexwarden_policy::load(&file) {
                Ok(p) => p,
                Err(e) => {
                    writeln!(out, "error: {e}")?;
                    return Ok(ExitCode::from(1));
                }
            };
            let findings = lint(&p);
            for f in &findings {
                writeln!(out, "{}: {f}", file.display())?;
            }
            let warnings = findings
                .iter()
                .filter(|f| f.level == Level::Warning)
                .count();
            writeln!(
                out,
                "{}: ok, policy {:?}, {} rules, {warnings} warnings",
                file.display(),
                p.metadata.name,
                p.rules.len()
            )?;
        }
        Cmd::Policy(PolicyCmd::Generate {
            since_days,
            name,
            collapse,
            pin_sha256,
            default_action,
            output,
        }) => {
            let obs = export(&cli.socket, since_days)?;
            let since_ms =
                since_days.map_or(0, |d| obs.now_ms.saturating_sub(u64::from(d) * DAY_MS));
            let default_action = match default_action {
                Default::Allow => DefaultAction::Allow,
                Default::Audit => DefaultAction::Audit,
                Default::Deny => DefaultAction::Deny,
            };
            let yaml = generate(
                &obs,
                &Options {
                    name,
                    since_ms,
                    collapse_hosts: collapse.max(1),
                    pin_sha256,
                    default_action,
                },
            );
            // Never hand out something that does not load.
            nexwarden_policy::from_str(&yaml, "generated policy")
                .context("generated policy does not validate (bug)")?;
            match output {
                Some(path) => {
                    std::fs::write(&path, &yaml)
                        .with_context(|| format!("writing {}", path.display()))?;
                    writeln!(
                        out,
                        "wrote {} ({} flows from {} identities)",
                        path.display(),
                        obs.flows.len(),
                        obs.identities.len()
                    )?;
                }
                None => out.write_all(yaml.as_bytes())?,
            }
        }
        Cmd::Policy(PolicyCmd::Diff { file, days, limit }) => {
            let policy = nexwarden_policy::load(&file)?;
            let obs = export(&cli.socket, days)?;
            let rep = diff(&policy, &obs, 0);
            let table = |out: &mut std::io::StdoutLock<'_>,
                         title: &str,
                         lines: &[nexwarden_policy::diff::Line]|
             -> std::io::Result<()> {
                writeln!(out, "{title}")?;
                row(
                    out,
                    [
                        "CONNS",
                        "LAST SEEN",
                        "EXECUTABLE",
                        "USER",
                        "DIR",
                        "PROTO",
                        "PEER",
                        "PORT",
                    ],
                )?;
                for l in lines.iter().take(limit) {
                    let dir = if l.direction == Direction::Inbound {
                        "in"
                    } else {
                        "out"
                    };
                    let peer = match &l.name {
                        Some(n) => format!("{} ({n})", l.peer),
                        None => l.peer.to_string(),
                    };
                    row(
                        out,
                        [
                            &l.count.to_string(),
                            &rfc3339(l.last_ms),
                            &l.exe,
                            l.user.as_deref().unwrap_or("-"),
                            dir,
                            &proto_name(l.protocol),
                            &peer,
                            &l.port.to_string(),
                        ],
                    )?;
                }
                if lines.len() > limit {
                    writeln!(out, "  ... {} more", lines.len() - limit)?;
                }
                Ok(())
            };
            writeln!(
                out,
                "Replayed {} flows observed by nexwardend against {} ({}):",
                rep.blocked.len() + rep.audited.len() + rep.allowed as usize,
                file.display(),
                policy.metadata.name
            )?;
            if rep.blocked.is_empty() {
                writeln!(out, "  nothing would be blocked")?;
            } else {
                table(
                    &mut out,
                    &format!(
                        "WOULD BLOCK {} flows ({} connections):",
                        rep.blocked.len(),
                        rep.blocked_connections
                    ),
                    &rep.blocked,
                )?;
            }
            if !rep.audited.is_empty() {
                table(
                    &mut out,
                    &format!("AUDIT ONLY {} flows:", rep.audited.len()),
                    &rep.audited,
                )?;
            }
            writeln!(
                out,
                "Allowed: {} flows. Skipped (unknown identity): {}.",
                rep.allowed, rep.unknown_identity
            )?;
            if !rep.blocked.is_empty() {
                return Ok(ExitCode::from(2));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "error: {e:#}");
            ExitCode::from(1)
        }
    }
}
