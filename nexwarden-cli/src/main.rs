// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `nexwarden`: operator CLI for nexwardend (gRPC `nexwarden.v1` over the agent's
//! unix socket). Commands are defined in `cli.rs`; exit codes in [`exit`] and
//! docs/CLI.md.

mod cli;
mod doctor;
mod output;
#[cfg(test)]
mod tests;

use std::{io::Write, path::Path, process::ExitCode};

use clap::Parser as _;
use cli::{Cli, Cmd, DefaultArg, ModeArg, OtCmd, PolicyCmd, VerdictArg};
use nexwarden_api::v1::{self as pb, agent_client::AgentClient};
use nexwarden_policy::{
    diff::diff,
    generate::{Options, generate},
    lint::{Level, lint},
    model::{ApiVersion, DefaultAction, PolicyFile, PolicyKind},
    net::{Direction, Protocol},
    observed::Observed,
};
use output::{Format, Out, Style, duration, time};
use serde_json::json;
use tonic::{Code, Status, transport::Channel};

/// Exit codes (docs/CLI.md).
pub mod exit {
    /// Success.
    pub const OK: u8 = 0;
    /// Any other error.
    pub const ERROR: u8 = 1;
    /// Bad command line (clap).
    pub const USAGE: u8 = 2;
    /// nexwardend not reachable.
    pub const UNREACHABLE: u8 = 3;
    /// Not allowed (socket permissions or the agent's authorisation).
    pub const DENIED: u8 = 4;
    /// Invalid policy or argument.
    pub const INVALID: u8 = 5;
    /// The command worked and found something: diff would block, lint warnings,
    /// doctor failures, a mode dry run that would block traffic.
    pub const FINDINGS: u8 = 6;
}

const DAY_MS: u64 = 86_400_000;

/// An error with its exit code.
#[derive(Debug)]
pub struct Fail {
    /// Exit code.
    pub code: u8,
    /// Message.
    pub msg: String,
}

impl Fail {
    fn new(code: u8, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
        }
    }
}

impl From<anyhow::Error> for Fail {
    fn from(e: anyhow::Error) -> Self {
        Self::new(exit::ERROR, format!("{e:#}"))
    }
}

impl From<std::io::Error> for Fail {
    fn from(e: std::io::Error) -> Self {
        Self::new(exit::ERROR, e.to_string())
    }
}

impl From<serde_json::Error> for Fail {
    fn from(e: serde_json::Error) -> Self {
        Self::new(exit::ERROR, e.to_string())
    }
}

/// An API error as a CLI failure.
fn status(e: Status) -> Fail {
    let code = match e.code() {
        Code::PermissionDenied | Code::Unauthenticated => exit::DENIED,
        Code::InvalidArgument => exit::INVALID,
        Code::Unavailable => exit::UNREACHABLE,
        _ => exit::ERROR,
    };
    let what = match code {
        exit::DENIED => "permission denied: ",
        _ => "",
    };
    Fail::new(code, format!("nexwardend: {what}{}", e.message()))
}

type R<T> = Result<T, Fail>;

async fn client(socket: &Path) -> R<AgentClient<Channel>> {
    nexwarden_api::connect(socket).await.map_err(|e| {
        let mut src: Option<&dyn std::error::Error> = Some(&e);
        while let Some(s) = src {
            if let Some(io) = s.downcast_ref::<std::io::Error>()
                && io.kind() == std::io::ErrorKind::PermissionDenied
            {
                return Fail::new(
                    exit::DENIED,
                    format!(
                        "permission denied on {}: root or the nexwarden group is needed",
                        socket.display()
                    ),
                );
            }
            src = s.source();
        }
        Fail::new(
            exit::UNREACHABLE,
            format!(
                "cannot reach nexwardend at {} (is it running?)",
                socket.display()
            ),
        )
    })
}

fn proto_name(p: u8) -> String {
    Protocol::from_number(p).map_or_else(|| p.to_string(), |p| format!("{p:?}").to_lowercase())
}

fn level_style(_: usize, s: &str) -> Option<Style> {
    match s {
        "fail" => Some(Style::Red),
        "warn" => Some(Style::Yellow),
        "ok" => Some(Style::Green),
        _ => None,
    }
}

fn blocked_rows(lines: &[pb::BlockedFlow]) -> Vec<Vec<String>> {
    lines
        .iter()
        .map(|l| {
            let peer = if l.name.is_empty() {
                l.peer.clone()
            } else {
                format!("{} ({})", l.peer, l.name)
            };
            vec![
                l.count.to_string(),
                time(l.last_ms),
                l.exe.clone(),
                if l.user.is_empty() {
                    "-".into()
                } else {
                    l.user.clone()
                },
                l.direction.clone(),
                l.protocol.clone(),
                peer,
                l.port.to_string(),
            ]
        })
        .collect()
}

const BLOCKED_HEAD: [&str; 8] = [
    "CONNS",
    "LAST SEEN",
    "EXECUTABLE",
    "USER",
    "DIR",
    "PROTO",
    "PEER",
    "PORT",
];

/// A loaded policy as one file (includes resolved), for `policy apply`.
fn flatten(p: &nexwarden_policy::Policy) -> R<String> {
    serde_saphyr::to_string(&policy_file(p)).map_err(|e| Fail::new(exit::ERROR, e.to_string()))
}

/// A loaded policy as a policy file without includes.
fn policy_file(p: &nexwarden_policy::Policy) -> PolicyFile {
    PolicyFile {
        api_version: ApiVersion::V1,
        kind: PolicyKind::Policy,
        metadata: p.metadata.clone(),
        default_action: p.default_action,
        include: Vec::new(),
        guards: p.guards.clone(),
        enforce_guards: p.enforce_guards.clone(),
        rules: p.rules.clone(),
    }
}

/// The output format the command line asks for.
pub fn format_of(cli: &Cli) -> Format {
    if cli.json {
        Format::Json
    } else if cli.yaml {
        Format::Yaml
    } else {
        Format::Human
    }
}

/// An error as printed on stderr: `error: ...`, or with --json / --yaml an object
/// `{error, exit_code}` so automation can read it.
pub fn render_error(format: Format, f: &Fail) -> String {
    let v = json!({ "error": f.msg, "exit_code": f.code });
    match format {
        Format::Human => format!("error: {}\n", f.msg),
        Format::Json => format!("{v}\n"),
        Format::Yaml => {
            serde_saphyr::to_string(&v).unwrap_or_else(|_| format!("error: {}\n", f.msg))
        }
    }
}

fn load_policy(file: &Path) -> R<nexwarden_policy::Policy> {
    nexwarden_policy::load(file).map_err(|e| Fail::new(exit::INVALID, e.to_string()))
}

async fn export(socket: &Path, days: Option<u32>) -> R<Observed> {
    let r = client(socket)
        .await?
        .export(pb::ExportRequest {
            since_days: days.unwrap_or(0),
        })
        .await
        .map_err(status)?;
    Ok(serde_json::from_str(&r.into_inner().observed_json)?)
}

/// Runs a command, writing to `w`. Returns the exit code.
pub async fn run(cli: Cli, w: &mut dyn Write, color: bool) -> R<u8> {
    let format = format_of(&cli);
    let mut o = Out { w, format, color };
    let socket = cli.socket.as_path();
    match cli.cmd {
        Cmd::Status => {
            let s = client(socket)
                .await?
                .status(pb::StatusRequest {})
                .await
                .map_err(status)?
                .into_inner();
            if o.structured(&s)? {
                return Ok(exit::OK);
            }
            let mode = match s.mode.as_str() {
                "enforce" => o.paint("enforce", Style::Red),
                m => m.to_owned(),
            };
            writeln!(
                o.w,
                "nexwardend {}, up {}",
                s.version,
                duration(s.uptime_secs)
            )?;
            writeln!(
                o.w,
                "Mode:       {mode} (from {}), unknown processes: {}",
                s.mode_source, s.unknown_action
            )?;
            if let Some(p) = &s.policy {
                if p.name.is_empty() {
                    writeln!(o.w, "Policy:     none (every process allowed)")?;
                } else {
                    let version = if p.version == 0 {
                        "config file".to_owned()
                    } else {
                        format!("version {}", p.version)
                    };
                    writeln!(
                        o.w,
                        "Policy:     {} ({version}: {}), generation {}, {} kernel entries, {} identities covered",
                        p.name, p.source, p.generation, p.entries, p.covered
                    )?;
                    writeln!(
                        o.w,
                        "            DNS addresses: {} resolved by the agent, {} learned per process",
                        p.dns_resolved, p.dns_learned
                    )?;
                }
                if !p.error.is_empty() {
                    writeln!(
                        o.w,
                        "            {}",
                        o.paint(&format!("last error: {}", p.error), Style::Red)
                    )?;
                }
            }
            if let Some(l) = &s.loss {
                let lost = l.kernel_dropped + l.channel_dropped;
                let text = format!(
                    "Event loss: {} in the kernel ring buffer, {} in the pipeline ({} events read)",
                    l.kernel_dropped, l.channel_dropped, l.events_read
                );
                writeln!(
                    o.w,
                    "{}",
                    if lost > 0 {
                        o.paint(&text, Style::Yellow)
                    } else {
                        text
                    }
                )?;
            }
            writeln!(
                o.w,
                "Programs:   {} attached: {}",
                s.programs.len(),
                s.programs.join(", ")
            )?;
            if let Some(k) = &s.kernel {
                writeln!(o.w, "Kernel:     {}", k.release)?;
                let rows: Vec<Vec<String>> = k
                    .features
                    .iter()
                    .map(|f| {
                        vec![
                            f.name.clone(),
                            if f.available { "yes" } else { "no" }.into(),
                            f.detail.clone(),
                        ]
                    })
                    .collect();
                writeln!(o.w)?;
                o.table(&["FEATURE", "AVAILABLE", "DETAIL"], &rows, |i, s| {
                    match (i, s) {
                        (1, "yes") => Some(Style::Green),
                        (1, _) => Some(Style::Yellow),
                        _ => None,
                    }
                })?;
            }
        }
        Cmd::Mode {
            mode,
            dry_run,
            reset,
        } => {
            let m = match mode {
                Some(ModeArg::Learn) => "learn",
                Some(ModeArg::Audit) => "audit",
                Some(ModeArg::Enforce) => "enforce",
                None => "",
            };
            let r = client(socket)
                .await?
                .set_mode(pb::SetModeRequest {
                    mode: m.into(),
                    dry_run,
                    reset,
                })
                .await
                .map_err(status)?
                .into_inner();
            let blocking = !r.would_block.is_empty();
            if !o.structured(&r)? {
                if r.applied {
                    writeln!(
                        o.w,
                        "Mode: {} -> {}",
                        r.previous,
                        o.paint(&r.mode, Style::Bold)
                    )?;
                } else {
                    writeln!(
                        o.w,
                        "Dry run: the mode would change {} -> {}.",
                        r.previous, r.mode
                    )?;
                }
                if m == "enforce" {
                    if blocking {
                        let title = format!(
                            "Recently observed traffic the installed policy blocks ({} connections):",
                            r.would_block_connections
                        );
                        writeln!(o.w, "{}", o.paint(&title, Style::Yellow))?;
                        o.table(&BLOCKED_HEAD, &blocked_rows(&r.would_block), |_, _| None)?;
                    } else {
                        writeln!(o.w, "Nothing recently observed would be blocked.")?;
                    }
                }
            }
            if dry_run && blocking {
                return Ok(exit::FINDINGS);
            }
        }
        Cmd::Events {
            follow,
            process,
            verdict,
            recent,
        } => {
            let req = pb::EventsRequest {
                follow,
                process: process.unwrap_or_default(),
                verdict: match verdict {
                    Some(VerdictArg::Allow) => "allow".into(),
                    Some(VerdictArg::Deny) => "deny".into(),
                    None => String::new(),
                },
                recent,
            };
            let mut stream = client(socket)
                .await?
                .events(req)
                .await
                .map_err(status)?
                .into_inner();
            if o.format == Format::Human {
                let head = format!(
                    "{:<27} {:<7} {:>7}  {:<32} {:<8} {:<5} {:<40} {}",
                    "TIME", "VERDICT", "PID", "PROCESS", "DIR", "PROTO", "REMOTE", "FLAGS"
                );
                writeln!(o.w, "{}", o.paint(&head, Style::Bold))?;
            }
            while let Some(e) = stream.message().await.map_err(status)? {
                if o.record(&e)? {
                    o.w.flush()?;
                    continue;
                }
                let process = if e.exe.is_empty() {
                    e.comm.clone()
                } else {
                    e.exe.clone()
                };
                let verdict = match e.verdict.as_str() {
                    "deny" => o.paint(&format!("{:<7}", "deny"), Style::Red),
                    v => format!("{v:<7}"),
                };
                let row = format!(
                    "{:<27} {verdict} {:>7}  {:<32} {:<8} {:<5} {:<40} {}",
                    e.time,
                    e.tgid,
                    process,
                    e.direction,
                    e.protocol,
                    e.remote,
                    e.flags.join(",")
                );
                writeln!(o.w, "{}", row.trim_end())?;
                o.w.flush()?;
            }
        }
        Cmd::Procs { since_days } => {
            let r = client(socket)
                .await?
                .procs(pb::ProcsRequest {
                    since_days: since_days.unwrap_or(0),
                })
                .await
                .map_err(status)?
                .into_inner();
            if !o.structured(&r)? {
                let rows: Vec<Vec<String>> = r
                    .identities
                    .iter()
                    .map(|i| {
                        let dash = |s: &str| {
                            if s.is_empty() {
                                "-".to_owned()
                            } else {
                                s.to_owned()
                            }
                        };
                        vec![
                            i.id.to_string(),
                            format!("{}{}", i.exe, if i.partial { " (partial)" } else { "" }),
                            dash(&i.user),
                            dash(if i.image.is_empty() {
                                &i.unit
                            } else {
                                &i.image
                            }),
                            i.flows.to_string(),
                            i.connections.to_string(),
                            time(i.last_seen_ms),
                        ]
                    })
                    .collect();
                o.table(
                    &[
                        "IDENTITY",
                        "EXECUTABLE",
                        "USER",
                        "UNIT/IMAGE",
                        "FLOWS",
                        "CONNS",
                        "LAST SEEN",
                    ],
                    &rows,
                    |_, _| None,
                )?;
            }
        }
        Cmd::Flows {
            identity,
            since_days,
        } => {
            let r = client(socket)
                .await?
                .flows(pb::FlowsRequest {
                    identity,
                    since_days: since_days.unwrap_or(0),
                })
                .await
                .map_err(status)?
                .into_inner();
            if !o.structured(&r)? {
                let rows: Vec<Vec<String>> = r
                    .flows
                    .iter()
                    .map(|f| {
                        vec![
                            f.identity.to_string(),
                            f.exe.clone(),
                            f.direction.clone(),
                            f.protocol.clone(),
                            if f.name.is_empty() {
                                f.peer.clone()
                            } else {
                                format!("{} ({})", f.peer, f.name)
                            },
                            f.port.to_string(),
                            f.count.to_string(),
                            time(f.first_ms),
                            time(f.last_ms),
                        ]
                    })
                    .collect();
                o.table(
                    &[
                        "IDENTITY",
                        "EXECUTABLE",
                        "DIR",
                        "PROTO",
                        "PEER",
                        "PORT",
                        "CONNS",
                        "FIRST SEEN",
                        "LAST SEEN",
                    ],
                    &rows,
                    |_, _| None,
                )?;
            }
        }
        Cmd::Ot(OtCmd::Assets { since_days }) => {
            let r = client(socket)
                .await?
                .ot_assets(pb::OtAssetsRequest {
                    since_days: since_days.unwrap_or(0),
                })
                .await
                .map_err(status)?
                .into_inner();
            if !o.structured(&r)? {
                let list = |v: &[u32]| {
                    let s: Vec<String> = v.iter().map(u32::to_string).collect();
                    if s.is_empty() {
                        "-".into()
                    } else {
                        s.join(",")
                    }
                };
                let rows: Vec<Vec<String>> = r
                    .assets
                    .iter()
                    .map(|a| {
                        vec![
                            a.peer.clone(),
                            a.protocol.clone(),
                            format!("{}/{}", a.port, a.transport),
                            a.direction.clone(),
                            if a.exe.is_empty() {
                                format!("identity {}", a.identity)
                            } else {
                                a.exe.clone()
                            },
                            a.count.to_string(),
                            list(&a.units),
                            list(&a.functions),
                            time(a.first_ms),
                            time(a.last_ms),
                        ]
                    })
                    .collect();
                o.table(
                    &[
                        "PEER",
                        "PROTOCOL",
                        "PORT",
                        "DIR",
                        "PROCESS",
                        "SEEN",
                        "UNITS",
                        "FUNCTIONS",
                        "FIRST SEEN",
                        "LAST SEEN",
                    ],
                    &rows,
                    |_, _| None,
                )?;
            }
        }
        Cmd::Doctor { state_dir, root } => {
            let mut checks = doctor::run(&root, &state_dir, &doctor::RealSys);
            checks.push(agent_check(socket).await);
            return print_doctor(&mut o, &checks);
        }
        Cmd::Policy(p) => return policy(&mut o, socket, p).await,
    }
    Ok(exit::OK)
}

/// Is the agent up and answering this user? Informational (never a failure).
async fn agent_check(socket: &Path) -> doctor::Check {
    let (level, detail, fix) = match client(socket).await {
        Ok(mut c) => match c.status(pb::StatusRequest {}).await {
            Ok(s) => (
                doctor::Level::Ok,
                format!("nexwardend running, mode {}", s.get_ref().mode),
                "",
            ),
            Err(e) => (
                doctor::Level::Warn,
                format!("nexwardend answered: {}", e.message()),
                "run as root or as a member of the nexwarden group",
            ),
        },
        Err(f) if f.code == exit::DENIED => (
            doctor::Level::Warn,
            f.msg,
            "run as root or as a member of the nexwarden group",
        ),
        Err(f) => (doctor::Level::Warn, f.msg, "systemctl start nexwardend"),
    };
    doctor::Check {
        name: "agent",
        level,
        detail,
        fix: fix.into(),
    }
}

fn print_doctor(o: &mut Out<'_>, checks: &[doctor::Check]) -> R<u8> {
    let failed = checks.iter().any(|c| c.level == doctor::Level::Fail);
    if !o.structured(&checks)? {
        let rows: Vec<Vec<String>> = checks
            .iter()
            .map(|c| {
                let level = serde_json::to_value(c.level)
                    .ok()
                    .and_then(|v| v.as_str().map(Into::into))
                    .unwrap_or_default();
                vec![c.name.to_owned(), level, c.detail.clone()]
            })
            .collect();
        o.table(&["CHECK", "RESULT", "DETAIL"], &rows, level_style)?;
        let fixes: Vec<&doctor::Check> = checks.iter().filter(|c| !c.fix.is_empty()).collect();
        if !fixes.is_empty() {
            writeln!(o.w, "\nFixes:")?;
            for c in fixes {
                writeln!(o.w, "  {}: {}", c.name, c.fix)?;
            }
        }
    }
    Ok(if failed { exit::FINDINGS } else { exit::OK })
}

async fn policy(o: &mut Out<'_>, socket: &Path, cmd: PolicyCmd) -> R<u8> {
    match cmd {
        PolicyCmd::Schema { pack } => {
            let s = if pack {
                nexwarden_policy::rule_pack_schema()
            } else {
                nexwarden_policy::policy_schema()
            };
            if !o.structured(&s)? {
                writeln!(o.w, "{}", serde_json::to_string_pretty(&s)?)?;
            }
        }
        PolicyCmd::Validate { file } => {
            let p = load_policy(&file)?;
            let warnings = lint(&p)
                .iter()
                .filter(|f| f.level == Level::Warning)
                .count();
            let v = json!({ "file": file, "valid": true, "name": p.metadata.name, "rules": p.rules.len(), "warnings": warnings });
            if !o.structured(&v)? {
                writeln!(
                    o.w,
                    "{}: ok, policy {:?}, {} rules, {warnings} lint warnings",
                    file.display(),
                    p.metadata.name,
                    p.rules.len()
                )?;
            }
        }
        PolicyCmd::Lint { file } => {
            let p = load_policy(&file)?;
            let findings = lint(&p);
            let warnings = findings
                .iter()
                .filter(|f| f.level == Level::Warning)
                .count();
            let list: Vec<serde_json::Value> = findings
                .iter()
                .map(|f| json!({ "level": if f.level == Level::Warning { "warning" } else { "info" }, "message": f.to_string() }))
                .collect();
            if !o.structured(&json!({ "file": file, "findings": list }))? {
                for f in &findings {
                    let text = format!("{}: {f}", file.display());
                    let st = if f.level == Level::Warning {
                        Style::Yellow
                    } else {
                        Style::Bold
                    };
                    writeln!(o.w, "{}", o.paint(&text, st))?;
                }
                writeln!(
                    o.w,
                    "{}: {} findings, {warnings} warnings",
                    file.display(),
                    findings.len()
                )?;
            }
            if warnings > 0 {
                return Ok(exit::FINDINGS);
            }
        }
        PolicyCmd::Generate {
            since_days,
            name,
            collapse,
            pin_sha256,
            default_action,
            output,
        } => {
            let obs = export(socket, since_days).await?;
            // 0 already means the agent's learn window in `export`; filtering
            // again at `now` would keep only flows seen this millisecond.
            let since_ms = since_days
                .filter(|d| *d > 0)
                .map_or(0, |d| obs.now_ms.saturating_sub(u64::from(d) * DAY_MS));
            let default_action = match default_action {
                DefaultArg::Allow => DefaultAction::Allow,
                DefaultArg::Audit => DefaultAction::Audit,
                DefaultArg::Deny => DefaultAction::Deny,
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
            let generated = nexwarden_policy::from_str(&yaml, "generated policy").map_err(|e| {
                Fail::new(
                    exit::ERROR,
                    format!("generated policy does not validate (bug): {e}"),
                )
            })?;
            match output {
                Some(path) => {
                    std::fs::write(&path, &yaml).map_err(|e| {
                        Fail::new(exit::ERROR, format!("writing {}: {e}", path.display()))
                    })?;
                    let v = json!({ "file": path, "flows": obs.flows.len(), "identities": obs.identities.len() });
                    if !o.structured(&v)? {
                        writeln!(
                            o.w,
                            "wrote {} ({} flows from {} identities)",
                            path.display(),
                            obs.flows.len(),
                            obs.identities.len()
                        )?;
                    }
                }
                // YAML is the policy's own format (with its comments); JSON is the same
                // policy as a JSON object.
                None if o.format == Format::Json => {
                    o.structured(&policy_file(&generated))?;
                }
                None => o.w.write_all(yaml.as_bytes())?,
            }
        }
        PolicyCmd::Diff { file, days, limit } => {
            let policy = load_policy(&file)?;
            let obs = export(socket, days).await?;
            let rep = diff(&policy, &obs, 0);
            let lines = |ls: &[nexwarden_policy::diff::Line]| -> Vec<pb::BlockedFlow> {
                ls.iter()
                    .map(|l| pb::BlockedFlow {
                        exe: l.exe.clone(),
                        user: l.user.clone().unwrap_or_default(),
                        direction: if l.direction == Direction::Inbound {
                            "inbound"
                        } else {
                            "outbound"
                        }
                        .into(),
                        protocol: proto_name(l.protocol),
                        peer: l.peer.to_string(),
                        name: l.name.clone().unwrap_or_default(),
                        port: u32::from(l.port),
                        count: l.count,
                        last_ms: l.last_ms,
                    })
                    .collect()
            };
            let (blocked, audited) = (lines(&rep.blocked), lines(&rep.audited));
            let v = json!({ "file": file, "policy": policy.metadata.name, "would_block": blocked, "blocked_connections": rep.blocked_connections, "audit_only": audited, "allowed": rep.allowed, "unknown_identity": rep.unknown_identity });
            if !o.structured(&v)? {
                writeln!(
                    o.w,
                    "Replayed {} flows observed by nexwardend against {} ({}):",
                    blocked.len() + audited.len() + rep.allowed as usize,
                    file.display(),
                    policy.metadata.name
                )?;
                if blocked.is_empty() {
                    writeln!(o.w, "  nothing would be blocked")?;
                } else {
                    let title = format!(
                        "WOULD BLOCK {} flows ({} connections):",
                        blocked.len(),
                        rep.blocked_connections
                    );
                    writeln!(o.w, "{}", o.paint(&title, Style::Red))?;
                    o.table(
                        &BLOCKED_HEAD,
                        &blocked_rows(&blocked[..blocked.len().min(limit)]),
                        |_, _| None,
                    )?;
                    if blocked.len() > limit {
                        writeln!(o.w, "  ... {} more", blocked.len() - limit)?;
                    }
                }
                if !audited.is_empty() {
                    writeln!(o.w, "AUDIT ONLY {} flows:", audited.len())?;
                    o.table(
                        &BLOCKED_HEAD,
                        &blocked_rows(&audited[..audited.len().min(limit)]),
                        |_, _| None,
                    )?;
                }
                writeln!(
                    o.w,
                    "Allowed: {} flows. Skipped (unknown identity): {}.",
                    rep.allowed, rep.unknown_identity
                )?;
            }
            if !blocked.is_empty() {
                return Ok(exit::FINDINGS);
            }
        }
        PolicyCmd::Apply { file, dry_run } => {
            let p = load_policy(&file)?;
            // Signed (`<file>.minisig` next to it): sent as is, since the signature
            // covers the file's bytes; such a file cannot use `include:`.
            let sig = nexwarden_policy::sign::signature_path(&file);
            let (yaml, signature) = match std::fs::read_to_string(&sig) {
                Ok(signature) => (std::fs::read_to_string(&file)?, signature),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (flatten(&p)?, String::new()),
                Err(e) => {
                    return Err(Fail::new(
                        exit::ERROR,
                        format!("reading {}: {e}", sig.display()),
                    ));
                }
            };
            let r = client(socket)
                .await?
                .apply_policy(pb::ApplyPolicyRequest {
                    yaml,
                    source: file.display().to_string(),
                    dry_run,
                    signature,
                })
                .await
                .map_err(status)?
                .into_inner();
            if !o.structured(&r)? {
                for f in &r.lint {
                    writeln!(
                        o.w,
                        "{}",
                        o.paint(&format!("{}: {f}", file.display()), Style::Yellow)
                    )?;
                }
                let v = r.version.unwrap_or_default();
                if dry_run {
                    writeln!(
                        o.w,
                        "{}: valid on the agent, policy {:?}, {} rules (not installed)",
                        file.display(),
                        v.name,
                        v.rules
                    )?;
                } else {
                    writeln!(
                        o.w,
                        "Applied {} as version {} ({:?}, {} rules), kernel generation {}",
                        file.display(),
                        v.version,
                        v.name,
                        v.rules,
                        r.generation
                    )?;
                }
            }
        }
        PolicyCmd::Rollback { to } => {
            let r = client(socket)
                .await?
                .rollback_policy(pb::RollbackPolicyRequest {
                    to_version: to.unwrap_or(0),
                })
                .await
                .map_err(status)?
                .into_inner();
            if !o.structured(&r)? {
                let v = r.version.unwrap_or_default();
                writeln!(
                    o.w,
                    "Rolled back from version {} to version {} ({:?}), kernel generation {}",
                    r.from_version, v.version, v.name, r.generation
                )?;
            }
        }
        PolicyCmd::List => {
            let r = client(socket)
                .await?
                .list_policies(pb::ListPoliciesRequest {})
                .await
                .map_err(status)?
                .into_inner();
            if !o.structured(&r)? {
                if r.versions.is_empty() {
                    writeln!(
                        o.w,
                        "No policy applied yet (the agent uses policy.path from its config)."
                    )?;
                    return Ok(exit::OK);
                }
                let rows: Vec<Vec<String>> = r
                    .versions
                    .iter()
                    .map(|v| {
                        vec![
                            format!("{}{}", v.version, if v.current { " *" } else { "" }),
                            v.name.clone(),
                            v.rules.to_string(),
                            time(v.applied_ms),
                            v.applied_by.clone(),
                            v.source.clone(),
                            v.sha256.chars().take(12).collect(),
                        ]
                    })
                    .collect();
                o.table(
                    &[
                        "VERSION", "NAME", "RULES", "APPLIED", "BY", "SOURCE", "SHA256",
                    ],
                    &rows,
                    |i, s| (i == 0 && s.ends_with('*')).then_some(Style::Green),
                )?;
                writeln!(o.w, "* = in use")?;
            }
        }
    }
    Ok(exit::OK)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let format = format_of(&cli);
    let mut stdout = std::io::stdout();
    match run(cli, &mut stdout, output::color_enabled(format)).await {
        Ok(code) => ExitCode::from(code),
        Err(f) => {
            let _ = stdout.flush();
            let _ = write!(std::io::stderr(), "{}", render_error(format, &f));
            ExitCode::from(f.code)
        }
    }
}
