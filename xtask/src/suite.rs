// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `cargo xtask test --all` and the tasks CI shares with it: coverage, fuzzing and
//! the benchmark. Every CI job calls one of these, so a failure reproduces locally
//! with the same command (docs/TESTING.md).

use std::{
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

use anyhow::{Context as _, bail, ensure};

use crate::{matrix, target_dir, workspace};

/// Options of `test --all`.
pub struct Opts {
    /// Groups to skip.
    pub skip: Vec<String>,
    /// Seconds per fuzz target.
    pub fuzz_secs: u64,
    /// Kernel targets (empty: all).
    pub kernels: Vec<String>,
}

const GROUPS: [&str; 7] = [
    "static", "unit", "coverage", "fuzz", "kernels", "e2e", "bench",
];

/// Userspace crates measured by coverage.
const COVERED: [&str; 5] = [
    "nexwarden-agent",
    "nexwarden-api",
    "nexwarden-cli",
    "nexwarden-common",
    "nexwarden-policy",
];

/// Fuzz targets with their maximum input length.
const FUZZ: [(&str, u32); 4] = [
    ("mbap", 512),
    ("policy", 4096),
    ("event", 4096),
    ("config", 4096),
];

fn status(cmd: &mut Command) -> anyhow::Result<()> {
    let s = cmd.status().with_context(|| format!("spawning {cmd:?}"))?;
    ensure!(s.success(), "{cmd:?} failed: {s}");
    Ok(())
}

/// `cargo` through rustup, so `+toolchain` and rust-toolchain.toml work.
fn cargo(args: &[&str]) -> Command {
    let mut c = Command::new("cargo");
    c.args(args).current_dir(workspace());
    c
}

/// cargo-llvm-cov with the eBPF object left out: its compiler wrapper would
/// instrument the kernel-side build too (no profiler runtime for BPF), and no
/// unit test loads the object.
fn llvm_cov(args: &[&str]) -> Command {
    let mut c = cargo(&["llvm-cov"]);
    c.args(args).env("AYA_BUILD_SKIP", "1");
    c
}

/// This xtask binary with `args` (what `cargo xtask <args>` runs).
fn xtask(args: &[&str]) -> anyhow::Result<Command> {
    let mut c = Command::new(std::env::current_exe()?);
    c.args(args).current_dir(workspace());
    Ok(c)
}

fn have(cmd: &[&str]) -> bool {
    Command::new(cmd[0])
        .args(&cmd[1..])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Runs every group not skipped, keeps going after a failure, prints a summary.
pub fn all(o: &Opts) -> anyhow::Result<()> {
    if let Some(bad) = o.skip.iter().find(|g| !GROUPS.contains(&g.as_str())) {
        bail!("unknown group {bad}; groups: {}", GROUPS.join(", "));
    }
    let kernels: Vec<&str> = if o.kernels.is_empty() {
        matrix::TARGETS.iter().map(|t| t.name).collect()
    } else {
        o.kernels.iter().map(String::as_str).collect()
    };
    type Step<'a> = (
        &'static str,
        String,
        Box<dyn Fn() -> anyhow::Result<()> + 'a>,
    );
    let mut steps: Vec<Step> = vec![
        (
            "static",
            "fmt".into(),
            Box::new(|| status(&mut cargo(&["fmt", "--all", "--check"]))),
        ),
        (
            "static",
            "clippy".into(),
            Box::new(|| {
                status(&mut cargo(&[
                    "clippy",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ]))
            }),
        ),
        (
            "static",
            "doc".into(),
            Box::new(|| {
                let mut args = vec!["doc", "--no-deps"];
                for c in COVERED {
                    args.extend(["-p", c]);
                }
                status(cargo(&args).env("RUSTDOCFLAGS", "-D warnings"))
            }),
        ),
        (
            "static",
            "build-ebpf".into(),
            Box::new(|| status(&mut xtask(&["build-ebpf", "--release"])?)),
        ),
        (
            "static",
            "cargo-deny".into(),
            Box::new(|| status(&mut cargo(&["deny", "check"]))),
        ),
        (
            "static",
            "cargo-audit".into(),
            Box::new(|| status(&mut cargo(&["audit"]))),
        ),
        (
            "static",
            "changelog".into(),
            Box::new(|| status(&mut xtask(&["changelog-check"])?)),
        ),
        (
            "unit",
            "test".into(),
            Box::new(|| status(&mut cargo(&["test"]))),
        ),
        (
            "unit",
            "soak".into(),
            Box::new(|| status(&mut xtask(&["soak"])?)),
        ),
        ("coverage", "coverage".into(), Box::new(|| coverage(80.0))),
        ("fuzz", "fuzz".into(), Box::new(|| fuzz(o.fuzz_secs, &[]))),
    ];
    if !o.skip.iter().any(|g| g == "kernels") {
        // One static build for every guest.
        steps.push((
            "kernels",
            "musl build".into(),
            Box::new(|| {
                status(&mut cargo(&[
                    "build",
                    "--release",
                    "--target",
                    "x86_64-unknown-linux-musl",
                    "-p",
                    "nexwarden-agent",
                    "-p",
                    "nexwarden-cli",
                    "-p",
                    "xtask",
                ]))
            }),
        ));
        for k in &kernels {
            let k = (*k).to_owned();
            steps.push((
                "kernels",
                format!("kernel-test {k}"),
                Box::new(move || status(&mut xtask(&["kernel-test", &k, "--no-build"])?)),
            ));
        }
        let out = target_dir().join("compat/COMPATIBILITY.md");
        steps.push((
            "kernels",
            "compat-report".into(),
            Box::new(move || {
                status(xtask(&["compat-report", "--out"])?.arg(&out))?;
                println!(
                    "compatibility table: {} (CI publishes docs/COMPATIBILITY.md)",
                    out.display()
                );
                Ok(())
            }),
        ));
    }
    steps.push((
        "e2e",
        "ot-lab-test".into(),
        Box::new(|| status(&mut xtask(&["ot-lab-test"])?)),
    ));
    steps.push((
        "bench",
        "bench vs origin/main".into(),
        Box::new(|| bench(Some("origin/main"), 10.0, false, "audit,enforce")),
    ));

    let mut results = Vec::new();
    for (group, name, f) in steps
        .iter()
        .filter(|(g, _, _)| !o.skip.iter().any(|s| s == g))
    {
        println!("\n=== [{group}] {name}");
        let t = Instant::now();
        let r = f();
        if let Err(e) = &r {
            println!("=== [{group}] {name} FAILED: {e:#}");
        }
        results.push((*group, name.clone(), r.is_ok(), t.elapsed()));
    }
    println!("\n=== summary");
    for (group, name, ok, took) in &results {
        println!(
            "{} [{group}] {name} ({:.0?})",
            if *ok { "ok  " } else { "FAIL" },
            took
        );
    }
    let failed = results.iter().filter(|r| !r.2).count();
    ensure!(failed == 0, "{failed} of {} steps failed", results.len());
    Ok(())
}

/// Line coverage of the userspace crates; fails if nexwarden-policy is under `min_policy` %.
pub fn coverage(min_policy: f64) -> anyhow::Result<()> {
    ensure!(
        have(&["cargo", "llvm-cov", "--version"]),
        "cargo-llvm-cov missing: cargo install cargo-llvm-cov --locked && rustup component add llvm-tools-preview"
    );
    let dir = target_dir().join("coverage");
    std::fs::create_dir_all(&dir)?;
    let mut args = vec!["--no-report"];
    for c in COVERED {
        args.extend(["-p", c]);
    }
    status(&mut llvm_cov(&args))?;
    let lcov = dir.join("lcov.info");
    let summary = dir.join("summary.json");
    status(llvm_cov(&["report", "--lcov", "--output-path"]).arg(&lcov))?;
    status(llvm_cov(&["report", "--html", "--output-dir"]).arg(&dir))?;
    status(llvm_cov(&["report", "--json", "--summary-only", "--output-path"]).arg(&summary))?;

    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&summary)?)?;
    let mut per: std::collections::BTreeMap<&str, (u64, u64)> = Default::default();
    for f in v["data"][0]["files"].as_array().into_iter().flatten() {
        let name = f["filename"].as_str().unwrap_or_default();
        let Some(krate) = COVERED.iter().find(|c| name.contains(&format!("/{c}/"))) else {
            continue;
        };
        let e = per.entry(krate).or_default();
        e.0 += f["summary"]["lines"]["covered"].as_u64().unwrap_or(0);
        e.1 += f["summary"]["lines"]["count"].as_u64().unwrap_or(0);
    }
    let pct = |(c, n): (u64, u64)| {
        if n == 0 {
            0.0
        } else {
            c as f64 * 100.0 / n as f64
        }
    };
    let mut md = String::from("| Crate | Lines covered | Lines | Coverage |\n|---|---|---|---|\n");
    for (k, v) in &per {
        md.push_str(&format!("| {k} | {} | {} | {:.1}% |\n", v.0, v.1, pct(*v)));
    }
    std::fs::write(dir.join("summary.md"), &md)?;
    print!("{md}");
    println!("HTML report: {}", dir.join("html/index.html").display());
    let policy = pct(per.get("nexwarden-policy").copied().unwrap_or_default());
    ensure!(
        policy >= min_policy,
        "nexwarden-policy line coverage {policy:.1}% is under {min_policy}%"
    );
    Ok(())
}

fn yaml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            yaml_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "yaml") {
            out.push(p);
        }
    }
}

/// Seeds the corpora from the repository and runs each target for `secs`.
pub fn fuzz(secs: u64, targets: &[String]) -> anyhow::Result<()> {
    ensure!(
        have(&["cargo", "fuzz", "--version"]),
        "cargo-fuzz missing: cargo install cargo-fuzz --locked"
    );
    let root = workspace();
    let corpus = root.join("fuzz/corpus");
    std::fs::create_dir_all(corpus.join("policy"))?;
    std::fs::create_dir_all(corpus.join("config"))?;
    let mut yamls = Vec::new();
    yaml_files(&root.join("policies"), &mut yamls);
    yaml_files(&root.join("examples"), &mut yamls);
    yaml_files(&root.join("nexwarden-policy/testdata"), &mut yamls);
    for y in yamls {
        let rel = y
            .strip_prefix(&root)
            .unwrap_or(&y)
            .to_string_lossy()
            .replace(['/', '\\'], "_");
        std::fs::copy(&y, corpus.join("policy").join(rel))?;
    }
    let config_md = std::fs::read_to_string(root.join("docs/CONFIG.md"))?;
    if let Some(toml) = config_md
        .split_once("```toml\n")
        .and_then(|(_, rest)| rest.split_once("```").map(|(t, _)| t))
    {
        std::fs::write(corpus.join("config/full.toml"), toml)?;
    }
    let nightly = format!("+{}", env!("NEXWARDEN_EBPF_TOOLCHAIN"));
    for (t, max_len) in FUZZ {
        if !targets.is_empty() && !targets.iter().any(|x| x == t) {
            continue;
        }
        println!("fuzz: {t} for {secs}s");
        status(
            Command::new("cargo")
                // A prebuilt (musl) cargo-fuzz would default to its own target.
                .args([nightly.as_str(), "fuzz", "run", "--target", "x86_64-unknown-linux-gnu", t, "--"])
                .arg(format!("-max_total_time={secs}"))
                .arg(format!("-max_len={max_len}"))
                .current_dir(root.join("fuzz"))
                .env("AYA_BUILD_SKIP", "1"),
        )
        .with_context(|| format!("fuzz target {t} (crashes in fuzz/artifacts/{t})"))?;
    }
    Ok(())
}

/// Builds the agents and runs the harness as root; with `base`, measures that ref's
/// agent interleaved and fails on a regression.
pub fn bench(
    base: Option<&str>,
    max_regression: f64,
    quick: bool,
    modes: &str,
) -> anyhow::Result<()> {
    status(&mut cargo(&[
        "build",
        "--release",
        "-p",
        "nexwarden-agent",
        "-p",
        "nexwarden-bench",
    ]))?;
    let target = std::fs::canonicalize(target_dir())?;
    let out = target.join("bench");
    std::fs::create_dir_all(&out)?;
    let mut agents = vec![format!(
        "head={}",
        target.join("release/nexwardend").display()
    )];
    let worktree = out.join("base-src");
    if let Some(base) = base {
        let _ = Command::new("git")
            .args(["worktree", "remove", "--force"])
            .arg(&worktree)
            .current_dir(workspace())
            .status();
        status(
            Command::new("git")
                .args(["worktree", "add", "--force", "--detach"])
                .arg(&worktree)
                .arg(base)
                .current_dir(workspace()),
        )?;
        let base_target = out.join("base-target");
        status(
            Command::new("cargo")
                .args(["build", "--release", "-p", "nexwarden-agent"])
                .current_dir(&worktree)
                .env("CARGO_TARGET_DIR", &base_target),
        )?;
        agents.push(format!(
            "base={}",
            base_target.join("release/nexwardend").display()
        ));
    }
    let results = out.join("results.json");
    let bin = target.join("release/nexwarden-bench");
    let mut args: Vec<String> = vec!["run".into()];
    for a in &agents {
        args.extend(["--agent".into(), a.clone()]);
    }
    args.extend(["--out".into(), results.display().to_string()]);
    args.extend(["--modes".into(), modes.to_owned()]);
    if quick {
        args.extend(["--rounds", "1", "--secs", "5"].map(String::from));
    } else if base.is_some() {
        // The gate needs every head round worse than every base round: with 5
        // rounds, an unchanged agent orders that way by chance 1 time in 252.
        args.extend(["--rounds", "5"].map(String::from));
    }
    let root = String::from_utf8(Command::new("id").arg("-u").output()?.stdout)?.trim() == "0";
    let mut run = if root {
        Command::new(&bin)
    } else {
        let mut c = Command::new("sudo");
        c.arg("-E").arg(&bin);
        c
    };
    status(run.args(&args))?;
    let md = Command::new(&bin).arg("report").arg(&results).output()?;
    std::fs::write(out.join("results.md"), &md.stdout)?;
    println!("results: {} and results.md", results.display());
    if base.is_some() {
        let _ = Command::new("git")
            .args(["worktree", "remove", "--force"])
            .arg(&worktree)
            .current_dir(workspace())
            .status();
        status(
            Command::new(&bin)
                .arg("compare")
                .arg(&results)
                .arg(format!("--max-regression={max_regression}")),
        )?;
    }
    Ok(())
}
