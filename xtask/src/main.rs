// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Developer task runner: `cargo xtask <command>`.

use std::process::Command;

use anyhow::{Context as _, bail};
use clap::Parser;

/// NexWarden developer tasks.
#[derive(Parser)]
enum Task {
    /// Build only the eBPF object (pinned nightly + bpf-linker), as a fast kernel-side check.
    BuildEbpf {
        /// Build in release mode.
        #[arg(long)]
        release: bool,
    },
    /// Build userspace (the agent build also compiles and embeds the eBPF object).
    Build {
        /// Build in release mode.
        #[arg(long)]
        release: bool,
    },
    /// Build and run nexwardend as root (via sudo -E).
    Run {
        /// Build in release mode.
        #[arg(long)]
        release: bool,
        /// Extra arguments passed to nexwardend.
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Run the unit tests (userspace crates).
    Test,
    /// Run integration tests inside a VM against multiple kernels (not implemented yet).
    VmTest,
}

fn cargo(args: &[&str]) -> anyhow::Result<()> {
    let status = Command::new(env!("CARGO"))
        .args(args)
        .status()
        .context("spawning cargo")?;
    if !status.success() {
        bail!("cargo {} failed: {status}", args.join(" "));
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    match Task::parse() {
        Task::BuildEbpf { release } => {
            let toolchain = format!("+{}", env!("NEXWARDEN_EBPF_TOOLCHAIN"));
            let mut args = vec![
                toolchain.as_str(),
                "build",
                "-p",
                "nexwarden-ebpf",
                "--target",
                "bpfel-unknown-none",
                "-Z",
                "build-std=core",
            ];
            if release {
                args.push("--release");
            }
            // `cargo +toolchain` must be resolved by rustup, not the pinned CARGO path.
            let status = Command::new("cargo")
                .args(&args)
                .status()
                .context("spawning cargo")?;
            if !status.success() {
                bail!("eBPF build failed: {status}");
            }
            Ok(())
        }
        Task::Build { release } => cargo(if release {
            &["build", "--release"]
        } else {
            &["build"]
        }),
        Task::Run { release, args } => {
            cargo(if release {
                &["build", "--release", "-p", "nexwarden-agent"]
            } else {
                &["build", "-p", "nexwarden-agent"]
            })?;
            let profile = if release { "release" } else { "debug" };
            let target = std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "target".into());
            let status = Command::new("sudo")
                .arg("-E")
                .arg(format!("{target}/{profile}/nexwardend"))
                .args(&args)
                .status()
                .context("spawning sudo")?;
            if !status.success() {
                bail!("nexwardend exited: {status}");
            }
            Ok(())
        }
        Task::Test => cargo(&["test"]),
        Task::VmTest => {
            bail!("vm-test is not implemented yet (planned: kernel matrix 5.15 / 6.1 / 6.6+)")
        }
    }
}
