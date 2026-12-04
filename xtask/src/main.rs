// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Developer task runner: `cargo xtask <command>`.

#[cfg(target_os = "linux")]
mod integration;
#[cfg(target_os = "linux")]
mod otlab;
#[cfg(target_os = "linux")]
mod vm;

use std::{
    path::{Path, PathBuf},
    process::Command,
};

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
    /// Replay 1M synthetic events through the nexwardend pipeline and check memory stays flat.
    Soak,
    /// Kernel integration test on this host (root; use a VM or privileged container).
    IntegrationTest {
        /// Skip building nexwardend.
        #[arg(long)]
        no_build: bool,
        /// nexwardend binary (default: <target>/debug/nexwardend).
        #[arg(long)]
        agent: Option<PathBuf>,
        /// nexwarden CLI binary (default: next to the agent).
        #[arg(long)]
        cli: Option<PathBuf>,
    },
    /// End-to-end test with the docker OT lab (examples/ot-lab): root and docker.
    OtLabTest {
        /// Skip building nexwardend.
        #[arg(long)]
        no_build: bool,
        /// nexwardend binary (default: <target>/debug/nexwardend).
        #[arg(long)]
        agent: Option<PathBuf>,
        /// nexwarden CLI binary (default: next to the agent).
        #[arg(long)]
        cli: Option<PathBuf>,
    },
    /// Run integration-test inside a QEMU guest (default: Ubuntu 22.04, kernel 5.15).
    VmTest {
        /// Cloud image URL (qcow2) whose directory serves SHA256SUMS. The default,
        /// Ubuntu 22.04 LTS, ships the 5.15 GA kernel with BTF and cgroup v2.
        #[arg(
            long,
            default_value = "https://cloud-images.ubuntu.com/releases/jammy/release/ubuntu-22.04-server-cloudimg-amd64.img"
        )]
        image: String,
        /// Overall timeout in seconds (boot + test).
        #[arg(long, default_value_t = 600)]
        timeout: u64,
        /// Skip building the static guest binaries.
        #[arg(long)]
        no_build: bool,
    },
}

fn target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../target"))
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
            let target = target_dir().display().to_string();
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
        Task::Soak => cargo(&[
            "test",
            "--release",
            "-p",
            "nexwarden-agent",
            "soak",
            "--",
            "--ignored",
            "--nocapture",
        ]),
        Task::IntegrationTest {
            no_build,
            agent,
            cli,
        } => {
            if !no_build {
                cargo(&["build", "-p", "nexwarden-agent", "-p", "nexwarden-cli"])?;
            }
            let agent = agent.unwrap_or_else(|| target_dir().join("debug/nexwardend"));
            let cli = cli.unwrap_or_else(|| agent.with_file_name("nexwarden"));
            #[cfg(target_os = "linux")]
            return integration::run(&agent, &cli);
            #[cfg(not(target_os = "linux"))]
            bail!(
                "integration-test needs Linux (agent: {}, cli: {})",
                agent.display(),
                cli.display()
            )
        }
        Task::OtLabTest {
            no_build,
            agent,
            cli,
        } => {
            if !no_build {
                cargo(&["build", "-p", "nexwarden-agent", "-p", "nexwarden-cli"])?;
            }
            let agent = agent.unwrap_or_else(|| target_dir().join("debug/nexwardend"));
            let cli = cli.unwrap_or_else(|| agent.with_file_name("nexwarden"));
            #[cfg(target_os = "linux")]
            return otlab::run(&agent, &cli);
            #[cfg(not(target_os = "linux"))]
            bail!(
                "ot-lab-test needs Linux (agent: {}, cli: {})",
                agent.display(),
                cli.display()
            )
        }
        Task::VmTest {
            image,
            timeout,
            no_build,
        } => {
            #[cfg(target_os = "linux")]
            {
                if !no_build {
                    let t = vm::MUSL;
                    cargo(&[
                        "build",
                        "--release",
                        "--target",
                        t,
                        "-p",
                        "nexwarden-agent",
                        "-p",
                        "nexwarden-cli",
                        "-p",
                        "xtask",
                    ])?;
                }
                vm::vm_test(&vm::Opts {
                    image,
                    timeout: std::time::Duration::from_secs(timeout),
                    bins: target_dir().join(vm::MUSL).join("release"),
                    dir: target_dir().join("vm"),
                })
            }
            #[cfg(not(target_os = "linux"))]
            bail!(
                "vm-test needs a Linux host (image {image}, timeout {timeout}s, no_build {no_build})"
            )
        }
    }
}
