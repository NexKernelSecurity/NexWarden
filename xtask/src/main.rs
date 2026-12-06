// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Developer task runner: `cargo xtask <command>`.

mod book;
mod changelog;
mod compat;
#[cfg(target_os = "linux")]
mod dist;
#[cfg(target_os = "linux")]
mod integration;
#[cfg(target_os = "linux")]
mod lvh;
mod matrix;
#[cfg(target_os = "linux")]
mod otlab;
mod suite;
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
    /// Run the unit tests (userspace crates); with --all, every check CI runs.
    Test {
        /// Everything: static checks, unit tests, soak, coverage, fuzzing, the kernel
        /// matrix in VMs, the OT lab end to end and the benchmark (see docs/TESTING.md).
        #[arg(long)]
        all: bool,
        /// With --all: skip a group (static, unit, coverage, fuzz, kernels, e2e, bench).
        #[arg(long, value_delimiter = ',')]
        skip: Vec<String>,
        /// With --all: seconds per fuzz target.
        #[arg(long, default_value_t = 60)]
        fuzz_secs: u64,
        /// With --all: kernel targets to run (default: the whole matrix).
        #[arg(long, value_delimiter = ',')]
        kernels: Vec<String>,
    },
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
        /// Run only this phase (repeatable): attribution, alerts, enforcement,
        /// learn-generate-enforce, dns, control-plane.
        #[arg(long = "phase")]
        phases: Vec<String>,
        /// Write a JSON compatibility report (kernel, features, per-phase results).
        #[arg(long)]
        report: Option<PathBuf>,
        /// Platform name in the report.
        #[arg(long, default_value = "local")]
        label: String,
    },
    /// Run the integration suite on one platform of the kernel matrix
    /// (xtask/src/matrix.rs) in a VM: an upstream kernel (little-vm-helper) or a
    /// distro cloud image.
    KernelTest {
        /// Target name, e.g. linux-6.1 or ubuntu-24.04.
        target: String,
        /// Report path (default: <target dir>/compat/<target>.json).
        #[arg(long)]
        report: Option<PathBuf>,
        /// Overall timeout in seconds.
        #[arg(long, default_value_t = 1500)]
        timeout: u64,
        /// Skip building the static guest binaries.
        #[arg(long)]
        no_build: bool,
    },
    /// Render docs/COMPATIBILITY.md from kernel-test reports.
    CompatReport {
        /// Directory with <target>.json reports.
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Output file.
        #[arg(long, default_value = "docs/COMPATIBILITY.md")]
        out: PathBuf,
    },
    /// Benchmark (bench/, docs/PERFORMANCE.md): connect() latency, CPU and memory
    /// with and without nexwardend. Root; loads the agent on this host.
    Bench {
        /// Also measure this git ref's agent, interleaved, and fail on a regression
        /// over --max-regression (e.g. origin/main).
        #[arg(long)]
        base: Option<String>,
        /// Allowed regression against --base, in percent.
        #[arg(long, default_value_t = 10.0)]
        max_regression: f64,
        /// Quick run (1 round, 5 s steps): for trying the harness, not for numbers.
        #[arg(long)]
        quick: bool,
        /// Agent modes to measure (enforce needs the initial PID namespace: not WSL2).
        #[arg(long, default_value = "audit,enforce")]
        modes: String,
    },
    /// Line coverage of the userspace crates (cargo-llvm-cov): lcov + HTML in
    /// <target dir>/coverage, failing if nexwarden-policy is under --min-policy %.
    Coverage {
        /// Minimum line coverage of nexwarden-policy.
        #[arg(long, default_value_t = 80.0)]
        min_policy: f64,
    },
    /// Run the cargo-fuzz targets (nightly), with corpora seeded from the repo.
    Fuzz {
        /// Seconds per target.
        #[arg(long, default_value_t = 60)]
        secs: u64,
        /// Targets (default: all).
        targets: Vec<String>,
    },
    /// Release artifacts (static binaries, tarball, .deb, .rpm) in <target>/dist/;
    /// needs cargo-zigbuild, zig, cargo-deb and cargo-generate-rpm (docs/RELEASING.md).
    Dist {
        /// Rust targets (default: x86_64 and aarch64 musl).
        targets: Vec<String>,
    },
    /// Build the documentation site (docs/book) with mdBook, regenerating its
    /// policy reference from the JSON Schema first.
    Book,
    /// Fail if user-visible code changed since --base without a CHANGELOG.md entry.
    ChangelogCheck {
        /// Git ref to diff against.
        #[arg(long, default_value = "origin/main")]
        base: String,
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

/// The repository root.
fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// Static (musl) builds of the binaries a VM guest runs.
#[cfg(target_os = "linux")]
fn build_musl() -> anyhow::Result<()> {
    cargo(&[
        "build",
        "--release",
        "--target",
        vm::MUSL,
        "-p",
        "nexwarden-agent",
        "-p",
        "nexwarden-cli",
        "-p",
        "xtask",
    ])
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
        Task::Test {
            all,
            skip,
            fuzz_secs,
            kernels,
        } => {
            if all {
                suite::all(&suite::Opts {
                    skip,
                    fuzz_secs,
                    kernels,
                })
            } else {
                cargo(&["test"])
            }
        }
        Task::KernelTest {
            target,
            report,
            timeout,
            no_build,
        } => {
            let t = matrix::find(&target)?;
            let report = report
                .unwrap_or_else(|| target_dir().join("compat").join(format!("{target}.json")));
            #[cfg(target_os = "linux")]
            {
                if !no_build {
                    build_musl()?;
                }
                let bins = target_dir().join(vm::MUSL).join("release");
                let timeout = std::time::Duration::from_secs(timeout);
                match t.boot {
                    matrix::Boot::Cloud(image) => vm::vm_test(&vm::Opts {
                        image: image.to_owned(),
                        timeout,
                        bins,
                        dir: target_dir().join("vm"),
                        label: t.label.to_owned(),
                        report: Some(report),
                    }),
                    matrix::Boot::Lvh(tag) => {
                        let root = std::fs::canonicalize(workspace())?;
                        // The guest reaches binaries and report through /host = the repo.
                        let report = std::path::absolute(&report)?;
                        lvh::run(
                            tag,
                            t.label,
                            &root,
                            &std::fs::canonicalize(bins)?,
                            &report,
                            timeout,
                        )
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            bail!(
                "kernel-test needs a Linux host ({} -> {}, timeout {timeout}s, no_build {no_build})",
                t.name,
                report.display()
            )
        }
        Task::CompatReport { dir, out } => {
            let dir = dir.unwrap_or_else(|| target_dir().join("compat"));
            let url = match (
                std::env::var("GITHUB_SERVER_URL"),
                std::env::var("GITHUB_REPOSITORY"),
                std::env::var("GITHUB_RUN_ID"),
            ) {
                (Ok(s), Ok(r), Ok(id)) => Some(format!("{s}/{r}/actions/runs/{id}")),
                _ => None,
            };
            let date = String::from_utf8(
                Command::new("date")
                    .args(["-u", "+%Y-%m-%d"])
                    .output()?
                    .stdout,
            )?;
            let md = compat::render(&dir, url.as_deref(), date.trim())?;
            std::fs::write(&out, md).with_context(|| format!("writing {}", out.display()))?;
            println!("wrote {}", out.display());
            Ok(())
        }
        Task::Bench {
            base,
            max_regression,
            quick,
            modes,
        } => suite::bench(base.as_deref(), max_regression, quick, &modes),
        Task::Coverage { min_policy } => suite::coverage(min_policy),
        Task::Fuzz { secs, targets } => suite::fuzz(secs, &targets),
        Task::Book => book::build(&workspace().canonicalize()?),
        Task::ChangelogCheck { base } => changelog::check(&base),
        #[cfg(target_os = "linux")]
        Task::Dist { targets } => {
            let root = workspace().canonicalize()?;
            let targets = if targets.is_empty() {
                dist::TARGETS.map(str::to_owned).to_vec()
            } else {
                targets
            };
            for t in &targets {
                dist::dist(&root, t)?;
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        Task::Dist { .. } => bail!("dist builds on Linux only"),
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
            phases,
            report,
            label,
        } => {
            if !no_build {
                cargo(&["build", "-p", "nexwarden-agent", "-p", "nexwarden-cli"])?;
            }
            let agent = agent.unwrap_or_else(|| target_dir().join("debug/nexwardend"));
            let cli = cli.unwrap_or_else(|| agent.with_file_name("nexwarden"));
            #[cfg(target_os = "linux")]
            return integration::run(
                &agent,
                &cli,
                &integration::Opts {
                    phases,
                    report,
                    label,
                },
            );
            #[cfg(not(target_os = "linux"))]
            bail!(
                "integration-test needs Linux (agent: {}, cli: {}, phases {phases:?}, report {report:?}, label {label})",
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
                    build_musl()?;
                }
                vm::vm_test(&vm::Opts {
                    image,
                    timeout: std::time::Duration::from_secs(timeout),
                    bins: target_dir().join(vm::MUSL).join("release"),
                    dir: target_dir().join("vm"),
                    label: "custom image".to_owned(),
                    report: None,
                })
            }
            #[cfg(not(target_os = "linux"))]
            bail!(
                "vm-test needs a Linux host (image {image}, timeout {timeout}s, no_build {no_build})"
            )
        }
    }
}
