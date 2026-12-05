// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Release artifacts for one target (`cargo xtask dist`, docs/RELEASING.md): the
//! two static binaries, a tarball, a .deb and an .rpm in `<target dir>/dist/`.
//!
//! Binaries are fully static musl builds, cross-compiled with `cargo zigbuild`
//! (zig's C compiler and linker for ring's C code, so no musl-gcc or cross gcc is
//! needed). The agent binary embeds the eBPF object, which its build script compiles.
//! The three artifacts carry the very same binaries (nothing is stripped or
//! rebuilt by the packagers), so one checksum identifies a binary in all of them.
//!
//! Reproducible: every timestamp is `SOURCE_DATE_EPOCH` (the commit time), the
//! tarball is sorted with fixed owners and modes, and the lockfile is enforced.
//! The eBPF object's BTF records absolute source paths, so a bit-identical rebuild
//! also needs the same checkout and toolchain paths (docs/VERIFY.md).

use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{Context as _, bail, ensure};

/// The release targets. Any other Rust target (a glibc one such as
/// `x86_64-unknown-linux-gnu.2.28`, which zigbuild links against that glibc
/// version) can be passed to `dist` too.
pub const TARGETS: [&str; 2] = ["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"];

fn run(cmd: &mut Command) -> anyhow::Result<()> {
    let status = cmd
        .status()
        .with_context(|| format!("running {:?}", cmd.get_program()))?;
    ensure!(status.success(), "{cmd:?} failed: {status}");
    Ok(())
}

fn output(cmd: &mut Command) -> anyhow::Result<String> {
    let out = cmd
        .stderr(Stdio::inherit())
        .output()
        .with_context(|| format!("running {:?}", cmd.get_program()))?;
    ensure!(out.status.success(), "{cmd:?} failed: {}", out.status);
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}

/// `SOURCE_DATE_EPOCH` if set, else the time of the commit being built.
fn source_date(root: &Path) -> anyhow::Result<String> {
    if let Ok(s) = std::env::var("SOURCE_DATE_EPOCH") {
        return Ok(s);
    }
    output(
        Command::new("git")
            .current_dir(root)
            .args(["log", "-1", "--format=%ct"]),
    )
}

/// The cargo target directory (honours `CARGO_TARGET_DIR`).
fn target_dir(root: &Path) -> anyhow::Result<PathBuf> {
    let meta = output(Command::new(env!("CARGO")).current_dir(root).args([
        "metadata",
        "--format-version=1",
        "--no-deps",
    ]))?;
    let v: serde_json::Value = serde_json::from_str(&meta)?;
    v["target_directory"]
        .as_str()
        .map(PathBuf::from)
        .context("cargo metadata has no target_directory")
}

/// Debian/RPM-style architecture name and the triple without a glibc suffix.
fn arch(target: &str) -> anyhow::Result<(&'static str, &str)> {
    let triple = target.split('.').next().unwrap_or(target);
    Ok(match triple.split('-').next() {
        Some("x86_64") => ("x86_64", triple),
        Some("aarch64") => ("aarch64", triple),
        _ => bail!("unsupported target {target}: x86_64 or aarch64 only"),
    })
}

/// Builds the binaries and packages for `target`; returns the artifacts.
pub fn dist(root: &Path, target: &str) -> anyhow::Result<Vec<PathBuf>> {
    let (arch, triple) = arch(target)?;
    let version = env!("CARGO_PKG_VERSION");
    let date = source_date(root)?;
    let tdir = target_dir(root)?;
    let out = tdir.join("dist");
    fs::create_dir_all(&out)?;

    run(Command::new(env!("CARGO"))
        .current_dir(root)
        .env("SOURCE_DATE_EPOCH", &date)
        .env("CARGO_INCREMENTAL", "0")
        .args(["zigbuild", "--release", "--locked", "--target", target])
        .args(["-p", "nexwarden-agent", "-p", "nexwarden-cli"]))
    .context("cargo zigbuild (install: cargo install --locked cargo-zigbuild, and zig)")?;
    let bins = tdir.join(triple).join("release");

    // Tarball: the same files the packages install, under one directory.
    let name = format!("nexwarden-{version}-{arch}-linux");
    let stage = out.join(&name);
    if stage.exists() {
        fs::remove_dir_all(&stage)?;
    }
    let files: Vec<(PathBuf, String, u32)> = [
        (bins.join("nexwardend"), "bin/nexwardend", 0o755),
        (bins.join("nexwarden"), "bin/nexwarden", 0o755),
        (
            root.join("packaging/nexwardend.service"),
            "systemd/nexwardend.service",
            0o644,
        ),
        (
            root.join("packaging/nexwarden.sysusers.conf"),
            "systemd/nexwarden.sysusers.conf",
            0o644,
        ),
        (root.join("packaging/config.toml"), "config.toml", 0o644),
        (root.join("LICENSE-APACHE"), "LICENSE-APACHE", 0o644),
        (root.join("LICENSE-GPL2"), "LICENSE-GPL2", 0o644),
        (root.join("LICENSE-MIT"), "LICENSE-MIT", 0o644),
    ]
    .into_iter()
    .map(|(s, d, m)| (s, d.to_owned(), m))
    .chain(["man", "completions"].into_iter().flat_map(|d| {
        fs::read_dir(bins.join(d))
            .into_iter()
            .flatten()
            .flatten()
            .map(move |e| {
                (
                    e.path(),
                    format!("{d}/{}", e.file_name().to_string_lossy()),
                    0o644,
                )
            })
    }))
    .collect();
    ensure!(
        files.iter().any(|(_, d, _)| d.starts_with("man/")),
        "no man pages in {}",
        bins.join("man").display()
    );
    for (src, dest, mode) in &files {
        let to = stage.join(dest);
        if let Some(dir) = to.parent() {
            fs::create_dir_all(dir)?;
        }
        fs::copy(src, &to).with_context(|| format!("copying {}", src.display()))?;
        fs::set_permissions(&to, fs::Permissions::from_mode(*mode))?;
    }
    let tarball = out.join(format!("{name}.tar.gz"));
    let tar = Command::new("tar")
        .current_dir(&out)
        .args([
            "--sort=name",
            "--owner=0",
            "--group=0",
            "--numeric-owner",
            "--format=gnu",
        ])
        .arg(format!("--mtime=@{date}"))
        .args(["-cf", "-", &name])
        .stdout(Stdio::piped())
        .spawn()
        .context("running GNU tar")?;
    let gz = fs::File::create(&tarball)?;
    run(Command::new("gzip")
        .args(["-9", "-n"])
        .stdin(tar.stdout.context("tar stdout")?)
        .stdout(gz))?;
    fs::remove_dir_all(&stage)?;

    // Packages, from the binaries built above (--no-build, nothing stripped).
    let deb = out.join(format!(
        "nexwarden_{version}-1_{}.deb",
        if arch == "x86_64" { "amd64" } else { "arm64" }
    ));
    run(Command::new(env!("CARGO"))
        .current_dir(root)
        .env("SOURCE_DATE_EPOCH", &date)
        .args([
            "deb",
            "--no-build",
            "--no-strip",
            "-p",
            "nexwarden-agent",
            "--target",
            triple,
        ])
        .arg("--output")
        .arg(&deb))
    .context("cargo deb (install: cargo install --locked cargo-deb)")?;
    let rpm = out.join(format!("nexwarden-{version}-1.{arch}.rpm"));
    run(Command::new(env!("CARGO"))
        .current_dir(root)
        .args(["generate-rpm", "-p", "nexwarden-agent", "--target", triple])
        .args(["--source-date", &date])
        .arg("--output")
        .arg(&rpm))
    .context("cargo generate-rpm (install: cargo install --locked cargo-generate-rpm)")?;

    let mut artifacts = vec![tarball, deb, rpm];
    for bin in ["nexwardend", "nexwarden"] {
        let to = out.join(format!("{bin}-{version}-{arch}-linux"));
        fs::copy(bins.join(bin), &to)?;
        fs::set_permissions(&to, fs::Permissions::from_mode(0o755))?;
        artifacts.push(to);
    }
    for a in &artifacts {
        println!("dist: {}", a.display());
    }
    Ok(artifacts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_release_targets() {
        assert_eq!(arch(TARGETS[0]).unwrap(), ("x86_64", TARGETS[0]));
        assert_eq!(arch(TARGETS[1]).unwrap(), ("aarch64", TARGETS[1]));
        assert_eq!(
            arch("x86_64-unknown-linux-gnu.2.28").unwrap(),
            ("x86_64", "x86_64-unknown-linux-gnu")
        );
        assert!(arch("riscv64gc-unknown-linux-musl").is_err());
    }
}
