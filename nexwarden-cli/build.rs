// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Generates shell completions (bash, zsh, fish, elvish, PowerShell) and man pages
//! (one per command) from the CLI definition, into `target/<profile>/completions`
//! and `target/<profile>/man` (and `OUT_DIR` if that layout is not found).

#![allow(missing_docs)]

include!("src/cli.rs");

use std::path::Path;

use clap::CommandFactory as _;
use clap_complete::Shell;

fn main() -> std::io::Result<()> {
    println!("cargo:rerun-if-changed=src/cli.rs");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap_or_default());
    // OUT_DIR is <target>/<profile>/build/.../out (the depth below build/ varies
    // between cargo versions).
    let dest = out
        .ancestors()
        .find(|p| p.file_name().is_some_and(|n| n == "build"))
        .and_then(Path::parent)
        .map_or_else(|| out.clone(), Path::to_owned);
    let completions = dest.join("completions");
    let man = dest.join("man");
    std::fs::create_dir_all(&completions)?;
    std::fs::create_dir_all(&man)?;
    let mut cmd = Cli::command();
    for shell in [
        Shell::Bash,
        Shell::Zsh,
        Shell::Fish,
        Shell::Elvish,
        Shell::PowerShell,
    ] {
        clap_complete::generate_to(shell, &mut cmd, "nexwarden", &completions)?;
    }
    clap_mangen::generate_to(cmd, &man)?;
    Ok(())
}
