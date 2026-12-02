// SPDX-License-Identifier: GPL-2.0-only OR MIT
// Copyright 2026 NEXKERNEL

//! Rebuild the eBPF object when bpf-linker changes (it is invoked by rustc, not tracked by cargo).

fn main() {
    if let Ok(path) = which::which("bpf-linker") {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}
