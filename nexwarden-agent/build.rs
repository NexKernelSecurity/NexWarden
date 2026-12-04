// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Compiles `nexwarden-ebpf` for `bpfel-unknown-none` (via aya-build, pinned nightly +
//! bpf-linker) and places the object in `OUT_DIR` for `include_bytes_aligned!`.
//! Set `AYA_BUILD_SKIP=1` to skip (e.g. clippy-only CI jobs without bpf-linker).

fn main() -> aya_build::Result<()> {
    let package = aya_build::Package {
        name: "nexwarden-ebpf",
        root_dir: concat!(env!("CARGO_MANIFEST_DIR"), "/../nexwarden-ebpf"),
        ..Default::default()
    };
    // Pinned in .cargo/config.toml [env].
    let toolchain = aya_build::Toolchain::Custom(env!("NEXWARDEN_EBPF_TOOLCHAIN"));
    aya_build::build_ebpf([package], toolchain)?;
    // aya-build writes nothing when skipping: an empty placeholder keeps the crate
    // compiling (clippy, fuzz targets); loading it fails at run time.
    if std::env::var_os("AYA_BUILD_SKIP").is_some()
        && let Some(out) = std::env::var_os("OUT_DIR")
    {
        let obj = std::path::Path::new(&out).join("nexwarden-ebpf");
        if !obj.exists() {
            std::fs::write(obj, [])?;
        }
    }
    Ok(())
}
