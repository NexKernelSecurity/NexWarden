// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Generates the gRPC code for `proto/nexwarden/v1/agent.proto`. The .proto is
//! compiled by protox (pure Rust), so no `protoc` is needed.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto");
    let fds = protox::compile(["nexwarden/v1/agent.proto"], ["proto"])?;
    tonic_prost_build::configure()
        // Lets the CLI print any response as JSON or YAML.
        .type_attribute(".nexwarden.v1", "#[derive(serde::Serialize)]")
        .compile_fds(fds)?;
    Ok(())
}
