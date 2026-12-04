// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Fuzzes the agent's config parser and validation (`Config::parse`, run on
//! /etc/nexwarden/config.toml at start and on every reload):
//! `cargo +nightly fuzz run config`. Nothing may panic; errors are fine.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nexwarden_agent::config::Config;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(c) = Config::parse(text) {
        let _ = c.restart_required(&Config::default());
    }
});
