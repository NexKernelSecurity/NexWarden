// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Fuzzes the policy parser (`nexwarden_policy::from_str`, what `ApplyPolicy`
//! runs on text from the API), then lints and compiles what parses:
//! `cargo +nightly fuzz run policy`. Nothing may panic; errors are fine.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nexwarden_policy::{ProcessIdentity, compile::compile, lint::lint, net::Cidr};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(policy) = nexwarden_policy::from_str(text, "fuzz") else {
        return;
    };
    let _ = lint(&policy);
    let who = ProcessIdentity {
        exe: "/usr/bin/curl".into(),
        sha256: Some("ab".repeat(32)),
        unit: Some("x.service".into()),
        container_image: None,
        user: Some("root".into()),
    };
    let resolve = |_: &str, _: &ProcessIdentity| -> Vec<Cidr> { Vec::new() };
    let _ = compile(&policy, &[(who.id(), who)], &resolve);
});
