// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! NexWarden policy: the YAML model (`nexwarden/v1`), loading with includes and
//! `file:line:column` errors, JSON Schema, lint, the compiler to kernel `POLICY`
//! entries, the generator from observed traffic, and `diff`.
//!
//! Pure Rust with no eBPF dependency: the agent, the CLI and offline tools share it.

pub mod compile;
pub mod diff;
pub mod eval;
pub mod generate;
pub mod glob;
pub mod identity;
pub mod lint;
pub mod load;
pub mod model;
pub mod net;
pub mod observed;
pub mod sign;

pub use identity::ProcessIdentity;
pub use load::{Policy, from_str, load, load_signed};

/// JSON Schema of a policy file.
pub fn policy_schema() -> serde_json::Value {
    serde_json::to_value(schemars::schema_for!(model::PolicyFile)).unwrap_or_default()
}

/// JSON Schema of a rule pack file.
pub fn rule_pack_schema() -> serde_json::Value {
    serde_json::to_value(schemars::schema_for!(model::RulePackFile)).unwrap_or_default()
}

#[cfg(test)]
mod tests;
