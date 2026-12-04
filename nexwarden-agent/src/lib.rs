// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! The NexWarden daemon's modules, as a library for `nexwardend` (src/main.rs)
//! and the fuzz targets (fuzz/). Not a stable API.

// Lints for public library APIs; these modules were written as a binary's.
#![allow(clippy::new_without_default, clippy::len_without_is_empty)]
#![cfg_attr(test, allow(missing_docs))]

#[doc = "Control plane: the gRPC API on the unix socket."]
pub mod api;
#[doc = "Audit log of mutating API calls."]
pub mod audit;
#[doc = "Bounded in-memory caches."]
pub mod cache;
#[doc = "Configuration file (docs/CONFIG.md)."]
pub mod config;
#[doc = "Built-in detections (docs/EVENTS.md#alerts)."]
pub mod detect;
#[doc = "DNS: the agent's own lookups and answers seen on the wire."]
pub mod dns;
#[doc = "Process enrichment from /proc."]
pub mod enrich;
#[doc = "Decoding kernel records."]
pub mod events;
#[doc = "Event export to SIEM sinks (docs/EXPORT.md)."]
pub mod export;
#[doc = "Process identity classification and the IDENTITY map."]
pub mod identity;
#[doc = "Loading, attaching, pinning and detaching the kernel programs."]
pub mod kernel;
#[doc = "Counters and gauges."]
pub mod metrics;
#[doc = "Operations: capabilities, kernel features, systemd notification."]
pub mod ops;
#[doc = "OT protocol recognition."]
pub mod ot;
#[doc = "The event pipeline."]
pub mod pipeline;
#[doc = "Policy engine: loading, compiling and installing policies."]
pub mod policy;
#[doc = "Prometheus metrics endpoint."]
pub mod prom;
#[doc = "Persistent store (flows, identities, decisions, OT assets)."]
pub mod store;
#[doc = "Self-checks against tampering."]
pub mod tamper;
#[doc = "Tracepoint layouts."]
pub mod tracefs;
#[doc = "Applied policy versions."]
pub mod versions;
