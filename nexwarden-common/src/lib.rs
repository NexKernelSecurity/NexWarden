// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `#[repr(C)]` types shared by the eBPF programs and userspace.
//!
//! Builds as `no_std` for the kernel side. The `user` feature pulls in `aya` so
//! userspace can implement `aya::Pod` for map keys/values. No types yet.

#![no_std]

// Wired in for the upcoming `aya::Pod` impls; remove once one exists.
#[cfg(feature = "user")]
use aya as _;
