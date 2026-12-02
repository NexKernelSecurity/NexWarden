// SPDX-License-Identifier: GPL-2.0-only OR MIT
// Copyright 2026 NEXKERNEL

//! NexWarden kernel-side programs.
//!
//! Bootstrap only: one tracepoint proving the build/load/log path works.

#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid},
    macros::tracepoint,
    programs::TracePointContext,
};
use aya_log_ebpf::info;
// Wired in for the shared event types to come; remove `as _` once a type is used.
use nexwarden_common as _;

/// Fires on every successful `execve`; logs tgid, uid and the new command name.
///
/// Not `pub`: the macro's exported wrapper has no docs, and the loader finds programs
/// by ELF symbol, not Rust visibility.
#[tracepoint]
fn nexwarden_exec(ctx: TracePointContext) -> u32 {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let uid = bpf_get_current_uid_gid() as u32;
    match bpf_get_current_comm() {
        Ok(comm) => {
            let len = comm.iter().position(|&b| b == 0).unwrap_or(comm.len());
            // SAFETY: from_utf8 does pointer-alignment math the verifier rejects. The &str is only
            // copied byte-wise into the log ring buffer; aya-log validates UTF-8 in userspace.
            let name = unsafe { core::str::from_utf8_unchecked(comm.get(..len).unwrap_or(&[])) };
            info!(&ctx, "exec tgid={} uid={} comm={}", tgid, uid, name);
        }
        Err(_) => info!(&ctx, "exec tgid={} uid={} comm=<unreadable>", tgid, uid),
    }
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// Kernel license declaration. "Dual MIT/GPL" is GPL-compatible, which unlocks GPL-only helpers.
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
