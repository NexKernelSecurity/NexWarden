// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Fuzzes the decoder of kernel ring buffer records (`Event::decode`) and the
//! name lookups run on every decoded field: `cargo +nightly fuzz run event`.
//! Records come from the kernel, but the decoder must hold for any bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nexwarden_agent::events::{self, Event};

fuzz_target!(|data: &[u8]| {
    let Some(ev) = Event::decode(data) else {
        return;
    };
    match ev {
        Event::Exec(e) => {
            let _ = events::cstr(&e.info.filename);
            let _ = events::cstr(&e.info.comm);
        }
        Event::Exit(e) => {
            let _ = events::comm(&e.comm);
        }
        Event::Connect(c) => {
            let _ = events::hook_name(c.hook);
            let _ = events::family_name(c.family);
            let _ = events::protocol_name(c.protocol);
            let _ = events::flag_names(c.flags);
            let _ = events::mode_name(u32::from(c.mode));
            let _ = events::endpoint(c.remote_addr, c.remote_port);
            let _ = events::comm(&c.comm);
        }
        Event::Modbus(m) => {
            let _ = events::flag_names(m.flags);
            let _ = events::endpoint(m.local_addr, m.local_port);
        }
        Event::Security(s) => {
            let _ = events::security_action_name(s.what);
            let _ = events::io_uring_op_name(s.op);
            let _ = events::bpf_cmd_name(s.op);
            let _ = events::comm(&s.comm);
        }
    }
});
