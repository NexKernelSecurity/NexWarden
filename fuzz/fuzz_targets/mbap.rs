// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Fuzzes the Modbus/TCP parser the kernel inspector runs
//! (`nexwarden_common::modbus`): `cargo +nightly fuzz run mbap`.
//!
//! Input: 2 bytes of split point, 32 bytes of function-code allow-list, then a
//! client byte stream. Checks:
//! - `walk` never panics, visits at most `MAX_FRAMES` well-formed frames at
//!   increasing offsets inside the segment, and ends `Clean` exactly when its
//!   `next` offset is at or past the end;
//! - the frames it visits are a prefix of a plain, unbounded reference parse;
//! - segmentation does not matter: walking the stream as two TCP segments (the
//!   second positioned with `first_frame` from sequence numbers, as the kernel
//!   does) visits the same frames as one segment, unless a header straddles the
//!   split (then the second walk reports it uninspected);
//! - `decide` never allows a frame that is not on the allow-list.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nexwarden_common::{
    Config, ModbusAllow, ModbusSettings,
    modbus::{self, End, Frame, HEADER_LEN},
    mode, verdict,
};

/// Header bytes at `off`, as the kernel's `skb` load would give them.
fn loader(data: &[u8]) -> impl FnMut(u32, &mut [u8; HEADER_LEN]) -> bool + '_ {
    move |off, buf| {
        let off = off as usize;
        match data.get(off..off + HEADER_LEN) {
            Some(b) => {
                buf.copy_from_slice(b);
                true
            }
            None => false,
        }
    }
}

/// Walks `data` from `first`, collecting (offset, frame).
fn frames(data: &[u8], first: u32) -> (modbus::Walk, Vec<(u32, Frame)>) {
    let mut seen = Vec::new();
    let w = modbus::walk(data.len() as u32, first, loader(data), |f, off| {
        seen.push((off, *f));
        true
    });
    (w, seen)
}

/// Every well-formed frame from offset 0, without the per-segment bound.
fn reference(data: &[u8]) -> Vec<(u32, Frame)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while let Some(b) = data.get(off..off + HEADER_LEN) {
        let Some(f) = modbus::parse(b.try_into().unwrap()) else {
            break;
        };
        out.push((off as u32, f));
        off += f.total_len() as usize;
    }
    out
}

fuzz_target!(|input: &[u8]| {
    if input.len() < 34 {
        return;
    }
    let split = usize::from(u16::from_le_bytes([input[0], input[1]]));
    let allow = ModbusAllow {
        functions: input[2..34].try_into().unwrap(),
    };
    let data = &input[34..];
    let len = data.len() as u32;

    // One segment.
    let (w, seen) = frames(data, 0);
    assert!(seen.len() <= modbus::MAX_FRAMES as usize);
    assert!(seen.windows(2).all(|p| p[0].0 < p[1].0));
    assert!(
        seen.iter()
            .all(|(off, f)| *off < len && (2..=254).contains(&f.length))
    );
    assert_eq!(w.end == End::Clean, w.next >= len, "{w:?}");
    let full = reference(data);
    assert_eq!(&full[..seen.len()], &seen[..]);
    if w.end == End::Malformed {
        assert_eq!(full.len(), seen.len(), "stopped where the reference stops");
    }

    // Two segments, positioned by sequence number as the kernel does.
    let split = split.min(data.len());
    let (a, b) = data.split_at(split);
    let seq0 = u32::from_le_bytes([input[2], input[3], input[4], input[5]]);
    let (wa, mut both) = frames(a, 0);
    if wa.end == End::Clean {
        let seq_b = seq0.wrapping_add(split as u32);
        let first = modbus::first_frame(seq_b, seq0.wrapping_add(wa.next)).unwrap();
        let (wb, sb) = frames(b, first);
        both.extend(sb.into_iter().map(|(o, f)| (o + split as u32, f)));
        if wb.end == End::Clean && w.end == End::Clean && seen.len() < modbus::MAX_FRAMES as usize {
            assert_eq!(both, seen, "segmentation changed the frames");
        }
        assert_eq!(&full[..both.len()], &both[..]);
    } else if wa.end == End::Uninspected && wa.next < len {
        // A header straddling the split: the kernel sees it as uninspected.
        assert!(
            split as u32 - wa.next < HEADER_LEN as u32 || both.len() == modbus::MAX_FRAMES as usize
        );
    }

    // A frame passes only when its function is on the allow-list.
    let cfg = Config {
        mode: mode::ENFORCE,
        ..Config::default()
    };
    let settings = ModbusSettings {
        port: modbus::PORT,
        _pad: 0,
        flags: modbus::settings::ENFORCE,
    };
    for (_, f) in &seen {
        let d = modbus::decide(&cfg, &settings, true, Some(&allow), Some(f.function));
        assert_eq!(d.verdict == verdict::ALLOW, allow.allows(f.function));
    }
    let d = modbus::decide(&cfg, &settings, true, Some(&allow), None);
    assert_eq!(
        d.verdict,
        verdict::DENY,
        "uninspectable frames are never allowed when enforced"
    );
});
