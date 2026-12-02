// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `nexwardend`: the NexWarden daemon. Bootstrap only: loads the exec tracepoint
//! and forwards its aya-log output to `tracing` until SIGINT/SIGTERM.

use anyhow::Context as _;
use aya::programs::TracePoint;
// Wired in for the shared event types to come; remove `as _` once a type is used.
use nexwarden_common as _;
use tokio::{
    io::unix::AsyncFd,
    signal::unix::{SignalKind, signal},
};
use tracing::{info, warn};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // fmt() also installs the `log` -> `tracing` bridge, so aya-log records arrive here.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/nexwarden-ebpf"
    )))
    .context("loading eBPF object (are you root / CAP_BPF+CAP_PERFMON?)")?;

    match aya_log::EbpfLogger::init(&mut ebpf) {
        Err(e) => warn!("eBPF logger unavailable: {e}"),
        Ok(logger) => {
            // SAFETY: the AsyncFd takes ownership of the logger, which owns its ring-buffer fd
            // for its whole lifetime and always returns that same fd from as_raw_fd().
            let mut logger =
                unsafe { AsyncFd::register_with_interest(logger, tokio::io::Interest::READABLE) }
                    .map_err(|e| e.into_parts().1)
                    .context("registering eBPF logger fd")?;
            tokio::spawn(async move {
                loop {
                    match logger.readable_mut().await {
                        Ok(mut guard) => {
                            guard.get_inner_mut().flush();
                            guard.clear_ready();
                        }
                        Err(e) => {
                            warn!("eBPF logger stopped: {e}");
                            return;
                        }
                    }
                }
            });
        }
    }

    let program: &mut TracePoint = ebpf
        .program_mut("nexwarden_exec")
        .context("program nexwarden_exec missing from object")?
        .try_into()?;
    program.load()?;
    program.attach("sched", "sched_process_exec")?;
    info!("attached sched/sched_process_exec; waiting for SIGINT/SIGTERM");

    let mut term = signal(SignalKind::terminate())?;
    tokio::select! {
        r = tokio::signal::ctrl_c() => r?,
        _ = term.recv() => {}
    }
    info!("shutting down");
    Ok(())
}
