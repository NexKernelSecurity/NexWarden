// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! The nexwardend control plane API: gRPC package `nexwarden.v1`
//! (`proto/nexwarden/v1/agent.proto`) over a unix socket.

use std::path::{Path, PathBuf};

/// Generated messages, client and server for `nexwarden.v1`.
pub mod v1 {
    #![allow(
        missing_docs,
        clippy::all,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic
    )]
    tonic::include_proto!("nexwarden.v1");
}

/// Default API socket.
pub const DEFAULT_SOCKET: &str = "/run/nexwarden/api.sock";

/// Group whose members may make read-only calls.
pub const GROUP: &str = "nexwarden";

/// A client connected to the agent's unix socket. The connection is made
/// immediately, so a missing or refused socket fails here.
pub async fn connect(
    socket: &Path,
) -> Result<v1::agent_client::AgentClient<tonic::transport::Channel>, tonic::transport::Error> {
    let path: PathBuf = socket.to_owned();
    // The URI is required by the HTTP/2 layer but never resolved.
    let channel = tonic::transport::Endpoint::from_static("http://nexwardend")
        .connect_with_connector(tower::service_fn(move |_| {
            let path = path.clone();
            async move {
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(
                    tokio::net::UnixStream::connect(path).await?,
                ))
            }
        }))
        .await?;
    Ok(v1::agent_client::AgentClient::new(channel))
}
