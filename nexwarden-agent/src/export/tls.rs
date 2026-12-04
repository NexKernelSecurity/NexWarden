// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! TLS client settings shared by the sinks: the system CA store plus an optional
//! `ca_file` (PEM), TLS 1.2+ with the ring provider. Certificates are always
//! verified; there is no option to turn that off.

use std::{path::Path, sync::Arc};

use anyhow::Context as _;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject as _},
};

/// Client configuration trusting the system store and `ca_file`.
pub fn client_config(ca_file: Option<&Path>) -> anyhow::Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    let (added, _) = roots.add_parsable_certificates(native.certs);
    if let Some(p) = ca_file {
        for c in
            CertificateDer::pem_file_iter(p).with_context(|| format!("reading {}", p.display()))?
        {
            let c = c.with_context(|| format!("parsing {}", p.display()))?;
            roots
                .add(c)
                .with_context(|| format!("a certificate in {}", p.display()))?;
        }
    }
    if roots.is_empty() {
        tracing::warn!(
            system_certificates = added,
            "no CA certificates found: TLS connections will fail (set ca_file)"
        );
    }
    // ring, not aws-lc-rs: no cmake/C toolchain for static musl or ARM builds. rustls
    // deprecated it for lacking post-quantum key exchange, which no SIEM endpoint
    // requires yet. shortcut: switch to aws-lc-rs once PQ key exchange is wanted.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}
