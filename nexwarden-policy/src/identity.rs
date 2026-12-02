// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Process identity: what the kernel's `identity_id` stands for.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// `identity_id` 0: unknown (no IDENTITY entry).
pub const UNKNOWN_IDENTITY: u64 = 0;
/// `identity_id` 1: reserved for nexwardend itself (its own DNS lookups).
pub const AGENT_IDENTITY: u64 = 1;

/// What makes two processes "the same program running as the same user" for policy.
#[derive(
    Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
pub struct ProcessIdentity {
    /// Executable path (`comm:<name>` when unknown).
    pub exe: String,
    /// SHA-256 of the binary (absent for partial records).
    pub sha256: Option<String>,
    /// Long-lived systemd service, if any.
    pub unit: Option<String>,
    /// Container image, if any.
    pub container_image: Option<String>,
    /// User name (or numeric uid) the process runs as.
    #[serde(default)]
    pub user: Option<String>,
}

impl ProcessIdentity {
    /// Stable 64-bit id: first 8 bytes of SHA-256 over a versioned, length-prefixed
    /// encoding of the fields. Never 0 (unknown) or 1 (the agent).
    pub fn id(&self) -> u64 {
        let mut h = Sha256::new();
        h.update(b"nexwarden-identity-v2");
        for f in [
            Some(&self.exe),
            self.sha256.as_ref(),
            self.unit.as_ref(),
            self.container_image.as_ref(),
            self.user.as_ref(),
        ] {
            match f {
                Some(s) => {
                    h.update([1]);
                    h.update((s.len() as u64).to_be_bytes());
                    h.update(s.as_bytes());
                }
                None => h.update([0]),
            }
        }
        let d = h.finalize();
        let mut b = [0u8; 8];
        b.copy_from_slice(&d[..8]);
        u64::from_be_bytes(b).max(2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(exe: &str) -> ProcessIdentity {
        ProcessIdentity {
            exe: exe.into(),
            sha256: Some("ab".into()),
            unit: None,
            container_image: None,
            user: Some("root".into()),
        }
    }

    #[test]
    fn ids_are_stable_field_sensitive_and_not_reserved() {
        let a = id("/usr/bin/plcd");
        assert_eq!(a.id(), a.clone().id());
        assert!(a.id() > AGENT_IDENTITY);
        assert_ne!(
            a.id(),
            ProcessIdentity {
                user: Some("scada".into()),
                ..a.clone()
            }
            .id()
        );
        assert_ne!(
            a.id(),
            ProcessIdentity {
                unit: Some("plcd.service".into()),
                ..a.clone()
            }
            .id()
        );
        // Length prefixes: moving a byte between fields changes the id.
        let b = ProcessIdentity {
            exe: "/usr/bin/plc".into(),
            sha256: Some("dab".into()),
            ..a.clone()
        };
        assert_ne!(a.id(), b.id());
    }
}
