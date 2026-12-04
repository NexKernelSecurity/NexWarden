// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Policy signatures: minisign (Ed25519) detached signatures, `<file>.minisig`
//! next to each policy and rule pack file.
//!
//! Sign with `minisign -Sm policy.yaml` (or `rsign sign`); configure the public
//! keys in the agent (`[policy] trusted_keys`). Both signature algorithms minisign
//! writes are accepted: prehashed (`ED`, the default) and legacy (`Ed`).

use std::path::{Path, PathBuf};

use minisign_verify::{PublicKey, Signature};

/// Trusted public keys. A signature by any of them is accepted.
#[derive(Clone, Default)]
pub struct Keys(Vec<PublicKey>);

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Keys({})", self.0.len())
    }
}

impl Keys {
    /// Parses keys: each entry is the base64 key line (`RW...`) or the whole
    /// `minisign.pub` file (comment line plus key line).
    pub fn parse(keys: &[String]) -> Result<Self, String> {
        keys.iter()
            .map(|k| {
                let line = k
                    .lines()
                    .map(str::trim)
                    .rfind(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))
                    .unwrap_or("");
                PublicKey::from_base64(line).map_err(|e| format!("trusted key {line:?}: {e}"))
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// No keys configured: signatures are not checked.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Checks `sig` (the contents of a `.minisig` file) over `data`.
    pub fn verify(&self, data: &[u8], sig: &str) -> Result<(), String> {
        let sig = Signature::decode(sig).map_err(|e| format!("malformed signature: {e}"))?;
        if self.0.iter().any(|k| k.verify(data, &sig, true).is_ok()) {
            Ok(())
        } else {
            Err("signature does not verify with any trusted key".into())
        }
    }

    /// Reads `<file>.minisig` and checks it over `data`.
    pub fn verify_file(&self, file: &Path, data: &[u8]) -> Result<(), String> {
        let path = signature_path(file);
        let sig = std::fs::read_to_string(&path)
            .map_err(|e| format!("signature {}: {e}", path.display()))?;
        self.verify(data, &sig)
    }
}

/// `<file>.minisig`.
pub fn signature_path(file: &Path) -> PathBuf {
    let mut s = file.as_os_str().to_owned();
    s.push(".minisig");
    PathBuf::from(s)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A fresh key pair: (trusted keys, signer).
    pub(crate) fn keypair() -> (Keys, minisign::SecretKey) {
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let keys = Keys::parse(&[kp.pk.to_base64()]).unwrap();
        (keys, kp.sk)
    }

    /// minisign signature of `data`, as a `.minisig` file.
    pub(crate) fn sign(sk: &minisign::SecretKey, data: &[u8]) -> String {
        minisign::sign(None, sk, std::io::Cursor::new(data), None, None)
            .unwrap()
            .to_string()
    }

    #[test]
    fn accepts_only_signatures_by_trusted_keys_over_the_exact_bytes() {
        let (keys, sk) = keypair();
        let (_, other) = keypair();
        let sig = sign(&sk, b"rules: []\n");
        keys.verify(b"rules: []\n", &sig).unwrap();
        assert!(keys.verify(b"rules: [] \n", &sig).is_err(), "modified data");
        assert!(
            keys.verify(b"rules: []\n", &sign(&other, b"rules: []\n"))
                .is_err()
        );
        assert!(keys.verify(b"x", "not a signature").is_err());
    }

    #[test]
    fn parses_key_lines_and_pub_files() {
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let line = kp.pk.to_base64();
        let file = format!("untrusted comment: minisign public key\n{line}\n");
        assert!(!Keys::parse(&[line, file]).unwrap().is_empty());
        assert!(Keys::parse(&["RWQnot-a-key".into()]).is_err());
        assert!(Keys::parse(&[]).unwrap().is_empty());
    }
}
