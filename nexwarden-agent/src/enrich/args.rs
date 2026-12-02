// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Argument truncation and secret redaction.

/// Replacement for redacted values.
pub const REDACTED: &str = "<redacted>";

/// Limits and redaction keys (from `[enrich]`).
pub struct ArgPolicy<'a> {
    /// Arguments kept.
    pub max_args: usize,
    /// Characters kept per argument.
    pub max_len: usize,
    /// Lowercase key fragments that mark a secret.
    pub keys: &'a [String],
}

impl ArgPolicy<'_> {
    fn is_secret_key(&self, key: &str) -> bool {
        let k = key.trim_start_matches('-').to_ascii_lowercase();
        !k.is_empty()
            && self
                .keys
                .iter()
                .any(|s| k.contains(&s.to_ascii_lowercase()))
    }

    /// Sanitises raw arguments: redacts secrets, then truncates.
    ///
    /// Redacted: `--password x` (next argument), `--password=x` / `TOKEN=x` (value),
    /// and the password of `scheme://user:password@host` URLs.
    pub fn apply(&self, raw: &[Vec<u8>]) -> Vec<String> {
        let mut out = Vec::with_capacity(raw.len().min(self.max_args) + 1);
        let mut redact_next = false;
        for (i, a) in raw.iter().enumerate() {
            let a = String::from_utf8_lossy(a);
            let clean = if redact_next {
                redact_next = false;
                REDACTED.to_owned()
            } else if let Some((k, _)) = a.split_once('=').filter(|(k, _)| self.is_secret_key(k)) {
                format!("{k}={REDACTED}")
            } else if a.starts_with('-') && self.is_secret_key(&a) {
                redact_next = true;
                a.into_owned()
            } else {
                redact_url(&a)
            };
            if i < self.max_args {
                out.push(truncate(clean, self.max_len));
            }
        }
        if raw.len() > self.max_args {
            out.push(format!("…(+{} args)", raw.len() - self.max_args));
        }
        out
    }
}

fn redact_url(a: &str) -> String {
    let Some(scheme_end) = a.find("://") else {
        return a.to_owned();
    };
    let rest = &a[scheme_end + 3..];
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let Some(at) = rest[..authority_end].rfind('@') else {
        return a.to_owned();
    };
    let Some(colon) = rest[..at].find(':') else {
        return a.to_owned();
    };
    let start = scheme_end + 3;
    format!("{}{REDACTED}{}", &a[..start + colon + 1], &a[start + at..])
}

fn truncate(s: String, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((cut, _)) => format!("{}…", &s[..cut]),
        None => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str], max_args: usize, max_len: usize) -> Vec<String> {
        let keys = [
            "password".to_owned(),
            "token".to_owned(),
            "secret".to_owned(),
        ];
        let raw: Vec<Vec<u8>> = args.iter().map(|a| a.as_bytes().to_vec()).collect();
        ArgPolicy {
            max_args,
            max_len,
            keys: &keys,
        }
        .apply(&raw)
    }

    #[test]
    fn redacts_secrets() {
        let out = run(
            &[
                "tool",
                "--password",
                "hunter2",
                "--db-token=abc",
                "API_SECRET=xyz",
                "--user",
                "alice",
                "-v",
                "--Password",
                "p2",
            ],
            32,
            256,
        );
        assert_eq!(
            out,
            [
                "tool",
                "--password",
                REDACTED,
                "--db-token=<redacted>",
                "API_SECRET=<redacted>",
                "--user",
                "alice",
                "-v",
                "--Password",
                REDACTED
            ]
        );
    }

    #[test]
    fn redacts_url_passwords_only() {
        let out = run(
            &[
                "mqtt://plc:s3cr3t@10.0.0.5:1883/topic",
                "https://example.com/a@b",
                "ftp://anon@host/",
            ],
            32,
            256,
        );
        assert_eq!(
            out,
            [
                "mqtt://plc:<redacted>@10.0.0.5:1883/topic",
                "https://example.com/a@b",
                "ftp://anon@host/"
            ]
        );
    }

    #[test]
    fn truncates_count_and_length() {
        let out = run(&["abcdefghij", "b", "c", "d"], 2, 4);
        assert_eq!(out, ["abcd…", "b", "…(+2 args)"]);
        // multi-byte characters are cut on character boundaries
        assert_eq!(run(&["ééééé"], 1, 2), ["éé…"]);
    }

    #[test]
    fn non_utf8_is_lossy_not_fatal() {
        let keys = [];
        let out = ArgPolicy {
            max_args: 4,
            max_len: 16,
            keys: &keys,
        }
        .apply(&[vec![0xff, b'a']]);
        assert_eq!(out, ["\u{fffd}a"]);
    }
}
