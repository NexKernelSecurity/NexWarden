// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Per-sink redaction of native events, applied before the event is queued, so
//! redacted values never reach the sink's spool on disk either.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Marker that replaces a redacted string.
pub const REDACTED: &str = "<redacted>";

/// A field (group) a sink can redact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Field {
    /// Command-line arguments (`args`, also of `ancestors`): become `["<redacted>"]`.
    Args,
    /// User and group names (`user`, `group`, `identity.user`): become `"<redacted>"`.
    User,
    /// Numeric user and group ids (`uid`, `gid`): become `null`.
    Uid,
    /// The host name (`host`): becomes `"<redacted>"`.
    Host,
}

/// Redacts `fields` in `v` (no-op for an empty list).
pub fn apply(fields: &[Field], v: &mut Value) {
    if fields.is_empty() {
        return;
    }
    walk(fields, v, 0);
}

fn walk(fields: &[Field], v: &mut Value, depth: usize) {
    match v {
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                let field = match k.as_str() {
                    "args" => Some(Field::Args),
                    "user" | "group" => Some(Field::User),
                    "uid" | "gid" => Some(Field::Uid),
                    "host" if depth == 0 => Some(Field::Host),
                    _ => None,
                };
                match field {
                    Some(f) if fields.contains(&f) => {
                        *x = match f {
                            Field::Args if x.is_array() => Value::Array(vec![REDACTED.into()]),
                            Field::Uid => Value::Null,
                            _ if x.is_null() => Value::Null,
                            _ => REDACTED.into(),
                        };
                    }
                    _ => walk(fields, x, depth + 1),
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| walk(fields, x, depth + 1)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn redacts_only_the_chosen_fields_everywhere() {
        let mut v = json!({
            "event": "exec", "host": "hmi-01", "uid": 1000, "user": "alice", "group": null,
            "args": ["psql", "-U", "admin"], "exe": "/usr/bin/psql",
            "identity": { "exe": "/usr/bin/psql", "user": "alice" },
            "ancestors": [{ "pid": 1, "args": ["bash"] }],
        });
        apply(&[Field::Args, Field::User], &mut v);
        assert_eq!(v["args"], json!([REDACTED]));
        assert_eq!(v["ancestors"][0]["args"], json!([REDACTED]));
        assert_eq!(v["user"], REDACTED);
        assert_eq!(v["identity"]["user"], REDACTED);
        assert_eq!(v["group"], Value::Null);
        assert_eq!(
            (v["uid"].clone(), v["host"].clone(), v["exe"].clone()),
            (json!(1000), json!("hmi-01"), json!("/usr/bin/psql"))
        );
        apply(&[Field::Uid, Field::Host], &mut v);
        assert_eq!(
            (v["uid"].clone(), v["host"].clone()),
            (Value::Null, json!(REDACTED))
        );
    }
}
