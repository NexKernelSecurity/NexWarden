// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! The documentation site (docs/book, mdBook) and its policy reference, which is
//! generated from the policy JSON Schema (`nexwarden_policy::policy_schema`).

use std::{collections::BTreeMap, path::Path, process::Command};

use anyhow::{Context as _, ensure};
use serde_json::Value;

/// Where the generated reference lives, relative to the workspace.
pub const REFERENCE: &str = "docs/book/src/reference/policy.md";

/// Regenerates the policy reference, then builds the book into `docs/book/book`.
pub fn build(root: &Path) -> anyhow::Result<()> {
    std::fs::write(root.join(REFERENCE), reference())?;
    let ok = Command::new("mdbook")
        .arg("build")
        .arg(root.join("docs/book"))
        .status()
        .context("running mdbook (install it: cargo install mdbook --locked)")?
        .success();
    ensure!(ok, "mdbook build failed");
    println!("book: {}", root.join("docs/book/book/index.html").display());
    Ok(())
}

/// The policy reference page.
pub fn reference() -> String {
    let policy = nexwarden_policy::policy_schema();
    let pack = nexwarden_policy::rule_pack_schema();
    let mut defs: BTreeMap<String, Value> = BTreeMap::new();
    for s in [&policy, &pack] {
        if let Some(d) = s["$defs"].as_object() {
            defs.extend(d.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
    }
    let mut s = String::from(
        "# Policy reference\n\n\
         <!-- Generated from the JSON Schema by `cargo xtask book`; do not edit.\n     \
         After changing the policy model: UPDATE_GOLDEN=1 cargo test -p xtask -->\n\n\
         Every field of a policy file (`kind: Policy`) and a rule pack (`kind: RulePack`),\n\
         generated from the JSON Schema the agent validates against. Unknown fields are\n\
         errors. [Writing policies](../POLICY.md) explains how the fields work together;\n\
         `nexwarden policy schema` prints the schema itself, for editors.\n\n",
    );
    for (title, schema) in [("Policy file", &policy), ("Rule pack file", &pack)] {
        s.push_str(&format!("## {title}\n\n"));
        if let Some(d) = schema["description"].as_str() {
            s.push_str(&format!("{}\n\n", one_line(d)));
        }
        s.push_str(&object(schema));
        s.push('\n');
    }
    s.push_str("## Types\n");
    for (name, def) in &defs {
        s.push_str(&format!("\n### {name}\n\n"));
        if let Some(d) = def["description"].as_str() {
            s.push_str(&format!("{}\n\n", one_line(d)));
        }
        if def["properties"].is_object() {
            s.push_str(&object(def));
        } else if let Some(alts) = def["oneOf"]
            .as_array()
            .filter(|a| a.iter().all(|a| a.get("const").is_some()))
        {
            s.push_str("| Value | Meaning |\n|---|---|\n");
            for a in alts {
                s.push_str(&format!(
                    "| `{}` | {} |\n",
                    a["const"].as_str().unwrap_or_default(),
                    cell(a["description"].as_str().unwrap_or_default())
                ));
            }
        } else {
            s.push_str(&format!("Type: {}.\n", type_of(def)));
            if let Some(ex) = def["examples"].as_array() {
                let ex: Vec<String> = ex.iter().map(|e| format!("`{}`", plain(e))).collect();
                s.push_str(&format!("\nExamples: {}.\n", ex.join(", ")));
            }
        }
    }
    s
}

/// A table of an object's fields.
fn object(o: &Value) -> String {
    let required: Vec<&str> = o["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let mut s = String::new();
    s.push_str("| Field | Type | Required | Default | Description |\n|---|---|---|---|---|\n");
    for (name, p) in o["properties"].as_object().into_iter().flatten() {
        let default = match p.get("default") {
            None | Some(Value::Null) => String::new(),
            Some(v) => format!("`{}`", plain(v)),
        };
        s.push_str(&format!(
            "| `{name}` | {} | {} | {default} | {} |\n",
            type_of(p),
            if required.contains(&name.as_str()) {
                "yes"
            } else {
                ""
            },
            cell(p["description"].as_str().unwrap_or_default()),
        ));
    }
    if let Some(alts) = o["oneOf"].as_array() {
        let groups: Vec<String> = alts
            .iter()
            .filter_map(|a| a["required"].as_array())
            .map(|r| {
                r.iter()
                    .filter_map(Value::as_str)
                    .map(|f| format!("`{f}`"))
                    .collect::<Vec<_>>()
                    .join(" + ")
            })
            .collect();
        if !groups.is_empty() {
            s.push_str(&format!("\nExactly one of: {}.\n", groups.join(", ")));
        }
    }
    s
}

/// A short type description, with links to the types section.
fn type_of(v: &Value) -> String {
    if let Some(r) = v["$ref"].as_str() {
        let name = r.rsplit('/').next().unwrap_or(r);
        return format!("[{name}](#{})", name.to_lowercase());
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(alts) = v[key].as_array() {
            let parts: Vec<String> = alts
                .iter()
                .filter(|a| a["type"] != "null")
                .map(type_of)
                .collect();
            if !parts.is_empty() {
                return parts.join(" or ");
            }
        }
    }
    if let Some(c) = v.get("const") {
        return format!("`{}`", plain(c));
    }
    let ty = match &v["type"] {
        Value::String(t) => t.clone(),
        Value::Array(ts) => ts
            .iter()
            .filter_map(Value::as_str)
            .filter(|t| *t != "null")
            .collect::<Vec<_>>()
            .join(" or "),
        _ => "any".to_owned(),
    };
    let mut out = match ty.as_str() {
        "array" => format!("list of {}", type_of(&v["items"])),
        _ => ty,
    };
    let mut limits = Vec::new();
    if let (Some(lo), Some(hi)) = (v["minimum"].as_i64(), v["maximum"].as_i64()) {
        limits.push(format!("{lo}–{hi}"));
    }
    if let Some(p) = v["pattern"].as_str() {
        limits.push(format!("matching `{p}`"));
    }
    if let Some(n) = v["minItems"].as_u64().filter(|n| *n > 0) {
        limits.push(format!("at least {n}"));
    }
    if let Some(n) = v["minLength"].as_u64().filter(|n| *n > 0) {
        limits.push(if n == 1 {
            "not empty".to_owned()
        } else {
            format!("at least {n} characters")
        });
    }
    if !limits.is_empty() {
        out = format!("{out} ({})", limits.join(", "));
    }
    out
}

fn plain(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn cell(s: &str) -> String {
    one_line(s).replace('|', "\\|")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The committed reference matches the schema (UPDATE_GOLDEN=1 rewrites it).
    #[test]
    fn policy_reference_is_current() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join(REFERENCE);
        let want = reference();
        if std::env::var("UPDATE_GOLDEN").is_ok_and(|v| v == "1") {
            std::fs::write(&path, &want).unwrap();
        }
        let have = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            have == want,
            "{REFERENCE} is out of date: UPDATE_GOLDEN=1 cargo test -p xtask"
        );
    }

    #[test]
    fn reference_covers_every_field() {
        let r = reference();
        for field in [
            "defaultAction",
            "enforceGuards",
            "selector",
            "network",
            "modbus",
            "ports",
        ] {
            assert!(r.contains(&format!("| `{field}` |")), "{field}");
        }
        assert!(r.contains("### PortRange"));
    }
}
