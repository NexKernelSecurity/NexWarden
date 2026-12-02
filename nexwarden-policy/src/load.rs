// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Loading a policy file and its included rule packs, with strict parsing,
//! `file:line:column` errors and semantic validation.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
};

use crate::{
    glob,
    model::{DefaultAction, Metadata, PolicyFile, Rule, RulePackFile},
};

/// Includes nest at most this deep.
const MAX_INCLUDE_DEPTH: usize = 8;

/// A loaded policy with includes resolved (pack rules first, in include order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Metadata of the top-level file.
    pub metadata: Metadata,
    /// Action for processes no rule selects.
    pub default_action: DefaultAction,
    /// All rules.
    pub rules: Vec<Rule>,
}

/// Policy loading errors.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// YAML syntax or schema error at a position.
    #[error("{file}:{line}:{column}: {message}")]
    Parse {
        /// File.
        file: String,
        /// 1-based line.
        line: usize,
        /// 1-based column.
        column: usize,
        /// What is wrong.
        message: String,
    },
    /// YAML error without a position.
    #[error("{file}: {message}")]
    Syntax {
        /// File.
        file: String,
        /// What is wrong.
        message: String,
    },
    /// Semantic error (after parsing).
    #[error("{file}: {message}")]
    Invalid {
        /// File.
        file: String,
        /// What is wrong.
        message: String,
    },
    /// File could not be read.
    #[error("{file}: {source}")]
    Io {
        /// File.
        file: String,
        /// Cause.
        source: std::io::Error,
    },
}

fn parse<T: serde::de::DeserializeOwned>(text: &str, file: &str) -> Result<T, Error> {
    serde_yaml_ng::from_str(text).map_err(|e| {
        let message = e.to_string();
        // serde_yaml appends " at line L column C"; we put the position in front.
        let message = message
            .split(" at line ")
            .next()
            .unwrap_or(&message)
            .to_owned();
        match e.location() {
            Some(l) => Error::Parse {
                file: file.into(),
                line: l.line(),
                column: l.column(),
                message,
            },
            None => Error::Syntax {
                file: file.into(),
                message,
            },
        }
    })
}

/// Parses a policy from text (no includes allowed: they need a file location).
pub fn from_str(text: &str, origin: &str) -> Result<Policy, Error> {
    let f: PolicyFile = parse(text, origin)?;
    if !f.include.is_empty() {
        return Err(Error::Invalid {
            file: origin.into(),
            message: "include needs a policy loaded from a file".into(),
        });
    }
    let p = Policy {
        metadata: f.metadata,
        default_action: f.default_action,
        rules: f.rules,
    };
    validate(&p, origin)?;
    Ok(p)
}

/// Loads a policy file, resolving `include`s relative to the including file.
pub fn load(path: &Path) -> Result<Policy, Error> {
    let file = path.display().to_string();
    let text = std::fs::read_to_string(path).map_err(|source| Error::Io {
        file: file.clone(),
        source,
    })?;
    let f: PolicyFile = parse(&text, &file)?;
    let mut rules = Vec::new();
    let mut stack = HashSet::from([canonical(path)]);
    for inc in &f.include {
        include(path, inc, &mut stack, 1, &mut rules)?;
    }
    rules.extend(f.rules);
    let p = Policy {
        metadata: f.metadata,
        default_action: f.default_action,
        rules,
    };
    validate(&p, &file)?;
    Ok(p)
}

fn canonical(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_owned())
}

fn include(
    from: &Path,
    inc: &str,
    stack: &mut HashSet<PathBuf>,
    depth: usize,
    out: &mut Vec<Rule>,
) -> Result<(), Error> {
    let origin = from.display().to_string();
    if depth > MAX_INCLUDE_DEPTH {
        return Err(Error::Invalid {
            file: origin,
            message: format!("includes nest deeper than {MAX_INCLUDE_DEPTH}"),
        });
    }
    let path = from.parent().unwrap_or(Path::new(".")).join(inc);
    let key = canonical(&path);
    if !stack.insert(key.clone()) {
        return Err(Error::Invalid {
            file: origin,
            message: format!("include cycle through {}", path.display()),
        });
    }
    let file = path.display().to_string();
    let text = std::fs::read_to_string(&path).map_err(|source| Error::Io {
        file: file.clone(),
        source,
    })?;
    let pack: RulePackFile = parse(&text, &file)?;
    for inner in &pack.include {
        include(&path, inner, stack, depth + 1, out)?;
    }
    out.extend(pack.rules);
    stack.remove(&key);
    Ok(())
}

/// Semantic checks that need the whole policy.
fn validate(p: &Policy, file: &str) -> Result<(), Error> {
    let bad = |message: String| {
        Err(Error::Invalid {
            file: file.into(),
            message,
        })
    };
    if p.metadata.name.trim().is_empty() {
        return bad("metadata.name must not be empty".into());
    }
    let mut names = HashSet::new();
    for r in &p.rules {
        if r.name.trim().is_empty() {
            return bad("every rule needs a name".into());
        }
        if !names.insert(r.name.as_str()) {
            return bad(format!("rule name {:?} is used twice", r.name));
        }
        let s = &r.selector;
        if s.exe.is_none()
            && s.sha256.is_none()
            && s.unit.is_none()
            && s.image.is_none()
            && s.user.is_none()
        {
            return bad(format!(
                "rule {:?}: the selector needs at least one of exe, sha256, unit, image, user",
                r.name
            ));
        }
        if let Some(h) = &s.sha256
            && !(h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return bad(format!(
                "rule {:?}: sha256 must be 64 hex characters",
                r.name
            ));
        }
        if let Some(e) = &s.exe
            && !(e.starts_with('/') || e.starts_with("comm:") || glob::is_glob(e))
        {
            return bad(format!(
                "rule {:?}: exe {e:?} must be an absolute path or a glob",
                r.name
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Target;

    const MIN: &str =
        "apiVersion: nexwarden/v1\nkind: Policy\nmetadata: { name: t }\ndefaultAction: deny\n";

    #[test]
    fn parses_a_full_policy() {
        let text = format!(
            "{MIN}rules:\n  - name: gw\n    selector: {{ exe: /opt/gw, unit: gw.service, user: scada }}\n    network:\n      - {{ protocol: tcp, cidr: 10.0.0.0/8, ports: [502, \"8000-8100\"] }}\n      - {{ direction: inbound, protocol: tcp, cidr: 0.0.0.0/0, ports: [8443] }}\n      - {{ protocol: udp, dns: NTP.Plant.Local., ports: [123] }}\n"
        );
        let p = from_str(&text, "t.yaml").unwrap();
        let r = &p.rules[0];
        assert_eq!(r.network.len(), 3);
        assert_eq!(r.network[2].target, Target::Dns("ntp.plant.local".into()));
        assert_eq!(r.network[0].ports.as_ref().map(Vec::len), Some(2));
    }

    fn err(text: &str) -> String {
        from_str(&format!("{MIN}{text}"), "t.yaml")
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn errors_carry_line_and_column() {
        let e = err("rules:\n  - name: x\n    selector: { exe: /bin/x }\n    netwrk: []\n");
        assert!(e.starts_with("t.yaml:8:5: "), "{e}");
        assert!(e.contains("unknown field `netwrk`"), "{e}");
        let e = err(
            "rules:\n  - name: x\n    selector: { exe: /bin/x }\n    network:\n      - { cidr: 10.0.0.1/8 }\n",
        );
        assert!(
            e.starts_with("t.yaml:9:") && e.contains("did you mean 10.0.0.0/8"),
            "{e}"
        );
        let e = err(
            "rules:\n  - name: x\n    selector: { exe: /bin/x }\n    network:\n      - { protocol: icmp, cidr: 10.0.0.0/8, ports: [1] }\n",
        );
        assert!(e.contains("icmp has no ports"), "{e}");
        let e = from_str(
            "apiVersion: nexwarden/v2\nkind: Policy\nmetadata: {name: t}\ndefaultAction: deny\n",
            "t.yaml",
        )
        .unwrap_err()
        .to_string();
        assert!(e.starts_with("t.yaml:1:"), "{e}");
    }

    #[test]
    fn semantic_errors() {
        for (text, want) in [
            ("rules:\n  - { name: a, selector: {} }\n", "at least one of"),
            (
                "rules:\n  - { name: a, selector: { user: x } }\n  - { name: a, selector: { user: y } }\n",
                "used twice",
            ),
            (
                "rules:\n  - { name: a, selector: { sha256: abc } }\n",
                "64 hex",
            ),
            (
                "rules:\n  - { name: a, selector: { exe: curl } }\n",
                "absolute path",
            ),
            (
                "rules:\n  - name: a\n    selector: { user: x }\n    network: [ { dns: \"bad name!\" } ]\n",
                "not a valid host name",
            ),
            (
                "rules:\n  - name: a\n    selector: { user: x }\n    network: [ { ports: [1] } ]\n",
                "needs cidr or dns",
            ),
        ] {
            let e = err(text);
            assert!(e.contains(want), "{text} -> {e}");
        }
    }

    #[test]
    fn includes_resolve_relative_and_detect_cycles() {
        let d = tempfile::tempdir().unwrap();
        let w = |name: &str, body: &str| std::fs::write(d.path().join(name), body).unwrap();
        std::fs::create_dir(d.path().join("packs")).unwrap();
        w(
            "packs/dns.yaml",
            "apiVersion: nexwarden/v1\nkind: RulePack\nmetadata: { name: dns }\ninclude: [ntp.yaml]\nrules:\n  - name: resolver\n    selector: { unit: systemd-resolved.service }\n    network: [ { protocol: udp, cidr: 0.0.0.0/0, ports: [53] } ]\n",
        );
        w(
            "packs/ntp.yaml",
            "apiVersion: nexwarden/v1\nkind: RulePack\nmetadata: { name: ntp }\nrules:\n  - name: chrony\n    selector: { exe: /usr/sbin/chronyd }\n",
        );
        w(
            "p.yaml",
            &format!(
                "{MIN}include: [packs/dns.yaml]\nrules:\n  - name: own\n    selector: {{ user: scada }}\n"
            ),
        );
        let p = load(&d.path().join("p.yaml")).unwrap();
        let names: Vec<&str> = p.rules.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["chrony", "resolver", "own"]);

        w(
            "packs/ntp.yaml",
            "apiVersion: nexwarden/v1\nkind: RulePack\nmetadata: { name: ntp }\ninclude: [dns.yaml]\n",
        );
        let e = load(&d.path().join("p.yaml")).unwrap_err().to_string();
        assert!(e.contains("include cycle"), "{e}");
    }
}
