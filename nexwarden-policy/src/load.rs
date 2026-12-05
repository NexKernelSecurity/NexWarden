// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! Loading a policy file and its included rule packs, with strict parsing and
//! `file:line:column` on every error.
//!
//! Checks of a single value (selectors, names, CIDRs, ports, ...) run while
//! deserializing, so the YAML parser reports their position. Checks across rules
//! (duplicate names) and include problems are located in the source text.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use crate::model::{DefaultAction, Guard, Inspect, Metadata, PolicyFile, Rule, RulePackFile};
use crate::sign::Keys;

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
    /// All guards (packs first, in include order).
    pub guards: Vec<Guard>,
    /// Names of the guards that are enforced; the others are audit-only.
    pub enforce_guards: Vec<String>,
}

impl Policy {
    /// The guard covering an outbound flow to (`protocol`, `port`), with whether
    /// it is enforced.
    pub fn guard_for(&self, protocol: u8, port: u16) -> Option<(&Guard, bool)> {
        self.guards
            .iter()
            .find(|g| g.covers(protocol, port))
            .map(|g| (g, self.enforce_guards.contains(&g.name)))
    }

    /// The guard with Modbus inspection, if any, with whether it is enforced.
    pub fn modbus_guard(&self) -> Option<(&Guard, bool)> {
        self.guards
            .iter()
            .find(|g| g.inspect == Some(Inspect::Modbus))
            .map(|g| (g, self.enforce_guards.contains(&g.name)))
    }
}

/// Everything a file contributes, with the index of its source.
#[derive(Default)]
struct Parts {
    rules: Vec<(Rule, usize)>,
    guards: Vec<(Guard, usize)>,
}

/// Policy loading errors.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Syntax, schema or validation error at a position.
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
    /// Error the parser could not place (e.g. an empty document).
    #[error("{file}: {message}")]
    Syntax {
        /// File.
        file: String,
        /// What is wrong.
        message: String,
    },
    /// Signatures are required and this file's is missing or wrong.
    #[error("{file}: {message}")]
    Signature {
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

/// A source file, kept to locate errors found after parsing.
struct Source {
    file: String,
    text: String,
}

impl Source {
    /// An error at the first line (after `after`, if given) containing `needle`;
    /// line 1 if it is not found.
    fn error_at(&self, needle: &str, after: Option<&str>, nth: usize, message: String) -> Error {
        let (line, column) = locate(&self.text, needle, after, nth).unwrap_or((1, 1));
        Error::Parse {
            file: self.file.clone(),
            line,
            column,
            message,
        }
    }
}

/// 1-based (line, column) of the `nth` (1-based) line containing `needle`,
/// counting only from the first line that starts with `after` (flow style keeps
/// the values on that line).
fn locate(text: &str, needle: &str, after: Option<&str>, nth: usize) -> Option<(usize, usize)> {
    let mut armed = after.is_none();
    let mut seen = 0;
    for (i, line) in text.lines().enumerate() {
        armed = armed || after.is_some_and(|a| line.trim_start().starts_with(a));
        if !armed {
            continue;
        }
        if let Some(col) = line.find(needle) {
            seen += 1;
            if seen == nth {
                return Some((i + 1, col + 1));
            }
        }
    }
    None
}

/// Where `name: <value>` appears for a rule (quoted or not, block or flow style).
fn name_needle(text: &str, name: &str) -> String {
    for q in ["", "\"", "'"] {
        let n = format!("name: {q}{name}{q}");
        if text.contains(&n) {
            return n;
        }
    }
    format!("name: {name}")
}

/// The parser's message alone: no snippet and no position (we print the position
/// ourselves), with control characters replaced, since the text can come from the file.
fn yaml_message(e: &serde_saphyr::Error) -> String {
    use serde_saphyr::{DefaultMessageFormatter, MessageFormatter};
    let mut e = e;
    while let serde_saphyr::Error::AliasError { error, .. }
    | serde_saphyr::Error::WithSnippet { error, .. } = e
    {
        e = error;
    }
    DefaultMessageFormatter
        .format_message(e)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn parse<T: serde::de::DeserializeOwned>(text: &str, file: &str) -> Result<T, Error> {
    serde_saphyr::from_str(text).map_err(|e| {
        let message = yaml_message(&e);
        match e.location() {
            Some(l) => Error::Parse {
                file: file.into(),
                line: usize::try_from(l.line()).unwrap_or(usize::MAX),
                column: usize::try_from(l.column()).unwrap_or(usize::MAX),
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
    let src = Source {
        file: origin.into(),
        text: text.into(),
    };
    if !f.include.is_empty() {
        return Err(src.error_at(
            "include",
            None,
            1,
            "include needs a policy loaded from a file".into(),
        ));
    }
    let parts = Parts {
        rules: f.rules.into_iter().map(|r| (r, 0)).collect(),
        guards: f.guards.into_iter().map(|g| (g, 0)).collect(),
    };
    finish(
        f.metadata,
        f.default_action,
        f.enforce_guards,
        parts,
        &[src],
    )
}

/// Loads a policy file, resolving `include`s relative to the including file.
pub fn load(path: &Path) -> Result<Policy, Error> {
    load_signed(path, &Keys::default())
}

/// Checks the signature of a file read for the policy (nothing to check without keys).
fn check_signature(keys: &Keys, path: &Path, text: &str) -> Result<(), String> {
    if keys.is_empty() {
        return Ok(());
    }
    keys.verify_file(path, text.as_bytes())
}

/// As [`load`], but with `keys` configured the policy file and every included file
/// must carry a valid `<file>.minisig` by one of them.
pub fn load_signed(path: &Path, keys: &Keys) -> Result<Policy, Error> {
    let file = path.display().to_string();
    let text = std::fs::read_to_string(path).map_err(|source| Error::Io {
        file: file.clone(),
        source,
    })?;
    check_signature(keys, path, &text).map_err(|message| Error::Signature {
        file: file.clone(),
        message,
    })?;
    let f: PolicyFile = parse(&text, &file)?;
    let mut sources = vec![Source { file, text }];
    let mut parts = Parts::default();
    let mut stack = vec![canonical(path)];
    for inc in &f.include {
        include(path, 0, inc, &mut stack, &mut sources, &mut parts, keys)?;
    }
    parts.rules.extend(f.rules.into_iter().map(|r| (r, 0)));
    parts.guards.extend(f.guards.into_iter().map(|g| (g, 0)));
    finish(
        f.metadata,
        f.default_action,
        f.enforce_guards,
        parts,
        &sources,
    )
}

fn canonical(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_owned())
}

/// Loads one included pack (and its includes). `from` is the including file and
/// `from_idx` its index in `sources`.
fn include(
    from: &Path,
    from_idx: usize,
    inc: &str,
    stack: &mut Vec<PathBuf>,
    sources: &mut Vec<Source>,
    out: &mut Parts,
    keys: &Keys,
) -> Result<(), Error> {
    let at = |sources: &Vec<Source>, message: String| {
        sources[from_idx].error_at(inc, Some("include"), 1, message)
    };
    if stack.len() > MAX_INCLUDE_DEPTH {
        return Err(at(
            sources,
            format!("includes nest deeper than {MAX_INCLUDE_DEPTH}"),
        ));
    }
    let path = from.parent().unwrap_or(Path::new(".")).join(inc);
    let key = canonical(&path);
    if stack.contains(&key) {
        return Err(at(
            sources,
            format!("include cycle through {}", path.display()),
        ));
    }
    let text = std::fs::read_to_string(&path).map_err(|e| {
        at(
            sources,
            format!("cannot read included file {}: {e}", path.display()),
        )
    })?;
    let file = path.display().to_string();
    check_signature(keys, &path, &text).map_err(|message| Error::Signature {
        file: file.clone(),
        message,
    })?;
    let pack: RulePackFile = parse(&text, &file)?;
    sources.push(Source { file, text });
    let idx = sources.len() - 1;
    stack.push(key);
    for inner in &pack.include {
        include(&path, idx, inner, stack, sources, out, keys)?;
    }
    stack.pop();
    out.rules.extend(pack.rules.into_iter().map(|r| (r, idx)));
    out.guards.extend(pack.guards.into_iter().map(|g| (g, idx)));
    Ok(())
}

/// Cross-rule checks, then the policy.
fn finish(
    metadata: Metadata,
    default_action: DefaultAction,
    enforce_guards: Vec<String>,
    parts: Parts,
    sources: &[Source],
) -> Result<Policy, Error> {
    let Parts { rules, guards } = parts;
    // Guards: unique names, disjoint ports, one Modbus inspection; the enforced
    // ones must exist (a typo must not silently leave a guard in audit).
    let mut seen: HashMap<&str, usize> = HashMap::new();
    for (i, (g, src)) in guards.iter().enumerate() {
        let s = &sources[*src];
        let at = |m: String| s.error_at(&name_needle(&s.text, &g.name), Some("guards"), 1, m);
        if seen.insert(g.name.as_str(), *src).is_some() {
            return Err(at(format!("guard name {:?} is used twice", g.name)));
        }
        for (other, _) in &guards[..i] {
            let overlap = |a: &[crate::net::PortRange], b: &[crate::net::PortRange]| {
                a.iter()
                    .any(|x| b.iter().any(|y| x.lo <= y.hi && y.lo <= x.hi))
            };
            if overlap(&g.tcp, &other.tcp) || overlap(&g.udp, &other.udp) {
                return Err(at(format!(
                    "guard {:?} overlaps the ports of guard {:?}",
                    g.name, other.name
                )));
            }
            if g.inspect.is_some() && other.inspect == g.inspect {
                return Err(at(
                    "only one guard may inspect modbus (the kernel inspects one port)".into(),
                ));
            }
        }
    }
    if let Some(e) = enforce_guards
        .iter()
        .find(|e| !seen.contains_key(e.as_str()))
    {
        let s = &sources[0];
        return Err(s.error_at(
            e,
            Some("enforceGuards"),
            1,
            format!(
                "enforceGuards names {e:?}, but no included pack or this file defines that guard"
            ),
        ));
    }
    let guards = guards.into_iter().map(|(g, _)| g).collect();
    // Rule names are unique across the policy and its packs. The error points at
    // the second definition (its file and line).
    let mut first: HashMap<&str, usize> = HashMap::new();
    let mut per_file: HashMap<(usize, &str), usize> = HashMap::new();
    for (r, src) in &rules {
        let nth = per_file.entry((*src, r.name.as_str())).or_insert(0);
        *nth += 1;
        if let Some(prev) = first.insert(r.name.as_str(), *src) {
            let s = &sources[*src];
            let other = if prev == *src {
                String::new()
            } else {
                format!(" (first defined in {})", sources[prev].file)
            };
            return Err(s.error_at(
                &name_needle(&s.text, &r.name),
                Some("rules"),
                *nth,
                format!("rule name {:?} is used twice{other}", r.name),
            ));
        }
    }
    Ok(Policy {
        metadata,
        default_action,
        rules: rules.into_iter().map(|(r, _)| r).collect(),
        guards,
        enforce_guards,
    })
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

    /// What the move from serde_yaml_ng to serde-saphyr kept or tightened.
    #[test]
    fn yaml_parser_edge_cases() {
        // A list with every entry commented out is empty, as before.
        let p = from_str(
            &format!("{MIN}rules:\n  - name: x\n    selector: {{ exe: /bin/x }}\n    network:\n      # none yet\n"),
            "t.yaml",
        )
        .unwrap();
        assert!(p.rules[0].network.is_empty());
        assert!(
            from_str(&format!("{MIN}rules:\n"), "t.yaml")
                .unwrap()
                .rules
                .is_empty()
        );
        // Leading zeros are ambiguous (octal in YAML 1.1): rejected, never read as 61 or 49.
        let e = err(
            "rules:\n  - name: x\n    selector: { exe: /bin/x }\n    network:\n      - { cidr: 10.0.0.0/8, ports: [061] }\n",
        );
        assert!(e.starts_with("t.yaml:9:"), "{e}");
        // Duplicate keys are rejected, never resolved silently.
        let e = err("rules:\n  - name: x\n    name: y\n    selector: { exe: /bin/x }\n");
        assert!(e.contains("duplicate"), "{e}");
        // Messages are one line: no snippet, the position only in front.
        let e = err("rules:\n  - name: x\n    selector: { exe: curl }\n");
        assert!(
            !e.contains('\n') && e.matches("t.yaml:").count() == 1,
            "{e}"
        );
    }

    #[test]
    fn semantic_errors() {
        for (text, want) in [
            ("rules:\n  - { name: a, selector: {} }\n", "at least one of"),
            (
                "rules:\n  - { name: \"\", selector: { user: x } }\n",
                "must not be empty",
            ),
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
            let pos: Vec<&str> = e.splitn(4, ':').collect();
            assert!(
                pos[0] == "t.yaml"
                    && pos[1].parse::<usize>().is_ok_and(|l| l > 5)
                    && pos[2].parse::<usize>().is_ok(),
                "no position: {e}"
            );
        }
    }

    #[test]
    fn signed_loading_checks_the_policy_and_every_include() {
        use crate::sign::{
            signature_path,
            tests::{keypair, sign},
        };
        let d = tempfile::tempdir().unwrap();
        let (keys, sk) = keypair();
        let w = |name: &str, body: &str, signed: bool| {
            let p = d.path().join(name);
            std::fs::write(&p, body).unwrap();
            let sig = signature_path(&p);
            if signed {
                std::fs::write(sig, sign(&sk, body.as_bytes())).unwrap();
            } else {
                let _ = std::fs::remove_file(sig);
            }
        };
        let pack = "apiVersion: nexwarden/v1
kind: RulePack
metadata: { name: ntp }
rules:
  - name: chrony
    selector: { exe: /usr/sbin/chronyd }
";
        w("ntp.yaml", pack, true);
        w(
            "p.yaml",
            &format!(
                "{MIN}include: [ntp.yaml]
"
            ),
            true,
        );
        let p = d.path().join("p.yaml");
        assert_eq!(load_signed(&p, &keys).unwrap().rules.len(), 1);

        // An unsigned include is rejected, and so is one changed after signing.
        w("ntp.yaml", pack, false);
        let e = load_signed(&p, &keys).unwrap_err();
        assert!(
            matches!(e, Error::Signature { ref file, .. } if file.ends_with("ntp.yaml")),
            "{e}"
        );
        w("ntp.yaml", pack, true);
        std::fs::write(d.path().join("ntp.yaml"), pack.replace("chronyd", "evil")).unwrap();
        assert!(matches!(
            load_signed(&p, &keys),
            Err(Error::Signature { .. })
        ));
        // Without keys, nothing is checked.
        assert_eq!(load(&p).unwrap().rules.len(), 1);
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
        assert!(
            e.contains("ntp.yaml:4:"),
            "cycle points at the include line: {e}"
        );

        // A duplicate across files points at the second definition.
        w(
            "packs/ntp.yaml",
            "apiVersion: nexwarden/v1\nkind: RulePack\nmetadata: { name: ntp }\nrules:\n  - name: resolver\n    selector: { exe: /usr/sbin/chronyd }\n",
        );
        let e = load(&d.path().join("p.yaml")).unwrap_err().to_string();
        assert!(
            e.contains("dns.yaml:6:") && e.contains("used twice (first defined in"),
            "{e}"
        );

        w(
            "p.yaml",
            &format!("{MIN}include:\n  - packs/missing.yaml\n"),
        );
        let e = load(&d.path().join("p.yaml")).unwrap_err().to_string();
        assert!(e.contains("p.yaml:6:") && e.contains("cannot read"), "{e}");
    }
}
