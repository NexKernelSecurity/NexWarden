// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 NEXKERNEL

//! `cargo xtask changelog-check`: a change to what users run (agent, CLI, policy
//! language, API, kernel programs, packaging, SIEM rules) needs a CHANGELOG.md
//! entry. Set `NW_SKIP_CHANGELOG=1` (CI: the `no-changelog` PR label) when a
//! change really is invisible to users.

use std::process::Command;

use anyhow::{Context as _, bail, ensure};

/// Whether a change to `path` is visible to users.
fn user_visible(path: &str) -> bool {
    const ROOTS: [&str; 9] = [
        "nexwarden-agent/",
        "nexwarden-api/",
        "nexwarden-cli/",
        "nexwarden-common/",
        "nexwarden-ebpf/",
        "nexwarden-policy/",
        "packaging/",
        "deploy/",
        "policies/",
    ];
    const NOT: [&str; 5] = [
        "/tests/",
        "/testdata/",
        "/snapshots/",
        "tests.rs",
        "/benches/",
    ];
    ROOTS.iter().any(|r| path.starts_with(r)) && !NOT.iter().any(|n| path.contains(n))
}

fn git(args: &[&str]) -> anyhow::Result<String> {
    let o = Command::new("git")
        .args(args)
        .output()
        .context("running git")?;
    ensure!(
        o.status.success(),
        "git {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&o.stderr)
    );
    Ok(String::from_utf8(o.stdout)?)
}

/// Fails if user-visible files changed since the merge base with `base` (committed,
/// uncommitted or untracked) and CHANGELOG.md did not.
pub fn check(base: &str) -> anyhow::Result<()> {
    if std::env::var("NW_SKIP_CHANGELOG").is_ok_and(|v| !v.is_empty() && v != "0") {
        println!("changelog-check: skipped (NW_SKIP_CHANGELOG)");
        return Ok(());
    }
    let mb = git(&["merge-base", base, "HEAD"])
        .with_context(|| format!("no merge base with {base} (fetch it first)"))?;
    let mut changed = git(&["diff", "--name-only", mb.trim()])?;
    changed.push_str(&git(&["ls-files", "--others", "--exclude-standard"])?);
    let files: Vec<&str> = changed.lines().collect();
    let visible: Vec<&str> = files.iter().copied().filter(|f| user_visible(f)).collect();
    if visible.is_empty() || files.contains(&"CHANGELOG.md") {
        println!(
            "changelog-check: ok ({} user-visible files changed)",
            visible.len()
        );
        return Ok(());
    }
    bail!(
        "user-visible files changed without a CHANGELOG.md entry under [Unreleased]:\n  {}\n\
         Add one, or set NW_SKIP_CHANGELOG=1 (label the PR no-changelog) if users cannot see the change.",
        visible.join("\n  ")
    )
}

#[cfg(test)]
mod tests {
    use super::user_visible;

    #[test]
    fn classifies_paths() {
        assert!(user_visible("nexwarden-agent/src/pipeline.rs"));
        assert!(user_visible("packaging/nexwardend.service"));
        assert!(user_visible("deploy/wazuh/nexwarden_rules.xml"));
        assert!(!user_visible("nexwarden-agent/src/export/tests.rs"));
        assert!(!user_visible("nexwarden-cli/tests/snapshots/x.snap"));
        assert!(!user_visible("nexwarden-policy/testdata/golden.yaml"));
        assert!(!user_visible("xtask/src/main.rs"));
        assert!(!user_visible(".github/workflows/ci.yml"));
        assert!(!user_visible("docs/POLICY.md"));
    }
}
