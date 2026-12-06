#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 NEXKERNEL
"""Create the repository's labels (labels.yml) and good first issues
(good-first-issues.md) with the gh CLI. Dry run unless --apply is given."""

import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent


def labels():
    """Parse labels.yml (a list of name/color/description maps, no nesting)."""
    out, cur = [], None
    for line in (HERE / "labels.yml").read_text(encoding="utf-8").splitlines():
        m = re.match(r'^(- )?\s*(name|color|description):\s*"?(.*?)"?\s*$', line)
        if not m:
            continue
        if m.group(1):
            cur = {}
            out.append(cur)
        cur[m.group(2)] = m.group(3)
    return out


def issues():
    """Split good-first-issues.md into (title, labels, body), one per '## ' section."""
    text = (HERE / "good-first-issues.md").read_text(encoding="utf-8")
    out = []
    for section in re.split(r"^## ", text, flags=re.M)[1:]:
        title, _, rest = section.partition("\n")
        m = re.match(r"\s*Labels:\s*(.+)\n", rest)
        if not m:
            sys.exit(f"missing Labels: line in {title!r}")
        names = [n.strip() for n in m.group(1).split(",")]
        out.append((title.strip(), names, rest[m.end():].strip() + "\n"))
    return out


def run(apply, *cmd):
    print("+", " ".join(cmd[:6]), "..." if len(cmd) > 6 else "")
    if apply:
        subprocess.run(cmd, check=True)


def main():
    apply = "--apply" in sys.argv[1:]
    known = {l["name"] for l in labels()}
    issue_list = issues()
    for _, names, _ in issue_list:
        missing = set(names) - known - {"bug", "enhancement", "documentation"}
        if missing:
            sys.exit(f"labels not in labels.yml: {sorted(missing)}")
    for l in labels():
        run(apply, "gh", "label", "create", l["name"], "--color", l["color"],
            "--description", l["description"], "--force")
    for title, names, body in issue_list:
        args = ["gh", "issue", "create", "--title", title, "--body", body]
        for n in names:
            args += ["--label", n]
        run(apply, *args)
    if not apply:
        print(f"\n{len(labels())} labels, {len(issue_list)} issues. Run with --apply to create them.")


if __name__ == "__main__":
    main()
