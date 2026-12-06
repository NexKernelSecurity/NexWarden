# Getting help

## Read first

- [Documentation site](https://nexkernelsecurity.github.io/NexWarden/), in
  particular [Getting started](docs/book/src/getting-started.md) and
  [Troubleshooting](docs/book/src/operations/troubleshooting.md).
- `nexwarden doctor`: checks the host and the agent, and prints a fix for every
  problem it finds.
- The [CLI reference](docs/CLI.md) and [configuration reference](docs/CONFIG.md).

## Ask

- **Questions, ideas, "how do I...":** open an
  [issue](https://github.com/NexKernelSecurity/NexWarden/issues/new/choose).
  Search the existing ones first; your question may be answered already.
- **Bugs:** use the bug report form. Include the output of `nexwarden doctor`,
  `nexwarden status --json`, your distribution and `uname -r`, and the relevant
  log lines (`journalctl -u nexwardend`). Remove anything private first: host
  names, addresses, user names.
- **Feature requests:** use the feature request form, and describe the problem
  before the solution.
- **Security vulnerabilities:** never in a public issue. Follow
  [SECURITY.md](SECURITY.md).

Maintainers and contributors answer in their own time, usually within a few
working days. Issues in English or Arabic are both welcome.

## Commercial support

For commercial support, contact [NEXKERNEL](https://nexkernel.com), which
started the project. The open-source project does not depend on it: everything
in this repository is free to use under its licenses.
