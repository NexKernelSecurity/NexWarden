# Security policy

NexWarden runs as root on servers, gateways and OT/ICS hosts, so we treat
vulnerabilities in it as urgent. Thank you for reporting them privately.

## Supported versions

NexWarden is pre-1.0. Security fixes go into the latest release and the `main`
branch; there are no backports to older 0.x releases.

| Version | Supported |
|---|---|
| `main` | Yes |
| Latest 0.x release | Yes |
| Older 0.x releases | No: upgrade to the latest release |

From 1.0 on, the latest minor release of each supported major version gets fixes.

## Reporting a vulnerability

Please do not open a public issue, pull request or discussion for a
vulnerability.

Report it privately, by either:

1. **GitHub private vulnerability reporting** (preferred):
   [Report a vulnerability](https://github.com/NexKernelSecurity/NexWarden/security/advisories/new)
   on the repository's Security tab.
2. **Email**: security@nexkernel.example (placeholder: replace with NEXKERNEL's
   security contact before publishing this file). Encrypt sensitive details if
   you can; ask for our key in a first message without them.

Please include:

- the affected version or commit, kernel version and distribution;
- the configuration involved (mode, `on_exit`, `tamper` settings, sinks);
- what an attacker needs (local user, root, network position, a malicious
  policy or SIEM endpoint) and what they gain;
- steps or a proof of concept to reproduce it.

[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) lists what NexWarden defends
against and its known limits. A report that bypasses a defense marked
"Prevented" or "Detected" there is a vulnerability. A limit listed as "Out of
scope" is not, unless you show a way to close it.

## What to expect

| Step | Target |
|---|---|
| Acknowledgement of your report | 2 business days |
| First assessment (confirmed or not, severity) | 7 days |
| Fix for a critical or high severity issue (enforcement bypass, privilege escalation, remote code execution) | 30 days |
| Fix for medium or low severity | 90 days |

We keep you informed at least every 14 days until the issue is fixed, and tell
you if a target will be missed and why.

## Disclosure policy

We follow coordinated disclosure:

1. We confirm the issue, agree on a severity (CVSS 3.1) and work on a fix,
   privately in a GitHub security advisory. You are welcome to review the fix.
2. We release the fix, publish the advisory with a CVE, and note it in
   CHANGELOG.md. Credit goes to you, under the name you choose, unless you
   prefer to stay anonymous.
3. Public disclosure happens when the fix is released, or 90 days after your
   report, whichever is first. We may agree with you on a short extension when a
   fix needs more time, for example for operators of OT sites who need a
   maintenance window to deploy it. If an issue is being exploited in the wild,
   we may publish mitigations earlier.

Please give us the time above before publishing details, and do not test against
systems you do not own or have permission to test. We will not pursue legal
action against good-faith research that follows this policy.
