# Governance

NexWarden is an open-source project started and sponsored by
[NEXKERNEL](https://nexkernel.com). This document describes how it is run. It
will change as the community grows; changes to it follow the process for
significant decisions below.

## Roles

**Users** run NexWarden. Their bug reports, questions and feedback shape the
project.

**Contributors** improve it: code, documentation, translations, reviews, issue
triage, testing on new kernels and hardware, answering questions. Anyone can be
a contributor; no permission is needed.

**Maintainers** are contributors with write access, listed in
[MAINTAINERS.md](MAINTAINERS.md). They:

- review and merge pull requests;
- triage issues and keep the roadmap current;
- cut releases and handle security reports ([SECURITY.md](SECURITY.md));
- uphold the [Code of Conduct](CODE_OF_CONDUCT.md);
- mentor contributors and grow the maintainer team.

Some maintainers own an area (for example the eBPF programs, the policy engine or
OT protocols), as recorded in MAINTAINERS.md and `.github/CODEOWNERS`. Changes in
an area need a review from one of its owners.

## Decision making

**Everyday changes** are decided in pull requests by **lazy consensus**: a change
that passes CI and has an approving review from a maintainer (an area owner,
where there is one) can be merged, unless another maintainer objects. A
maintainer does not approve their own pull request.

**Significant decisions** go through a public issue labelled `proposal`, open for
at least 7 days before a decision. Significant means:

- a change to the policy format, the API (`nexwarden.v1`), the event schema's
  compatibility, or other interfaces users depend on;
- anything that changes what NexWarden blocks by default or how it fails;
- new kernel requirements, new dependencies on external services, licensing;
- the roadmap's milestones, this document, and adding or removing maintainers.

Maintainers aim for consensus. If there is none, the decision is made by a
majority vote of the maintainers, recorded in the issue. While the project has
fewer than three maintainers, the maintainers decide together and explain the
decision in the issue.

**Safety comes first.** On anything that could cause an unexpected block on a
production or industrial host, a maintainer's objection on safety grounds holds
until it is resolved, not outvoted.

**Security fixes** may be developed and merged privately, then disclosed, as
described in SECURITY.md.

## Becoming a maintainer

Maintainers are chosen for sustained, high-quality contribution and good
judgment, not for volume or affiliation. Typically a candidate has:

- contributed meaningful changes over several months (code, docs or reviews);
- reviewed other people's pull requests helpfully;
- shown they understand the project's safety rules (fail open, enforce only by
  operator choice) and coding rules;
- treated others according to the Code of Conduct.

Any maintainer can nominate a contributor, and contributors can ask to be
considered. The nomination is discussed by the maintainers, and the candidate
becomes a maintainer if no maintainer objects within 7 days (or, with three or
more maintainers, by a two-thirds majority). New maintainers are added to
MAINTAINERS.md in a pull request.

The project welcomes maintainers from outside NEXKERNEL, and aims to have
maintainers from more than one organization.

## Stepping down

Maintainers can step down at any time and become emeritus maintainers, listed
with thanks. A maintainer inactive for six months is asked whether they want to
continue; without an answer within a month, they become emeritus. A maintainer
can be removed for a Code of Conduct violation or by a two-thirds vote of the
other maintainers.

## Releases

Maintainers cut releases from `main` by pushing a `vX.Y.Z` tag; the
release workflow builds, signs and publishes them ([docs/RELEASING.md](docs/RELEASING.md)).
Versions follow [semantic versioning](https://semver.org/).
