## What and why

<!-- What does this change, and why? Link the issue it fixes: "Fixes #123". -->

## How it was tested

<!-- Commands you ran, kernels you tested on, what you checked by hand. -->

## Definition of done

<!-- Tick what applies; explain anything you skipped. See CONTRIBUTING.md. -->

- [ ] `cargo build` succeeds (including the embedded eBPF object)
- [ ] `cargo clippy --all-targets -- -D warnings` is clean; `cargo fmt --all --check` is clean
- [ ] `cargo test` passes; new logic has tests (programs that load are checked on a real kernel)
- [ ] `cargo deny check` passes
- [ ] Docs updated (rustdoc, docs/, CLAUDE.md, docs/ARCHITECTURE.md as relevant)
- [ ] CHANGELOG.md entry under `[Unreleased]` for user-visible changes (`cargo xtask changelog-check`)
- [ ] Kernel-facing changes: the kernel matrix passes (`cargo xtask kernel-test <target>`, or CI)
- [ ] Nothing blocks traffic unless the operator chose enforce mode; failures fail open
- [ ] Every commit is signed off (`git commit -s`, DCO)
