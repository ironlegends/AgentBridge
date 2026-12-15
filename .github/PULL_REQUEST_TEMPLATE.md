## Summary

<!-- Explain the problem solved and what changed. -->

## Type of Change

- [ ] Bug fix
- [ ] New feature / platform parity
- [ ] Security hardening
- [ ] Documentation / CI / tooling

## Verification

- [ ] Describe the behavior and test evidence on Windows, macOS and Linux. Identify any native checks still pending.
- [ ] `cargo test --locked --workspace` passes locally
- [ ] Locked Clippy checks pass for the workspace, its Windows target, strict portable crates and, if affected, standalone desktop (see `CONTRIBUTING.md`)
- [ ] `cargo build --locked --release -p agent-bridge` succeeds
- [ ] Native desktop tests pass on Windows (`cargo test --locked --manifest-path app/src-tauri/Cargo.toml`), if affected
- [ ] Desktop frontend tests pass (`node --test app/tests/live-profile.test.cjs`), if affected
- [ ] Web-dispatch & browser worker JS unit tests pass (`node --test skills/agent-bridge-web-dispatch/web-dispatch.test.mjs`, `npm --prefix workers/browser-playwright run test:unit`), if affected
- [ ] JSDoc `checkJs` static typecheck passes (`npm --prefix scripts/js ci` and `npm --prefix scripts/js run typecheck`), if `app/ui/`, `workers/browser-playwright/`, `skills/agent-bridge-web-dispatch/`, or `scripts/js/` changed
- [ ] Portable CLI library & stdio contract checks pass (see the explicit library test filters and binary build in `CONTRIBUTING.md`), if affected
- [ ] Python script tests pass (`python3 -m unittest discover -s scripts/rust -p 'test_*.py'`), if affected
- [ ] Repository hygiene & documentary fact checks pass (`python3 scripts/rust/repository_hygiene.py --repo .`, `python3 scripts/rust/check_doc_facts.py --repo .`)
- [ ] Dependency/notice pre-check passes (`python3 scripts/rust/check_dependency_sync.py --repo .`), if Cargo inputs changed
- [ ] Rust comment ratchet passes (`python3 scripts/rust/comment_ratchet.py --base-ref origin/main`)
- [ ] Added or updated regression tests (happy path + fail-closed cases)
- [ ] Updated `README.md` and the relevant `docs/` files (when behavior, contracts, or commands change)
- [ ] Confirmed zero secrets, personal paths, or debug artifacts (`*.pdb`) are included
