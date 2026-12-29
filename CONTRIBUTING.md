# Contributing to Agent Bridge

Thank you for your interest in contributing to **Agent Bridge**!

## Development Setup

### Prerequisites
- Current stable Rust toolchain with Clippy, matching the CI configuration (Edition 2021)
- Git
- Python 3 for the release, packaging and repository-hygiene scripts and their tests in `scripts/rust`
- System Node.js is a development-only tool for the dependency-free desktop frontend state tests (`node --test`); the optional pinned browser worker bundles its own runtime
- Google Chrome at a qualified standard installation for native browser tests; Unix CI requires those tests to run.
- Linux native window tests: Xvfb, XKB utilities and base fonts (the fixture uses a disposable display).

### Tested Rust versions

Use current stable with Clippy for development. On Windows x64 (MSVC), Linux
x64 and macOS ARM64, stable was Rust 1.101.0 when we checked the locked
graphs at `3c4da75`. With both toolchains installed, reproduce the checks
from the repository root.

```sh
cargo +1.91.0 check --locked --workspace --all-targets
cargo +1.94.0 check --locked --manifest-path app/src-tauri/Cargo.toml --all-targets
```

The root dependencies declare up to Rust 1.89. The CLI uses
[`str::floor_char_boundary`](https://doc.rust-lang.org/std/primitive.str.html#method.floor_char_boundary),
stable since 1.91. The independent desktop lock includes the dialog and
filesystem plugins requiring 1.94. Some dependencies declare no minimum.
These checks cover the default features of those revisions. They do not
promise compatibility with future lockfiles, qualify release packages or
replace the [CUA producer's exact toolchain records](native/cua-patches/README.md).

### Build & Test

Run the full workspace regression suite across all 14 crates:

```sh
cargo test --locked --workspace
```

The default Rust suites have zero ignored tests. Keep tests that require
external fixtures behind explicit Cargo features:

- `cargo test --locked -p agent-bridge --features qualification` enables Windows release qualification tests.
- `cargo test --locked -p agent-bridge-lifecycle --features low-il-specimen` enables the Windows diagnostics that require an approved Low-IL specimen.
- `cargo test --locked --manifest-path app/src-tauri/Cargo.toml --features systemd-user-fixture` drives the Linux panel supervisor against a disposable unit in a live `systemd --user` manager. Use a disposable account. The test creates an exclusive `~/.config/systemd/user/agent-bridge-fixture-<uuid>.service` and removes its unit after the check.

Run the independent native desktop application tests (separate Cargo workspace) and the Node.js unit suites (`node --test`):

```sh
cargo test --locked --manifest-path app/src-tauri/Cargo.toml
node --test app/tests/live-profile.test.cjs
node --test skills/agent-bridge-web-dispatch/web-dispatch.test.mjs
npm --prefix workers/browser-playwright run test:unit
npm --prefix scripts/js ci
npm --prefix scripts/js run typecheck
```

Run the locked Clippy gates used by the Ubuntu quick lane:

```sh
cargo clippy --locked --workspace --all-targets
cargo clippy --locked --all-targets -p agent-bridge-core -p agent-bridge-import -p agent-bridge-gateway -p agent-bridge-http -p agent-bridge-leases -p agent-bridge-web-launch -- -D warnings
cargo clippy --locked --manifest-path app/src-tauri/Cargo.toml --all-targets
```

Install Clippy with `rustup component add clippy` if needed. On Ubuntu the desktop
command needs `pkg-config`, `libgtk-3-dev`, `libwebkit2gtk-4.1-dev`, and
`libayatana-appindicator3-dev`. Workspace members inherit the targeted deny
rules for debug output, leaked resources via `mem::forget`, and unfinished code.
The standalone Tauri app has the same rules in its own manifest. All other
warnings remain visible; the six portable crates in the second command also
treat every warning as an error.

The quick lane also type-checks Windows code from Ubuntu. Locally, install the
MinGW-w64 C compiler (`gcc-mingw-w64-x86-64-win32` on Ubuntu) and run:

```sh
rustup target add x86_64-pc-windows-gnu
cargo clippy --locked --target x86_64-pc-windows-gnu --workspace --all-targets
```

`npm --prefix scripts/js run typecheck` checks three projects. The desktop UI uses DOM and Tauri types. The browser worker uses Node 26 types. The dispatch project checks `portable.mjs`, `dispatch.js`, and `gemini.mjs` with the host APIs they consume. Run `npm --prefix scripts/js run typecheck:dispatch` to check just those three modules and their compile-only contract. The development tooling stays in `scripts/js/` and is excluded from release archives. Changes to these projects select the Ubuntu `quick-rust` lane on ready PRs.

The selected CLI tests cover catalogues, manifests, client sessions,
profiles, bounded stdio output, actor proofs and signed Unix restarts.
Build `agent-bridge` for the separate stdio dispatch contract.

```sh
cargo test --locked -p agent-bridge --lib --test cli_and_gaps_regression -- runtime::catalogue_metadata_tests catalogue_selection::tests manifest_cli::tests capability_manifest::tests backend::tests::portable_unified_bearers client_sessions::tests session_profile::tests runtime::stdio_output::tests actor_proof:: unix_stdio_actor_requires_a_separate_inherited_key_on_restart terminal::unix_local_revision:: unix_stdio_local_attempt_verifies_one_preapproved_revision_without_a_process on_demand cua_driver::tests::private_worker_contract
cargo build --locked -p agent-bridge --bin agent-bridge
AGENT_BRIDGE_BIN=target/debug/agent-bridge node --test skills/agent-bridge-web-dispatch/portable-contract.test.mjs
```

Python development checks use Python 3.13 and pinned Ruff/Ty versions in
`scripts/rust/requirements-dev.txt`. From the repository root, install
them into an isolated virtual environment and run:

```sh
python -m pip install -r scripts/rust/requirements-dev.txt
ruff check .
ty check --python-version 3.13 --python-platform linux --baseline scripts/rust/ty-baseline.json scripts/rust
```

The initial Ruff gate checks correctness (E9/F63/F7/F82); style rules and
whole-tree formatting are intentionally deferred to avoid unrelated source
changes. Use `ruff format --check` on formatted files. Ty's preview
baseline tracks existing diagnostics in the packaging/release/CI scripts;
do not automatically regenerate it to hide new diagnostics. These tools
are development-only, never runtime or installer dependencies.

Run the Python script tests from `scripts/rust`:

```sh
cd scripts/rust
python3 -m unittest discover -p "test_*.py"
```

Some script tests are skipped on Windows when they need Unix symlinks or platform tools.

From the repository root, run the repository-hygiene, documentary-fact, and dependency pre-checks:

```sh
python3 scripts/rust/repository_hygiene.py --repo .
python3 scripts/rust/check_doc_facts.py --repo .
python3 scripts/rust/check_dependency_sync.py --repo .
python3 scripts/rust/check_gateway_boundary.py --repo .
```

Pass `--fetch` to `scripts/rust/check_dependency_sync.py` when refreshing the Cargo cache (as `quick-rust` does in CI). `repository_hygiene.py` requires matching product versions in the CLI and desktop Cargo
manifests and no `version` field in `app/src-tauri/tauri.conf.json`.

The gateway-boundary check uses locked Cargo metadata offline and checks the direct gateway-to-missions dependency; it is not a general dependency-layer checker.

Build the standalone release binary:

```sh
cargo build --locked --release -p agent-bridge
```

## Non-Negotiable Architecture & Security Rules

Before opening a pull request, verify that your change preserves these core invariants. Reproduce the problem, treat its cause rather than adding an unbounded retry, arbitrary delay, hidden fallback or permission bypass, and keep unrelated code and tests unchanged. Bounded protocol waits, explicit refusals and safety comments are legitimate when justified.

1. **No new core runtimes:** Keep the Rust core, gateway and operator policy independent of external scripting runtimes. The existing optional pinned browser worker is a scoped distribution exception, not permission to add unrelated runtime dependencies. Justify and review any change to that boundary.
2. **Fail-closed by default:** New capabilities must be opt-in on the local CLI or private operator settings - never widen permissions from MCP requests.
3. **Minimal dependencies:** Keep `Cargo.lock` lean and deterministic; justify any new crate dependency clearly in your PR description.
4. **Cross-platform code:** Deliver the same behavior on Windows, macOS and Linux. Share policy and isolate native adapters with `#[cfg]`. Test the equivalent paths on all three platforms, including for OS-specific fixes. The Ubuntu fast lane checks compilation and selected tests. Record native results and pending checks for each OS. Run the [full native matrix](docs/CI-BUDGET.md#full-native-qualification) on the merged candidate, including `cargo test --locked --workspace`. Document any platform gap and obtain maintainer agreement before shipping a reduced scope.
5. **No secrets or personal paths:** Never commit tokens, private keys, personal usernames, local machine names, or debug symbols (`*.pdb`).
6. **English documentation and prompts:** Keep code comments, CLI output, confirmation prompts, and docs in clear English.

## Comment policy

Keep comments that explain an invariant, ownership or lifetime, a platform constraint, an external protocol, or a non-obvious decision. Keep public API documentation and license notices. Remove obsolete explanations and narration that only repeats the adjacent code after checking the entire surrounding function.

The Rust comment ratchet checks new deferred-work markers and decorative separators. It lexes Rust strings, raw strings, character literals, nested block comments and documentation comments before classifying comment text. It does not rewrite files or decide whether a safety explanation is useful.

```sh
python3 -m unittest discover -s scripts/rust -p test_comment_ratchet.py
python3 scripts/rust/comment_ratchet.py
python3 scripts/rust/comment_ratchet.py --base-ref origin/main
```

CI compares with the complete pull request's base Git tree, or the previous main commit for pushes, so editing the local baseline or adding a later clean commit cannot grant new allowances. Removing an existing finding cannot pay for a new comment with different text or in another file. The optional `/delete-comment` skill follows this policy; comment removal must preserve behavior, tool directives, license terms and safety reasoning.

The current inventory, scope and retained-comment decisions are documented in [docs/COMMENT-AUDIT.md](docs/COMMENT-AUDIT.md).

## Issue and pull request conventions

**Triage.** Search open and closed issues and pull requests before starting. Use English titles of the form `[Area] user-visible symptom or goal` (for example, `[MCP] Reconnect fails after authorization`). Report one problem per issue, with reproducible steps and expected versus actual behavior. For a feature, describe the need and what counts as done. Use the [issue forms](.github/ISSUE_TEMPLATE); report vulnerabilities [privately](SECURITY.md). Existing issues need not be renamed.

**Labels.** Use `bug`, `enhancement` or `question` for the issue type; add existing `area:` and `platform:` labels only where relevant. Use `documentation`, `accessibility` or `security` for appropriate public work, and dependency/tooling labels for their existing uses. Maintain one priority where useful: `priority: P0` for immediate safety or data-loss risk, `priority: P1` for blocked core behavior, `priority: P2` for other planned work. Use `needs-repro` when the reproduction is missing. `good first issue` and `help wanted` invite contributions; `duplicate`, `invalid` and `wontfix` explain closure. Priority and triage labels are assigned by maintainers once available; never expose a private vulnerability by labeling or describing it publicly.

**Implement and verify.** Create one focused topic branch from `main`, such as `fix/42-command-validation`, or omit the ticket when there is none. Add only the meaningful regression coverage in the affected area, showing how a fix distinguishes old and new behavior. Run the relevant checks above; state which native checks remain pending. Keep relevant documentation and `CHANGELOG.md` in sync for contract or user-visible changes, without changing the public overview for unrelated work. Follow the [CI budget policy](docs/CI-BUDGET.md) rather than running a full native matrix for every documentation change. Never test against the running installation or real private data without the owner's approval.

**Open a PR.** Use `type(scope): user-visible change` in English, at most 72 characters (for example, `fix(mcp): reject a stale observation`). Common types are `fix`, `feat`, `perf`, `refactor`, `test`, `docs`, `ci`, `build` and `chore`; `build(deps)` remains valid for dependency updates. Use the [PR template](.github/PULL_REQUEST_TEMPLATE.md), `Fixes #` only for a fully resolved issue, and `Related to #` for partial coverage. Report actual commands and results, not checklist promises. An independent reviewer checks the exact diff and evidence, including likely regressions and security boundaries; resolve actionable threads or explain why a suggestion does not apply. Once the exact head is approved, do not churn it without concrete new evidence.

## Merge and release

- Merge reviewed PRs into `main` only when its required checks are satisfied: **Open-Source Hygiene & Deterministic Source Archive**, **Quick Rust checks (Ubuntu, not release qualification)**, and the configured CodeQL rule. A skipped lane is acceptable only where the CI policy deliberately does not select it; a missing, failed or cancelled expected check is not success. Verify the new test merge commit after retargeting or changing the base. Keep the branch up to date under the existing strict required-check policy.
- Prefer squash merging a focused PR with a clear title; retain other permitted methods for a justified integration or provenance need. Required independent review is a maintainer practice, not an extra GitHub approval count that would prevent a solo maintainer from merging. The maintainer decides the merge after reviewing the evidence; merging is not permission to install, deploy, operate a real application or widen access.
- Full native qualification and release promotion are separate. Follow [the promotion gates](docs/PUBLIC-RELEASE-SCOPE.md#promotion-gates) on the exact merged candidate. A green quick lane, source archive, cross-compilation, or previous artifact is not platform qualification. Report native Windows, macOS and Linux results independently and get owner agreement before shipping a reduced scope.

## License

By contributing, you agree that your contributions will be licensed under the **Apache License, Version 2.0** (see [LICENSE](LICENSE)).
