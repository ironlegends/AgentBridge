# CI budget policy

Every push to main and every PR revision runs `hygiene-and-source-archive`, which checks frontend transitions (`live-profile.test.cjs`), web-dispatch unit tests (`web-dispatch.test.mjs`), browser worker unit tests (`workers/browser-playwright` `test:unit`), JSDoc `checkJs` types for the UI, browser worker and web dispatch (`npm --prefix scripts/js ci` and `npm --prefix scripts/js run typecheck`), repository hygiene (`repository_hygiene.py`), documentary facts and contract metadata (`check_doc_facts.py`), the comment ratchet (`comment_ratchet.py`), Python lint and type checks (Ruff/Ty), Python script tests, and deterministic source archives.
In `ci.yml`, draft PRs and documentation, contribution guides, PR/issue templates, or CI-policy-only changes stop there. Ready code
PRs and code changes pushed to main also run `quick-rust` on Ubuntu (still selected
by `ci_scope.py` for non-doc changes including `app/` and JS files):

- Run the locked dependency/notice/Unix-review pre-check (`check_dependency_sync.py --repo . --fetch`).
- Check that selecting `agent-bridge-leases` alone enables bundled SQLite.
  The feature graph catches missing linkage even on hosts with system SQLite.
- Verify the gateway does not directly depend on missions using the resolved, locked graph (`check_gateway_boundary.py --repo .`).
- Enforce targeted deny lints in `cargo clippy --locked --workspace --all-targets`
  and `cargo clippy --locked --manifest-path app/src-tauri/Cargo.toml --all-targets`.
  Install Linux development packages for the desktop check if needed. The lane
  also uses `-D warnings` for the warning-clean subset: core, import, gateway,
  http, leases, and web-launch. Other warnings are reported without suppression.
- Type-check the Windows code with `cargo clippy --locked --target x86_64-pc-windows-gnu --workspace --all-targets`
  and the MinGW-w64 C compiler on ready code PRs. This covers `cfg(windows)`
  in the root workspace, not the separate desktop app or MSVC-only paths.
  This cross check does not link, run or qualify Windows binaries.
- Compile all root workspace tests and run the portable non-CLI crates. Run
  selected CLI tests from `runtime::catalogue_metadata_tests`,
  `catalogue_selection::tests`, `manifest_cli::tests`, `capability_manifest::tests`,
  `backend::tests::portable_unified_bearers`, `client_sessions::tests`,
  `session_profile::tests`, `runtime::stdio_output::tests`, `actor_proof::` and
  `terminal::unix_local_revision::`. Run `unix_stdio_actor_requires_a_separate_inherited_key_on_restart`
  and `unix_stdio_local_attempt_verifies_one_preapproved_revision_without_a_process`
  against the CLI binary. Tests with `on_demand` in their name cover the
  optional short tool list over HTTP and `stdio`.
  `cua_driver::tests::private_worker_contract` checks synthetic replies in
  memory without starting a driver or opening a desktop.
- Build the CLI binary before verifying the real `stdio` dispatch contract
  (`portable-contract.test.mjs`).

The separate [Unix desktop workflow](../.github/workflows/desktop-unix.yml)
defers both native jobs while a PR is a draft. Matching PRs, including changes
to `README.md`, run Linux and macOS packaging and panel checks when marked
ready for review and on subsequent revisions. A skipped draft produces no
archives or qualification evidence. macOS also runs the selected CLI tests
using the panel test build directory. Manual dispatch remains available for
qualification or Cua preparation. After a workflow change, prepare fresh Unix
Cua artifacts because verification binds them to the exact workflow file.
The full lane still covers all three systems.

Unknown Git change boundaries select the quick Rust lane rather than silently
treating changes as documentation.

Compare the test execution
time separately from dependency installation and cold desktop compilation when
reviewing changes against the existing 15-minute quick lane budget. Steps that
install Ubuntu packages remove only the Microsoft feed entries from the runner's
`microsoft-prod.list`, then try the index refresh and installation up to three
times, 30 seconds apart.

Superseded workflow runs on the same ref and lane are canceled. Automatic CI
never launches the expensive native matrix.

## Full native qualification

After review and a stable candidate, the coordinator deliberately dispatches the
CI workflow with lane full on the exact candidate ref. The default manual input
is quick. Use the full lane sparingly, after economical checks are green:

    gh workflow run ci.yml --ref <candidate-ref> -f lane=full

This runs the existing Windows, Linux and macOS native qualification, standard-user
Windows tests, both Windows Cargo workspaces, real native browser fixture checks,
release builds, archive compilation and CLI smoke checks. The Windows opt-in
native qualification fixtures are compiled here; compilation alone does not
qualify Cua window effects. The Windows Tauri
workspace is explicitly included in the dependency cache. Hygiene must pass
before expensive runners start. One failing native platform does not cancel its
siblings; any failed or canceled member still prevents full qualification.

The Windows job marks account and permission setup, then reports the standard
user's current Cargo phase, elapsed time, log size and recognized test names
every 30 seconds. On failure it looks for a named failed test or a compiler
diagnostic without replaying raw child output. Progress is not a passing result:
the child exit status and the existing 75-minute job limit still govern.

The full qualification record is for the run's exact commit SHA only. A green
economical check, an ignored test, a prior different commit or a skipped native
job is not release qualification. Recheck the exact candidate and full gate before
deployment; physical operator consent, interactive platform tests, signatures,
installer/update/rollback evidence and final reboot gates remain separately
required. Do not rerun the entire matrix to investigate a failing unit test.
Use scoped tests and consolidate changes first. The resolved gateway dependency check runs in the quick lane, not again in the full matrix: use the quick result for the exact candidate before full qualification. No self-hosted runner is required.

## Release profile trade-offs

Both Cargo workspaces use the default release profile. In a
[native comparison at 3c4da75](https://github.com/ironlegends/AgentBridge/actions/runs/52411204426),
ThinLTO increased build and verification time by 14% on Windows, 19% on
Linux and 26% on macOS. The Linux desktop archive shrank by less than 1%.
Both Unix CLI archives and the macOS desktop archive grew. The Windows
comparison covered only the two executables, without desktop resources.
The small gains in median local catalogue latency did not justify the
extra build time.

To repeat the comparison, use the same commit, compiler, host and job count
for each pair. Run the development packagers with fresh output directories
and locked dependencies. Set `CARGO_PROFILE_RELEASE_LTO=thin` only for the
candidate run. Keep archive and binary verification enabled. Report link
time, peak memory, delivered sizes and latency separately. Measure more
than one pair before relying on a small difference. Keep the CUA build
recipe separate from the application profile.

## Baseline (24 November 2026)

Eight recent CI runs consumed about 298 raw runner-minutes, including 258 Windows
minutes. The two documentation-only PR revisions consumed about 80 raw runner-minutes.
Windows Tauri test compilation and release compilation together accounted for
approximately 169 raw minutes across those eight Windows jobs. These are measured
job durations, not the account's billable quota or a measured post-change saving.
Compare new quick and full job durations and cache sizes before changing further.
