# Public release scope and qualification

This document defines the minimum supported release boundary, not a claim that the current development revision is stable.

## Target

The Agent Bridge 2.11.0 candidate targets Windows 10/11 x64, macOS Apple Silicon and Ubuntu 24.04 x64. Qualify the desktop and standalone CLI on each native system. Windows ships ZIPs. The [Unix packager](../scripts/rust/package-desktop-unix.md) reuses the verified desktop companion for each standalone CLI tarball. The local Tauri app runs as a standard interactive user and can own the MCP listener. Only Windows manages a tunnel. See the [platform matrix](UNIX-PARITY.md#capability-matrix) for operation-level limits.

| Capability | Release boundary |
| --- | --- |
| MCP transport, OAuth authorization and revocation | Required; verify exact schema/capability binding and reject authority drift. |
| Files, tasks, missions, artifacts, skills and extensions | Required for their documented local configuration and supported profiles. Preserve observation guards, private-state protection and explicit approvals. |
| Fully Unlocked terminal and fixed diagnostics | Required at the normal account's authority, owned processes, hidden console by default, bounded outputs and verified shutdown. No implicit elevation. |
| Explicit os-user file scope | Required for the selected Fully Unlocked configuration. Confirm read, create, rewrite, append, edit, move, revocation and protected boundaries using real fixtures. |
| Browser | Qualify each supported action with isolated fixtures; persistent-profile reopen and resource cleanup are release-relevant. Any remaining experimental operation must be clearly marked and fail safely. |
| Restricted process execution | Required on Windows for a pinned project command under the Low-IL restricted token. On a standard account, confirm the child starts and is denied writes outside the project and to the registry. A failed check must refuse explicitly, never fall back to current-user execution. |
| Native capture, Agent Desktop and visible input | Experimental until exact packaged resources, consent and observable effects are qualified. The Cua candidate restricts Windows Virtual Desktop leases to observation/wait; foreground input requires separate explicit consent. Unsupported operations must explicitly refuse. |
| Scheduled missions and operator-approved code reviews | Qualify approval, durable emergency stop, restart recovery and unresolved review intent handling; the selected Codex review path requires a pinned, signed Windows executable and compatible read-only handshake. |
| Desktop Git checkpoints | Qualify current physical repository binding, profile restrictions, redacted diffs, confirmed restore and publication confirmation. |
| Desktop and CLI distribution | Test all three targets on the final commit. Verify graphical startup and cleanup, the CLI and the selected portable manifest. Check independent OS signing and updater status for each package. |

## Versioning

Agent Bridge follows Semantic Versioning 2.0.0. The public API is the documented command line, the MCP tool names and input schemas, and the documented configuration files.

| Version | Use |
| --- | --- |
| `2.0.0` | First public stable release. Never rebuilt or retagged. |
| `2.1.0` | Stable release. Never rebuilt or retagged. |
| `2.2.0` | Stable release. Never rebuilt or retagged. |
| `2.3.x` | Prior stable feature release and compatible fixes. |
| `2.4.0` | Mission Focus, signed actor recovery, cancellation, and request audit summaries. |
| `2.4.N` | Backward-compatible fixes only. |
| `2.5.0` | Scheduled missions, approved reviews, desktop Git checkpoints, generic OAuth clients, and three graphical packages (Windows x64, macOS ARM64, Linux x64). |
| `2.6.0` | Local `agent-bridge manifest generate` and `agent-bridge manifest check` CLI commands, optional bounded project read batches (default 46 tools unchanged), retired optional remote desktop controller, and public Ruff/ty CI checks; targets Windows x64, macOS ARM64, and Linux x64 graphical packages with qualification evidence recorded on the signed GitHub release. |
| `2.7.0` | Cross-client mission dispatch with worker invitation discovery (opt-in 46-tool `invitations` edition), opt-in late Gemini pickup recovery, Linux and macOS `stdio` mission cancellation, and OAuth metadata without `none` for ChatGPT plugin registration (default 46 tools unchanged); published for Windows x64, macOS ARM64, and Linux x64 graphical packages with qualification evidence recorded on the signed GitHub release. |
| `2.8.0` | Durable mission Tasks and confirmations, polling and opt-in webhooks, documentary Skills, read-only Apps, outbound `rmcp` 3.13.0, trace context and isolated ChatGPT CIMD. [Upgrade and rollback](RELEASE-v2.8.0.md#upgrade-and-rollback). |
| `2.9.0` | Pinned CIMD clients with unified Windows profiles, Code Mode and usage history, signed Unix stdio mission actors and service controls. [Upgrade and rollback](RELEASE-v2.9.0.md#upgrade-and-rollback). |
| `2.10.0` | [Portable Workstations](WORKSTATION-MODES.md#generate-and-check-unified-v1json-locally), standalone CLI downloads for all three targets, approval IDs, recovery and restricted launch fixes. [Upgrade and rollback](../CHANGELOG.md#upgrade-and-rollback). |
| `2.11.0` | [Cua Driver 0.88.0 candidate](RELEASE-v2.11.0.md): pinned desktop worker, explicit foreground consent and Windows catalogue resealing. Pending native qualification and publication. |
| `3.0.0` | Removals or changes that break the 2.x public API. |

A 2.x minor release adds or deprecates; it does not remove. A deprecated option keeps working and prints a notice on stderr until the next major release. The browser Learn reader options are deprecated in 2.1.0 and reserved for removal in 3.0.0.

The product version is set only in `rust/cli/Cargo.toml` and `app/src-tauri/Cargo.toml`, with the same value. `tauri.conf.json` has no version, so Tauri reads the app manifest. The MCP status, build metadata and archive names read it from Cargo. `scripts/rust/repository_hygiene.py` refuses two different values, a version that is not `X.Y.Z` or `X.Y.Z-alpha|beta|rc.N`, and a version in `tauri.conf.json`. A product release tag is `v` followed by that version. From `v2.8.0` the Windows CLI shares the desktop release and signed checksum list. The older `cli-v2.7.0` has its own list.

## Release notes

Write GitHub release descriptions in English. Start with one to three major outcomes for users. Use the other sections for different changes and the details developers need. Give each distinct change or fix its own bullet. Group minor fixes to the same problem. Omit empty sections and replace every placeholder. Include a short image or GIF only when it explains a visual change.

```markdown
## Highlights

- <Most important outcome for users>

## What's New

- <New capability and who can use it>

## Improvements

- <Usability or performance gain>

## Bug Fixes

- <Symptom and what now works>

## Breaking Changes

- <Affected users and required migration>

## Installation & Update

- <Supported platforms, prerequisites and download links>
- <Signature and checksum verification, upgrade steps and rollback>
- <What was tested on the exact packages and any remaining limitations>

**Full Changelog:** [<previous>...<current>](https://github.com/ironlegends/AgentBridge/compare/<previous>...<current>)
```

Link to the tagged history for a first release. For a prerelease, identify the baseline if the summary covers more than the comparison. Check the links and keep version-specific prerequisites, evidence and limitations. State compatibility and measurements only for the builds and environments tested. A source candidate must clearly identify the checks still pending. Use the final tag in the comparison only when publishing.

For editorial corrections to a published release, change only the description. Preserve the title, tags, files, publication status and other metadata. Read the release back and verify its links, assets and status.

## Archive privacy and provenance

- `package-desktop.py`, `package-desktop-unix.py` and `package-rust.py` refuse to publish when a staged file contains a private build root: the profile, checkout, output, build and Cargo directories, in every spelling (absolute, resolved, 8.3, `/c/...`, escaped, UTF-8 and UTF-16, any case).
- The scanned roots also include the Rust sysroot, and each spelling is matched in JSON-escaped form.
- Zip (stored or deflated, also after a preamble) and gzip (all members, as one stream) content is opened and scanned up to three levels deep, within 2 GiB of decompressed bytes for the whole release. A deeper, larger, truncated, encrypted, otherwise compressed or CRC-mismatched member is refused.
- Tauri compresses the frontend into the executable, so the `frontendDist` sources are scanned as well. `TAURI_CONFIG` (also from Cargo's `[env]`, refused by `build.rs` in release builds) and platform Tauri configuration files are refused, so the scanned frontend is the embedded one.

## Promotion gates

1. Freeze a clean source commit, record the real tool catalogue and exact schema seal, and qualify the supported operation matrix. Do not confuse registration with functional success. Track unexecuted cases separately.
2. Review security and privacy, including Git history and all branches/tags, issue and pull request content, reviews, wiki, workflow logs and artifacts, and existing release assets. A clean current tree alone is insufficient. Keep private test receipts outside published sources. Preserve legal attribution and do not rewrite or disclose historical records without an approved migration.
3. Build canonical source and binary packages from the reviewed revision. Verify resource manifests, notices, hashes, GUI subsystem, release signature, clean install and rollback. A development package is not a stable installer. Record signing and, where applicable, notarization status for the exact package; do not infer either from a native build.
4. Qualify the actual application owner and secure tunnel in an isolated installation first. Migrate the existing operator installation only with a verified independent recovery channel, the original binaries/configuration retained and explicit OAuth reauthorization where scope changes. Check automatic startup, hidden operation, restart, client continuity and post-reboot behavior.
5. Change repository visibility or publish distribution assets only after the stable support scope and privacy review both pass. Publication of code does not imply every development feature is stable.

The exact candidate receipt must record source commit, binary and resource hashes, OS/architecture, commands and real outcomes. Never present an explicit refusal, filtered-out test, historical green result, or fixture-only result as evidence of an unsupported product feature.

## Executable local promotion evidence check

Build development and stable candidates before qualification; neither packaging nor a green CI job promotes a release. Before publishing a stable release, run this check from its clean, reviewed commit after collecting the real native results and package receipts. Keep all proof files in a private directory outside the checkout (flat, ordinary files, no links):

```sh
python3 scripts/rust/qualification_inventory.py --repo . --candidate <full-commit-sha> --proof-root <private-dir> --promotion <private-dir>/promotion.json
```

`promotion.json` has `schema: 1`, `candidate`, `tree`, `plan`, `receipt`, `reviews` and `platforms`. Each proof reference has `file` (a filename in the private directory) and `sha256` (SHA-256 of its actual bytes). `plan` and `receipt` reference the existing exact-test inventory and result formats checked by `qualification_inventory.py`; `--plan` and `--receipt` remain available for a partial qualification, but not for promotion.

- `reviews` has two references to independent review objects: `candidate`, `tree`, `role` (`normal` or `adversarial`), distinct `reviewer`, `verdict: "APPROVE"`, and a nonempty `summary`. Store the actual reviewers' receipts, not checkboxes added to the PR. A new candidate needs new reviews.
- `platforms` has a native receipt per supported OS. Each contains `candidate`, `tree`, `platform` (`windows`, `linux`, `macos`), `target` (Windows MSVC x64, Linux GNU x64, macOS ARM64), `status: "native-tested"`, `suites` (the exact inventory suite IDs for that OS), `plan_sha256`, `receipt_sha256` (the exact referenced inventory files), and `commands` (the native operations actually run). `evidence` references the actual native outcome transcript, `archive` the package, and `build_receipt` the official Windows `package-desktop.py` JSON stdout summary or Unix `receipt.json`. The check hashes the real archives, binds each archive digest to its official build receipt and the Windows manifest inside its ZIP to the report, and refuses development builds, missing tests, stale reviews and non-native results. Use hosted native CI evidence where appropriate; a local Mac is not required.

The output `promotion-evidence-verified` binds the exact commit, tree, promotion manifest and archive hashes. It verifies the consistency of the supplied receipts and the exact-test inventory, not the identities of human reviewers or the completeness of a manually reported native operation. This checks the three desktop packages, not separate standalone CLI archives or signed installers. The owner must still verify their receipts, privacy, signing, installation, rollback, interactive and other promotion gates above, including any explicitly approved reduced scope. A supported OS that is not native-tested must not pass this default gate. The repository has no automated GitHub publication entry point: a manual GitHub release can bypass this command; do not publish without its verified result and the remaining release decisions.
## Publish the matching README on Glama

1. Resolve the published tag with `git rev-parse <tag>^{commit}`. Open the root `README.md` at that SHA on GitHub and record its permalink.
2. In [Glama Repository](https://glama.ai/mcp/servers/ironlegends/AgentBridge/admin/repository), confirm the public repository root and use **Sync Server**. Check the published Glama release's build SHA against the tag.
3. Open the [public listing](https://glama.ai/mcp/servers/ironlegends/AgentBridge) in a fresh tab. Compare the release row, platform packages, message-flow diagram, and latest feature paragraph against the tagged README. Follow the architecture and release-notes links. The listing's short description is edited separately under **Admin > Listing**.
4. Record the tag, SHA, listing URL, README comparison, and foreground tool count. The read-only image currently advertises 22 tools. If the build matches but the rendered README lags, retry the repository sync and record the outstanding difference.
