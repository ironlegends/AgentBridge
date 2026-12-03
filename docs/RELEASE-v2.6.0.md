# Agent Bridge 2.6.0

**Tag:** [v2.6.0](https://github.com/ironlegends/AgentBridge/releases/tag/v2.6.0) · **Previous stable:** [v2.5.0](RELEASE-v2.5.0.md) · **Signed release:** [GitHub Release v2.6.0](https://github.com/ironlegends/AgentBridge/releases/tag/v2.6.0)

Agent Bridge 2.6.0 adds local CLI commands to generate and verify workstation capability manifests, introduces optional bounded batches of project document reads, retires the optional remote desktop controller, and adds public Ruff and `ty` quality gates for Python packaging and CI scripts. This release targets graphical packages for Windows x64, macOS Apple Silicon (ARM64), and Linux x64 (Ubuntu 24.04); published assets, signed checksums, and platform qualification records are hosted on the signed GitHub release.

## What's new

- **Local manifest CLI commands (`agent-bridge manifest generate` and `agent-bridge manifest check`).** Operators can generate `<settings-dir>/unified-v1.json` locally from an extracted desktop release (`--release`, reading `release-manifest.json`), an existing private automation root (`--private-root` containing `browser`, `windows`, and `desktops` subdirectories), and an explicit `--file-scope` (`workspace`, `allowed-roots` with `--allowed-root`, or `os-user`) instead of copying component digests by hand. `generate` verifies bundle resource seals and physical directory disjointness against `--project`, `--protected-root` entries, and `<settings-dir>`, offers the standard editions `--edition original` (default 46-tool seal) and `--edition documented`, and creates the manifest exclusively without overwriting an existing file or mutating installed settings. `check` runs read-only without starting a workstation to validate manifest schema, digest syntax, directory disjointness, and bundle resource seals, with optional comparison against `--release`; it validates standard catalogue digests, rejects an incorrect standard digest, and reports a partial offline check for custom catalogues. See [Permissions and Security](WORKSTATION-MODES.md#unified-capability-explicit-os-user-file-scope). ([#7](https://github.com/ironlegends/AgentBridge/issues/7))
- **Optional project read batches (`desktop_read_batch`).** Setting `read_batches: true` in the operator-owned manifest optionally enables `desktop_read_batch` for the `unified` or `code` catalogue (disabled by default). It runs up to 8 ordered, bounded, project-relative read steps (`read_file`, `file_info`, `list_directory`, `find_files`) under the Web project-read policy with per-step OAuth authorization, quota accounting, revocation checks, stripped write-observation fields, and redacted internal audit records. When omitted or `false`, the default 46-tool Windows unified catalogue and all five specialized default catalogues remain unchanged. See [MCP Tools](TOOLS.md) and [Permissions and Security](WORKSTATION-MODES.md#unified-capability-explicit-os-user-file-scope). ([#61](https://github.com/ironlegends/AgentBridge/pull/61))

## Fixes and improvements

- **Public Python CI quality gates (Ruff and ty).** Public CI runs development-only Ruff correctness checks (`ruff.toml`: E9, F63, F7, F82) and baseline-tracked `ty` static checks (`scripts/rust/ty-baseline.json`) on Python 3.13 packaging and CI scripts in `scripts/rust` (`scripts/rust/requirements-dev.txt`). Neither tool is a runtime or installer dependency. See [Contributing](../CONTRIBUTING.md) and [CI Budget](CI-BUDGET.md). ([#60](https://github.com/ironlegends/AgentBridge/pull/60))
- **Retired optional remote desktop controller.** Removed the retired optional remote desktop controller along with its desktop UI controls, configuration, and backend command paths. ([#59](https://github.com/ironlegends/AgentBridge/pull/59))

## Upgrade and compatibility

- Prior published desktop release: [2.5.0](RELEASE-v2.5.0.md).
- The default 46-tool Windows unified workstation catalogue (and 22-tool foreground `stdio` catalogue with declared output schemas) is unchanged when `read_batches` is omitted or `false`. Existing manifests and OAuth grants continue to work without reauthorization.
- **Opt-in catalogue seal migration:** Migration and fresh OAuth consent are required only if you enable `read_batches: true` (or other opt-in catalogue extensions), because enabling `desktop_read_batch` changes the sealed catalogue digest. Back up the previous manifest, update `catalogue_sha256` to the new seal in the operator-owned manifest, restart the workstation owner, and complete fresh OAuth consent. Operators preparing or auditing `<settings-dir>/unified-v1.json` can use `agent-bridge manifest generate` and `agent-bridge manifest check`.
- SQLite schema remains at version 8; no database migration is required from `v2.5.0`. Back up local settings and the SQLite database before updating. Managed Windows x64 signed-package activation, update, launch, and rollback (`scripts/windows/install-release.ps1`, PowerShell 7.2+) remain supported; rollback restores application files, not database contents. There is no automatic updater.
- Pinned Windows browser bundle (Node.js 26.14.0 LTS, playwright-core 1.65.2, Chromium 159.0.8154.6 / Playwright revision 1255) and .NET helper pins (WPF helper/fixture .NET 10.0.15 LTS; WinApp derivative NativeAOT/runtime 10.0.13) are unchanged from `v2.5.0`.

## Qualification and known limitations

| Target | Package format and signing notes |
|---|---|
| Windows x64 | Portable desktop ZIP (WebView2). No Authenticode signature and no automatic updater; covered by detached P-256 signature `SHA256SUMS.sig` on the signed GitHub release. |
| macOS Apple Silicon (ARM64) | Desktop ZIP. Ad-hoc signed with no Apple notarization; covered by detached P-256 signature `SHA256SUMS.sig` on the signed GitHub release. |
| Linux x64 (Ubuntu 24.04) | Debian `.deb` package. Covered by detached P-256 signature `SHA256SUMS.sig` on the signed GitHub release. |

Platform build receipts, independent native qualification results, published archive digests, and signature verification evidence are recorded on the signed [`v2.6.0` GitHub release](https://github.com/ironlegends/AgentBridge/releases/tag/v2.6.0). Shipping graphical packages for macOS and Linux does not establish native UX, action, or feature parity with Windows; Windows-specific Codex review integration and managed Windows activation remain Windows-only. Native desktop automation features remain experimental, and restricted Low-IL processes remain unsupported. Notice fallback provenance for the locked macOS `objc2`-family crates remains tracked in `licenses/rust-fallbacks/` without asserting legal completeness or upstream sign-off.

## Downloads and verification

Release assets, checksums, and qualification artifacts are hosted under the signed [`v2.6.0` GitHub release](https://github.com/ironlegends/AgentBridge/releases/tag/v2.6.0) (see also the [latest GitHub release](https://github.com/ironlegends/AgentBridge/releases/latest) for current downloads):

- Windows x64 portable desktop ZIP (GUI and CLI)
- macOS Apple Silicon (ARM64) desktop ZIP (GUI and CLI companion)
- Linux x64 (Ubuntu 24.04) `.deb` desktop package (GUI and CLI companion)
- Rust source archive and MPL source companion
- `SHA256SUMS` and detached P-256 signature `SHA256SUMS.sig`

Verify `SHA256SUMS.sig` over `SHA256SUMS` with a trusted copy of the pinned Agent Bridge release public key ([`licenses/agent-bridge-release-public.pem`](../licenses/agent-bridge-release-public.pem)), then compare each archive's SHA-256 with its entry in `SHA256SUMS`:

```sh
openssl dgst -sha256 -verify agent-bridge-release-public.pem -signature SHA256SUMS.sig SHA256SUMS
```

## Source and changes

- Release tag: [v2.6.0](https://github.com/ironlegends/AgentBridge/releases/tag/v2.6.0)
- Previous release: [v2.5.0](https://github.com/ironlegends/AgentBridge/releases/tag/v2.5.0) ([Release Notes](RELEASE-v2.5.0.md))
- Compare changes: [v2.5.0...v2.6.0](https://github.com/ironlegends/AgentBridge/compare/v2.5.0...v2.6.0)
- Tracked changes: [#7](https://github.com/ironlegends/AgentBridge/issues/7), [#59](https://github.com/ironlegends/AgentBridge/pull/59), [#60](https://github.com/ironlegends/AgentBridge/pull/60), [#61](https://github.com/ironlegends/AgentBridge/pull/61)
- [Public Release Scope](PUBLIC-RELEASE-SCOPE.md), [Unix Platform Parity](UNIX-PARITY.md), [MCP Tools](TOOLS.md), [Permissions and Security](WORKSTATION-MODES.md), [Changelog](../CHANGELOG.md), and [GitHub Releases](https://github.com/ironlegends/AgentBridge/releases/latest)
