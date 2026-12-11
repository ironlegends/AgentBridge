# Agent Bridge 2.7.0

**Tag:** [v2.7.0](https://github.com/ironlegends/AgentBridge/releases/tag/v2.7.0) · **Previous stable:** [v2.6.0](RELEASE-v2.6.0.md) · **Signed release:** [GitHub Release v2.7.0](https://github.com/ironlegends/AgentBridge/releases/tag/v2.7.0)

Agent Bridge 2.7.0 lets any active MCP client coordinate or receive mission subtasks, adds worker invitation discovery and an opt-in recovery for late Gemini pickups, and brings foreground workspace `stdio` mission and subtask cancellation to Linux and macOS. It stops advertising the `none` token endpoint authentication method, which since 2.5.0 made ChatGPT register new plugins as public clients that Agent Bridge refused, and fixes recurring mission resume checkpoints. This release ships graphical packages for Windows x64, macOS Apple Silicon (ARM64), and Linux x64 (Ubuntu 24.04); published assets, signed checksums, and platform qualification records are hosted on the signed GitHub release.

## What's new

- **Cross-client mission assignment dispatch.** Any active MCP client can coordinate or receive a mission subtask over the standard mission tools, through a dependency-free module that accepts the host's existing `callTool` function. Codex can additionally notify a filed ChatGPT or Gemini web conversation; an opt-in two-stage mode sends the work instruction only after the worker's authenticated pickup, and existing assignments are read back without resending a prompt. For Gemini, dispatch verifies the requested model before sending (Neon High by default, or opt-in Hydrogen High), can restore High effort in an idle Neon conversation in Chrome (opt-in `restoreNeonHigh`), and records the requested model, turn-scoped UI substitution evidence, and the server receipt separately. See [Web Dispatch](WEB-DISPATCH.md). ([#63](https://github.com/ironlegends/AgentBridge/pull/63), Refs [#56](https://github.com/ironlegends/AgentBridge/issues/56))
- **Worker invitation discovery.** A worker can page its own pending invitations with `view: "invitations"` on `agent_bridge_mission_list`, without exposing mission goals, then choose the intended mission before attaching. Foreground `stdio` advertises this view directly. On a unified workstation, operators can select the opt-in 46-tool `invitations` edition (`agent-bridge manifest generate --edition invitations`); existing editions still use an invitation's public mission ID. See [Find an invitation](WEB-DISPATCH.md#find-an-invitation). ([#63](https://github.com/ironlegends/AgentBridge/pull/63))
- **Late Gemini pickup recovery (opt-in).** When a Gemini worker acknowledges its assignment after the host has stopped waiting, an opt-in recovery sends only the missing work stage to the original conversation. It requires a recorded timeout, the worker's authenticated pickup, and a reservation against that pickup's mission revision; ordinary replay still only reads the receipt. ([#64](https://github.com/ironlegends/AgentBridge/pull/64), Refs [#56](https://github.com/ironlegends/AgentBridge/issues/56))
- **Workspace `stdio` cancellation on Linux and macOS.** Foreground workspace `stdio` now exposes the existing owner-only mission and subtask cancellation operations on Linux and macOS, and Windows listings describe the cancellation they accept. The workspace still advertises 22 tools, and legacy `tools/list` responds faster. ([#67](https://github.com/ironlegends/AgentBridge/pull/67))

## Fixes and improvements

- **ChatGPT plugin registration.** OAuth metadata again advertises only `client_secret_post` and `client_secret_basic`. Since 2.5.0, ChatGPT registered new plugins as public clients and Agent Bridge refused them with `confidential_client_required`. Registration still accepts `none` from loopback clients that request it explicitly, as Claude Code and Codex do. Public clients that choose a method only from the advertised list no longer see `none` and must request it explicitly. A new ChatGPT plugin was created and used after deployment (see below). ([#82](https://github.com/ironlegends/AgentBridge/pull/82))
- **Recurring mission resume checkpoints.** When an unfinished scheduled mission resumes, its handoff now reads the three most recent `loop:` or `handoff:` checkpoints; previously, three later ordinary notes could hide every usable checkpoint. ([#66](https://github.com/ironlegends/AgentBridge/pull/66), Refs [#58](https://github.com/ironlegends/AgentBridge/issues/58))
- **Clearer read-only `stdio` tool descriptions.** Separates whole-mission completion or cancellation from single-subtask updates, links invitation checks to acceptance, and states that the read-only workspace intentionally excludes source-file writes. Tool names, schemas and the sealed workstation catalogue stay unchanged. ([#76](https://github.com/ironlegends/AgentBridge/pull/76))
- **Catalogue freshness documentation.** Clarifies MCP catalogue freshness and live permissions. ([#65](https://github.com/ironlegends/AgentBridge/pull/65), Refs [#54](https://github.com/ironlegends/AgentBridge/issues/54))
- **Rust dependency updates.** Updates `rmcp` to 3.12, `zip` to 9.9, `sha2` to 0.11.3, and `base64` to 0.23. ([#75](https://github.com/ironlegends/AgentBridge/pull/75))

## Upgrade and compatibility

- Prior published desktop release: [2.6.0](RELEASE-v2.6.0.md).
- The default 46-tool Windows unified workstation catalogue and its `original` and `documented` seals are unchanged. Existing manifests and OAuth grants continue to work without reauthorization.
- **Opt-in `invitations` edition:** switching an existing workstation to this edition changes its OAuth catalogue binding (seal `29006b360dc887521c61073e4612c7a76338181c44875b06d31d3dbbed57c4f1`) and requires fresh consent. Keeping the existing edition preserves its binding. See [Permissions and Security](WORKSTATION-MODES.md#unified-capability-explicit-os-user-file-scope).
- The foreground `stdio` workspace still advertises 22 tools with declared output schemas; some tool definitions change (cancellation, invitation view, descriptions).
- SQLite schema remains at version 8; no database migration is required from `v2.6.0`. Back up local settings and the SQLite database before updating. Managed Windows x64 signed-package activation, update, launch, and rollback (`scripts/windows/install-release.ps1`, PowerShell 7.2+) remain supported; rollback restores application files, not database contents. There is no automatic updater.
- Pinned Windows browser bundle (Node.js 26.14.0 LTS, playwright-core 1.65.2, Chromium 159.0.8154.6 / Playwright revision 1255) and .NET helper pins (WPF helper/fixture .NET 10.0.15 LTS; WinApp derivative NativeAOT/runtime 10.0.13) are unchanged from `v2.6.0`.

## Qualification and known limitations

| Target | Package format and signing notes |
|---|---|
| Windows x64 | Portable desktop ZIP (WebView2). No Authenticode signature and no automatic updater; covered by detached P-256 signature `SHA256SUMS.sig` on the signed GitHub release. |
| macOS Apple Silicon (ARM64) | Desktop ZIP. Ad-hoc signed with no Apple notarization; covered by detached P-256 signature `SHA256SUMS.sig` on the signed GitHub release. |
| Linux x64 (Ubuntu 24.04) | Debian `.deb` package. Covered by detached P-256 signature `SHA256SUMS.sig` on the signed GitHub release. |

Platform build receipts, independent native qualification results, published archive digests, and signature verification evidence are recorded on the signed [`v2.7.0` GitHub release](https://github.com/ironlegends/AgentBridge/releases/tag/v2.7.0). Shipping graphical packages for macOS and Linux does not establish native UX, action, or feature parity with Windows; Windows-specific Codex review integration and managed Windows activation remain Windows-only. Native desktop automation features remain experimental, and restricted Low-IL processes remain unsupported. Notice fallback provenance for the locked macOS `objc2`-family crates remains tracked in `licenses/rust-fallbacks/` without asserting legal completeness or upstream sign-off.

Live qualification of web clients is limited. An unattended two-stage Gemini assignment completed with Hydrogen High in the tested signed-in Chrome environment; unattended completion with Neon High remains outstanding. The opt-in late pickup recovery reached the worker's authenticated pickup, but the hosted run hit its provider quota before a terminal receipt from the recovery path. After deployment, a new ChatGPT plugin created through the Secure MCP Tunnel registered as a confidential client (`client_secret_post`), completed local approval and token exchange, listed 46 tools, and called `agent_bridge_status`. Claude Code and Codex registered again as loopback clients with `none` and completed local approval and token exchange; the signed GitHub release records the client versions and limits. These results do not extend to other clients or environments.

## Downloads and verification

Release assets, checksums, and qualification artifacts are hosted under the signed [`v2.7.0` GitHub release](https://github.com/ironlegends/AgentBridge/releases/tag/v2.7.0) (see also the [latest GitHub release](https://github.com/ironlegends/AgentBridge/releases/latest) for current downloads):

- Windows x64 portable desktop ZIP. After verifying and extracting the archive, run `.\agent-bridge.exe --version` from its top-level directory. The CLI prints `agent-bridge 2.7.0`. Its build record and dependency notices are under `notices/core-inspector/`.
- macOS Apple Silicon (ARM64) desktop ZIP (GUI and CLI companion)
- Linux x64 (Ubuntu 24.04) `.deb` desktop package (GUI and CLI companion)
- Rust source archive and MPL source companion
- `SHA256SUMS` and detached P-256 signature `SHA256SUMS.sig`

The [standalone Windows x64 CLI](https://github.com/ironlegends/AgentBridge/releases/tag/cli-v2.7.0) uses the same source commit as v2.7.0. Download `agent-bridge-2.7.0-x86_64-pc-windows-msvc.zip`, `SHA256SUMS`, and `SHA256SUMS.sig` together from that page. After verification, extract the ZIP and run `.\agent-bridge.exe --version`.

Verify `SHA256SUMS.sig` over `SHA256SUMS` with a trusted copy of the pinned Agent Bridge release public key ([`licenses/agent-bridge-release-public.pem`](../licenses/agent-bridge-release-public.pem)), then compare each archive's SHA-256 with its entry in `SHA256SUMS`:

```sh
openssl dgst -sha256 -verify agent-bridge-release-public.pem -signature SHA256SUMS.sig SHA256SUMS
```

## Source and changes

- Release tag: [v2.7.0](https://github.com/ironlegends/AgentBridge/releases/tag/v2.7.0)
- Previous release: [v2.6.0](https://github.com/ironlegends/AgentBridge/releases/tag/v2.6.0) ([Release Notes](RELEASE-v2.6.0.md))
- Compare changes: [v2.6.0...v2.7.0](https://github.com/ironlegends/AgentBridge/compare/v2.6.0...v2.7.0)
- Tracked changes: [#54](https://github.com/ironlegends/AgentBridge/issues/54), [#56](https://github.com/ironlegends/AgentBridge/issues/56), [#58](https://github.com/ironlegends/AgentBridge/issues/58), [#63](https://github.com/ironlegends/AgentBridge/pull/63), [#64](https://github.com/ironlegends/AgentBridge/pull/64), [#65](https://github.com/ironlegends/AgentBridge/pull/65), [#66](https://github.com/ironlegends/AgentBridge/pull/66), [#67](https://github.com/ironlegends/AgentBridge/pull/67), [#75](https://github.com/ironlegends/AgentBridge/pull/75), [#76](https://github.com/ironlegends/AgentBridge/pull/76), [#82](https://github.com/ironlegends/AgentBridge/pull/82)
- [Public Release Scope](PUBLIC-RELEASE-SCOPE.md), [Unix Platform Parity](UNIX-PARITY.md), [MCP Tools](TOOLS.md), [Web Dispatch](WEB-DISPATCH.md), [Permissions and Security](WORKSTATION-MODES.md), [Changelog](../CHANGELOG.md), and [GitHub Releases](https://github.com/ironlegends/AgentBridge/releases/latest)
