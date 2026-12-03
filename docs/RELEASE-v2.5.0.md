# Agent Bridge 2.5.0

**Published:** 2026-12-02 · **Tag:** [v2.5.0](https://github.com/ironlegends/AgentBridge/releases/tag/v2.5.0) · **Source:** [3dc9ec521a21](https://github.com/ironlegends/AgentBridge/tree/3dc9ec521a21506dbac669f1397b305334345a25)

Agent Bridge 2.5.0 brings recurring missions, operator-approved code reviews and Git checkpoints into the desktop workflow, adds optional Telegram stop controls and broadens OAuth client compatibility. The release ships graphical packages for Windows x64, macOS Apple Silicon (ARM64) and Linux x64 (Ubuntu 24.04).

## What's new

- **Scheduled missions and operator-approved code reviews.** Schedule recurring missions and approved read-only source reviews. The selected Codex review path requires an operator-pinned, OpenAI-signed Windows executable and a compatible read-only handshake. The optional CLI is not required for gateway startup. Local emergency stop is durable; unresolved review intents are retained rather than automatically replayed. See [Schedules and Approved Reviews](SCHEDULES-AND-REVIEWS.md).
- **Desktop Git checkpoints.** The **Changes** view supports redacted diffs, private-ref checkpoints and confirmed workspace restore, with profile-gated stage, commit, fast-forward push and `gh` pull request actions. A current physical repository binding and restricted repository configuration are required. GitHub HTTPS can reuse an explicitly SHA-256-approved external GitHub CLI login. PR confirmation covers the mutable remote branch, not an immutable remote commit. See [Git changes and checkpoints](UNIFIED-DESKTOP.md#git-changes-and-checkpoints).
- **Optional Telegram integration (Windows native desktop).** When configured in Settings and explicitly enabled locally for the session, authorized private chats can request `/status`, `/emergency_stop`, `/pause schedule <id>` or `/stop loop <id>` for locally selected targets as applicable. The channel is disabled by default and after every service restart; it cannot start or resume work, approve requests, change permissions or add MCP tools. The owner-private Windows DPAPI vault protects its credentials. See [Telegram reduction-only trust boundary](ARCHITECTURE.md#6-telegram-reduction-only-trust-boundary).
- **Generic OAuth MCP clients and hardening.** Compatible clients such as Claude Code, Codex CLI, Cursor, VS Code and web connectors can use the generic `AI client` family. Public clients use PKCE `S256` and rotating refresh tokens, with the existing enrollment window and local owner consent; individual third-party clients are not all end-to-end tested. The desktop dependency graph uses cookie 0.18.3, fixing GHSA-8wcq-xq25-7fhm (private cookie nonce reuse in processes that fork; the Windows x64 build does not fork).

## Downloads and verification

| Asset | Purpose | SHA-256 |
|---|---|---|
| [agent-bridge-2.5.0-windows-x64-3dc9ec521a21.zip](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/agent-bridge-2.5.0-windows-x64-3dc9ec521a21.zip) | Windows x64 portable desktop ZIP | `d3de0da3d4dfecd5fb8ee5a3d6c10a9b12755412a3b412f9573b9ef5ebb9c5c4` |
| [agent-bridge-desktop-2.5.0-aarch64-apple-darwin-3dc9ec521a21.zip](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/agent-bridge-desktop-2.5.0-aarch64-apple-darwin-3dc9ec521a21.zip) | macOS Apple Silicon (ARM64) desktop ZIP | `e055a126bd270fba9312fda3211cdfcb5b08829d350216ae6590c8b9cd11b696` |
| [agent-bridge-desktop-2.5.0-x86_64-unknown-linux-gnu-3dc9ec521a21.deb](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/agent-bridge-desktop-2.5.0-x86_64-unknown-linux-gnu-3dc9ec521a21.deb) | Linux x64 Debian package (Ubuntu 24.04) | `d38c5e67947639c983ba1a24f97fb7b93abb2a99fbc692dc32b16239eac208f6` |
| [agent-bridge-2.5.0-rust-src.zip](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/agent-bridge-2.5.0-rust-src.zip) | Rust source archive | `414c986c86719dba63f4c41834dfd205295415d81cbd8b2976d58d095f77ab8a` |
| [agent-bridge-mpl-source-companion.zip](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/agent-bridge-mpl-source-companion.zip) | Source companion for five unchanged MPL crates | `dfd844403eb9e431629c472efa9299d38daaa784f84d8586132c55029149d468` |

Verify [`SHA256SUMS.sig`](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/SHA256SUMS.sig) over [`SHA256SUMS`](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/SHA256SUMS) with a trusted copy of the pinned Agent Bridge release public key ([`licenses/agent-bridge-release-public.pem`](../licenses/agent-bridge-release-public.pem)), then compare each archive's SHA-256 with its entry in `SHA256SUMS`. The detached P-256 signature covers all five downloads above.

```sh
openssl dgst -sha256 -verify agent-bridge-release-public.pem -signature SHA256SUMS.sig SHA256SUMS
```

## Qualification, signing, and known limitations

| Target | Qualification and signing status |
|---|---|
| Windows x64 | Native Windows CI (`Build & Test (windows-latest)` in [run 46969840837](https://github.com/ironlegends/AgentBridge/actions/runs/46969840837)) was cancelled during the workspace test suite. A local packaged Windows CLI check reported `2.5.0` and found expected text in a read-only document. Executables have no Authenticode signature and no automatic updater; covered by `SHA256SUMS.sig`. |
| macOS Apple Silicon (ARM64) | Native GUI package qualification ([run 46968891373](https://github.com/ironlegends/AgentBridge/actions/runs/46968891373)) and native CI (`Build & Test (macos-latest)` in [run 46969840837](https://github.com/ironlegends/AgentBridge/actions/runs/46969840837)) passed. Uses an ad-hoc signature with no Apple notarization; covered by `SHA256SUMS.sig`. |
| Linux x64 (Ubuntu 24.04) | Native GUI package qualification ([run 46968891373](https://github.com/ironlegends/AgentBridge/actions/runs/46968891373)) and native CI (`Build & Test (ubuntu-latest)` in [run 46969840837](https://github.com/ironlegends/AgentBridge/actions/runs/46969840837)) passed; covered by `SHA256SUMS.sig`. |

Shipping graphical packages for macOS and Linux does not establish native UX, action, or feature parity with Windows. Windows-specific Codex review, Telegram stop controls, and managed activation paths are not supported on macOS or Linux. See [Unix Platform Parity](UNIX-PARITY.md) and [Public Release Scope](PUBLIC-RELEASE-SCOPE.md). Some native desktop automation features remain experimental, and restricted Low-IL processes remain unsupported.

The macOS archive includes the historical MIT notice for twelve locked `objc2`-family crates that omit license files from their crates.io archives, the licensing summary from their exact source revisions, and applicable upstream license texts; these pins are tracked in `licenses/rust-fallbacks/` without asserting legal completeness or upstream sign-off.

## Upgrade and compatibility

The prior signed Windows x64 portable desktop release is [2.4.0](RELEASE-v2.4.0.md); [2.4.1](RELEASE-v2.4.1.md) is a Glama MCP directory patch, not a desktop archive.

Back up your settings and SQLite database before updating. Managed Windows x64 installations support signed-package activation, update, launch, and rollback from local archives (`scripts/windows/install-release.ps1`, PowerShell 7.2+), with explicit local consent and SQLite schema checks. Rollback restores application files; keep the database backup for data recovery. SQLite schema remains at version 8, and there is no automatic updater.

The default Windows workstation unified catalogue exposes 46 tools (up to 48 with opt-in handoff/attempt tools), and the foreground `stdio` server exposes 22 tools with declared output schemas. The Windows browser bundle in `v2.5.0` pins Node.js 26.14.0 LTS, playwright-core 1.65.2 and Chromium 159.0.8154.6 (Playwright revision 1255). The Windows x64 WPF helper and matching fixture pin self-contained .NET 10.0.15 LTS; the separate WinApp derivative retains NativeAOT/runtime 10.0.13.

## Source and references

- [GitHub Release v2.5.0](https://github.com/ironlegends/AgentBridge/releases/tag/v2.5.0)
- [Release source tree (3dc9ec521a21)](https://github.com/ironlegends/AgentBridge/tree/3dc9ec521a21506dbac669f1397b305334345a25)
- [Native CI run 46969840837](https://github.com/ironlegends/AgentBridge/actions/runs/46969840837)
- [Native GUI package receipts run 46968891373](https://github.com/ironlegends/AgentBridge/actions/runs/46968891373)
- [Public Release Scope](PUBLIC-RELEASE-SCOPE.md), [Unix Platform Parity](UNIX-PARITY.md), [Changelog](../CHANGELOG.md), and [GitHub releases](https://github.com/ironlegends/AgentBridge/releases)
