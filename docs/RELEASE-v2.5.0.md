# Agent Bridge 2.5.0

**Candidate — qualification and publication pending.**

Agent Bridge 2.5.0 brings recurring missions, operator-approved code reviews and Git checkpoints into the desktop workflow, adds optional Telegram stop controls and broadens OAuth client compatibility. The release targets three graphical packages, with independent qualification required for each.

## What's new

- **Scheduled missions and operator-approved code reviews.** Schedule recurring missions and approved read-only source reviews. The selected Codex review path requires an operator-pinned, OpenAI-signed Windows executable and a compatible read-only handshake. The optional CLI is not required for gateway startup. Local emergency stop is durable; unresolved review intents are retained rather than automatically replayed. See [Schedules and Approved Reviews](SCHEDULES-AND-REVIEWS.md).
- **Desktop Git checkpoints.** The **Changes** view supports redacted diffs, private-ref checkpoints and confirmed workspace restore, with profile-gated stage, commit, fast-forward push and `gh` pull request actions. A current physical repository binding and restricted repository configuration are required. GitHub HTTPS can reuse an explicitly SHA-256-approved external GitHub CLI login. PR confirmation covers the mutable remote branch, not an immutable remote commit. See [Git changes and checkpoints](UNIFIED-DESKTOP.md#git-changes-and-checkpoints).
- **Optional Telegram integration (Windows native desktop).** When configured in Settings and explicitly enabled locally for the session, authorized private chats can request `/status`, `/emergency_stop`, `/pause schedule <id>` or `/stop loop <id>` for locally selected targets as applicable. The channel is disabled by default and after every service restart; it cannot start or resume work, approve requests, change permissions or add MCP tools. The owner-private Windows DPAPI vault protects its credentials. See [Telegram reduction-only trust boundary](ARCHITECTURE.md#6-telegram-reduction-only-trust-boundary).
- **Generic OAuth MCP clients and hardening.** Compatible clients such as Claude Code, Codex CLI, Cursor, VS Code and web connectors can use the generic `AI client` family. Public clients use PKCE `S256` and rotating refresh tokens, with the existing enrollment window and local owner consent. The desktop dependency graph uses cookie 0.18.3, fixing GHSA-8wcq-xq25-7fhm (private cookie nonce reuse in processes that fork; the Windows x64 build does not fork).

## Intended graphical packages

| Target | Qualification |
|---|---|
| Windows x64 | Pending final native qualification |
| macOS Apple Silicon (ARM64) | Pending final native qualification |
| Linux x64 (Ubuntu 24.04 qualification target) | Pending final native qualification |

These are intended distributions, not available downloads or claims of equivalent runtime support. Each target must qualify its exact graphical package and supported operations. Windows-specific review, Telegram and managed activation paths are not implied to work on macOS or Linux. Some native desktop automation features remain experimental; restricted Low-IL processes remain unsupported. No codesigning or macOS notarization status is asserted for 2.5.0. For the twelve exact locked `objc2`-family crates in the macOS dependency closure that omit license files from their crates.io archives, `licenses/rust-fallbacks/` pins the exact-revision `LICENSE.md`, historical upstream MIT notice selected by the operator, later upstream license texts for each crate's declared licenses, and per-crate provenance without asserting legal completeness or upstream sign-off.

## Upgrade and compatibility

The current signed Windows x64 portable desktop remains [2.4.0](RELEASE-v2.4.0.md); [2.4.1](RELEASE-v2.4.1.md) is a Glama MCP directory patch, not a new desktop archive.

The candidate includes managed Windows x64 activation, update, launch and rollback from signed local archives (`scripts/windows/install-release.ps1`, PowerShell 7.2+), with explicit local consent and SQLite schema checks. Retain the existing binaries and configuration, back up local state and verify the applicable schema and OAuth consent requirements before migrating. No new schema version or automatic updater is announced here.

The default Windows unified catalogue remains at 46 tools (up to 48 with opt-in handoff/attempt tools); the 22-tool foreground `stdio` catalogue now declares output schemas. The candidate Windows browser bundle pins Node.js 26.14.0 LTS, playwright-core 1.65.2 and Chromium 159.0.8154.6 (Playwright revision 1255). The Windows x64 WPF helper and matching fixture pin self-contained .NET 10.0.15 LTS; the separate WinApp derivative retains NativeAOT/runtime 10.0.13.

## Qualification and downloads

No final 2.5.0 qualification evidence or published assets are recorded here. Promotion requires the reviewed source commit, platform-specific package and resource hashes, native qualification results and verified applicable installation and rollback procedures. Record the actual limitations and signing status before publication; do not treat a successful build, a refused operation or historical evidence as qualification of the new release.

See the [Public Release Scope](PUBLIC-RELEASE-SCOPE.md), [Changelog](../CHANGELOG.md) and [GitHub releases](https://github.com/ironlegends/AgentBridge/releases) for the release policy, changes and currently published distributions.
