# Agent Bridge

**Turn web-based AI assistants into local agents with Claude Code and Codex-like capabilities.**

[![Release](https://img.shields.io/github/v/release/ironlegends/AgentBridge)](https://github.com/ironlegends/AgentBridge/releases/latest)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20x64%20%7C%20macOS%20arm64%20%7C%20Linux%20x64-blue)](#platform-support)
[![Glama MCP server](https://glama.ai/mcp/servers/ironlegends/AgentBridge/badges/score.svg)](https://glama.ai/mcp/servers/ironlegends/AgentBridge)

Agent Bridge turns ChatGPT Web, Gemini Web, and other compatible AI chats into local coding and automation agents. Keep using the chat you already know while your AI works directly on your computer.

**Same AI. Same chat interface. Real local capabilities.**

## Why Agent Bridge?

- Use everyday AI web chats as local agents, without switching to a dedicated coding agent.
- Make better use of your existing AI subscriptions and web usage allowances.
- Work on your computer from supported AI chats, including on your phone.
- Collaborate across web and local AI agents, while controlling access on your machine.

### Use your existing AI subscription

Agent Bridge connects your existing AI chat to local tools through MCP, rather than calling a separate model API. For example, when Gemini Web has its own usage allowance, local coding and automation through that chat use the web allowance instead of Antigravity's dedicated agent quota.

No separate model API key is required for these web connections. Agent Bridge does not add quota or bypass usage limits. Allowances depend on your provider and plan; products may share limits, including ChatGPT and Codex.

## What can your AI do?

| Feature | Capabilities |
|---|---|
| Coding | Read, edit, debug, build, and test code |
| Terminal | Run locally pinned commands or explicitly enabled direct processes |
| Files | Browse, search, create, edit, and share checksum-verified workspace files |
| Browser | Navigate and automate websites in isolated sessions |
| Desktop | Interact with supported windows and applications (experimental) |
| Missions and multi-agent | Share missions, subtasks, checkpoints, and Task Rooms in SQLite, with cancellation, optional Mission Focus (10 initial tools for one selected mission), and signed actor identities that survive restarts and support key recovery. Compatible hosts can show [attached missions in a read-only table](docs/MCP-MODERNIZATION.md#mcp-apps-missions-view-132). |
| Scheduled missions & approved reviews | Schedule recurring missions and run operator-approved, read-only source reviews. Each selected Codex review requires an [operator-pinned, OpenAI-signed Windows executable and compatible read-only handshake](docs/SCHEDULES-AND-REVIEWS.md); the optional CLI is not required for gateway startup. Local emergency stop is durable, and unresolved review intents are retained instead of automatically replayed. Recurring runs keep the last three resume markers. |
| Git changes and checkpoints | Review redacted diffs, save private-ref checkpoints, restore confirmed files, and run profile-gated stage, commit, fast-forward push, and `gh` PR actions ([Desktop Application](docs/UNIFIED-DESKTOP.md#git-changes-and-checkpoints)) |
| Skills and extensions | Add documentary skills and locally approved external HTTP or `stdio` MCP servers. Compatible clients can [discover and read active skills](docs/MCP-MODERNIZATION.md#skills-over-mcp-129) with file sizes and SHA-256 digests. |

## How a message reaches your workstation

<p align="center">
  <a href="docs/architecture-overview.svg"><img src="docs/architecture-overview.svg" width="806" alt="A user asks an AI assistant for help. The assistant calls a tool over HTTPS with OAuth or local stdio. Agent Bridge checks permissions and returns either the tool result or an error. The assistant replies in the chat."></a>
</p>

Ask your assistant to summarize the README. If the workspace allows the read, Agent Bridge returns the file text and the assistant summarizes it. If access is denied, the assistant receives an error and the file stays unread. [Architecture and trust boundaries](docs/ARCHITECTURE.md)

| Client | Connection | Availability |
|---|---|---|
| ChatGPT Web | Secure MCP Tunnel and authenticated OAuth 2.1 HTTPS route | `v2.7.0`, `v2.6.0`, `v2.5.0`, `v2.4.0`, and `main` |
| Gemini Web | Authenticated HTTPS / OAuth 2.1 route | `v2.7.0`, `v2.6.0`, `v2.5.0`, `v2.4.0`, and `main` |
| Other compatible OAuth MCP clients (e.g., Claude Code, Codex CLI, Cursor, VS Code, web connectors) | Generic OAuth 2.1 `AI client` family (public clients, PKCE `S256`, rotating refresh tokens, local consent) | `v2.7.0`, `v2.6.0`, `v2.5.0`, and `main` (protocol-compatible; not all external clients tested) |
| Local MCP harnesses (Claude Code, Codex CLI, Cursor, custom tools) | Local MCP over `stdio` (22 foreground workspace tools; declared output schemas since `v2.5.0`) or loopback HTTP | `v2.7.0`, `v2.6.0`, `v2.5.0`, `v2.4.0`, Glama (read-only `stdio`), and `main` |

Dynamic Client Registration remains the default. An [isolated ChatGPT CIMD pilot](docs/QUICKSTART.md#optional-isolated-chatgpt-cimd-pilot) is available for local qualification; it does not change existing hosted connections.

Since v2.7.0, foreground workspace `stdio` supports mission-owner cancellation on Windows, macOS, and Linux, even when project files are read-only. See [mission tools](docs/TOOLS.md#1-missions--shared-subtasks-16-tools).

In this source tree, a client attached to a mission can [poll its journal](docs/MCP-MODERNIZATION.md#mission-journal-polling) when `server/discover` advertises Events. On Windows, Linux and macOS, the operator can also enable [signed mission webhooks](docs/MCP-MODERNIZATION.md#signed-mission-webhooks) with `gemini serve ... --mission-webhooks` on the OAuth Missions listener. The unified Workstation catalog stays unchanged.

Clients can supply a [W3C trace context](docs/MCP-MODERNIZATION.md#trace-context-sep-414) to correlate an audited MCP request with its extension call. The trace ID is visible to the operator and the extension, including public documentation servers. Keep secrets out of trace metadata.

An active MCP client can coordinate a mission or pick up assigned work. Web connectors, Codex CLI, Claude Code, Cursor, Antigravity, and custom clients use the same mission tools when connected to the same gateway with mission access. A worker can discover its own invitations when the gateway advertises the invitation view. An idle conversation needs a host that can notify it; Codex also supports an opt-in two-stage receipt-gated dispatch across ChatGPT Web and Gemini Web (`iab` or explicit claimed `chrome`), and Gemini two-stage reporting separately records the requested model (`neon_high` default or opt-in `hydrogen_high`), turn-scoped UI substitution evidence (fixed normalized attributes only), and durable workstation subtask receipts. For the bounded Gemini `two_stage` failure where Stage 1 timed out (`timed_out_waiting_in_progress`) and the worker later moved the subtask to `in_progress`, an opt-in `recoverWorkStage: true` path resumes Stage 2 (`work`) once after verifying the SHA-256-bound original thread and START marker (without storing raw URLs or tab IDs in server checkpoints) and reserving `work` with compare-and-swap on the subtask's immutable `mission_revision`, while normal replays remain poll-only. See [worker handoff and client qualifications](docs/WEB-DISPATCH.md#handoff-from-any-active-mcp-client).

## Getting started

1. Download the [latest GitHub release](https://github.com/ironlegends/AgentBridge/releases/latest) package for your platform: Windows 10/11 x64 portable desktop ZIP, macOS Apple Silicon (ARM64) desktop ZIP, or Linux x64 (Ubuntu 24.04) `.deb` package. See [Platform support](#platform-support) for signing and qualification tradeoffs.
2. Verify `SHA256SUMS` against `SHA256SUMS.sig` from the [latest GitHub release](https://github.com/ironlegends/AgentBridge/releases/latest) using a trusted copy of [`licenses/agent-bridge-release-public.pem`](licenses/agent-bridge-release-public.pem), check the archive SHA-256, and extract or install the application.
3. Follow the setup guide to configure your workspace, permissions, and connection.
4. Connect your AI chat through MCP and approve its access locally.
5. Start using your web chat as a local agent.

See the [Quick Start Guide](docs/QUICKSTART.md) for the portable release setup, managed Windows activation and rollback in `v2.5.0`, Secure MCP Tunnel for ChatGPT Web, authenticated HTTPS for Gemini Web, and local or generic OAuth MCP client setup. Your AI plan must support custom MCP integrations. To generate or check `<settings-dir>/unified-v1.json` for the unified 46-tool workstation without starting it, use `agent-bridge manifest generate` and `agent-bridge manifest check` ([Permissions and Security](docs/WORKSTATION-MODES.md#unified-capability-explicit-os-user-file-scope)).

## Your computer, your permissions

| Mode | Access |
|---|---|
| Read Only | Inspect workspace files |
| Workspace Write | Read and modify workspace files |
| Full Control | Extended tools and approved commands |
| Fully Unlocked | Direct commands when explicitly enabled, with your OS account permissions |

Permissions are controlled locally and cannot be escalated through MCP. Fully Unlocked processes can access resources permitted by your OS account; choose this mode only for trusted work. Lowering the live desktop profile leaves listed tool names unchanged but restricts their execution according to current permissions ([catalog cache hints](docs/MCP-MODERNIZATION.md#catalog-cache-hints-and-progressive-discovery-128)).

If a call to an [MCP extension](docs/TOOLS.md#7-mcp-extensions-over-streamable-http-and-stdio-4-tools) loses its response stream, Agent Bridge leaves the outcome unconfirmed. Check the result with the extension before retrying.

## Platform support

| Platform | Release package ([latest GitHub release](https://github.com/ironlegends/AgentBridge/releases/latest)) | Qualification and signing tradeoffs |
|---|---|---|
| Windows 10/11 x64 | Portable desktop ZIP (WebView2) | Detached P-256 checksum signature (`SHA256SUMS.sig`), no Authenticode signature, and no automatic updater. Check the signed GitHub release for build and qualification receipts. Historical `v2.5.0` and `v2.4.0` releases remain available. |
| macOS Apple Silicon (ARM64) | Desktop ZIP | Ad-hoc signed, unnotarized (no Apple notarization), and covered by `SHA256SUMS.sig`. Check the signed GitHub release for native qualification receipts. |
| Linux x64 (Ubuntu 24.04) | Debian `.deb` package (Glama also publishes a read-only `stdio` image) | Covered by `SHA256SUMS.sig`. Check the signed GitHub release for native qualification receipts. |

The [Unix panel qualification](docs/UNIX-PARITY.md#capability-matrix) covers live mode changes, Quit and recovery on WKWebView and WebKitGTK. Shipping graphical packages for macOS and Linux does not establish native UX, action, or feature parity with Windows; Windows-specific Codex review integration and managed Windows activation remain Windows-only. See the [Public Release Scope](docs/PUBLIC-RELEASE-SCOPE.md), [Unix Platform Parity](docs/UNIX-PARITY.md), and [v2.6.0 Release Notes](docs/RELEASE-v2.6.0.md).

Built with Rust and Tauri v2 (WebView2 on Windows), Agent Bridge offers a native desktop app and a headless CLI. On Windows x64, verify and extract the [v2.7.0 standalone CLI ZIP](https://github.com/ironlegends/AgentBridge/releases/tag/cli-v2.7.0), then run `.\agent-bridge.exe --version`. The default Windows unified catalogue exposes 46 MCP tools (plus opt-in handoff, attempt, and documentary read-batch tools), alongside five specialized views, the 22-tool foreground `stdio` catalogue, and the 10-tool Mission Focus catalogue. The core runtime does not require a separately installed Node.js, Python, or Electron runtime; the qualified Windows browser bundle includes its own pinned dependencies. The current Windows bundle pins Node.js 26.14.0 LTS, playwright-core 1.65.2, and Chromium 159.0.8154.6 (Playwright revision 1255) for the browser bundle, and pins the Windows x64 WPF helper and matching test fixture to self-contained .NET 10.0.15 LTS while the separate WinApp derivative retains NativeAOT/runtime 10.0.13 as recorded in its build provenance.

Release downloads use the detached P-256 signature `SHA256SUMS.sig` over `SHA256SUMS` ([`licenses/agent-bridge-release-public.pem`](licenses/agent-bridge-release-public.pem)) on the [latest GitHub release](https://github.com/ironlegends/AgentBridge/releases/latest), covering all five release assets: the three platform packages above plus the Rust source archive and the MPL source companion. Windows executables have no Authenticode signature and no automatic updater, and the macOS app uses an ad-hoc signature without Apple notarization. Some desktop automation features remain experimental, and restricted Low-IL processes are unsupported.

### Releases

| Track | Scope | Notes |
|---|---|---|
| Release `v2.7.0` | [Release Notes (v2.7.0)](docs/RELEASE-v2.7.0.md) · [GitHub Release](https://github.com/ironlegends/AgentBridge/releases/tag/v2.7.0) · [Changelog](CHANGELOG.md) | Published 2026-12-08 for Windows x64 portable ZIP, macOS Apple Silicon (ARM64) ZIP, and Linux x64 (Ubuntu 24.04) `.deb` GUI downloads; see the signed GitHub release for published assets, checksums, and platform qualification evidence. Adds cross-client mission assignment dispatch with worker invitation discovery (opt-in 46-tool `invitations` edition; fresh OAuth consent only if selected), opt-in late Gemini pickup recovery, and foreground `stdio` mission cancellation on Linux and macOS; stops advertising `none` in OAuth metadata so ChatGPT can register plugins as confidential clients and fixes recurring mission resume checkpoints. Default 46-tool catalogue, 22-tool `stdio` surface, and SQLite schema 8 unchanged. |
| Published `v2.6.0` | [Release Notes (v2.6.0)](docs/RELEASE-v2.6.0.md) · [GitHub Release](https://github.com/ironlegends/AgentBridge/releases/tag/v2.6.0) · [Changelog](CHANGELOG.md) | Published 2026-12-03 for Windows x64 portable ZIP, macOS Apple Silicon (ARM64) ZIP, and Linux x64 (Ubuntu 24.04) `.deb` GUI downloads; see the signed GitHub release for published assets, checksums, and platform qualification evidence. Adds `agent-bridge manifest generate` and `agent-bridge manifest check` (`#7`), adds opt-in documentary project read batches (`desktop_read_batch`, up to 8 bounded reads; default 46-tool catalogue unchanged; manifest seal migration and fresh OAuth consent required only if enabled), retires the optional remote desktop controller, and adds public Ruff/ty CI checks on Python packaging and CI scripts. |
| Published `v2.5.0` | [Release Notes (v2.5.0)](docs/RELEASE-v2.5.0.md) · [GitHub Release](https://github.com/ironlegends/AgentBridge/releases/tag/v2.5.0) · [Changelog](CHANGELOG.md) | Published 2026-12-02 for Windows x64, macOS ARM64, and Linux x64 (Ubuntu 24.04) with detached `SHA256SUMS.sig`, Rust source archive, and MPL source companion. Adds scheduled missions, operator-approved code reviews (optional Codex review on Windows), desktop Git checkpoints, generic OAuth 2.1 clients, managed Windows x64 signed-package activation/update/rollback (`scripts/windows/install-release.ps1`, PowerShell 7.2+, explicit local consent and SQLite schema check), and declared output schemas on all 22 foreground `stdio` tools. Default Windows workstation exposes 46 tools; foreground `stdio` exposes 22. |
| Glama `v2.4.1` (MCP directory only) | [Glama Patch Notes (v2.4.1)](docs/RELEASE-v2.4.1.md) | Glama-only patch aligning the read-only MCP server image version with its verified source revision; same tools and SQLite schema 8 as `v2.4.0`; no new Windows desktop archive. |
| Historical desktop `v2.4.0` | [Release Notes (v2.4.0)](docs/RELEASE-v2.4.0.md) | Prior signed Windows x64 portable desktop release; Mission Focus (10 initial tools for an operator-selected mission with short-lived tickets), signed mission actor contexts with restart continuity and key recovery, mission/subtask cancellation, CLI request audit summaries, and SQLite schema 8. |

Git checkpoints and confirmed workspace restore are available in the desktop **Changes** view in `v2.5.0`. Git actions require a current physical repository binding; supported repository configuration is restricted, GitHub HTTPS can reuse an explicitly SHA-256-approved external GitHub CLI login, and PR confirmation covers the mutable remote branch rather than promising an immutable remote commit. See [Git changes and checkpoints](docs/UNIFIED-DESKTOP.md#git-changes-and-checkpoints). Scheduled missions and approved reviews are included in `v2.5.0`; see the [v2.5.0 release notes](docs/RELEASE-v2.5.0.md) for platform scope and limitations.

## Documentation

- [Quick Start](docs/QUICKSTART.md)
- [Web Worker Dispatch (Codex Coordination)](docs/WEB-DISPATCH.md) and [requirements for supervised delivery](docs/WEB-DISPATCH.md#supervised-remote-attempts)
- [Desktop Application](docs/UNIFIED-DESKTOP.md) and [Windows tunnel executable verification](docs/UNIFIED-DESKTOP.md#optional-managed-tunnel)
- [MCP Tools](docs/TOOLS.md)
- [Permissions and Security](docs/WORKSTATION-MODES.md)
- [Schedules and Approved Reviews](docs/SCHEDULES-AND-REVIEWS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [CI budget and native qualification diagnostics](docs/CI-BUDGET.md#full-native-qualification)
- [Unix Platform Parity](docs/UNIX-PARITY.md)
- [MCP Modernization](docs/MCP-MODERNIZATION.md), including [durable mission tasks and confirmations](docs/MCP-MODERNIZATION.md#mission-tasks-and-confirmations) and [outbound tasks](docs/MCP-MODERNIZATION.md#outbound-tasks)
- [Public Release Scope](docs/PUBLIC-RELEASE-SCOPE.md)
- [Release Notes (v2.7.0)](docs/RELEASE-v2.7.0.md)
- [Release Notes (v2.6.0)](docs/RELEASE-v2.6.0.md)
- [Release Notes (v2.5.0)](docs/RELEASE-v2.5.0.md)
- [Release Notes (v2.4.0)](docs/RELEASE-v2.4.0.md)
- [Glama Patch Notes (v2.4.1)](docs/RELEASE-v2.4.1.md)
- [Changelog](CHANGELOG.md)
- [Release Notices](docs/RELEASE-NOTICES.md)
- [Security Policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md) covers the TypeScript checks for the desktop UI, browser worker, and web dispatch. It also documents the development-only Ruff and Ty checks for Python packaging and CI scripts ([ruff.toml](ruff.toml), [scripts/rust/requirements-dev.txt](scripts/rust/requirements-dev.txt), [scripts/rust/ty-baseline.json](scripts/rust/ty-baseline.json)).

## License

Open source under the [Apache 2.0 License](LICENSE). See [NOTICE](NOTICE) for third-party attributions. For the `v2.5.0` macOS archive, pinned provenance and operator-selected MIT attribution records for the twelve exact locked `objc2`-family crates that omit published license files are tracked in [licenses/rust-fallbacks](licenses/rust-fallbacks/pins.json).
