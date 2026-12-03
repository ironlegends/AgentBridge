# Agent Bridge

**Turn web-based AI assistants into local agents with Claude Code and Codex-like capabilities.**

[![Release](https://img.shields.io/github/v/release/ironlegends/AgentBridge)](https://github.com/ironlegends/AgentBridge/releases/tag/v2.5.0)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20x64%20%7C%20macOS%20arm64%20%7C%20Linux%20x64-blue)](docs/RELEASE-v2.5.0.md)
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
| Missions and multi-agent | Share missions, subtasks, checkpoints, and Task Rooms in SQLite, with cancellation, optional Mission Focus (10 initial tools for one selected mission), and signed actor identities that survive restarts and support key recovery |
| Scheduled missions & approved reviews | Schedule recurring missions and run operator-approved, read-only source reviews. Each selected Codex review requires an [operator-pinned, OpenAI-signed Windows executable and compatible read-only handshake](docs/SCHEDULES-AND-REVIEWS.md); the optional CLI is not required for gateway startup. Local emergency stop is durable, and unresolved review intents are retained instead of automatically replayed. |
| Git changes and checkpoints | Review redacted diffs, save private-ref checkpoints, restore confirmed files, and run profile-gated stage, commit, fast-forward push, and `gh` PR actions ([Desktop Application](docs/UNIFIED-DESKTOP.md#git-changes-and-checkpoints)) |
| Telegram stop controls | When configured on the Windows native desktop and enabled locally, request status or selected reductions from authorized private chats; never start or resume work |
| Skills and extensions | Add documentary skills and locally approved external HTTP or `stdio` MCP servers |

## How a message reaches your workstation

<p align="center">
  <a href="docs/architecture-overview.svg"><img src="docs/architecture-overview.svg" width="806" alt="A user asks an AI assistant for help. The assistant calls a tool over HTTPS with OAuth or local stdio. Agent Bridge checks permissions and returns either the tool result or an error. The assistant replies in the chat."></a>
</p>

Ask your assistant to summarize the README. If the workspace allows the read, Agent Bridge returns the file text and the assistant summarizes it. If access is denied, the assistant receives an error and the file stays unread. [Architecture and trust boundaries](docs/ARCHITECTURE.md)

| Client | Connection | Availability |
|---|---|---|
| ChatGPT Web | Secure MCP Tunnel and authenticated OAuth 2.1 HTTPS route | `v2.5.0`, `v2.4.0`, and `main` |
| Gemini Web | Authenticated HTTPS / OAuth 2.1 route | `v2.5.0`, `v2.4.0`, and `main` |
| Other compatible OAuth MCP clients (e.g., Claude Code, Codex CLI, Cursor, VS Code, web connectors) | Generic OAuth 2.1 `AI client` family (public clients, PKCE `S256`, rotating refresh tokens, local consent) | `v2.5.0` and `main` (protocol-compatible; not all external clients tested) |
| Local MCP harnesses (Claude Code, Codex CLI, Cursor, custom tools) | Local MCP over `stdio` (22 foreground workspace tools; declared output schemas in `v2.5.0`) or loopback HTTP | `v2.5.0`, `v2.4.0`, Glama `v2.4.1` (read-only `stdio`), and `main` |

## Getting started

1. Download the published [`v2.5.0` release](https://github.com/ironlegends/AgentBridge/releases/tag/v2.5.0) package for your platform: [Windows x64 portable ZIP](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/agent-bridge-2.5.0-windows-x64-3dc9ec521a21.zip), [macOS Apple Silicon (ARM64) ZIP](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/agent-bridge-desktop-2.5.0-aarch64-apple-darwin-3dc9ec521a21.zip), or [Linux x64 (Ubuntu 24.04) `.deb`](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/agent-bridge-desktop-2.5.0-x86_64-unknown-linux-gnu-3dc9ec521a21.deb). See [Platform support](#platform-support) for signing and qualification tradeoffs.
2. Verify [`SHA256SUMS`](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/SHA256SUMS) against [`SHA256SUMS.sig`](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/SHA256SUMS.sig) using a trusted copy of [`licenses/agent-bridge-release-public.pem`](licenses/agent-bridge-release-public.pem), check the archive SHA-256, and extract or install the application.
3. Follow the setup guide to configure your workspace, permissions, and connection.
4. Connect your AI chat through MCP and approve its access locally.
5. Start using your web chat as a local agent.

See the [Quick Start Guide](docs/QUICKSTART.md) for the portable release setup, managed Windows activation and rollback in `v2.5.0`, Secure MCP Tunnel for ChatGPT Web, authenticated HTTPS for Gemini Web, and local or generic OAuth MCP client setup. Your AI plan must support custom MCP integrations.

## Your computer, your permissions

| Mode | Access |
|---|---|
| Read Only | Inspect workspace files |
| Workspace Write | Read and modify workspace files |
| Full Control | Extended tools and approved commands |
| Fully Unlocked | Direct commands when explicitly enabled, with your OS account permissions |

Permissions are controlled locally and cannot be escalated through MCP. Fully Unlocked processes can access resources permitted by your OS account; choose this mode only for trusted work.

### Optional Telegram stop controls (Windows native desktop)

The Windows native desktop application provides optional, reduction-only Telegram controls in Settings (`Telegram stop controls`). The channel is off by default and starts disabled after every service restart. Enabling it requires explicit per-session local consent, an allowlist of private chat IDs, and the owner-private Windows DPAPI vault (`telegram-control.dpapi`).

A failed reply pauses further network requests using the persisted backoff, but fresh, authorized emergency stops already received can still be applied locally. Oversized polling batches shrink to single updates with bounded reads; an incomplete singleton is never acknowledged. The persistent cursor expires conservatively before Telegram's week-long idle ID reset, with replay protection retained across restarts.

Telegram can only request `/status`, `/emergency_stop`, or exact per-session reductions (`/pause schedule <id>` or `/stop loop <id>`) selected locally when enabling. It cannot start or resume work, approve requests, change permission profiles, or add MCP tools (the unified Windows catalogue stays at 46 tools). See [Telegram reduction-only trust boundary](docs/ARCHITECTURE.md#6-telegram-reduction-only-trust-boundary).

## Platform support

| Platform | Published `v2.5.0` package | Qualification and signing tradeoffs |
|---|---|---|
| Windows 10/11 x64 | [agent-bridge-2.5.0-windows-x64-3dc9ec521a21.zip](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/agent-bridge-2.5.0-windows-x64-3dc9ec521a21.zip) (portable desktop, WebView2) | Detached P-256 checksum signature (`SHA256SUMS.sig`), no Authenticode signature, no automatic updater; native Windows CI was cancelled during the workspace test suite (packaged CLI `2.5.0` version and read-only document lookup verified locally). Historical `v2.4.0` remains available. |
| macOS Apple Silicon (ARM64) | [agent-bridge-desktop-2.5.0-aarch64-apple-darwin-3dc9ec521a21.zip](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/agent-bridge-desktop-2.5.0-aarch64-apple-darwin-3dc9ec521a21.zip) | Native macOS GUI package qualification and CI passed; ad-hoc signed, unnotarized (no Apple notarization); covered by `SHA256SUMS.sig`. |
| Linux x64 (Ubuntu 24.04) | [agent-bridge-desktop-2.5.0-x86_64-unknown-linux-gnu-3dc9ec521a21.deb](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/agent-bridge-desktop-2.5.0-x86_64-unknown-linux-gnu-3dc9ec521a21.deb) (Glama read-only `stdio` image remains at `v2.4.1`) | Native Ubuntu 24.04 GUI package qualification and CI passed; covered by `SHA256SUMS.sig`. |

Shipping graphical packages for macOS and Linux does not establish native UX, action, or feature parity with Windows; Windows-specific Codex review integration, Telegram stop controls, and managed Windows activation remain Windows-only. See the [Public Release Scope](docs/PUBLIC-RELEASE-SCOPE.md), [Unix Platform Parity](docs/UNIX-PARITY.md), and [v2.5.0 Release Notes](docs/RELEASE-v2.5.0.md).

Built with Rust and Tauri v2 (WebView2 on Windows), Agent Bridge offers a native desktop app and a headless CLI (build from source). The default Windows unified catalogue exposes 46 MCP tools (up to 48 with opt-in handoff/attempt tools), alongside five specialized views, the 22-tool foreground `stdio` catalogue, and the 10-tool Mission Focus catalogue. The core runtime does not require a separately installed Node.js, Python, or Electron runtime; the qualified Windows browser bundle includes its own pinned dependencies. `v2.5.0` pins Node.js 26.14.0 LTS, playwright-core 1.65.2 and Chromium 159.0.8154.6 (Playwright revision 1255) for the browser bundle. The `v2.5.0` Windows x64 WPF helper and its matching test fixture pin self-contained .NET 10.0.15 LTS; the separate WinApp derivative retains NativeAOT/runtime 10.0.13 as recorded in its build provenance.

Published `v2.5.0` releases use the detached P-256 signature [`SHA256SUMS.sig`](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/SHA256SUMS.sig) over [`SHA256SUMS`](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/SHA256SUMS) (`licenses/agent-bridge-release-public.pem`), covering all five downloads: the three platform packages above plus [`agent-bridge-2.5.0-rust-src.zip`](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/agent-bridge-2.5.0-rust-src.zip) and [`agent-bridge-mpl-source-companion.zip`](https://github.com/ironlegends/AgentBridge/releases/download/v2.5.0/agent-bridge-mpl-source-companion.zip). Windows executables have no Authenticode signature and no automatic updater, and the macOS app uses an ad-hoc signature without Apple notarization. Some desktop automation features remain experimental, and restricted Low-IL processes are unsupported.

### Releases

| Track | Scope | Notes |
|---|---|---|
| Published `v2.5.0` | [Release Notes (v2.5.0)](docs/RELEASE-v2.5.0.md) · [GitHub Release](https://github.com/ironlegends/AgentBridge/releases/tag/v2.5.0) · [Changelog](CHANGELOG.md) | Published 2026-12-02 for Windows x64, macOS ARM64, and Linux x64 (Ubuntu 24.04) with detached `SHA256SUMS.sig`, Rust source archive, and MPL source companion. Adds scheduled missions, operator-approved code reviews (optional Codex review on Windows), desktop Git checkpoints, optional Windows Telegram stop controls, generic OAuth 2.1 clients, managed Windows x64 signed-package activation/update/rollback (`scripts/windows/install-release.ps1`, PowerShell 7.2+, explicit local consent and SQLite schema check), and declared output schemas on all 22 foreground `stdio` tools. Default Windows workstation exposes 46 tools; foreground `stdio` exposes 22. |
| Glama `v2.4.1` (MCP directory only) | [Glama Patch Notes (v2.4.1)](docs/RELEASE-v2.4.1.md) | Glama-only patch aligning the read-only MCP server image version with its verified source revision; same tools and SQLite schema 8 as `v2.4.0`; no new Windows desktop archive. |
| Historical desktop `v2.4.0` | [Release Notes (v2.4.0)](docs/RELEASE-v2.4.0.md) | Prior signed Windows x64 portable desktop release; Mission Focus (10 initial tools for an operator-selected mission with short-lived tickets), signed mission actor contexts with restart continuity and key recovery, mission/subtask cancellation, CLI request audit summaries, and SQLite schema 8. |

Git checkpoints and confirmed workspace restore are available in the desktop **Changes** view in `v2.5.0`. Git actions require a current physical repository binding; supported repository configuration is restricted, GitHub HTTPS can reuse an explicitly SHA-256-approved external GitHub CLI login, and PR confirmation covers the mutable remote branch rather than promising an immutable remote commit. See [Git changes and checkpoints](docs/UNIFIED-DESKTOP.md#git-changes-and-checkpoints). Scheduled missions, approved reviews and optional Telegram controls are included in `v2.5.0`; see the [v2.5.0 release notes](docs/RELEASE-v2.5.0.md) for platform scope and limitations.

## Documentation

- [Quick Start](docs/QUICKSTART.md)
- [Desktop Application](docs/UNIFIED-DESKTOP.md)
- [MCP Tools](docs/TOOLS.md)
- [Permissions and Security](docs/WORKSTATION-MODES.md)
- [Schedules and Approved Reviews](docs/SCHEDULES-AND-REVIEWS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Unix Platform Parity](docs/UNIX-PARITY.md)
- [MCP Modernization](docs/MCP-MODERNIZATION.md)
- [Public Release Scope](docs/PUBLIC-RELEASE-SCOPE.md)
- [Release Notes (v2.5.0)](docs/RELEASE-v2.5.0.md)
- [Release Notes (v2.4.0)](docs/RELEASE-v2.4.0.md)
- [Glama Patch Notes (v2.4.1)](docs/RELEASE-v2.4.1.md)
- [Changelog](CHANGELOG.md)
- [Release Notices](docs/RELEASE-NOTICES.md)
- [Security Policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

Open source under the [Apache 2.0 License](LICENSE). See [NOTICE](NOTICE) for third-party attributions. For the `v2.5.0` macOS archive, pinned provenance and operator-selected MIT attribution records for the twelve exact locked `objc2`-family crates that omit published license files are tracked in [licenses/rust-fallbacks](licenses/rust-fallbacks/pins.json).
