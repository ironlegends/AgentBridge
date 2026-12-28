<p align="center"><img src="app/ui/agent-bridge.svg" alt="" width="96" height="96"></p>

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
- With [Code Mode](docs/WORKSTATION-MODES.md#enable-code-mode), a chat can filter several project files locally and return a short summary in one call. Choose `web-code` for a separate read-only connection with ten tools.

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
| Scheduled missions & approved reviews | Schedule recurring missions. The Windows Missions panel can prepare, attach, start and stop an [approved read-only review](docs/SCHEDULES-AND-REVIEWS.md). Reviews require a pinned, OpenAI-signed Codex executable and a compatible handshake. After exit and a saved receipt, Bridge clears generated files but keeps the dedicated login. The gateway starts without Codex. Emergency stop persists. Unresolved reviews stay on hold. Recurring runs keep the last three resume markers. |
| Git changes and checkpoints | Review redacted diffs, save private-ref checkpoints, restore confirmed files, and run profile-gated stage, commit, fast-forward push, and `gh` PR actions ([Desktop Application](docs/UNIFIED-DESKTOP.md#git-changes-and-checkpoints)) |
| Skills and extensions | Add documentary skills and locally approved external HTTP or `stdio` MCP servers. Compatible clients can [discover and read active skills](docs/MCP-MODERNIZATION.md#skills-over-mcp-129) with file sizes and SHA-256 digests. |

## How a message reaches your workstation

<p align="center">
  <a href="docs/architecture-overview.svg"><img src="docs/architecture-overview.svg" width="806" alt="A user asks an AI assistant for help. The assistant calls a tool over HTTPS with OAuth or local stdio. Agent Bridge checks permissions and returns either the tool result or an error. The assistant replies in the chat."></a>
</p>

Ask your assistant to summarize the README. If the workspace allows the read, Agent Bridge returns the file text and the assistant summarizes it. If access is denied, the assistant receives an error and the file stays unread. [Architecture and trust boundaries](docs/ARCHITECTURE.md)

| Client | Connection | Availability |
|---|---|---|
| ChatGPT Web | Secure MCP Tunnel and authenticated OAuth 2.1 HTTPS route | `v2.4.0` through `v2.10.0` and `main` |
| Gemini Web | Authenticated HTTPS / OAuth 2.1 route | `v2.4.0` through `v2.10.0` and `main` |
| Other compatible OAuth MCP clients (e.g., Claude Code, Codex CLI, Cursor, VS Code, web connectors) | Generic OAuth 2.1 `AI client` family (public clients, PKCE `S256`, rotating refresh tokens, local consent) | `v2.5.0` through `v2.10.0` and `main` (protocol-compatible; not all external clients tested) |
| Local MCP harnesses (Claude Code, Codex CLI, Cursor, custom tools) | Local MCP over `stdio` (22 foreground workspace tools; declared output schemas since `v2.5.0`) or loopback HTTP | `v2.4.0` through `v2.10.0`, Glama (read-only `stdio`), and `main` |

Dynamic Client Registration remains the default. The [isolated CIMD pilot](docs/QUICKSTART.md#optional-isolated-cimd-pilot) keeps existing hosted connections unchanged. The current source also accepts an operator-pinned client and callback.

Since v2.7.0, foreground workspace `stdio` supports mission-owner cancellation on Windows, macOS, and Linux, even when project files are read-only. See [mission tools](docs/TOOLS.md#1-missions--shared-subtasks-16-tools).

With [MCP 2026-07-28](docs/MCP-MODERNIZATION.md), eligible clients can follow a [durable subtask or confirmation](docs/MCP-MODERNIZATION.md#mission-tasks-and-confirmations), poll [mission events](docs/MCP-MODERNIZATION.md#mission-journal-polling), read [approved skills](docs/MCP-MODERNIZATION.md#skills-over-mcp-129) and display a [read-only missions table](docs/MCP-MODERNIZATION.md#mcp-apps-missions-view-132). Signed webhooks require `gemini serve ... --mission-webhooks` on the OAuth Missions listener.

A [W3C trace ID](docs/MCP-MODERNIZATION.md#trace-context-sep-414) can reach the local audit log and the called extension, including public documentation servers. Keep secrets out of trace metadata.

Any connected client with mission access can assign or accept work. An idle conversation needs a host to notify it. The [web dispatch guide](docs/WEB-DISPATCH.md#handoff-from-any-active-mcp-client) covers Codex delivery to ChatGPT and Gemini, two-stage receipts, model selection and recovery after a late Gemini pickup.

### Mission handoffs on `main`

An attached member can request a [clean brief or select checkpoint reports](docs/TOOLS.md#optional-worker-relay) for the current mission revision. A clean brief omits past notes. It leaves workspace files and provider memory intact. Selected reports remain unverified. Omit `relay` to keep the usual handoff.

A trusted Rust host can [track measured results and reserve Swarm attempts](docs/MEASURED-MISSIONS.md) under one budget. The host must authorize each worker separately. The ledger neither launches workers nor grants permissions. Reaching a target stops new reservations and can leave subtasks open.

## Getting started

1. Download the [latest GitHub release](https://github.com/ironlegends/AgentBridge/releases/latest) package for your platform: Windows 10/11 x64 portable desktop ZIP, macOS Apple Silicon (ARM64) desktop ZIP, or Linux x64 (Ubuntu 24.04) `.deb` package. See [Platform support](#platform-support) for signing and qualification tradeoffs.
2. Verify `SHA256SUMS` against `SHA256SUMS.sig` from the [latest GitHub release](https://github.com/ironlegends/AgentBridge/releases/latest) using a trusted copy of [`licenses/agent-bridge-release-public.pem`](licenses/agent-bridge-release-public.pem), check the archive SHA-256, and extract or install the application.
3. Follow the setup guide to configure your workspace, permissions, and connection.
4. Connect your AI chat through MCP and approve its access locally.
5. Start using your web chat as a local agent.

See the [Quick Start Guide](docs/QUICKSTART.md) for the portable release setup, managed Windows activation and rollback in `v2.5.0`, Secure MCP Tunnel for ChatGPT Web, authenticated HTTPS for Gemini Web, and local or generic OAuth MCP client setup. Your AI plan must support custom MCP integrations. To generate or check `<settings-dir>/unified-v1.json` for the unified Windows workstation without starting it, use `agent-bridge manifest generate` and `agent-bridge manifest check` ([Permissions and Security](docs/WORKSTATION-MODES.md#unified-capability-explicit-os-user-file-scope)).

## Your computer, your permissions

| Mode | Access |
|---|---|
| Read Only | Inspect workspace files |
| Workspace Write | Read and modify workspace files |
| Full Control | Extended tools and approved commands |
| Fully Unlocked | Run explicitly enabled processes as the current OS user. [Windows administrator requests are blocked by default in this proposal](docs/WORKSTATION-MODES.md#windows-consent-and-terminal-ownership). |

Permissions are controlled locally and cannot be escalated through MCP. Fully Unlocked processes can access resources permitted by your OS account; choose this mode only for trusted work. The one exception is the Windows-only [`terminal_admin`](docs/WORKSTATION-MODES.md#opt-in-to-one-uac-consent-per-administrator-command) opt-in in your private settings: each administrator command then runs only after you approve its own UAC prompt, and only from an Agent Bridge installed in a directory that only administrators can change. Lowering the live desktop profile leaves listed tool names unchanged but restricts their execution according to current permissions ([catalog cache hints](docs/MCP-MODERNIZATION.md#catalog-cache-hints-and-progressive-discovery-128)).

The CLI and native desktop share the same pinned [outbound MCP client](docs/MCP-MODERNIZATION.md#outbound-http-and-negotiation). If a call to an [MCP extension](docs/TOOLS.md#7-mcp-extensions-over-streamable-http-and-stdio-4-tools) loses its response stream, Agent Bridge leaves the outcome unconfirmed. Check the result with the extension before retrying.

## Platform support

| Platform | Release package ([latest GitHub release](https://github.com/ironlegends/AgentBridge/releases/latest)) | Qualification and signing tradeoffs |
|---|---|---|
| Windows 10/11 x64 | Portable desktop ZIP (WebView2) or standalone CLI ZIP | Signed checksums and [manual update and recovery](docs/QUICKSTART.md#managed-windows-x64-installation-from-a-signed-archive). Agent Bridge binaries lack Authenticode. No installer EXE or automatic updater. |
| macOS Apple Silicon (ARM64) | Desktop ZIP or standalone CLI tarball | Ad-hoc signed, unnotarized (no Apple notarization), and covered by `SHA256SUMS.sig`. Check the signed GitHub release for native qualification receipts. |
| Linux x64 (Ubuntu 24.04) | Debian `.deb` package or standalone CLI tarball (Glama also publishes a read-only `stdio` image) | Covered by `SHA256SUMS.sig`. Check the signed GitHub release for native qualification receipts. |

Every `v2.10.0` desktop package includes the CLI. For a standalone Unix download, [verify the signature, checksum and archive contents](scripts/rust/package-desktop-unix.md#verify-downloaded-cli-archives).

The [Unix panel checks](docs/UNIX-PARITY.md#capability-matrix) cover mode changes, Quit and recovery. Managed activation and Codex review integration remain Windows-only. See the [release scope](docs/PUBLIC-RELEASE-SCOPE.md).

In the current Windows source, `manifest generate` defaults to `restricted-code-mode` (50 tools). For a `fully-unlocked` startup, pass `--edition code-mode` or keep the previous 46-tool default with `--edition original`. Existing manifests and connections stay unchanged. On supported editions, `--on-demand` [lists up to seven tools](docs/WORKSTATION-MODES.md#list-fewer-tools). Changing this view on an existing Workstation requires fresh consent. Other choices include five specialized views, the 22-tool foreground `stdio` catalogue and the 10-tool Mission Focus catalogue. The Rust CLI and Tauri desktop app run without a separate Node.js, Python or Electron installation. See the [Quick Start Guide](docs/QUICKSTART.md) for released packages and upgrade steps.

Verify `SHA256SUMS.sig` with the [release public key](licenses/agent-bridge-release-public.pem) before checking a download. The `v2.10.0` list covers three desktop packages, three standalone CLIs, the Rust source archive and the MPL source companion. On Windows, [restricted project commands](docs/TOOLS.md#restricted-provider) require local approval, a prepared workspace and a verified Low-IL child token. The launcher refuses an unqualified request without falling back to the current account.

For [Windows UI automation](docs/TOOLS.md#9-scoped-desktop-ui-up-to-4-tools), explicitly select an application in the local Workstation configuration. Cua handles scoped semantic controls; dedicated work-window inspection has a separate approval.

### Releases

| Track | Scope | Notes |
|---|---|---|
| `2.11.0` candidate | [Candidate notes](docs/RELEASE-v2.11.0.md) | Pinned Cua Driver 0.85.0, experimental desktop operations; pending qualification and publication. |
| Release `v2.10.0` | [Downloads and native test results](https://github.com/ironlegends/AgentBridge/releases/tag/v2.10.0) | Portable Workstation manifests and standalone CLIs for Windows, macOS and Linux. |
| Release `v2.9.0` | [Release notes](docs/RELEASE-v2.9.0.md) · [Downloads](https://github.com/ironlegends/AgentBridge/releases/tag/v2.9.0) | Connect a pinned OAuth client. |
| Release `v2.8.0` | [Release notes](docs/RELEASE-v2.8.0.md) · [Downloads](https://github.com/ironlegends/AgentBridge/releases/tag/v2.8.0) · [Changelog](CHANGELOG.md) | Durable Tasks and confirmations, Events, Skills, Apps, trace context and an isolated ChatGPT CIMD pilot. Back up audit history before downgrading. |
| `v2.7.0` | [Release notes](docs/RELEASE-v2.7.0.md) · [Downloads](https://github.com/ironlegends/AgentBridge/releases/tag/v2.7.0) | Worker invitations, late Gemini pickup recovery and ChatGPT registration fix. |
| `v2.6.0` | [Release notes](docs/RELEASE-v2.6.0.md) · [Downloads](https://github.com/ironlegends/AgentBridge/releases/tag/v2.6.0) | Manifest commands and opt-in read batches. |
| `v2.5.0` | [Release notes](docs/RELEASE-v2.5.0.md) · [Downloads](https://github.com/ironlegends/AgentBridge/releases/tag/v2.5.0) | Desktop Git checkpoints and signed packages for three platforms. |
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
- [Architecture](docs/ARCHITECTURE.md) and the [local gateway dependency check](docs/ARCHITECTURE.md#gateway-dependency-check)
- [CI budget and native qualification diagnostics](docs/CI-BUDGET.md#full-native-qualification)
- [Unix Platform Parity](docs/UNIX-PARITY.md)
- [MCP Modernization](docs/MCP-MODERNIZATION.md), including [durable mission tasks and confirmations](docs/MCP-MODERNIZATION.md#mission-tasks-and-confirmations) and [outbound tasks](docs/MCP-MODERNIZATION.md#outbound-tasks)
- [Public Release Scope](docs/PUBLIC-RELEASE-SCOPE.md)
- [Release Notes (v2.8.0)](docs/RELEASE-v2.8.0.md)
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
