<p align="center"><img src="app/ui/agent-bridge.svg" alt="" width="96" height="96"></p>
<h1 align="center">Agent Bridge</h1>
<p align="center"><strong>Ask ChatGPT or Gemini about files on your computer.</strong></p>
<p align="center">
  <a href="https://github.com/ironlegends/AgentBridge/releases/latest"><strong>Download</strong></a> ·
  <a href="#getting-started">Try it read-only</a> ·
  <a href="#platform-support">Platforms</a>
</p>

Ask your chat to check a setting. Edit the file and ask again. Agent Bridge connects a project folder through the Model Context Protocol (MCP). You set permissions locally. Your AI provider can receive tool results, including file contents.

## Getting started

1. **Choose a client.** [ChatGPT Web](docs/QUICKSTART.md#5-connecting-chatgpt-web-and-gemini-web) uses Secure MCP Tunnel and HTTPS for OAuth. [Gemini Web](docs/QUICKSTART.md#55-gemini-web-and-optional-missions-only-connections) uses authenticated HTTPS. Both require custom MCP support on your plan. [Local clients](docs/QUICKSTART.md#read-only-workspace-inspection) can use `stdio` without a tunnel.
2. **Install on [Windows, macOS or Linux](#platform-support).** Verify `SHA256SUMS.sig` against `SHA256SUMS` with a trusted copy of the [release key](licenses/agent-bridge-release-public.pem). Check the package hash before extracting or installing it.
3. **Start small.** Create an empty folder with one file, `PLAN.txt`. Write a fictional project name and a made-up deadline on the first line. Keep both out of the chat.
4. **Connect that folder.** Follow the [setup guide](docs/QUICKSTART.md) with read-only file access. For a new [Web relay](docs/QUICKSTART.md#51-prepare-the-authenticated-workstation-relay), use `--profile read-only` and approve the connection locally. Ask your assistant:

> Use Agent Bridge to read the first line of PLAN.txt. What are the project name and deadline? If the read fails, give me the error. Do not use a terminal.

Compare the reply with your file. Change the deadline locally and ask again in a fresh chat with the same connection. **The second reply should match the edit.** If it fails, [check the tool result](docs/QUICKSTART.md#54-verify-actual-tools-and-retain-the-authorization) or [report the failing step](https://github.com/ironlegends/AgentBridge/issues/new?template=bug_report.md) without private data.

Web chats use your existing subscription and provider limits. No separate model API key is required. Your provider may share quotas across products.

## What can your AI do?

| Task | Local controls and examples |
|---|---|
| Work with files | Search a project, read code and compare files. Enable writes to edit files and verify the changes. |
| Run tests | Use locally pinned commands or explicitly enable [direct processes](docs/WORKSTATION-MODES.md). |
| Review changes | Inspect [redacted Git diffs](docs/UNIFIED-DESKTOP.md#git-changes-and-checkpoints), save checkpoints and restore selected files after confirmation. |
| Automate a browser or window | Use isolated browser sessions or [experimental desktop tools](docs/TOOLS.md#9-scoped-desktop-ui-up-to-4-tools) on supported platforms. |
| Coordinate agents | Assign [missions](docs/TOOLS.md#1-missions--shared-subtasks-16-tools), track subtasks or [schedule a read-only Codex review on Windows](docs/SCHEDULES-AND-REVIEWS.md). |
| Connect more tools | Add [documentary skills](docs/MCP-MODERNIZATION.md#skills-over-mcp-129) or locally approved MCP servers over HTTP or `stdio`. |

**Using Windows?** [Code Mode](docs/WORKSTATION-MODES.md#enable-code-mode) can filter several files locally and return a short summary in one call.

## Your computer, your permissions

| Mode | Access |
|---|---|
| Read Only | Inspect workspace files |
| Workspace Write | Read and modify workspace files |
| Full Control | Extended tools and approved commands |
| Fully Unlocked | Direct commands when explicitly enabled, with your OS account permissions |

Permissions are controlled locally and cannot be escalated through MCP. Fully Unlocked processes can access resources permitted by your OS account; choose this mode only for trusted work. Lowering the live desktop profile leaves listed tool names unchanged but restricts their execution according to current permissions ([catalog cache hints](docs/MCP-MODERNIZATION.md#catalog-cache-hints-and-progressive-discovery-128)).

If a call to an [MCP extension](docs/TOOLS.md#7-mcp-extensions-over-streamable-http-and-stdio-4-tools) loses its response stream, Agent Bridge leaves the outcome unconfirmed. Check the result with the extension before retrying.

## How a message reaches your workstation

Agent Bridge checks a tool request against your local permissions before reading a file. Your assistant receives the result or an error. [Architecture and trust boundaries](docs/ARCHITECTURE.md)

<details>
<summary>View the request flow and client compatibility</summary>

<p align="center">
  <a href="docs/architecture-overview.svg"><img src="docs/architecture-overview.svg" width="806" alt="A user asks an AI assistant for help. The assistant calls a tool over HTTPS with OAuth or local stdio. Agent Bridge checks permissions and returns either the tool result or an error. The assistant replies in the chat."></a>
</p>

| Client | Connection | Availability |
|---|---|---|
| ChatGPT Web | Secure MCP Tunnel and authenticated OAuth 2.1 HTTPS route | `v2.9.0`, `v2.8.0`, `v2.7.0`, `v2.6.0`, `v2.5.0`, `v2.4.0`, and `main` |
| Gemini Web | Authenticated HTTPS / OAuth 2.1 route | `v2.9.0`, `v2.8.0`, `v2.7.0`, `v2.6.0`, `v2.5.0`, `v2.4.0`, and `main` |
| Other compatible OAuth MCP clients (e.g., Claude Code, Codex CLI, Cursor, VS Code, web connectors) | Generic OAuth 2.1 `AI client` family (public clients, PKCE `S256`, rotating refresh tokens, local consent) | `v2.9.0`, `v2.8.0`, `v2.7.0`, `v2.6.0`, `v2.5.0`, and `main` (protocol-compatible; not all external clients tested) |
| Local MCP harnesses (Claude Code, Codex CLI, Cursor, custom tools) | Local MCP over `stdio` (22 foreground workspace tools; declared output schemas since `v2.5.0`) or loopback HTTP | `v2.9.0`, `v2.8.0`, `v2.7.0`, `v2.6.0`, `v2.5.0`, `v2.4.0`, Glama (read-only `stdio`), and `main` |

Dynamic Client Registration remains the default. For Claude or another [pinned CIMD client](docs/QUICKSTART.md#connect-a-pinned-cimd-client), use a dedicated issuer. On Windows, choose the same unified profiles and file scopes as DCR. Existing grants keep their original permissions.

Since v2.7.0, foreground workspace `stdio` supports mission-owner cancellation on Windows, macOS, and Linux, even when project files are read-only. See [mission tools](docs/TOOLS.md#1-missions--shared-subtasks-16-tools).

With [MCP 2026-07-28](docs/MCP-MODERNIZATION.md), eligible clients can follow a [durable subtask or confirmation](docs/MCP-MODERNIZATION.md#mission-tasks-and-confirmations), poll [mission events](docs/MCP-MODERNIZATION.md#mission-journal-polling), read [approved skills](docs/MCP-MODERNIZATION.md#skills-over-mcp-129) and display a [read-only missions table](docs/MCP-MODERNIZATION.md#mcp-apps-missions-view-132). Signed webhooks require `gemini serve ... --mission-webhooks` on the OAuth Missions listener.

A [W3C trace ID](docs/MCP-MODERNIZATION.md#trace-context-sep-414) can reach the local audit log and the called extension, including public documentation servers. Keep secrets out of trace metadata.

Any connected client with mission access can assign or accept work. An idle conversation needs a host to notify it. The [web dispatch guide](docs/WEB-DISPATCH.md#handoff-from-any-active-mcp-client) covers Codex delivery to ChatGPT and Gemini, two-stage receipts, model selection and recovery after a late Gemini pickup.

</details>

## Platform support

| Platform | Release package ([latest GitHub release](https://github.com/ironlegends/AgentBridge/releases/latest)) | Qualification and signing tradeoffs |
|---|---|---|
| Windows 10/11 x64 | Portable desktop ZIP (WebView2) or standalone CLI ZIP | Signed checksums and [manual update and recovery](docs/QUICKSTART.md#managed-windows-x64-installation-from-a-signed-archive). Agent Bridge binaries lack Authenticode. No installer EXE or automatic updater. |
| macOS Apple Silicon (ARM64) | Desktop ZIP | Ad-hoc signed, unnotarized (no Apple notarization), and covered by `SHA256SUMS.sig`. Check the signed GitHub release for native qualification receipts. |
| Linux x64 (Ubuntu 24.04) | Debian `.deb` package (Glama also publishes a read-only `stdio` image) | Covered by `SHA256SUMS.sig`. Check the signed GitHub release for native qualification receipts. |

Unix desktop builds also produce [standalone CLI archive candidates](scripts/rust/package-desktop-unix.md) on both release channels. Once such archives are signed and published, they can be [verified on Linux or macOS](scripts/rust/package-desktop-unix.md#verify-downloaded-cli-archives); version 2.9.0 publishes none. For version 2.9.0, use the CLI included in the desktop package.

The [Unix panel checks](docs/UNIX-PARITY.md#capability-matrix) cover mode changes, Quit and recovery. Managed activation and Codex review integration remain Windows-only. See the [release scope](docs/PUBLIC-RELEASE-SCOPE.md).

On Windows, `manifest generate` defaults to `restricted-code-mode` (50 tools). For a `fully-unlocked` startup, pass `--edition code-mode` or keep the previous 46-tool default with `--edition original`. Existing manifests and connections stay unchanged. Other choices include five specialized views, the 22-tool foreground `stdio` catalogue and the 10-tool Mission Focus catalogue. The Rust CLI and Tauri desktop app run without a separate Node.js, Python or Electron installation. Use [manifest generate and check](docs/WORKSTATION-MODES.md#unified-capability-explicit-os-user-file-scope) for the unified Windows workstation. See the [2.9.0 release notes](docs/RELEASE-v2.9.0.md) for bundled versions and upgrade steps.

Verify `SHA256SUMS.sig` with the [release public key](licenses/agent-bridge-release-public.pem) before checking a download. The signed list covers three desktop packages, the Windows CLI, the Rust source archive and the MPL source companion. On Windows, restricted Low-IL project commands remain unavailable. Both one-shot and interactive requests return `PROCESS_LOW_IL_UNQUALIFIED` before creating a process.

For [Windows UI automation](docs/TOOLS.md#9-scoped-desktop-ui-up-to-4-tools), use tree snapshots on the unified Workstation. The stable WinApp bundle refuses images. Only the [locally pinned `.3` bundle](docs/WORKSTATION-MODES.md#opt-in-to-exact-window-capture-on-windows-x64) can capture an exact window. Dedicated work-window inspection has a separate local approval.

### Releases

**[v2.9.0](docs/RELEASE-v2.9.0.md)** adds unified CIMD access, Code Mode and its usage dashboard on Windows, plus signed mission actors over Unix stdio. Back up audit history before downgrading. [Downloads](https://github.com/ironlegends/AgentBridge/releases/tag/v2.9.0) · [Changelog](CHANGELOG.md)

For [upgrades and rollback](docs/QUICKSTART.md#managed-windows-x64-installation-from-a-signed-archive), check the notes for your version. [v2.7.0](docs/RELEASE-v2.7.0.md) updated worker invitations, [v2.6.0](docs/RELEASE-v2.6.0.md) added manifest commands and [v2.5.0](docs/RELEASE-v2.5.0.md) introduced Git checkpoints. [v2.4.0](docs/RELEASE-v2.4.0.md) and the [Glama-only v2.4.1 patch](docs/RELEASE-v2.4.1.md) share SQLite schema 8.

## Documentation

- [Quick Start](docs/QUICKSTART.md) · [Desktop application](docs/UNIFIED-DESKTOP.md) · [Tunnel verification on Windows](docs/UNIFIED-DESKTOP.md#optional-managed-tunnel)
- [MCP tools](docs/TOOLS.md) · [Permissions and security](docs/WORKSTATION-MODES.md) · [MCP features](docs/MCP-MODERNIZATION.md)
- [Web worker dispatch](docs/WEB-DISPATCH.md) · [Supervised delivery](docs/WEB-DISPATCH.md#supervised-remote-attempts) · [Schedules and reviews](docs/SCHEDULES-AND-REVIEWS.md)
- [Architecture](docs/ARCHITECTURE.md) · [Local gateway dependencies](docs/ARCHITECTURE.md#gateway-dependency-check) · [Unix parity](docs/UNIX-PARITY.md) · [Native qualification](docs/CI-BUDGET.md#full-native-qualification)
- [Release scope](docs/PUBLIC-RELEASE-SCOPE.md) · [Notices](docs/RELEASE-NOTICES.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

[![Release](https://img.shields.io/github/v/release/ironlegends/AgentBridge)](https://github.com/ironlegends/AgentBridge/releases/latest) [![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE) [![Glama MCP server](https://glama.ai/mcp/servers/ironlegends/AgentBridge/badges/score.svg)](https://glama.ai/mcp/servers/ironlegends/AgentBridge)

## License

Open source under the [Apache 2.0 License](LICENSE). See [NOTICE](NOTICE) for third-party attributions. For the `v2.5.0` macOS archive, pinned provenance and operator-selected MIT attribution records for the twelve exact locked `objc2`-family crates that omit published license files are tracked in [licenses/rust-fallbacks](licenses/rust-fallbacks/pins.json).
