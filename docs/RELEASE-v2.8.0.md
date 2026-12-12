# Agent Bridge 2.8.0

[Downloads and qualification](https://github.com/ironlegends/AgentBridge/releases/tag/v2.8.0) · [Changes since 2.7.0](https://github.com/ironlegends/AgentBridge/compare/v2.7.0...v2.8.0) · [Changelog](../CHANGELOG.md)

## Mission work across reconnects

An OAuth client can create a subtask, reconnect with the same grant and follow the worker's progress. A client that supports form elicitation can ask for confirmation first. [Tasks and multi-round-trip requests](MCP-MODERNIZATION.md#mission-tasks-and-confirmations) use the existing mission database. A pending prompt expires after 15 minutes. Started task handles expire 24 hours after creation. Cancellation is cooperative. Creating a subtask never starts a browser or sends a message.

- Attached members can [poll journal events](MCP-MODERNIZATION.md#mission-journal-polling). Only the OAuth Missions listener accepts `--mission-webhooks`. It requires a reusable member handle and a verified HTTPS callback. Subscriptions live in memory. Save the cursor and resubscribe after restart.
- Authorized clients can [read active skills](MCP-MODERNIZATION.md#skills-over-mcp-129) with file hashes. A compatible host can show a [read-only table](MCP-MODERNIZATION.md#mcp-apps-missions-view-132) of up to 100 attached missions. Existing text results remain available.
- The outgoing client uses `rmcp` 3.13.0, respects the no-retry policy on interrupted streams and [follows negotiated tasks](MCP-MODERNIZATION.md#outbound-tasks). It declines form requests without supplying user data.
- A [W3C trace ID](MCP-MODERNIZATION.md#trace-context-sep-414) can link local audit history to an extension call. Public documentation servers can see that ID. Only approved stdio extensions receive valid `tracestate`. The bridge ignores `baggage`.
- Dynamic registration remains the default. The [ChatGPT CIMD pilot](QUICKSTART.md#optional-isolated-chatgpt-cimd-pilot) uses a separate read-only issuer. [Web dispatch](WEB-DISPATCH.md) reports provider limits and handles late Gemini pickup. Requests requiring a supervised `remoteAttempt` still stop before assignment or delivery.

## Upgrade and rollback

1. Verify the detached P-256 signature on `SHA256SUMS` with a trusted copy of the [release public key](../licenses/agent-bridge-release-public.pem). Compare the archive's SHA-256 with the signed list before installing.
2. Quit all writers. Preserve private copies of the database, settings and `audit-history`. SQLite schema 8, the default Windows 46-tool catalogue and the 22-tool foreground stdio catalogue carry forward.
3. Install side by side. Keep the existing automation directories and selection to retain that authorization. The packaged browser worker has a new manifest hash. Switching the selection requires fresh consent. See the [upgrade guide](QUICKSTART.md#install-the-windows-release-portable-zip).
4. **Before downgrading**, stop every writer and archive the new history separately. Restore the pre-upgrade history for the old version. Version 2.7 treats traced records and records for new MCP methods as corrupt or lost. Its retention pass can permanently remove them.

## Packages and limits

Windows x64 has a portable desktop ZIP and a separate CLI ZIP. macOS Apple Silicon has a desktop ZIP. Ubuntu 24.04 x64 has a `.deb`. Each desktop package includes a companion CLI. The release also carries a Rust source ZIP and an MPL source companion.

The Windows package uses WebView2 and has no Authenticode signature. The browser bundle includes Node.js 26.14.0 LTS, playwright-core 1.65.2 and Chromium 159.0.8154.6 (revision 1255). The WPF helper uses .NET 10.0.15 LTS and the WinApp derivative uses NativeAOT 10.0.13. The macOS app is ad-hoc signed without notarization. See the [platform matrix](UNIX-PARITY.md#capability-matrix) for automation and operator limits.
