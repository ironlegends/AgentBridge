# MCP compatibility and extension gates

[Supported routes](MCP-MODERNIZATION.md) share one dispatcher. [Issue #10](https://github.com/ironlegends/AgentBridge/issues/10) tracks public follow-up work. Historical gate numbers in the implementation notes are internal references.

## Conformance command reference

Create an empty fixture with `agent-bridge db init <database-path>` in a temporary directory. Choose a free IPv4 loopback port and run `agent-bridge serve <database-path> --port <port>`. Never target an operator workstation, a production tunnel or real client data. Run the [official runner](https://github.com/modelcontextprotocol/conformance) against that fixture once per frozen requirements set.

```sh
npx @modelcontextprotocol/conformance@0.2.0-alpha.12 server --url http://127.0.0.1:<port>/mcp --requirements 2025-11-25
npx @modelcontextprotocol/conformance@0.2.0-alpha.12 server --url http://127.0.0.1:<port>/mcp --requirements 2026-07-28
```

Windows x64 results for the development branch, local Missions HTTP with 16 tools. Counts below are individual checks from the required server scenarios. Both full commands returned a failing status.

| Revision | Required scenarios | Passed | Failed | Skipped | Warnings | Informational |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2025-11-25 | 30 | 35 | 24 | 0 | 1 | 1 |
| 2026-07-28 | 37 | 73 | 31 | 5 | 3 | 1 |

The runner also executed three unscored scenarios for 2025 and thirteen for 2026. One and eleven failed respectively. Keep the raw failures visible. The runner expects specific test tools, prompts, sample resources, logging and MRTR interactions. The product does not publish those fixtures. Modern subscription checks were skipped. The local endpoint does not offer the OAuth Tasks extension. Run the separate task, grant and revocation tests before qualifying a host.

## Transport and profile coverage

The local matrix covers `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25` and `2026-07-28`. Each row passed discovery or initialization, tool name and input schema comparison, resource visibility and rejection of mixed eras.

| Windows fixture | Tools per revision |
| --- | --- |
| HTTP and stdio Missions | 16 |
| Stdio, read-only workspace | Unified 22, Core 17, Code 7, Automation 3, Desktop 3 |
| OAuth Workstation, unified v1 | 46 under one unchanged private test grant and seal |

The Extensions view refused startup without an approved provider. This matrix uses local protocol clients.

### Local host limits

| Isolated client | Observed behavior |
| --- | --- |
| Codex app server 0.177.1 on Windows over stdio | MCP `2026-07-28`. The client read the Missions HTML and the active Skill resource. It used the management tool for Skill changes. Rendering and native Skills negotiation remain unverified. |
| Codex app server 0.177.1 on Windows over HTTP | MCP `2025-06-18`. Subtask creation completed synchronously. In Mission Focus, Codex requested both resource lists without an advertised resource capability. Each returned `-32601`. Signed tool calls still worked. |
| Claude Code 2.1.341 on Windows over HTTP | MCP `2026-07-28`. A local model fixture exercised direct form continuations. Accepting created one subtask. Declining created none. This session did not advertise the Tasks extension. |
| Antigravity CLI 1.5.30 on Linux under WSL | MCP `2026-07-28` over stdio. The client requested Unified, Core and Code listings in separate runs. Session creation required sign-in. No model ran. See [issuer discovery](https://github.com/ironlegends/AgentBridge/issues/105). |

Codex and Claude Code could still show 46 tool names after a test grant was revoked. The server rejected that grant and continued serving the other grant. Treat a cached listing as a discovery aid only. Unified Workstation reserves two concurrent response slots. A burst can still return HTTP 503. Retry discovery with a bound and reconcile uncertain writes before acting again.

The relay managed both grants. Hosted sign-in, UI rendering and attributable model costs need separate checks in [#10](https://github.com/ironlegends/AgentBridge/issues/10) and [#54](https://github.com/ironlegends/AgentBridge/issues/54).

## Read-only resource proposal

This proposal adds no advertised capability. The existing [skill inventory](MCP-MODERNIZATION.md#skills-over-mcp-129) and [mission view](MCP-MODERNIZATION.md#mcp-apps-missions-view-132) keep their own contracts.

- Pilot only [MCP 2026-07-28 resources](https://modelcontextprotocol.io/specification/2026-07-28/server/resources) on an explicitly enabled OAuth route. List only approved documentation snapshots and immutable mission artifacts. Bind an opaque random URI and each page cursor to the grant, audience, membership, policy generation and content digest.
- Offer at most 64 entries and 16 MiB per grant, within the existing store limits. Limit each complete read to 256 KiB before encoding and enforce the transport frame limit. Keep larger artifacts on the existing chunked tool path. Default expiry is one hour, capped by the original artifact lifetime and grant expiry.
- Verify SHA-256, size and identity from a pinned file under the approved root. Recheck permissions and revocation at listing, opening and return. Use private, zero-TTL responses. Reject expired cursors, cross-grant access, links, path changes and unsupported media. Never accept host paths or remote URLs, expose credentials or execute content.
- Test expiry, quota exhaustion, interrupted reads, substitution and live revocation before enabling the pilot. Preserve the existing artifact tools and avoid a second runtime, filesystem driver or required mount.

## Rollout boundary

Document new revisions and transports first. Keep optional extensions off until qualified. Preserve grants, scopes, leases, audit history, catalogue seals and tool permissions, or document migration. Check bounded HTTP and SSE, read-only discovery, descriptor pins, destinations, credentials and uncertain outcomes against the [outbound contract](MCP-MODERNIZATION.md#outbound-http-and-negotiation). Retain platform-specific evidence separately.
