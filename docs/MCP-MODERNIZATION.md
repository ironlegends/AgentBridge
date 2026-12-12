# MCP support in Agent Bridge 2.8

Capabilities depend on the active catalogue, transport and grant. Use `server/discover` on MCP `2026-07-28`. A client-supplied identifier never establishes authority. These routes share the same limits on Windows, macOS and Linux.

| Goal | Where to start |
| --- | --- |
| Follow an OAuth mission subtask or confirm creation | [Durable Tasks and multi-round trips](#mission-tasks-and-confirmations) |
| Read journal changes or opt into HTTPS delivery | [Polling](#mission-journal-polling) and [signed webhooks](#signed-mission-webhooks) |
| Inspect an active skill without running it | [Skills and resources](#skills-over-mcp-129) |
| Display attached missions without calling tools | [Read-only Apps view](#mcp-apps-missions-view-132) |
| Call a task-capable extension | [Outbound Tasks](#outbound-tasks) |
| Correlate calls or prepare a downgrade | [Trace context](#trace-context-sep-414) |

The implementation history below dates from the 2.1 prototype. Its early feature flags, exclusions and test results describe those revisions. The linked sections above describe the current contract.

## Initial prototype (#126)

- Explicit per-request params._meta with protocolVersion and clientCapabilities required; clientInfo optional and untrusted.
- Discovery with supportedVersions and identity in result._meta; resultType complete.
- Direct reuse of existing catalog and dispatch in synthetic tests; invalid metadata and unsupported continuation fail before any dispatch.
- No cache TTL, MRTR, Tasks, subscriptions, resources, transport claims or capability additions in the live catalog.
- Existing initialize path and supported version list remain unchanged.

## Integration gates

1. Compare official SDK vs adapter: feature-level dependency and license inventory, locked builds and measured runtime footprint; choose only after evidence.
2. Dual-era HTTP and stdio routing: validate version and routing headers (including encoded names and duplicate headers), error status mapping, no modern-to-legacy implicit dispatch, no replay of uncertain mutations. Review protocol error envelope, request cancellation, subscription semantics, schema dialect and validation. Preserve OAuth gates before any handler. Qualify modern and legacy with official conformance.
3. Outbound client discovery and version fallback on safe probe only; carry per-request metadata. Retain pinned transport/security from #100.
4. Catalog cache isolation and capabilities, Skills, Tasks/MRTR, then optional file/App extensions. Do not claim unsupported capabilities. Use separate tickets.
5. Cross-client and three-OS integration after parity; no production rollout without owner approval. Use local targeted tests first and avoid redundant full builds.

References:
- https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning
- https://modelcontextprotocol.io/specification/2026-07-28/basic/index
- https://modelcontextprotocol.io/specification/2026-07-28/server/discover
- https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http
- https://github.com/modelcontextprotocol/rust-sdk
- https://github.com/modelcontextprotocol/conformance

## Initial validation status

The targeted Cargo test was attempted with the existing portable Cargo 1.99.1, but stopped before compilation: rustc -vV could not execute (program not found, exit 101). Six new fixture tests are written, not executed. No toolchain was installed or changed. The initial commit is an unqualified local prototype; run the locked targeted tests before any integration.

## Dual-era transport qualification (second local slice)

The existing Windows build wrapper was located and reused without installation or global environment changes. Cargo and rustc are 1.99.1. Tests run in the dedicated worktree target/mcp-preview with two build jobs. The shared wrapper configures MSVC and the existing registry cache; the target is explicitly overridden. The old toolchain does not include rustfmt.

The opt-in transport prototype uses the existing bounded stdio framing and Axum loopback server. The stdio fixture locks its wire era after successful discovery or initialization; the HTTP fixture accepts both eras on the same temporary endpoint. Modern version, method, and name headers must match the body; duplicate headers, invalid Base64 sentinel encodings, ambiguous JSON keys, and unsupported MRTR continuations are rejected before dispatch. The preview supports only the synthetic catalog with no x-mcp-header annotations; annotated schemas and parameter routing remain unqualified. No production entry point opts into this feature. Existing authentication and operator admission are separate and not inferred from metadata.

Validation command (run from the dedicated worktree):

    cargo-local.cmd test --locked --offline -p agent-bridge-gateway -p agent-bridge-http --features agent-bridge-gateway/modern-preview,agent-bridge-http/modern-preview --target-dir target/mcp-preview

Result: 18/18 passed, zero failed/ignored (10 modern gateway, 5 header validation, 1 real loopback dual-era fixture, 2 legacy regression tests). The loopback fixture uses an OS-assigned port and a synthetic counting handler, verifies two admitted calls and no dispatch for header mismatches or duplicate JSON, then shuts down. This is not official conformance or client qualification. Production wiring, strict schema validation, notification/cancellation behavior, x-mcp-header support, and OAuth integration remain open.

### SDK comparison (initial evidence)

The official Rust SDK release rmcp 3.11.0 supports modern discovery, the legacy lifecycle, stateless Streamable HTTP, stdio, header validation, MRTR, caching, subscriptions, and feature-gated Skills/Tasks. It does not implement the removed two-endpoint 2024-11-05 HTTP+SSE binding. Agent Bridge has a small serde/serde_json gateway and an Axum transport; this preview adds only an already locked Base64 version plus an optional workspace gateway dependency. Evaluate the SDK as a protocol adapter rather than a replacement for authorization, catalog, leases, process supervision, and SQLite missions. Pin the SDK version in an isolated experiment and compare equivalent traces, process footprint and latency before selecting the production strategy. No SDK runtime measurement is claimed here.

Sources: https://docs.rs/crate/rmcp/3.11.0 ; https://github.com/modelcontextprotocol/rust-sdk ; https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http ; https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio.

## English-only deliverables

All new project code, comments, docs, descriptions, issues, commits, and pull requests must be in English. This rule also applies to ongoing updates to issues #125–#133.

## Outbound adapter and conservative cache contract (third local slice)

The extension crate now contains a test-only opt-in client for literal IPv4 loopback fixtures. Discovery selects the modern era on a confirmed modern result; explicit legacy-like discovery failures may select the existing legacy transport. Authentication challenges, recognized modern protocol errors, rate limits, redirects, server failures, mismatched responses and ambiguous tool failures never cause a tool call to be replayed or downgraded. Requests carry version/client metadata and routing headers; response size and timeouts are bounded. No registry, remote endpoint, credential store or production extension call path selects this adapter. The existing #100 transport and OAuth work must be reconciled before generalization.

Modern discovery and tool listing now emit the required ttlMs=0 and cacheScope=private, and tool listings are sorted by name. Unissued cursors are rejected. Legacy responses remain unchanged. These are conservative wire hints, not a cache implementation. Positive TTL and progressive discovery require authenticated partition keys, revision invalidation, capability-aware clients and real provider token measurements (#128).

Combined local validation: 30 passed, 0 failed, 0 ignored (22 modern fixture tests and 8 existing regression tests across gateway, HTTP and extensions). The first catalog-order test failed because its synthetic tools were missing registered handlers; the fixture was corrected without weakening catalog authorization. An earlier outbound fixture failure was corrected by switching accepted Windows sockets to blocking mode; the final rerun passed. No external services or live agent tools were used. The Windows toolchain wrapper continues to emit preexisting AutoRun/PATH warnings but exits successfully. The build does not contain rustfmt.

Command:

    cargo-local.cmd test --locked --offline -p agent-bridge-gateway -p agent-bridge-http -p agent-bridge-extensions --features agent-bridge-gateway/modern-preview,agent-bridge-http/modern-preview,agent-bridge-extensions/modern-preview --target-dir target/mcp-preview

Reference: https://py.sdk.modelcontextprotocol.io/client/caching/

## Dual-era production routing (fourth slice)

Branch feat/mcp-2026-07-28-integration merges the prototype onto current main and removes the gateway and HTTP modern-preview features. The extensions crate keeps its test-only feature for the outbound client (#127).

- `McpGateway::handle_str` classifies each frame. A `server/discover` method or any reserved `io.modelcontextprotocol/*` key in `params._meta` selects stateless 2026-07-28 handling; everything else, including `initialize`, keeps the unchanged legacy path (2025-06-18, 2025-03-26, 2024-11-05). Modern frames are parsed with duplicate-key refusal.
- Stdio locks its era on the first successful discovery-era request or `initialize`; mixed frames are refused with -32602.
- HTTP (`agent-bridge-http` and the OAuth workstation route) runs `modern::preflight` after authorization and before dispatch. Modern requests need matching `MCP-Protocol-Version` and `Mcp-Method` headers, plus `Mcp-Name` for `tools/call`, `prompts/get` and `resources/read`. Mismatches return HTTP 400 with -32020, a missing body version returns -32602, an unsupported version returns -32022 with `supported` and `requested`, and unknown or removed methods return HTTP 404 with -32601. Legacy requests keep HTTP 200 and their existing envelopes.
- No tool declares `x-mcp-header`; the annotation is stripped from modern listings and every `Mcp-Param-*` header is refused. Discovery advertises only `tools`. Lists stay at `ttlMs=0` and `cacheScope=private`.
- OAuth stays ahead of era selection: a modern request without a valid bearer is refused with 401, and each grant still sees only its sealed catalogue.

Local validation on Windows x64 (debug build, isolated SQLite fixture on 127.0.0.1):

- Gateway modern tests 14/14, HTTP crate 10/10 (8 unit, 2 integration including the live loopback dual-era test), OAuth route tests 9/9 including the new modern route test.
- Pinned-bundle catalogue tests (`integration_real_catalogue_46_*`, both filesystem scopes): a 2026-07-28 `tools/list` returns the same 46 schemas as the legacy list, ordered by name. Workspace suite: 297 passed, 0 failed, 35 ignored.
- Official runner `@modelcontextprotocol/conformance` 0.2.0-alpha.12, `--spec-version 2026-07-28`, scenarios server-stateless, caching, http-header-validation, tools-list and dns-rebinding-protection: 45 checks passed, 6 skipped (subscriptions), 7 not applicable. Four of those need the runner's diagnostic tools (`test_missing_capability`, `test_streaming_elicitation`, `test_logging_tool`), which a production catalogue does not publish. Three are caching checks for `prompts/list`, `resources/list` and `resources/templates/list`, which the server does not advertise and correctly answers with -32601.
- The same runner with `--spec-version 2025-06-18` (server-initialize, ping, tools-list, server-session-lifecycle): 6 passed, 2 informational.
- The first stateless run found that `resources/subscribe` and `resources/unsubscribe` were refused as header mismatches. `Mcp-Name` is now required only for the three core methods above, so removed methods reach the router and return 404 with -32601; a regression test covers it.

Still open before closing #126 and #133: real-client qualification, resource and token measurements on the 46-tool catalogue, independent review, and rollout after #115.

## Outbound extension client (fifth slice, #127)

The test-only outbound preview is removed. The production extension transport (`rust/extensions/src/transport.rs`) now opens every session with one `server/discover` probe that carries 2026-07-28 metadata, `MCP-Protocol-Version` and `Mcp-Method`, plus the configured bearer and header credentials from #100.

- A completed discovery result that lists 2026-07-28 and a `tools` capability selects the modern era. Later requests carry per-request metadata, `Mcp-Method` and, for `tools/call`, `Mcp-Name`; only `resultType: complete` results are used. There is no session and no DELETE.
- A 4xx without a modern error body, or a JSON-RPC error that is not -32020, -32021 or -32022, selects the unchanged `initialize` handshake. This matches the spec's HTTP backward-compatibility rule. The public Microsoft Learn server answers the probe with HTTP 200, an SSE event and -32601, so it stays on 2025-06-18.
- Modern errors, 401, 403, 407, 429, redirects, 5xx, timeouts and mismatched ids stop the session; none of them trigger a fallback. The probe is read-only, and an uncertain `tools/call` is still never replayed in either era.
- This early client refused caller metadata and continuations. See [outbound Tasks](#outbound-tasks) for current MRTR handling. A tool whose descriptor declares `x-mcp-header` is refused before the call, because this client does not send `Mcp-Param-*` headers. Descriptor pins and operator approvals are unchanged.

Validation: extensions crate 19/19 (five new loopback and unit tests for the modern probe, both fallback shapes, refusals and no replay). Pinned-bundle `integration_every_46_tool_has_an_observed_real_effect_*` 2/2, including one real Microsoft Learn search that went through the probe and the legacy fallback.

## 2026-07-28 only (sixth slice)

The owner chose to serve only 2026-07-28. Clients that still use the `initialize` handshake lose access to this server until they migrate. The tenth slice below restores the legacy handshake and supersedes this section. The outbound extension client keeps its legacy fallback, because qualified extensions such as Microsoft Learn do not yet answer `server/discover`.

- `McpGateway::handle_str` parses every frame with duplicate-key refusal and serves it under 2026-07-28. A legacy `initialize` (no `params._meta`) returns -32022 with `{"supported":["2026-07-28"],"requested":<its protocolVersion>}`, as the spec recommends for a modern-only server. A modern-shaped `initialize` and `ping` return -32601 like any removed method. Any other frame without valid metadata returns -32602 before dispatch.
- The legacy version list, version negotiation, `InitializeResult`, the stdio era lock (`StdioEra`) and per-frame era classification are removed. Stdio now calls `handle_str` directly. `handle_value` remains an in-process `tools/list` and `tools/call` dispatcher for internal providers; it is not a wire entry point and serves no handshake.
- HTTP `modern::preflight` validates every request after authorization: invalid or ambiguous JSON returns 400 with -32700, a legacy `initialize` returns 400 with -32022, and missing or disagreeing routing headers return 400 with -32020 (or -32602 when only the body version is missing). Response status mapping (400 for protocol errors, 404 for -32601) now applies to every response, including -32602 for an unavailable tool.
- OAuth still runs first: a legacy `initialize` without a bearer gets 401, not the version refusal.
- Test fixtures and helpers that used `initialize` and legacy frames now use `server/discover` and per-request metadata with routing headers. No safety assertion was removed; the dual-era assertions were replaced by refusal assertions.

Local validation on Windows x64 (debug build, isolated SQLite fixture on 127.0.0.1):

- Workspace suite: 302 passed, 0 failed, 35 ignored. Pinned-bundle `integration_real_catalogue_46_*` and `integration_every_46_tool_has_an_observed_real_effect_*`: 4/4, including a real Microsoft Learn search through the outbound legacy fallback.
- Official runner 0.2.0-alpha.12, `--spec-version 2026-07-28` (same five scenarios): 45 passed, 6 skipped, 7 not applicable, unchanged from the fourth slice.
- The same runner with `--spec-version 2025-06-18` (server-initialize, ping, tools-list): the legacy handshake is refused with HTTP 400 and -32022 naming 2026-07-28, as intended.

Rollout to the running workstation still waits for #115 with the owner. Before that, confirm which connected clients (ChatGPT, Claude, Gemini) already send 2026-07-28; any that do not will be refused.

## Catalog cache hints and progressive discovery (#128)

Each router serves one authorization view: the OAuth route picks the router from the grant, and a router's catalog and handlers are fixed for its lifetime. Its 2026-07-28 listing is therefore built once, when the router is constructed.

- `GatewayConfig::with_catalog_ttl_ms` sets `ttlMs` for `server/discover` and `tools/list`; the gateway default stays `0`. Production routers (stdio, the workstation and unified OAuth routes, the project-read route) emit `CATALOG_TTL_MS = 300000` (five minutes) as a freshness hint for modern clients that support caching; legacy `initialize` listings carry no cache hints. Clients can refresh sooner or display an older listing if a refresh fails.
- `cacheScope` stays `private`. Keep cached listings separate for each authorization context. Independent grants of the same app can return the same revision. Their sessions use the server-verified grant, resource and capability. Token refresh preserves that binding. A desktop profile change can restrict calls without changing the listing.
- Modern discovery and listing results carry `_meta["io.github.ironlegends/catalogRevision"]`, a SHA-256 digest of the sorted published descriptors with `x-mcp-header` stripped. Specialized catalogues additionally bind the selection and local authority seal; the default catalogue revision remains descriptor-only. Tool results carry no cache hints.
- Live checks and invalidation: the catalog is fixed per router. OAuth-protected HTTP requests recheck authorization and revocation, including applicable capability, manifest and extension authority checks. Tool execution remains subject to current permissions and applicable live desktop profile checks. The five-minute TTL is a freshness hint, not a guaranteed request interval or UI eviction deadline. A cached listing never authorizes a call.
- Pagination is not added. Progressive tool discovery and Tool Search are host features in 2026-07-28: the host fetches `tools/list` once and defers definitions behind its own search tool. Paging the server's list would add round trips without reducing the model's context. Unissued cursors are still refused.

Measurements on the real 46-tool unified catalog (Windows x64, from the pinned-bundle `integration_real_catalogue_46_*` run):

- One `tools/list` result is 34,176 bytes of compact JSON: 24,770 bytes of input schemas and 5,885 characters of descriptions. Every tool has a description. The largest entry is `desktop_browser_act` (3,215 bytes); the median is 567 bytes.
- About 8,500 tokens, estimated as bytes divided by four. No provider tokenizer was run, so this is not a measured token count (#120).
- Building the listing takes about 0.5 ms once per router. In a release build, answering `tools/list` takes 0.29 ms, compared with 0.81 ms when the listing is serialized and sorted on every call (2,000 iterations, in process, transport excluded).

Validation: workspace 303 passed, 0 failed, 35 ignored, including a new gateway test that covers the configured TTL, the private scope, the revision and the absence of hints on tool results. Pinned-bundle `integration_real_catalogue_46_*` 2/2 now also assert the production TTL and scope.

## Outbound MCP client and Microsoft Learn removal (seventh slice, #127)

This slice originally selected only `2026-07-28` and removed Microsoft Learn. The next slice restored the legacy handshake. The current client uses [rmcp 3.13.0](https://github.com/modelcontextprotocol/rust-sdk/releases/tag/rmcp-v3.13.0) (Apache-2.0) for Streamable HTTP with reqwest and for the CLI's contained stdio pipes with `transport-async-rw`. Agent Bridge still validates endpoints, credentials, headers, catalogue bounds, descriptor pins and approvals.

- `ClientLifecycleMode::Auto` probes `server/discover` once. Only a legacy peer gets one `initialize` handshake. Both paths require a known version and the `tools` capability. An interrupted SSE reply cannot trigger a resume GET under `NeverRetry`.
- The SDK adds 2026-07-28 metadata, `MCP-Protocol-Version`, `Mcp-Method` and, where routed, `Mcp-Name` to every request. The transport runs with one concurrent request, `NeverRetry` for SSE, `reinit_on_expired_session(false)`, 1 MiB JSON and SSE event limits, and a 12-second deadline around each discovery, listing and call. The reqwest client keeps no redirects, no retries, no proxy and a 4-second connect timeout.
- A tool call uses `call_tool_once`. Ambiguous outcomes are never replayed. `x-mcp-header` descriptors stay refused. For task replies see [outbound Tasks](#outbound-tasks).
- TLS for the SDK client, the archive fetcher and outbound OAuth is an explicit rustls configuration with the ring provider and the bundled webpki roots, as with reqwest 0.12. The operating system certificate store is not trusted, and aws-lc is not built. reqwest 0.13 still compiles its platform verifier, but no client uses it.
- Descriptor hashes are computed on the SDK's serialized `Tool`. The live `search_model_context_protocol` descriptor keeps the same hash through that round trip.
- The single verified adapter is now the public, tokenless MCP documentation server: endpoint `https://modelcontextprotocol.io/mcp`, operation `search_model_context_protocol`, server name `mcp_docs`. It answers `server/discover` with 2026-07-28. The grant still allows exactly one `query` of type `search_terms`; the optional `version` filter, `query_docs_filesystem_model_context_protocol` and `submit_feedback` are not authorized. Credentials for that host are refused under every spelling, as before.
- `extensions refresh-check <private-directory> mcp_docs` and the `refresh` proposal replace the Learn-only probe. The refresh report no longer has `remote_session_close`; it states `protocol_version`.
- The browser Learn reader is removed: `--local-learn-url`, the `learn` provider, its example and `--local-chrome-origin`. Native Chrome reaches only the operator's selected project files. The sealed Web workstation authority keeps `public_learn_home_url: null` and `native_chrome_origins: []`, so existing version 2 seals still compare equal. Both options were later [restored as deprecated for 2.x](#browser-learn-reader-restored-for-2x-compatibility).

Operators who still have a `microsoft_learn` entry in `extensions.json` will see its calls refused at discovery. Replace it with an `mcp_docs` entry that pins the reviewed `search_model_context_protocol` descriptor.

## Legacy outbound compatibility and Microsoft Learn (eighth slice, #127)

The owner allowed the legacy protocol again for outbound connections, for compatibility. This supersedes the modern-only outbound rule of the seventh slice. The tenth slice restores the legacy handshake for inbound clients too.

- `transport::Session::open` now runs the SDK client in `ClientLifecycleMode::Auto`. It sends one `server/discover` for 2026-07-28 first. Only a server the SDK classifies as legacy gets one `initialize` with `2025-11-25` (`LATEST_WITH_INITIALIZE`), then `notifications/initialized`. The SDK treats as legacy a correlated JSON-RPC error that is not a modern rejection (for example -32601), including one carried by a non-success status such as a 500 or 307 with a JSON-RPC error body, and any other 4xx without a session except 401, 403 and 429 (for example an empty 400 or 404). Redirects are never followed, so the fallback `initialize` goes to the same endpoint, and both requests are read-only. Over HTTP a discovery that never answers is refused at the 12-second request deadline without a fallback: the single-request worker is still waiting when the SDK's 10-second probe timer ends.
- Refusals stay closed: 401, 403, 429, a 5xx or redirect without a JSON-RPC error body, -32022 with no common version, a discovery result naming no served version, a missing `tools` capability, and a failed legacy handshake. The negotiated version must be one the SDK knows. Opening a session is bounded by 24 seconds (the 10-second probe and one 12-second handshake); each listing and call keeps its 12-second deadline.
- In a legacy session the SDK carries `Mcp-Session-Id` on every request, and the session ends with a DELETE when the client closes, bounded to 3 seconds. The session runtime shuts down in the background, so a pending system DNS lookup cannot extend the close. The session is never re-initialized after expiry. Tool calls keep `call_tool_once`, completed results only and no replay.
- The `microsoft_learn` adapter is restored next to `mcp_docs`: endpoint `https://learn.microsoft.com/api/mcp`, operation `microsoft_docs_search`, one `query` of type `search_terms`. `microsoft_docs_fetch`, code-sample search and every other tool stay unauthorized. Credentials for `learn.microsoft.com` are refused under every spelling, as for `modelcontextprotocol.io`.
- `extensions refresh-check <private-directory> <mcp_docs|microsoft_learn>` and the `refresh` proposal accept both public documentation servers. The report states the negotiated `protocol_version`. Learn answered the `2025-11-25` initialize with `2025-06-18` in the live check.
- The browser Learn reader (`--local-learn-url`) stayed removed in this slice. See the later [2.x compatibility restoration](#browser-learn-reader-restored-for-2x-compatibility).

Existing `mcp_docs` entries keep working unchanged. A `microsoft_learn` entry that pins the reviewed `microsoft_docs_search` descriptor works again.

## Outbound stdio extensions and mcp.json import (ninth slice, #127)

Operators can now register locally approved outbound `stdio` MCP extension servers and import pending extension proposals from a local `mcp.json` file without exposing secret values or weakening process containment.

### Registry schema and default-deny controls

- Each entry in `extensions.json` chooses either `endpoint` (Streamable HTTP) or `stdio` (`StdioSpec` with `deny_unknown_fields`), never both. HTTP serialization, `server_sha256`, `ServerControl` pins, and workstation OAuth authority seals remain byte-identical.
- `StdioSpec` fields: normalized absolute `executable` (at most 1024 bytes, no `.` or `..` components, no UNC or `\\?\` prefix, no NUL; Windows requires `.exe` and refuses `.cmd`, `.bat`, and `.ps1`), lowercase 64-hex `executable_sha256`, optional `args` (at most 64 arguments, 4096 bytes each, 16 KiB total, never passed through a shell), optional `env` (at most 32 mappings from validated child variable names to `AGENT_BRIDGE_EXTENSION_*` source variable names, never literal values), and optional `cwd` (same path rules, defaulting to the executable's parent directory).
- `stdio` entries forbid `bearer_env`, `header_env`, and the reserved `PUBLIC_DOCS` server names. A `stdio` server in `extensions.json` is refused unless nonce-bound (`bridge_grant_nonce`) to an approved `AddedStdio` entry in `.extensions-admin.json`, and `with_controls` defaults any `stdio` server without an enabled hash-matching `ServerControl` to disabled.
- The pinned executable hash replaces only the `PUBLIC_DOCS` host allowlist for `stdio` servers. Individual tool approvals still enforce 64-hex descriptor SHA-256 pins, cached descriptor verification, `x-mcp-header` refusal, and `check_schema` data-parameter gates. Since the twelfth slice, the `data_tool` naming rule applies per call to the read-only profile only.

### Three fail-closed executable verification points

1. **Import (`observe_executable`):** Pins the file handle without following symlinks or reparse points on any ancestor, verifies a regular native executable image within the 512 MiB cap (Windows `MZ`/`PE` with CUI subsystem `3`; Unix `ELF` or `Mach-O` regular file owned by `0` or `euid`, executable bit set, not group or world writable, opened with `O_NOFOLLOW | O_NONBLOCK` so a FIFO cannot block; every Unix ancestor directory owned by `0` or `euid` and not world writable unless sticky; `#!` scripts refused), and records its lowercase SHA-256 in the pending `add_stdio` proposal.
2. **Operator decision (`verify_executable`):** Approving `add_stdio` and every `enable` decision on a `stdio` server re-verifies the native executable and its pinned SHA-256 before writing controls, failing closed with `executable_unavailable` or `executable_changed` and never spawning the binary.
3. **Every session spawn (`Session::open_stdio`):** Opens `PinnedExecutable`, hashes through the held handle, compares against `executable_sha256`, launches the contained child, runs `pin.verify_unchanged()` (the named path must still designate the same file: device and inode on Unix, volume serial number and file index on Windows), and only then releases the handle pin. The working directory passes the same ancestor checks.

### SDK transport rationale and session bounds

- Outbound `stdio` uses only the `rmcp` `transport-async-rw` feature (`AsyncRwTransport::new_client(r, w).with_max_line_length(1 MiB)`) with `ClientLifecycleMode::Auto` (`server/discover` for `2026-07-28` first, falling back to one `initialize` handshake for legacy servers) and `call_tool_once` with no replay on ambiguous failures.
- `rmcp` `transport-child-process` is intentionally not enabled: it would pull `process-wrap` outside `Cargo.lock`, rely on `tokio::spawn` cleanup that can be lost on `current_thread` runtimes, and inherit `stderr`.
- Bounds: 512 MiB executable hash cap; 24 s session open deadline; 12 s `tools/list` and `tools/call` deadline; 1 MiB maximum JSON-RPC line length; at most 4 concurrent live `stdio` sessions per process (a fifth is refused immediately without queueing, after an idle pooled session has yielded its slot); one child process per session; bounded drop sequence (`close_with_timeout(3 s)`, up to 2 s exit poll, `terminate()`, up to 2 s reap poll). Child `stderr` is drained into a 4 KiB tail and byte counter that never enters tool results or the journal; only local `extensions refresh-check` reports `stderr_bytes`.

### Process containment and exact child environment

- **Windows:** Reuses `OwnedChild` with an explicit handle inheritance list, a dedicated Job object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `CREATE_NO_WINDOW`, authenticated pipes, an exact environment block (`spawn_with_environment`), and `CreateProcessW` under the current non-elevated token.
- **Unix:** Spawns in a dedicated process group (`process_group(0)`, no `pre_exec`), sets non-blocking pipes, retains the group leader via `waitid(..., WNOWAIT)` so PID/PGID reuse cannot misdirect `kill(-pgid, SIGKILL)`, and reaps within bounded deadlines.
- **Exact environment:** Starts empty rather than inheriting the bridge environment. Copies only present OS safe-set variables (`SystemRoot`, `SystemDrive`, `windir`, `TEMP`, `TMP`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `ProgramData`, `NUMBER_OF_PROCESSORS`, `PROCESSOR_ARCHITECTURE`, `OS` on Windows; `HOME`, `USER`, `LOGNAME`, `TMPDIR`, `LANG`, `LC_ALL` on Unix) plus a fixed `PATH` (executable directory plus `%SystemRoot%\System32` and `%SystemRoot%` on Windows, or `/usr/bin` and `/bin` on Unix). A server approved with `inherit_path` gets the bridge's own `PATH` appended after these directories, so system directories still resolve first; a missing, empty, NUL-bearing or over-32-KiB bridge `PATH` refuses the launch. Denylists loader and runtime injection variables (`PATH`, `PATHEXT`, `COMSPEC`, `LD_*`, `DYLD_*`, `NODE_OPTIONS`, `NODE_PATH`, `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `PERL5OPT`, `PERL5LIB`, `RUBYOPT`, `RUBYLIB`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, `CLASSPATH`, `BASH_ENV`, `ENV`, `ELECTRON_RUN_AS_NODE`, `GLIBC_TUNABLES`, `DOTNET_*`, `COR_*`, `CORECLR_*`, and the safe-set names). On Windows a missing or non-absolute `SystemRoot` refuses the launch. Configured `AGENT_BRIDGE_EXTENSION_*` references must resolve at launch to non-empty NUL-free values (at most 8192 bytes each, 64 KiB total); failures never echo variable names or values.

### `mcp.json` import rules and operator workflow

- `agent-bridge extensions import <private-directory> <mcp-json-path> [--inherit-path <stdio-server>]...` reads a regular file up to 256 KiB, rejects duplicate JSON keys at every depth, and accepts only top-level `mcpServers`. It performs no process spawn, no network I/O, and no direct edit to `extensions.json`.
- `command` entries must use an absolute path (`command_not_absolute` otherwise; never `PATH` lookup). On Windows a `command` or `cwd` written with forward slashes, as Claude Code writes them, is stored with backslashes and pass `observe_executable` to queue a pending `add_stdio` proposal (`Origin::LocalCli` only; Web `desktop_mcp_manage` refuses `add_stdio`). `env` values are never copied: each variable maps to `AGENT_BRIDGE_EXTENSION_<SERVER>_<VAR>` (uppercased, sanitized, at most 128 chars), reporting `literal_value_dropped`, `operator_must_export` (variable names only), and `${VAR}` / `${env:VAR}` source hints. Each `--inherit-path` names a stdio entry of the file whose proposal carries `inherit_path: true`, which the operator sees before approving; a name that is absent or not a stdio entry refuses the whole import before anything is queued.
- `args` with `--name=value` secret flags, non-path values following `--token` or `--api-key` style flags, known token prefixes (GitHub, GitLab, OpenAI-style, Slack, AWS and Google API keys, and JWTs), high-entropy tokens of 32+ characters, or `${...}` placeholders are refused with `literal_secret_in_args` or `variable_interpolation_in_args`. Entries using `type: "sse"`, both `command` and `url`, `${input:...}`, denylisted child `env` names, or invalid server names are refused. Reports never echo URLs, arguments, or secret values, and the command exits non-zero when zero proposals are queued.
- `url` (`http` or `streamable-http`) entries queue normal `add` proposals with `header_env` references validated by `validate_header_env`. `disabled: true` entries are skipped, and `autoApprove` / `alwaysAllow` are ignored with a note (`auto_approve_ignored_no_tool_grants_imported`).
- **Workflow:** Run `extensions import`, export the listed `AGENT_BRIDGE_EXTENSION_*` secrets in the bridge host environment, approve the listed `approve_together` ids in one `extensions approve <private-directory> <request-id> <request-id>...` decision (or one server at a time via `extensions approve` or the local loopback UI, re-running `extensions import` to queue the remaining servers at the new journal revision; deterministic request IDs; identical already-approved servers are skipped). Use `extensions refresh-check <private-directory> <server>` for local read-only catalog inspection, bind reviewed tool grants with `bridge_grant_nonce` in `extensions.json`, and approve `enable`. `set_oauth`, `auth_start`, and Web `refresh` proposals on `stdio` servers return `unsupported` (`stdio_transport_unsupported_operation`).

### Known limits

- **Interpreter-only pin:** Approving a native interpreter binary (such as `node.exe` or `python.exe`) with a script path in `args` pins only the interpreter executable's SHA-256, not the script or modules it loads.
- **Unix check-to-exec gap:** Portable POSIX spawn/`execve` executes by path rather than file descriptor, leaving a narrow window between handle verification and `execve`; post-launch `lstat` re-checks identity before MCP exchange.
- **Same-user launch race (Windows):** A process of the same user that redefines a drive letter in its logon session during the launch window, and restores it before the post-launch check, is not detected. Such a process can already alter the bridge and is inside its trust boundary.
- **Unix session escape:** A descendant that calls `setsid` or `setpgid` leaves the process group and is not killed with it. A leader stuck in uninterruptible sleep past the reap deadlines stays a zombie until the bridge exits.
- **Unix sudden host crash:** Unlike Windows Job objects (`KILL_ON_JOB_CLOSE`), a `SIGKILL` of the bridge process itself cannot run user-space drop handlers to signal the child's process group.
- **Stale-revision batch UX:** The [fourteenth slice](#import-proposals-are-approved-together-fourteenth-slice-127) resolves this for CLI operators with `extensions approve <dir> <id> <id>...`. The operator UIs still decide one proposal at a time; re-run `extensions import` to queue remaining proposals at the new journal revision.

## Inbound legacy compatibility restored (tenth slice, #126)

The owner requires backward compatibility in both directions. This supersedes the sixth slice: the Agent Bridge server again accepts clients that open with `initialize`, next to stateless 2026-07-28 clients. Connected agents (ChatGPT, Gemini, Claude Code, Codex, Antigravity, Cursor, Copilot) keep access whichever revision they send.

- Both eras share each endpoint. A request selects 2026-07-28 only through explicit markers: the `server/discover` method or reserved `io.modelcontextprotocol/*` keys in `params._meta`. A request with modern markers is never served under legacy semantics, even when its metadata is malformed, and it is parsed with duplicate-key refusal.
- Legacy `initialize` negotiates `2025-11-25`, `2025-06-18`, `2025-03-26` or `2024-11-05`. An unknown version negotiates down to `2025-11-25`, as the legacy spec requires. `ping` is served in the legacy era.
- Stdio fixes the era with the first successful `server/discover`, modern request or `initialize`; a frame from the other era is then refused. Before either, a legacy frame other than `initialize` is refused, so a malformed first frame never enables tools. HTTP routes each request by its markers.
- OAuth still runs first on HTTP, and authorization is checked on every call in both eras. The catalog cache hints (#128) apply to 2026-07-28 listings; legacy listings carry no cache hints.
- Duplicate JSON object keys are refused in both eras, before routing, so a later key cannot hide a modern marker. A legacy `initialize` negotiates from its body whatever `MCP-Protocol-Version` header precedes it; afterwards several version lines, or a version this server does not serve, are refused. A legacy `tools/list` refuses any cursor, since none is issued, and errors echo a requested version only when it is at most 32 bytes.
- Self-reported client metadata is never an authenticated identity or an authorization input.

The reverted modern-only commit is `b01a592`; its refusal tests are replaced by the dual-era assertions it had replaced. Real-client qualification of each connected agent on the deployed build is still tracked in #126.

## Mission journal polling

On the mission-only HTTP router and foreground stdio views that allow `agent_bridge_mission_get`, MCP 2026-07-28 clients can discover `io.modelcontextprotocol/events` and list `mission.event` with `events/list`. The unified Workstation Web router has no event surface. No tool is added.

Call `events/poll` with `name: "mission.event"` and the attached member's `mission_id` and private `actor_context_handle` in `arguments`. Omit `cursor` or send null to start at the current position without history. Save each returned cursor, scoped to the same mission. Replay accepts `maxAgeMs` up to ten years, marks skipped entries with `truncated` and caps `maxEvents` at 100. Drain pages while `hasMore` is true, then wait `nextPollMs`. Entries identify the event type. Use the mission tools for details.

Windows local stdio also accepts a one-use actor proof. Sign `agent_bridge_mission_events` and the normalized arguments: `mission_id`, the replay `cursor` and `max_age_ms` when applicable, and `max_events` after capping if supplied. Mission-only HTTP uses the private handle, not this proof.

Under [SEP-3415](https://modelcontextprotocol.io/seps/3415-events-extension), modern HTTP requires `Mcp-Name` matching `params.name` for `events/poll`, `events/stream`, `events/subscribe` and `events/unsubscribe`. Omit that header on `events/list`. A missing or mismatched required header returns HTTP 400 (`-32020`). Streaming push via `events/stream` returns `Unsupported` (`-32026`). Webhooks require the opt-in listener below.

### Signed mission webhooks

On Windows, Linux and macOS, only the OAuth Missions listener can send HTTPS webhooks. Use the private context handle of an attached member. A one-use Windows actor proof cannot authorize a subscription.

```sh
agent-bridge gemini serve <database> <private-state> <https-origin> <loopback-port> --mission-webhooks
```

Omit the flag to keep webhooks off. Stdio, unauthenticated loopback HTTP and Workstation do not offer webhooks. When enabled, `events/list` offers `poll` and `webhook` on 2026-07-28. Legacy `initialize` clients discover `capabilities.events` and see only `webhook` in the list.

1. Call `events/subscribe` with the poll name and arguments, plus `delivery: {mode: "webhook", url, secret}`. Prefix the base64 encoding of 24 to 64 random bytes with `whsec_`. Provide an optional replay `cursor`, `maxAgeMs` and suggested `ttlMs`. An omitted or null TTL grants one hour. Finite suggestions are clamped to one minute through one hour.
2. Use a public HTTPS DNS name on port 443. Each attempt resolves the name, rejects mixed or non-public answers, pins the addresses and disables redirects, proxies and automatic retries. The first subscription for a grant and URL requires a signed verification POST. Verify the signature, then echo the challenge as `{"challenge":"<nonce>"}` in a 2xx JSON response of at most 64 KiB. Verification failure returns `CallbackEndpointError` (`-32027`) with a categorical `data.reason`.
3. Store the returned `id`, `cursor` and `refreshBefore`. Check `truncated` for age-limited replay. The listener fixes the time cutoff and the last journal position at subscription time. It evaluates each replayed entry against that cutoff in journal order, even if timestamps go backwards. Later entries are live and bypass the age filter. Refresh with the same grant, URL, name and arguments before expiry. A live refresh replaces the signing key and retains the original replay bounds and delivery watermark. After expiry or a restart, supply the last saved cursor for replay.
4. Verify the Standard Webhooks signature over the exact bytes of `webhook-id.webhook-timestamp.body`. Check freshness and deduplicate retries by `webhook-id`. Each delivery carries `X-MCP-Subscription-Id` and an independent message ID. The body contains the journal `eventId`, name, timestamp, cursor and only the mission ID and event type in `data`. Treat the payload as untrusted. Persist it before acknowledging with 2xx.
5. To unsubscribe, repeat the name, arguments and `delivery: {url}` under the same grant. A repeated secret is ignored. A missing subscription returns `NotFound` (`-32023`).

The listener holds at most 16 subscriptions per grant and 64 total in memory. Delivery checks the grant and actor membership without recording actor activity. Attempts have a ten-second network budget, including DNS. HTTP 410 and 413 discard only that event. Three failures retire the current lease. A renewal during the last attempt keeps the new lease and the same `webhook-id`. Rotating back to a previous key never revalidates a pending signature. Revocation, expiration, detachment and shutdown prevent further attempts. A request already sent cannot be recalled.

## Skills over MCP (#129)

On MCP `2026-07-28`, a view that publishes `desktop_skill_manage` advertises `resources` and `io.modelcontextprotocol/skills` under [SEP-2640](https://modelcontextprotocol.io/seps/2640-skills-extension). The [Skills beta specification](https://github.com/modelcontextprotocol/ext-skills/blob/c040fe23ec084fbb540390f994a50c8c75e72f7b/specification/beta/skills.mdx) and [MCP caching rules](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching) apply. All four methods return `ttlMs: 0` and `cacheScope: "private"` on success. The operator can change or revoke the active revision between requests.

- `skills/list` returns the complete frontmatter and manifest of each eligible active revision. `skills/get` takes its `uri`, for example `skill://code-review/SKILL.md`, and returns the same entry under `skill`.
- `resources/list` includes every published file, grouped by skill. Both lists target 256 KiB per page and keep each skill intact. Discovery declares `directoryRead: false`. The optional directory method is unavailable. Pass `nextCursor` back as `cursor` until it is absent.
- `resources/read` takes an exact URI from the manifest. Over HTTP, send that URI as `Mcp-Name` for this method only. UTF-8 files return as `text` unless they contain control characters other than tab and line breaks. Other bytes return as a Base64 `blob`. Unknown or noncanonical URIs return `-32602`.

The server checks the sorted file paths, byte sizes and SHA-256 digests against the enrolled revision before serving it. It opens files under the private store without following links, verifies `SKILL.md` and checks each requested file against its manifest. The client must verify the bytes against its own retained entry and refresh approval if the manifest changes. Reading a bundled script never executes it.

Publication requires an [Agent Skills](https://agentskills.io/specification) name and description. The supported YAML subset uses plain keys and unambiguous single-line scalars. A `metadata` map may contain string pairs indented by two spaces. Quote ambiguous strings such as dates or `yes`. Other nested structures, duplicate keys, tabs, multiline scalars and ambiguous values keep a skill unpublished. Limits are 512 files, 16 MiB total, 384 KiB per file and 768 KiB per encoded entry. Stricter store limits still apply, including the default 256-file import limit.

The extension uses the same operator store, grants and live profile checks as the tool. A read-only unified view can read skills. Downgrading a classic Web workstation to read-only blocks private skill reads. Legacy clients and unsupported packages retain the existing tool actions where authorized. The internal adapter is unavailable through `tools/call`.

## MCP Apps missions view (#132)

A catalogue that publishes `agent_bridge_mission_list` also advertises `resources` and `io.modelcontextprotocol/ui` at discovery or legacy initialization. The view targets [MCP Apps 2026-01-26](https://github.com/modelcontextprotocol/ext-apps/blob/main/specification/2026-01-26/apps.mdx). The tool's text result and the sealed tool definitions stay unchanged.

- On MCP `2026-07-28`, supply `extensions["io.modelcontextprotocol/ui"].mimeTypes` with `text/html;profile=mcp-app` in the client capabilities on each request. The tool listing then includes `_meta.ui.resourceUri`. Plain and UI listings have distinct catalogue revisions. The stateless legacy listing always includes the annotation.
- `resources/list` includes `ui://agent-bridge/missions.html` on the first page. `resources/read` returns the self-contained document with empty external connection and resource allowlists. Use the host's sandbox. The view never calls tools.
- The view accepts `ui/notifications/tool-result` from the initialized parent frame at the same origin. It displays up to 100 attached missions as text. Invitations are excluded. New tool input, errors, cancellation and teardown clear previous results.

## Real extension qualification (eleventh slice, #127)

Two third-party stdio servers used daily on the workstation were run through the bridge's own launcher, pinned executable and outbound session, then their live catalogs were checked against the approval gates. No grant was written and no tool was called.

- **Obscura 0.2.7** (`obscura.exe mcp`): the session opens through the legacy fallback (`2024-11-05`) in about 1 second, with 38 tools and no stderr output.
- **Firecrawl Local 0.1.0** (`firecrawl-local.exe mcp --public-only`): the handshake fails, because the launcher starts `npx -y firecrawl-mcp` and the fixed child `PATH` has no Node.js directory. With the Node.js directory added, the server answers `initialize` with `2025-11-25` after about 3.6 seconds and lists 31 tools, through a chain of five processes (the launcher, `cmd`, `npx`, `cmd` and `node`).
- **Approval gates:** none of the 38 Obscura tools can be granted, because `data_tool` refuses the `browser` word. Firecrawl `firecrawl_scrape`, `firecrawl_map` and `firecrawl_crawl` fail both gates: their names carry no allowed verb, and `check_schema` refuses their optional `array`, `object` and `number` properties and the `url` property name. No grant parameter type accepts a URL.
- **Import:** `extensions import` refused the Claude Code entry for Obscura with `executable_unavailable`, because the path used forward slashes. This slice stores such paths with backslashes; both servers now queue as `add_stdio` proposals.

Slices 12 to 15 below delivered the follow-ups: live-profile tool gates, per-server `PATH` opt-in, grouped import approvals, and idle session reuse.

## Mission tasks and confirmations

On MCP `2026-07-28`, OAuth Missions and Workstation views that publish `agent_bridge_mission_subtask_create` advertise [Tasks](https://modelcontextprotocol.io/extensions/tasks/overview) in `server/discover`. Use the same grant, resource and catalogue after reconnecting. A refreshed token for that grant works. A new grant, anonymous loopback and stdio cannot resume it. Client metadata never establishes identity.

1. Call `agent_bridge_mission_subtask_create` with the usual owner credentials, mission, goal and stable idempotency key. Include `"extensions":{"io.modelcontextprotocol/tasks":{}}` in `params._meta["io.modelcontextprotocol/clientCapabilities"]` on each request. The server commits the operation and execution in SQLite before returning `resultType: "task"`. Clients that declare neither Tasks nor form support still receive the immediate tool result.
2. Send `tasks/get` with `taskId`. For HTTP, set `Mcp-Method` to the method and `Mcp-Name` to the exact task ID. Poll at the suggested interval. A working task reports the subtask ID in `statusMessage`. The assigned worker uses the ordinary mission tools to report progress. Creating a task never starts a browser or sends a message.
3. If the client also declares `"elicitation":{"form":{}}`, creation waits for confirmation. While `input_required`, read `inputRequests.confirm` from `tasks/get`. Call `tasks/update` with the ID and `"inputResponses":{"confirm":{"action":"accept","content":{"confirm":true}}}` to create the step. Declining or cancelling ends it without creating a subtask. Repeated or unknown input IDs have no effect.
4. Poll after update or cancellation. `completed` carries the final tool `result`, `failed` carries an `error` if the mission closed before confirmation, and `cancelled` has no result. `tasks/cancel` is cooperative. It can stop a pending prompt. Once started, the step may still finish if cancellation is absent from either catalogue, the original actor required a signed proof, or an attempt requires reconciliation. Use the regular signed update for a signed actor.

Pending prompts expire after 15 minutes. Started and terminal handles expire 24 hours after creation. Expiry does not erase mission history or stop a worker. After an uncertain reply, retry with the same idempotency key and arguments. A signed task retry needs a fresh proof for the same actor. Inspect the subtask list before submitting new work.

Tasks survive a client reconnect and a clean server restart. After an abrupt stop, an OAuth owner marker or SQLite sidecar can block startup. Preserve the private state and database together. Never remove a lock or journal to force a restart.

A form-capable client without Tasks receives a direct [multi-round-trip request](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr). Repeat `tools/call` with a new JSON-RPC ID, the original arguments (including any signed proof), the exact opaque `requestState` and the response above. The prompt is consumed once in the same transaction as the effect. The grant, live profile, mission ownership, signing key and lease are rechecked. A proof used for a prompt cannot authorize an ordinary replay.

## Outbound Tasks

The extension client follows task handles only on a negotiated MCP `2026-07-28` session with `io.modelcontextprotocol/tasks`. IDs must be nonempty, at most 1,024 bytes and free of control characters and surrounding whitespace. An unnegotiated or invalid handle causes no poll or cancellation.

- Only an explicit `input_required` reply permits another direct call. At most ten requests share 12 seconds, with unchanged arguments, fresh IDs and the opaque state echoed exactly. Repeated continuations, unsupported input, state over 64 KiB and ambiguous transport failures stop the call.
- The client declines form requests without content, including through `tasks/update`. It never approves, opens URLs or supplies local data. It accepts at most 16 inputs per direct round or task and answers each task key once.
- A task keeps the session busy for up to 60 seconds after creation, including waits, polls and updates. Polls use the suggested interval clamped to 250 ms through 5 seconds (default 1 second), with at most 12 seconds per request. A completed handle fetches the result immediately.
- Changed IDs, malformed replies and terminal regressions fail the call. Completed results follow the usual descriptor, result and cache rules. While authorized, a failure on an open task triggers at most one cancellation attempt lasting up to 2 more seconds. Revocation stops all follow-up requests.

## Extension gates follow the active profile (twelfth slice, #127)

The owner chose to keep the operator's per-tool grant and let the four existing profiles decide what a granted tool may be. No new permission system is added.

- **Grant floor, every profile:** a tool is granted only by the operator, pinned to its descriptor SHA-256. Code runners and dispatchers (`data_name`: names with `shell`, `exec`, `command`, `evaluate`, `proxy`, `call_tool` and the like) are refused at parse time, as before.
- **Registry scope and workstation admission:** `ToolScope::DataOperations` limits the registry to individually granted operations that pass `data_tool`. The extension handler selects it for `read-only` or when it has no readable profile. Higher profiles select `ToolScope::AnyGranted`, which still requires individual grants. The unified workstation admits `desktop_mcp_tool_call` only in `full-control` or `fully-unlocked` (`LIVE_PROFILE_REFUSED` below that floor). The legacy Web workstation admits that tool from `workspace-write` upward when published (`PROFILE_DENIED` in `read-only`). A profile change applies to the next call.
- **Schema check on granted parameters only:** the bridge forwards only granted arguments, so `check_schema` now requires each granted parameter to exist with the granted JSON type and ignores optional properties that are not granted, whatever their shape. Top-level `$ref`, `oneOf`, `allOf`, `anyOf` and `patternProperties` stay refused.
- **Two parameter types:** `number` (`minimum` and `maximum`, finite, inclusive) and `public_https_url`. The URL type accepts `https` only, no credentials, port 443 at most, and a DNS host that is neither an address literal nor a local or reserved name (`localhost`, `.local`, `.internal`, `.lan`, `.test` and the like). Name resolution is not checked, so the extension server must still refuse private addresses. A parameter named `url` can be granted only with this type.

Validation: Windows workspace 332 passed, 0 failed, 36 ignored. A real Obscura `browser_navigate` grant, described through the bridge and called through the contained launcher, was refused under read-only, answered for `https://example.com/` in about 1.4 seconds under a higher profile, and refused `https://localhost/` before any launch.

## Browser Learn reader restored for 2.x compatibility

Agent Bridge 2.0.0 documented `--local-learn-url` and `--local-chrome-origin`. The seventh slice removed them, which would break the 2.x command line, so the next stable release could not be 2.1.0 under Semantic Versioning. The owner chose to restore them as deprecated.

- The browser Learn reader, the `learn` provider, its example and `--local-chrome-origin` work again as in 2.0.0, on `stdio` and `gemini workstation`.
- Using either option prints a deprecation notice on stderr, never on the MCP stdout stream. Removal is reserved for 3.0.0.
- The sealed Web workstation authority carries the selected Learn home URL and Chrome origins again, as in 2.0.0.
- The `microsoft_learn` extension adapter is unrelated and stays supported.

## Stdio servers can inherit the bridge PATH (thirteenth slice, #127)

Firecrawl Local starts `npx -y firecrawl-mcp`, which the fixed child `PATH` cannot resolve. The owner chose a per-server opt-in that inherits the full `PATH`.

- `StdioSpec.inherit_path` (default `false`, omitted when false, so existing pins are unchanged). When set, the bridge's own `PATH` is appended after the executable and system directories; a missing, empty, NUL-bearing or over-32-KiB bridge `PATH`, or a combined value above the Windows limit of 32 767 characters, refuses the launch. `PATHEXT`, `COMSPEC` and the other loader variables stay denied.
- `extensions import <private-directory> <mcp-json-path> --inherit-path <stdio-server>` sets it on that server's proposal, which the operator sees as `inherit_path: true` before approving. A name that is absent from the file or not an importable stdio entry (disabled, typed as another transport, carrying `url` or `headers`, reserved or invalid) refuses the whole import before anything is queued. Changing the flag on re-import queues a new proposal; it never alters an approved server silently.
- Risk accepted per server: the child resolves programs through every directory of the bridge `PATH`, including user-writable ones. The pinned executable itself is still opened by absolute path and SHA-256.

Validation: Windows workspace 335 passed, 0 failed, 36 ignored. Real Firecrawl Local through the contained launcher, with the `FIRECRAWL_*` variables passed as `AGENT_BRIDGE_EXTENSION_*` references: with the fixed `PATH` the catalog request failed; with `inherit_path` it answered in about 2.9 seconds; a `firecrawl_scrape` grant with `url: public_https_url` was refused under read-only and returned the Markdown of `https://example.com/` in about 3.1 seconds under a higher profile.

## Import proposals are approved together (fourteenth slice, #127)

Every proposal binds the journal revision and state it was queued at, and every decision advances the revision. An import of several servers therefore needed one approval, one re-import and one more approval per server.

- `extensions import` adds `approve_together`, the ids it queued, when there are at least two.
- `extensions approve <private-directory> <request-id> <request-id>...` (2 to 64 distinct ids) shows every record, then asks for `APPROVE <count> <digest>` in the local terminal, where the digest is the SHA-256 of the ids joined by newlines. No flag or piped answer can approve.
- Only pending `add` and `add_stdio` proposals can be grouped, one per server. Each must still match the current settings bytes, journal state and revision; one stale member refuses the whole batch with no change.
- Members are applied in order under the operator lock with the same rules as a single approval (fresh grant nonce, executable hash check, no tools granted, no network). Their decisions and the revision change are one journal replacement. The batch is all or nothing: an error, or a member that would be refused or unsupported (for example `executable_changed`), records nothing and names that member.
- Web clients and the loopback UI still decide one proposal at a time.

Validation: Windows workspace 336 passed, 0 failed, 36 ignored. The import test covers a stale member refusing the batch without change, a three-server approval with distinct nonces and one revision step, repeated or decided ids, a batch mixing an add with a `disable` proposal, two proposals for one server, and a changed executable that leaves every member pending.

## Tool calls reuse idle sessions (fifteenth slice, #127)

Each `desktop_mcp_tool_call` used to open a session: a new contained child and handshake for `stdio`, a new discovery for HTTP. Agents call the same server in bursts, so most of each call was start-up.

- Each route owns a pool with one idle session per server and fingerprint. Local and OAuth calls cannot share that session. HTTP reuse also requires the same verified access token, live profile and registry generation. Refresh can keep the [audit session](QUICKSTART.md#see-connected-ai-sessions) while starting a new upstream process. A different caller replaces the idle session. Missing or stale HTTP context disables reuse. A server edit, grant change, new pin, removal or disable invalidates prior sessions.
- Idle sessions also close when the configuration cannot be read, when the tool call handler sees a changed OAuth authority, and when a live profile is lowered (a profile revoker, like the other processes the bridge owns). A Web request that the authority guard refuses before dispatch reaches no session; those sessions close at the idle bound. A pooled `stdio` child is reused only by a registry that could launch one.
- Every call still re-lists the tool and checks its descriptor pin, schema and arguments before the single `tools/call`. The profile and the disabled overlay are checked first, as before.
- A reused session that fails before the call is closed, then replaced once by a fresh session; listing is read-only, so nothing is repeated. A call without a confirmed reply drops its session and is never replayed. A refused descriptor or argument leaves a healthy session in the pool.
- One reaper thread runs only while the pool holds a session. It closes each session after 120 seconds without a call, with the existing bounded drop (close, stdin end, `terminate()`). When the four `stdio` slots are taken, the longest idle pooled child of any pool yields its slot to a new session of any caller. Dropping the scope closes every idle child, on a plain thread so that it also works from an async context. On Windows the Job object also ends children when the bridge exits; on Unix they get end of input.
- `extensions refresh-check`, `describe` and the public documentation refresh still open their own session. No new process, service or setting is added.

Validation: Windows workspace 342 passed, 0 failed, 0 ignored. The stdio regression covers reuse with one handshake, idle shutdown, a changed entry, a refused call to a disabled server, a registry without launcher, the replaced broken session with a single `tools/call` and no other child evicted, a call without reply, pool drop, and the slot yield to a fifth server through a caller without a pool. Linux (WSL Ubuntu 24.04): extensions crate passed, 0 ignored. Real Obscura through the contained launcher (`browser_navigate` on `https://example.com/`): about 2 seconds per call without the pool; with it, 2.0 seconds, then 150 ms and 80 ms; the child was closed after the idle bound.

## Trace context (SEP-414)

Both MCP eras accept [W3C Trace Context](https://www.w3.org/TR/trace-context/) in request `params._meta` as described by [SEP-414](https://modelcontextprotocol.io/seps/414-request-meta.md). This optional metadata can correlate requests across systems. Never put credentials or personal information in it.

- `traceparent` requires lowercase hexadecimal, nonzero trace and parent IDs, and a version other than `ff`. Version `00` requires exactly 55 bytes. Later versions may append a dash and additional fields, which the bridge discards. Invalid trace values do not block dispatch.
- The operator's request audit and persisted history retain only the outer request's 32-character `trace_id`. The client controls this ID. It proves neither identity nor mission membership and grants no permissions.
- An admitted `desktop_mcp_tool_call` shares its trace ID with the destination, including public documentation services. Each `tools/call` round and related `tasks/get`, `tasks/update` or `tasks/cancel` request gets a version `00` child `traceparent` with a fresh random span ID and only the sampled and random flags. If randomness is unavailable, that request proceeds without trace metadata.
- Discovery and catalogue checks run before admission. They carry no caller trace, even when a cached result follows. A pooled session never retains a caller's trace for its next invocation.
- Only approved stdio extensions receive `tracestate`. It requires a valid parent, at most 512 bytes, at most 32 members including empty entries, and unique keys following the W3C simple or multi-tenant grammar. The bridge removes empty entries and surrounding whitespace. Invalid state is dropped independently. HTTP documentation searches never forward this free-form field.
- The bridge ignores `baggage` within the existing request frame limit. It retains and forwards zero bytes of that field.

**Downgrade precaution.** Version 2.8 reads existing history. Version 2.7 rejects records with a trace ID or an `events/*`, `skills/*`, `resources/*` or `tasks/*` method. Its `audit recent` command counts them in `corrupt_records` without changing the files. Diagnostics include them in `lost`. Rewriting a segment during retention can permanently erase their contents. Stop all writers, keep an owner-only copy of the new `audit-history` directory and restore the pre-upgrade history before starting 2.7.
