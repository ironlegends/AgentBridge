# MCP support in Agent Bridge

Capabilities depend on the active catalogue, transport and grant. Use `server/discover` on MCP `2026-07-28`. A client-supplied identifier never establishes authority. These routes share the same limits on Windows, macOS and Linux.

| Goal | Where to start |
| --- | --- |
| Follow an OAuth mission subtask or confirm creation | [Durable Tasks and multi-round trips](#mission-tasks-and-confirmations) |
| Read journal changes or opt into HTTPS delivery | [Polling](#mission-journal-polling) and [signed webhooks](#signed-mission-webhooks) |
| Inspect an active skill without running it | [Skills and resources](#skills-over-mcp-129) |
| Display attached missions without calling tools | [Read-only Apps view](#mcp-apps-missions-view-132) |
| Call a task-capable extension | [Outbound Tasks](#outbound-tasks) |
| Correlate calls or prepare a downgrade | [Trace context](#trace-context-sep-414) |

## Revision and transport contract

The section numbers below identify historical integration gates. [Issue #10](https://github.com/ironlegends/AgentBridge/issues/10) tracks the public work. See [qualification and opt-in boundaries](MCP-EXTENSION-INTEGRATION-GATES.md) before adding another revision or transport.

| Route | Negotiation | Limits |
| --- | --- | --- |
| [Modern HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) | Send `server/discover` or a request with the protocol version and client capabilities in `params._meta`. Each request is independent. | Match `MCP-Protocol-Version` and `Mcp-Method` to the body. Match `Mcp-Name` to the tool, prompt, resource URI, event or task ID when required. |
| [Legacy HTTP](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) | `initialize` negotiates `2025-11-25`, `2025-06-18`, `2025-03-26` or `2024-11-05`. An unknown request version negotiates down to `2025-11-25`. | With no routing hints the initialization body determines the version. After initialization only a supported legacy version header is accepted. |
| Stdio | The first successful modern request or legacy initialization fixes the protocol era until EOF. | A mixed frame or a legacy call before initialization fails with `-32602`. |

On the development branch, a legacy client may mirror `initialize` or its `notifications/initialized` acknowledgement in a single `Mcp-Method` header. Supply a known legacy version header and match the initialization body. A mismatched hint, duplicate header, name, parameter header or modern metadata cannot authorize a legacy call.

The gateway rejects duplicate JSON keys in either era. On HTTP, authorization precedes protocol dispatch. The body supplies operation arguments. The bridge strips `x-mcp-header` annotations and refuses `Mcp-Param-*`. Malformed modern requests never fall back to legacy dispatch. An unknown modern method returns HTTP 404. A routing mismatch returns HTTP 400. Client metadata confers no permissions.

A view that advertises resources also answers [`resources/templates/list`](https://modelcontextprotocol.io/specification/2026-07-28/server/resources) on the development branch. The list is empty and unpaged. Modern responses carry `ttlMs: 0` and `cacheScope: "private"`. Read the exact URIs returned by `resources/list`. A client cannot invent a template, cursor, file path or URL.

## Catalog cache hints and progressive discovery (#128)

Each router serves one authorization view: the OAuth route picks the router from the grant, and a router's catalog and handlers are fixed for its lifetime. Its 2026-07-28 listing is therefore built once, when the router is constructed.

- `GatewayConfig::with_catalog_ttl_ms` sets `ttlMs` for `server/discover` and `tools/list`; the gateway default stays `0`. Production routers (stdio, the workstation and unified OAuth routes, the project-read route) emit `CATALOG_TTL_MS = 300000` (five minutes) as a freshness hint for modern clients that support caching; legacy `initialize` listings carry no cache hints. Clients can refresh sooner or display an older listing if a refresh fails.
- `cacheScope` stays `private`. Keep cached listings separate for each authorization context. Independent grants of the same app can return the same revision. Their sessions use the server-verified grant, resource and capability. Token refresh preserves that binding. A desktop profile change can restrict calls without changing the listing.
- Modern discovery and listing results carry `_meta["io.github.ironlegends/catalogRevision"]`, a SHA-256 digest of the sorted published descriptors with `x-mcp-header` stripped. Specialized catalogues additionally bind the selection and local authority seal; the default catalogue revision remains descriptor-only. Tool results carry no cache hints.
- Live checks and invalidation: the catalog is fixed per router. OAuth-protected HTTP requests recheck authorization and revocation, including applicable capability, manifest and extension authority checks. Tool execution remains subject to current permissions and applicable live desktop profile checks. The five-minute TTL is a freshness hint, not a guaranteed request interval or UI eviction deadline. A cached listing never authorizes a call.
The server returns the entire selected catalogue unless the operator chooses the [on-demand list](WORKSTATION-MODES.md#list-fewer-tools). That list has its own server name and catalogue revision. Send `Mcp-Name` with the name of the tool in the request, including `agent_bridge_tool_call`. Measure initial discovery separately from repeated calls. In [local Codex HTTP tests](https://github.com/ironlegends/AgentBridge/issues/54), Core reduced initial `tools/list` traffic and matched Unified in bytes for a fresh read and checkpoint once the client cached the tool list. Mission Focus had the smallest initial listing and needed one extra search on the same task. Choose a view that exposes all required operations. Hosted caching and token costs remain unknown.

## Outbound HTTP and negotiation

The official [rmcp 3.15.0](https://github.com/modelcontextprotocol/rust-sdk/releases/tag/rmcp-v3.15.0) client (Apache-2.0) handles Streamable HTTP and the CLI’s contained stdio pipes. Agent Bridge validates destinations, credential policy, headers, catalogue bounds, descriptor pins and approvals.

- Probe `server/discover` once. The SDK can negotiate legacy support with one `initialize` on the same endpoint if the probe yields a legacy response. A correlated legacy JSON-RPC error can arrive on a non-success HTTP status. The client never follows a redirect. Both probes are read-only.
- Refuse authentication errors, rate limiting, incompatible revisions, missing tool support and failed handshakes. The HTTP client uses no proxy or retries. A stalled probe times out without sending a second request. The connection timeout is four seconds. Opening a session takes at most 24 seconds. Each discovery request, listing and call has a 12-second deadline.
- Only one request runs at a time. JSON replies and individual SSE events are limited to 1 MiB each. Disable SSE reconnection and automatic session reinitialization. An ambiguous tool result ends the operation. Never replay a call or accept an unapproved descriptor. See [outbound Tasks](#outbound-tasks) for continuations.
- A legacy session can return a `Mcp-Session-Id`. The client repeats it on requests and allows up to three seconds for DELETE at close. Modern sessions need neither.
- TLS uses rustls with ring and bundled webpki roots. Host certificate stores are excluded. Hash the SDK’s serialized tool descriptor. Refuse tools that require `x-mcp-header`.
- `extensions refresh-check <private-directory> <mcp_docs|microsoft_learn>` reports the negotiated protocol. The two built-in public adapters pin `search_model_context_protocol` at `https://modelcontextprotocol.io/mcp` and `microsoft_docs_search` at `https://learn.microsoft.com/api/mcp`. Each accepts only an approved search query. Neither accepts credentials.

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

## Mission journal polling

On the mission-only HTTP router and foreground stdio views that allow `agent_bridge_mission_get`, MCP 2026-07-28 clients can discover `io.modelcontextprotocol/events` and list `mission.event` with `events/list`. The unified Workstation Web router has no event surface. No tool is added.

Call `events/poll` with `name: "mission.event"` and the attached member's `mission_id` and private `actor_context_handle` in `arguments`. Omit `cursor` or send null to start at the current position without history. Save each returned cursor, scoped to the same mission. Replay accepts `maxAgeMs` up to ten years, marks skipped entries with `truncated` and caps `maxEvents` at 100. Drain pages while `hasMore` is true, then wait `nextPollMs`. Entries identify the event type. Use the mission tools for details.

Local stdio accepts a one-use actor proof on Windows and [by explicit selection on Unix](UNIX-PARITY.md#signed-actors-over-stdio). Sign `agent_bridge_mission_events` and the normalized arguments: `mission_id`, the replay `cursor` and `max_age_ms` when applicable, and `max_events` after capping if supplied. Mission-only HTTP uses the private handle, not this proof.

Under [SEP-3415](https://modelcontextprotocol.io/seps/3415-events-extension), modern HTTP requires `Mcp-Name` matching `params.name` for `events/poll`, `events/stream`, `events/subscribe` and `events/unsubscribe`. Omit that header on `events/list`. A missing or mismatched required header returns HTTP 400 (`-32020`). Streaming push via `events/stream` returns `Unsupported` (`-32026`). Webhooks require the opt-in listener below.

### Signed mission webhooks

On Windows, Linux and macOS, only the OAuth Missions listener can send HTTPS webhooks. Use the private context handle of an attached member. A one-use actor proof cannot authorize a subscription.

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

## Mission tasks and confirmations

On MCP `2026-07-28`, OAuth Missions and Workstation views that publish `agent_bridge_mission_subtask_create` advertise [Tasks](https://modelcontextprotocol.io/extensions/tasks/overview) in `server/discover`. Use the same grant, resource and catalogue after reconnecting. A refreshed token for that grant works. A new grant, anonymous loopback and stdio cannot resume it. Client metadata never establishes identity.

1. Call `agent_bridge_mission_subtask_create` with the usual owner credentials, mission, goal and stable idempotency key. Include `"extensions":{"io.modelcontextprotocol/tasks":{}}` in `params._meta["io.modelcontextprotocol/clientCapabilities"]` on each request. The server commits the operation and execution in SQLite before returning `resultType: "task"`. Clients that declare neither Tasks nor form support still receive the immediate tool result.
2. Send `tasks/get` with `taskId`. For HTTP, set `Mcp-Method` to the method and `Mcp-Name` to the exact task ID. When discovery advertises Tasks, `tasks/get`, `tasks/update` and `tasks/cancel` without the capability return HTTP 400 with `MissingRequiredClientCapability` (`-32021`) and `data.requiredCapabilities` naming the extension. Poll at the suggested interval. A working task reports the subtask ID in `statusMessage`. The assigned worker uses the ordinary mission tools to report progress. Creating a task never starts a browser or sends a message.
3. If the client also declares `"elicitation":{"form":{}}` or [the equivalent `"elicitation":{}`](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation#capabilities), creation waits for confirmation. While `input_required`, read `inputRequests.confirm` from `tasks/get`. Reading or answering that prompt without the form capability, including with URL mode alone, returns `-32021` with `data.requiredCapabilities` naming `elicitation.form`. Call `tasks/update` with the ID and `"inputResponses":{"confirm":{"action":"accept","content":{"confirm":true}}}` to create the step. Declining or cancelling ends it without creating a subtask. Repeated or unknown input IDs have no effect.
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

**Before a downgrade**, stop all writers and keep an owner-only copy of the new `audit-history` directory. Restore the history saved for the target version. Version 2.10.0 rejects records naming `agent_bridge_tool_search` or `agent_bridge_tool_call`. Version 2.8.0 also rejects records for `resources/templates/list`. Version 2.7 also rejects records with a trace ID or an `events/*`, `skills/*`, `resources/*` or `tasks/*` method. Older readers count unsupported records in `corrupt_records` and report them as `lost`. Reading leaves the files intact. A retention rewrite can permanently erase their contents.
