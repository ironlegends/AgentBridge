# Changelog

User-visible changes are grouped by version and dated using the UTC publication date. Prereleases are identified explicitly. See each tagged GitHub release for downloads, checksums, qualification, and limitations.

## [Unreleased]

- Verify the Cua driver and both notices in downloaded Unix CLI archives against the release checkout’s target-specific pins.

- Require Cua Driver 0.88.0, API contract 0.12.0 and protocol 1 for new builds. The private worker rejects 0.85.x and all other unreviewed pairs.

- Let a local supervisor reserve independent Swarm attempts under one mission budget and serialize shared measurements.

- Let a trusted local supervisor retain a verified measurement across mission handoffs and explicitly export a bounded, redacted record.

- Let attached members request a clean mission relay or select specific checkpoint reports. Existing handoffs keep their default format.

- Pair Playwright 1.66.1 with Chromium 161.0.8219.4 in the Windows browser bundle. Verified 1.66.0 and 1.65.2 bundles remain supported.
- Speed up the mission and session panels by reusing the prepared handoff availability query. Each check still reads the current state and time.
- Windows Codex reviews clear generated files after process cleanup and receipt persistence, so the next review can reuse the dedicated login. Bridge also accepts the `account/updated` notice from Codex 0.177. [#58](https://github.com/ironlegends/AgentBridge/issues/58)
- Keep saving schedule changes after the state file grows past 8 KiB, up to the 128 KiB settings limit.
- Refresh dashboard counters without loading mission details. Reduce repeated work in grouped project reads, Chromium observations and audit history retention.
- On Windows, the local operator can select `terminal_admin` in `unified-v1.json` to run a unified terminal command as administrator after [UAC consent for each command](docs/WORKSTATION-MODES.md#opt-in-to-one-uac-consent-per-administrator-command). The prompt shows the request digest and exact command line. The helper relays stdout, stderr and the exit code from an owned Job. Declined, unverified or interrupted requests are reported as such and never retried. Agent Bridge and the target program must be installed in directories that only administrators can change, for example under `C:\Program Files`; a per-user installation returns `PROCESS_ADMIN_INSTALL_WRITABLE`. The command receives only the machine environment, and a program that is not an absolute path comes from System32 or the machine `PATH`, never from the working directory. The workstation checks the helper's elevated token before it sends the request. Off by default. Install, accept, decline and stop passed a manual run on Windows 11 Home; visible mode, revocation, disconnection and credential prompts are still pending. macOS and Linux still refuse. [#52](https://github.com/ironlegends/AgentBridge/issues/52)
- The Windows CLI (`agent-bridge.exe`) loads the libraries it links at startup only from System32, never from its own directory, the current directory or `PATH`. Install the Microsoft Visual C++ runtime system-wide; a copy beside the executable is no longer used. [#52](https://github.com/ironlegends/AgentBridge/issues/52)
- Exclude cancelled subtasks from the open work listed in recurring mission handoffs.
- Add an explicit desktop update check and verified download for Windows x64, macOS arm64 and Linux x64. Installation remains a local operator action; the update flow does not change private state or OAuth grants.
- An optional [on-demand list](docs/WORKSTATION-MODES.md#list-fewer-tools) announces at most seven tools and makes every other permitted tool searchable and callable. The default list, existing manifests and grants stay unchanged. [#54](https://github.com/ironlegends/AgentBridge/issues/54)

- Keep the Git editor open and preserve the active draft and selection during background refreshes.

## [2.11.0] - Pending publication

[Candidate notes](docs/RELEASE-v2.11.0.md)

- Migrate supported desktop window operations to the pinned Cua Driver 0.88.0 worker on Windows x64, Linux X11 x64 and macOS arm64. WinApp is no longer an input engine in these routes. [#194](https://github.com/ironlegends/AgentBridge/pull/194)
- Windows Virtual Desktop leases offer observation and wait only. Scoped foreground actions require explicit local opt-in and a separate fresh observation. Linux Wayland/XWayland is refused; macOS interactive TCC and window effects remain unqualified. Desktop operation support remains experimental pending exact package qualification.
- Windows catalogue seals change for the observation-only contract; preserve the previous manifest and reauthorize only the new reviewed selection. Portable and web-code seals are unchanged.
- The CLI and native desktop use the same outbound MCP SDK pin, rmcp 3.17.0.

## [2.10.0] - 2026-12-15

[Downloads and native test results](https://github.com/ironlegends/AgentBridge/releases/tag/v2.10.0) · [Changes since 2.9.0](https://github.com/ironlegends/AgentBridge/compare/v2.9.0...v2.10.0)

### Added

- On Windows, macOS and Linux, generate a [portable Workstation manifest](docs/WORKSTATION-MODES.md#generate-and-check-unified-v1json-locally) for a pinned CIMD client or a dynamically registered client. The shared catalogue has 43 tools. The dedicated Web Code reader has ten. Both require local consent. [#105](https://github.com/ironlegends/AgentBridge/issues/105)
- Linux and macOS get standalone CLI tarballs containing the same executable as the desktop package. [Verify signed downloads and CLI contents](scripts/rust/package-desktop-unix.md#verify-downloaded-cli-archives) with OpenSSL and Python. [#169](https://github.com/ironlegends/AgentBridge/pull/169)

### Fixed

- [Gemini dispatch](docs/WEB-DISPATCH.md) can recover after a late pickup or failed readback while preserving a concurrent worker update. [#157](https://github.com/ironlegends/AgentBridge/pull/157)
- Task refusals name the missing client capability. Clients that advertise elicitation without a mode can use form confirmations. [#158](https://github.com/ironlegends/AgentBridge/pull/158)
- Every connection approval now shows its full request ID. Match it with the authorization page before approving. [#160](https://github.com/ironlegends/AgentBridge/pull/160)
- Windows can start approved project commands with a restricted token when the project grants the required access. A readable private path still blocks launch. [#163](https://github.com/ironlegends/AgentBridge/pull/163)

### Changed

- The Windows browser bundle pairs Playwright 1.66.0 with Chromium 160.0.8195.19. Existing verified Playwright 1.65.2 bundles still work. The provider rejects mixed versions. [#172](https://github.com/ironlegends/AgentBridge/pull/172)
- The CLI and desktop now use bundled SQLite 3.55.0. Both keep schema 8. Native Linux and macOS tests check the file identity against the open database. [#174](https://github.com/ironlegends/AgentBridge/pull/174)
- Aligned Rust dependencies across the CLI and desktop, including TLS, serialization and system randomness. [#173](https://github.com/ironlegends/AgentBridge/pull/173), [#175](https://github.com/ironlegends/AgentBridge/pull/175), [#176](https://github.com/ironlegends/AgentBridge/pull/176), [#177](https://github.com/ironlegends/AgentBridge/pull/177), [#178](https://github.com/ironlegends/AgentBridge/pull/178)
- Removed an unused GLib patch from the desktop build. [#162](https://github.com/ironlegends/AgentBridge/pull/162)
- Linux qualification exercises the panel against a disposable `systemd --user` service, including failed starts, clean exit and recovery. [#170](https://github.com/ironlegends/AgentBridge/pull/170)
- Restored the original README with the project logo. The desktop and CLI packages include the local SVG for offline viewing. [#171](https://github.com/ironlegends/AgentBridge/pull/171)

### Upgrade and rollback

1. Verify the detached signature on `SHA256SUMS` with a trusted copy of the [release key](licenses/agent-bridge-release-public.pem). Compare the archive digest with the signed list. Keep the current installation.
2. Stop all writers before backing up the database, settings, OAuth state and audit history. Schema 8 is unchanged. Preserve existing resource directories and run `manifest check` on the existing selection.
3. Use a new issuer and private state to [connect a pinned CIMD client](docs/QUICKSTART.md#connect-a-pinned-cimd-client). Existing DCR and read-only grants retain their scope. Fully Unlocked can start programs as your OS user. Selecting `os-user` also allows file tools outside the project.
4. To roll back, revoke grants for the new selection, stop writers and save the new state separately. Restore the previous binaries and their matching state. Earlier releases cannot open a portable selection. Before returning to 2.8.0, preserve [newer audit records](docs/MCP-MODERNIZATION.md#trace-context-sep-414).

## [2.9.0] - 2026-12-15

See the [release notes](docs/RELEASE-v2.9.0.md) for package verification, access choices and rollback.

### Added

- A [dedicated CIMD issuer](docs/QUICKSTART.md#connect-a-pinned-cimd-client) can use the Windows unified Workstation profiles, including Fully Unlocked with explicit `os-user` file access. The local approval shows the maximum profile and file scope. A new selection requires a pinned client, an exact HTTPS callback, fresh state and individual consent. The original pilot stays read-only. [#105](https://github.com/ironlegends/AgentBridge/issues/105)
- A shared Agent Bridge logo for the desktop app, system tray and README.
- The [Code Mode dashboard](docs/WORKSTATION-MODES.md#check-code-mode-usage) shows verified client and session usage, traffic, time outside reads and estimated context savings. Compare provider totals over adjacent days, weeks or 30-day periods. History badges mark `bridge_execute` requests.
- Windows Workstation [Code Mode](docs/TOOLS.md#code-mode) for MCP clients including Web chats. The dedicated `web-code` edition exposes ten tools for project reads, discovery and bounded local JavaScript. The two unified editions add compact outputs, grouped reads and Code Mode to the invitation catalogue. Existing grants and catalogues are unchanged. New selections require fresh OAuth consent. [Setup and rollback](docs/WORKSTATION-MODES.md#enable-code-mode).
- Windows Workstation can use the 46-tool catalogue with a restricted startup profile. [Choose the matching manifest edition](docs/WORKSTATION-MODES.md#generate-and-check-unified-v1json-locally) to keep the startup ceiling and process policy intact. [#10](https://github.com/ironlegends/AgentBridge/issues/10)
- Unix development builds verify standalone CLI archives against the packaged desktop companion. Linux window inspection rejects servers advertising Xwayland, even without Wayland session variables. [#1](https://github.com/ironlegends/AgentBridge/issues/1)
- The local Chrome walkthrough supports selected project transfers on Linux (glibc) and macOS. It stages uploads privately and verifies new downloads before returning their hashes. [#9](https://github.com/ironlegends/AgentBridge/issues/9)
- Unix foreground stdio supports [signed mission actors](docs/UNIX-PARITY.md#signed-actors-over-stdio) with a key from the local launcher. [#91](https://github.com/ironlegends/AgentBridge/issues/91)
- The Windows installer can restore the highest retained version with `RollForward` after a rollback. The NSIS build now checks the staged files and timestamped signatures with `VerifySetup`. [#5](https://github.com/ironlegends/AgentBridge/issues/5)
- Local and standalone listeners can expose an authenticated audit view. Usage separates clients and sessions. Completed native reviews can show provider-reported tokens. [#53](https://github.com/ironlegends/AgentBridge/issues/53)
- Attached panels can start and restart an existing manual service under the current user's launchd or systemd manager. On all three systems, the panel rechecks the supervisor after authentication. [#91](https://github.com/ironlegends/AgentBridge/issues/91)
- On macOS and Linux, the native Missions panel and scheduled reviews explain when local Codex supervision requires Windows. [#58](https://github.com/ironlegends/AgentBridge/issues/58)
- The native Windows Missions panel can prepare, attach, start and stop an approved local review. Codex checks now cover paginated feature lists. [#58](https://github.com/ironlegends/AgentBridge/issues/58)
- A local Rust host can bind one supervised delivery to an approved session and a mission checkpoint. Web adapters still require provider support. [#56](https://github.com/ironlegends/AgentBridge/issues/56)
- On macOS and Linux, a [local stdio attempt](docs/TOOLS.md#restricted-git-revision-on-macos-and-linux) can verify an approved Git revision without launching Git. [#91](https://github.com/ironlegends/AgentBridge/issues/91)

### Changed

- In new Windows unified manifests, `agent-bridge manifest generate` defaults to `restricted-code-mode` (50 tools). For `fully-unlocked` startup, pass `--edition code-mode` or retain the previous 46-tool default with `--edition original`. Existing connections stay unchanged. Workstations offering `bridge_execute` now suggest when to use it during MCP initialization and discovery. Clients still choose the tool.

### Fixed

- Incomplete Code Mode usage warnings survive process restarts and remain visible to other writers. Successful updates preserve earlier gaps until they leave the 60-day window, without replaying reads or counters.
- Concurrent MCP discovery requests can check extension approvals together. Local decisions and reloads still require exclusive access. [#54](https://github.com/ironlegends/AgentBridge/issues/54)
- Web dispatch checks the full Gemini draft before submitting and treats conflicting ChatGPT receipts as uncertain. [#56](https://github.com/ironlegends/AgentBridge/issues/56)
- The Windows browser provider supplies the system drive to Chromium when a stripped launcher environment omits it. This prevents transfers from creating cache files inside the verified bundle. [#57](https://github.com/ironlegends/AgentBridge/issues/57)
- Legacy HTTP handshakes accept matching method headers. Resource-capable views return an empty template list. [Back up audit history](docs/MCP-MODERNIZATION.md#trace-context-sep-414) before returning to 2.8.0. [#10](https://github.com/ironlegends/AgentBridge/issues/10)
- One-shot Windows project commands now enforce the same pre-launch refusal as interactive sessions. Restricted execution remains unavailable. [#4](https://github.com/ironlegends/AgentBridge/issues/4)
- Windows desktop leases now reject mismatched HUD replies and unconfirmed stops. A failed start withdraws local control and requests cleanup. [#3](https://github.com/ironlegends/AgentBridge/issues/3)
- Exact window capture requires the [pinned WinApp `.3` bundle](https://github.com/ironlegends/AgentBridge/blob/44ff10b6f6a69c30d4041c4d10ab654deba6cf8e/docs/WORKSTATION-MODES.md#opt-in-to-exact-window-capture-on-windows-x64) and checks the observed process and thread. The stable bundle still refuses images. [#2](https://github.com/ironlegends/AgentBridge/issues/2)
- A pooled extension process can no longer carry browser state across OAuth callers or from HTTP into a local call. [#57](https://github.com/ironlegends/AgentBridge/issues/57)
- Independent OAuth grants of the same app now have separate sessions and audit activity. [#54](https://github.com/ironlegends/AgentBridge/issues/54)
- Outgoing MCP calls keep their trace ID across confirmation rounds and task requests. Each request gets a fresh span. [#111](https://github.com/ironlegends/AgentBridge/issues/111)

## [2.8.0] - 2026-12-12

See the [release notes](docs/RELEASE-v2.8.0.md) for the three desktop packages, Windows CLI and safe rollback.

### Added

- **Isolated ChatGPT CIMD pilot (opt-in):** A separate read-only Workstation issuer can advertise Client ID Metadata Documents and public PKCE (`none`) instead of Dynamic Client Registration (DCR). It admits only ChatGPT's stable document and exact callback, with local enrollment and owner approval. The existing issuer, grants and catalogue stay unchanged. Document reuse is capped at 60 seconds and requires explicit fresh cache headers. Hosted qualification, other CIMD clients and `private_key_jwt` are outside this pilot. [#105](https://github.com/ironlegends/AgentBridge/issues/105)

- **MCP Events extension (poll):** Attached members can [poll their mission journal](docs/MCP-MODERNIZATION.md#mission-journal-polling) via mission-only HTTP and eligible foreground stdio views. MCP `2026-07-28` clients discover `mission.event` with `events/list` and read entry types with `events/poll`. Cursors are mission-local; details stay behind the mission tools. Polling is the default. Workstation does not expose Events. [#106](https://github.com/ironlegends/AgentBridge/issues/106)
- **MCP Events by webhook (opt-in):** On Windows, Linux and macOS, run `gemini serve ... --mission-webhooks`. OAuth Missions clients can [subscribe to signed journal events](docs/MCP-MODERNIZATION.md#signed-mission-webhooks). The listener verifies a public HTTPS callback with a signed challenge and rechecks the grant and actor before delivery. Subscriptions stay in memory for up to one hour per refresh. [#106](https://github.com/ironlegends/AgentBridge/issues/106)

- **MCP Apps missions view** — Compatible hosts can render `agent_bridge_mission_list` as a [read-only table](docs/MCP-MODERNIZATION.md#mcp-apps-missions-view-132). Other clients keep the same text result. [#109](https://github.com/ironlegends/AgentBridge/issues/109)

- **Remote worker attempt mandate (opt-in):** The `remote_attempts` manifest selection adds `agent_bridge_mission_attempt` (48 tools, own seal, fresh OAuth consent) for 1 to 8 operator-approved worker conversations. Only a fresh commit authorizes a send, a committed attempt holds its conversation across restarts, and keeps its subtask and mission open, until the owner reconciles or reviews it, and handoff receipts record takeovers. Works on Windows, macOS and Linux; the default 46 tools are unchanged. [#92](https://github.com/ironlegends/AgentBridge/pull/92)

- **MCP Tasks and MRTR** — On eligible OAuth routes, follow a mission subtask across reconnects or answer a one-use confirmation. The outbound client follows negotiated tasks and declines form requests without sending user data. [#107](https://github.com/ironlegends/AgentBridge/issues/107)

- **Web dispatch failure classes and per-provider concurrency cap:** Adds `failureClass` (`sign_in`, `consent`, `challenge`, `quota`, `inactivity`, `operator_state`, `provider_error`, or `null`) to web dispatch replies and enforces a `maxConcurrentPerProvider` limit shared by dispatches with the same `globalThis` (default `1`, max `4`), returning `refused_provider_busy` before assignment when slots are full. Documents failure classes, targeted and emergency stops, and context-exhaustion handoff. [#89](https://github.com/ironlegends/AgentBridge/pull/89)

- **MCP Skills extension** — Authorized MCP `2026-07-28` clients can [list and read active documentary skills](docs/MCP-MODERNIZATION.md#skills-over-mcp-129) using `skills/list`, `skills/get` and `skill://` resources. Each manifest binds file sizes and SHA-256 digests to the selected revision. The server verifies files on read and never executes them. The existing skill tool remains available for legacy clients and unsupported frontmatter. [#108](https://github.com/ironlegends/AgentBridge/issues/108)

### Changed

- **Outbound MCP client:** Updates `rmcp` from 3.12.1 to 3.13.0. The client now honors the no-retry policy on interrupted SSE streams. It can fail a complete oversized stdio reply immediately when it recovers the request ID. It also refuses out-of-range typed numeric fields such as an annotation priority above the `f32` range. A failed tool call still has an uncertain outcome. [#110](https://github.com/ironlegends/AgentBridge/issues/110)
- **Gemini quota notices and late pickup:** Gemini web dispatch reports `failureClass: "quota"` for a visible English or French quota notice before typing (`not_sent`), after an unconfirmed Enter (`uncertain`), or in the timed-out `two_stage` marker turn. Only a `quotaNotice` attribute is stored, never the text. In `two_stage`, a worker that picks up during the Stage 1 observation now gets Stage 2 once instead of a stale timeout, and `recoverWorkStage: true` accepts a timeout checkpoint written just after the pickup. [#100](https://github.com/ironlegends/AgentBridge/pull/100)
- **Gemini web dispatch blocking codes:** Replaces `permission_required` in `gemini.mjs` with `sign_in_required`, `consent_required`, and `challenge_required` for Google sign-in prompts, active consent buttons, `accounts.google.com`, and Google `/sorry` redirects. Blockers are checked again right before Enter, and a redirect after Enter makes the send `uncertain`. [#89](https://github.com/ironlegends/AgentBridge/pull/89)
- **Approvals client names:** Pending connection requests name the client as Codex, Claude or Antigravity, from the name it declares at registration or from Antigravity's callback, and as Client otherwise. Approvals and `agent-bridge oauth approve` mark a declared name as not verified. Clients registered earlier show Client until they register again. [#87](https://github.com/ironlegends/AgentBridge/pull/87)

- **W3C trace context:** A valid `traceparent` in request `params._meta` adds its `trace_id` to the [request audit and history](docs/MCP-MODERNIZATION.md#trace-context-sep-414). Extension tool calls receive a child `traceparent`. Only approved stdio extensions also receive valid `tracestate`. The bridge ignores `baggage`. Back up private history before downgrading to an older reader. [#111](https://github.com/ironlegends/AgentBridge/issues/111)

### Fixed

- Windows desktop builds verify tunnel downloads with the updated SHA-256 API.
- On Windows, scripts that capture `agent-bridge start` output can read the startup receipt while the local service keeps running.
- **Unix OAuth restarts** — After a clean stop, the OAuth writer releases its lock even if a child process is still starting. A running owner or an unexpected `running.lock` marker still blocks a second instance.

- Web dispatch now refuses a request containing `remoteAttempt` before assignment or delivery. This protects callers that require a supervised send while host qualification is pending. [Worker dispatch](docs/WEB-DISPATCH.md#supervised-remote-attempts)

- **Approvals request header wrapping:** Pending OAuth request headers now wrap long client IDs below the client name and inside the card on narrow desktop windows without horizontal overflow. [#87](https://github.com/ironlegends/AgentBridge/pull/87)

## [2.7.0] - 2026-12-08

Ships graphical packages for Windows x64, macOS Apple Silicon (ARM64), and Linux x64 (Ubuntu 24.04). See the signed [GitHub release](https://github.com/ironlegends/AgentBridge/releases/tag/v2.7.0) for published assets, checksums, and platform qualification evidence.

### Added

- **Cross-client mission assignment dispatch:** Any active MCP client can coordinate or receive mission subtasks over the standard mission tools, and Codex can also notify a filed ChatGPT or Gemini web conversation; Gemini dispatch verifies the requested model (Neon High by default, or opt-in Hydrogen High) and records it separately from UI substitution evidence and the server receipt. Workers can list their own invitations with `view: "invitations"` on `agent_bridge_mission_list`, advertised by foreground `stdio` and by the opt-in 46-tool `invitations` workstation edition (`agent-bridge manifest generate --edition invitations`); switching a workstation to that edition requires fresh OAuth consent. [#63](https://github.com/ironlegends/AgentBridge/pull/63), Refs [#56](https://github.com/ironlegends/AgentBridge/issues/56)
- **Late Gemini pickup recovery (opt-in):** When a Gemini worker acknowledges an assignment after the host stopped waiting, an opt-in recovery sends only the missing work stage to the original conversation, after checking the recorded timeout, the worker's authenticated pickup, and a reservation on that pickup's mission revision. A live run has not yet produced a terminal receipt through this path. [#64](https://github.com/ironlegends/AgentBridge/pull/64), Refs [#56](https://github.com/ironlegends/AgentBridge/issues/56)
- **Workspace `stdio` cancellation on Linux and macOS:** Foreground workspace `stdio` now exposes the owner-only mission and subtask cancellation operations on Linux and macOS, and Windows listings describe the cancellation they accept. The workspace still advertises 22 tools, and legacy `tools/list` responds faster. [#67](https://github.com/ironlegends/AgentBridge/pull/67)

### Changed

- **Clearer read-only `stdio` tool descriptions:** Separates whole-mission completion or cancellation from single-subtask updates, links invitation checks to acceptance, and states that the read-only workspace intentionally excludes source-file writes. Tool names, schemas and the sealed workstation catalogue stay unchanged. [#76](https://github.com/ironlegends/AgentBridge/pull/76)
- **Catalogue freshness documentation:** Clarifies MCP catalogue freshness and live permissions. [#65](https://github.com/ironlegends/AgentBridge/pull/65), Refs [#54](https://github.com/ironlegends/AgentBridge/issues/54)
- **Rust dependencies:** Updates `rmcp` to 3.12, `zip` to 9.9, `sha2` to 0.11.3, and `base64` to 0.23. [#75](https://github.com/ironlegends/AgentBridge/pull/75)

### Fixed

- **ChatGPT plugin registration:** OAuth metadata again advertises only `client_secret_post` and `client_secret_basic`. Since 2.5.0, ChatGPT registered new plugins as public clients and Agent Bridge refused them with `confidential_client_required`. Registration still accepts `none` from loopback clients that request it explicitly, as Claude Code and Codex do. Public clients that choose a method only from the advertised list no longer see `none` and must request it explicitly. [#82](https://github.com/ironlegends/AgentBridge/pull/82)
- **Recurring mission resume checkpoints:** A resumed scheduled mission's handoff now reads the three most recent `loop:` or `handoff:` checkpoints; previously, three later ordinary notes could hide them. [#66](https://github.com/ironlegends/AgentBridge/pull/66), Refs [#58](https://github.com/ironlegends/AgentBridge/issues/58)

[GitHub release](https://github.com/ironlegends/AgentBridge/releases/tag/v2.7.0) | [Release notes](docs/RELEASE-v2.7.0.md) | [Full comparison](https://github.com/ironlegends/AgentBridge/compare/v2.6.0...v2.7.0)

## [2.6.0] - 2026-12-03

Targets graphical packages for Windows x64, macOS Apple Silicon (ARM64), and Linux x64 (Ubuntu 24.04). See the signed [GitHub release](https://github.com/ironlegends/AgentBridge/releases/tag/v2.6.0) for published assets, checksums, and platform qualification evidence.

### Added

- **Local manifest CLI commands:** Adds `agent-bridge manifest generate` and `agent-bridge manifest check` to create `unified-v1.json` exclusively from an extracted release or validate an existing manifest read-only, verifying schema, directory disjointness, and bundle seals without starting a workstation. [#7](https://github.com/ironlegends/AgentBridge/issues/7)
- **Optional project read batches:** Adds opt-in `desktop_read_batch` (`read_batches: true` on `unified` or `code` catalogues, disabled by default) for up to 8 bounded project-relative read steps with per-step authorization, quota accounting, and redacted audits. Default 46-tool catalogue unchanged; enabling requires a new seal and fresh OAuth consent. [#61](https://github.com/ironlegends/AgentBridge/pull/61)

### Changed

- **Public Python CI checks:** Enforces development-only Ruff correctness rules and baseline-tracked `ty` static checks on `scripts/rust` packaging and CI scripts under Python 3.13; neither tool is a runtime or installer dependency. [#60](https://github.com/ironlegends/AgentBridge/pull/60)

### Removed

- **Optional remote desktop controller:** Removes the retired optional remote desktop controller and its associated desktop UI, configuration, and backend command paths. [#59](https://github.com/ironlegends/AgentBridge/pull/59)

[GitHub release](https://github.com/ironlegends/AgentBridge/releases/tag/v2.6.0) | [Release notes](docs/RELEASE-v2.6.0.md) | [Full comparison](https://github.com/ironlegends/AgentBridge/compare/v2.5.0...v2.6.0)

## [2.5.0] - 2026-12-02

Published for Windows x64, macOS Apple Silicon (ARM64), and Linux x64 (Ubuntu 24.04). See the release notes for platform qualification and signing tradeoffs.

### Added

- **Scheduled missions and approved code reviews:** Recurring missions and scheduled read-only source reviews, with operator approval and a durable local emergency stop. Selected Codex reviews require an operator-pinned, OpenAI-signed Windows executable and a compatible read-only handshake; the optional CLI is not required for gateway startup. Unresolved review intents are retained rather than automatically replayed.
- **Desktop Git changes and checkpoints:** Inspect redacted diffs, create private-ref checkpoints, restore confirmed files, and use profile-gated stage, commit, fast-forward push and `gh` pull request actions.
- **Generic OAuth MCP clients:** Connect compatible clients (Claude Code, Codex CLI, Cursor, VS Code, web connectors) through the generic `AI client` family, including public clients.
- **Managed Windows activation:** Activation, update, launch and rollback from signed local archives, with explicit local consent and SQLite schema checks.

### Changed

- Declare output schemas for all 22 foreground `stdio` tools.
- Update the Windows browser bundle pins to Node.js 26.14.0 LTS, playwright-core 1.65.2 and Chromium 159.0.8154.6 (Playwright revision 1255).
- Pin the Windows x64 WPF helper and its matching test fixture to self-contained .NET 10.0.15 LTS. The separate WinApp derivative retains NativeAOT/runtime 10.0.13.

### Security

- **OAuth:** Retain the local enrollment and consent boundary and PKCE `S256`, with rotating refresh tokens for generic public clients.
- **Git:** Require a current physical repository binding and restricted repository configuration. GitHub HTTPS can reuse an explicitly SHA-256-approved external GitHub CLI login; PR confirmation covers the mutable remote branch, not an immutable remote commit.
- The desktop dependency graph now uses cookie 0.18.3, the upstream fix for GHSA-8wcq-xq25-7fhm: private cookie nonces could repeat in processes that fork. The Windows x64 build does not fork.

[GitHub release](https://github.com/ironlegends/AgentBridge/releases/tag/v2.5.0) | [Release notes](docs/RELEASE-v2.5.0.md)

## [2.4.1] - 2026-11-28

### Fixed

- Give the Glama MCP image a fresh version so the directory release can use a build verified against the matching source revision.

[Release notes](docs/RELEASE-v2.4.1.md)

## [2.4.0] - 2026-11-28

### Added

- Mission Focus exposes ten initial tools for an explicitly selected mission. Members can search for authorized actions and call them with short-lived tickets.
- Signed actor contexts support key recovery and persist across gateway restarts.
- Mission owners can cancel missions and subtasks while preserving assignments, checkpoints, and history.
- The audit CLI summarizes MCP requests, payload bytes, duration, and recorded mutation replays by provider and catalogue.

### Changed

- SQLite schema 8 adds cancellation and signed actor records. Back up the schema-7 database before migration.

[Release notes](docs/RELEASE-v2.4.0.md)

## [2.3.3] - 2026-11-28

### Security

- OAuth extension discovery requires HTTPS when moving between origins. Local development can use HTTP on the same configured loopback scheme, host and port. [Change #40](https://github.com/ironlegends/AgentBridge/pull/40)

[Release notes](docs/RELEASE-v2.3.3.md)

## [2.3.2] - 2026-11-27

### Changed

- Foreground MCP discovery distinguishes reading a mission record, checking an invitation, appending a checkpoint and listing checkpoint history. The existing unified Windows workstation catalogue continues to expose the same 46 tools.

[Release notes](https://github.com/ironlegends/AgentBridge/releases/tag/v2.3.2)

## [2.3.1] - 2026-11-27

### Changed

- The foreground workspace now tells MCP clients whether project files are writable, how temporary artifacts differ from project files, and which mission tools record or read progress. Existing Windows workstation tool definitions are unchanged.

### Security

- The desktop GTK3 dependency graph now uses the upstream fix for GHSA-wrw7-89jp-8q8g, backported to the pinned glib 0.18.5 crate. The Windows x64 binary does not link glib.

## [2.3.0] - 2026-11-27

### Added

- **Agent coordination and visibility:** The Windows desktop adds mission handoff and redacted audit history; session status is computed in Rust.
- **Specialized MCP catalogues:** Five optional startup views let operators select a smaller overlapping tool set. The default workstation exposes 46 tools and the foreground workspace exposes 22.
- **Documentary skills and extension results:** Operators can import and revoke skills and filter, mask, and cache approved extension reads. Optional locally approved revision checks extend the workstation catalogue.

### Changed

- **Tool discovery and compatibility:** Tool and parameter descriptions are clearer. Selecting an updated or optional catalogue requires fresh OAuth consent; the previous catalogue remains selectable. [#32](https://github.com/ironlegends/AgentBridge/pull/32), [#33](https://github.com/ironlegends/AgentBridge/pull/33)
- **Desktop and browser:** Pointer/touch setup and updated bundled Playwright 1.65.1/Chromium.
- **Dependencies:** Dependabot tracks Rust, browser worker, and GitHub Actions dependencies. [#21](https://github.com/ironlegends/AgentBridge/pull/21), [#24](https://github.com/ironlegends/AgentBridge/pull/24), [#34](https://github.com/ironlegends/AgentBridge/pull/34), [#35](https://github.com/ironlegends/AgentBridge/pull/35)

[Release notes](https://github.com/ironlegends/AgentBridge/releases/tag/v2.3.0) | [Technical notes](docs/RELEASE-v2.3.0.md) | [Full comparison](https://github.com/ironlegends/AgentBridge/compare/v2.2.0...v2.3.0)

## [2.2.0] - 2026-11-27

### Added

- **Session visibility:** The Sessions page displays admitted clients, missions, process labels and recent successful tool calls through a bounded Rust-computed snapshot.
- **CLI attachment:** Optional session-view attachment for local CLI transports and best-effort mission last-seen tracking.

### Changed

- **Desktop navigation:** A simpler interface presents the four access profiles and dedicated Sessions, Approvals and Settings pages. The unified 46-tool catalogue and existing grants remain unchanged. [#20](https://github.com/ironlegends/AgentBridge/pull/20)

[Release notes](https://github.com/ironlegends/AgentBridge/releases/tag/v2.2.0) | [Technical notes](docs/RELEASE-v2.2.0.md) | [Full comparison](https://github.com/ironlegends/AgentBridge/compare/v2.1.0...v2.2.0)

## [2.1.0] - 2026-11-26

### Changed

- **Stable promotion:** Publishes the qualified Windows x64 portable release after the 2.1.0 alpha, beta and release candidate. Modern and legacy MCP compatibility, extension management and request diagnostics are retained. The 46-tool catalogue and documented 2.0 public API remain compatible. [#19](https://github.com/ironlegends/AgentBridge/pull/19)

### Deprecated

- **Browser-based Microsoft Learn reader:** Existing options remain available in 2.x and are reserved for removal in 3.0.0.

[Release notes](https://github.com/ironlegends/AgentBridge/releases/tag/v2.1.0) | [Technical notes](docs/RELEASE-v2.1.0.md) | [Full comparison](https://github.com/ironlegends/AgentBridge/compare/v2.0.0...v2.1.0)

## [2.1.0-rc.1] - 2026-11-26

### Changed

- **Release candidate:** Publishes the Windows x64 candidate for workstation qualification before stable promotion. [#18](https://github.com/ironlegends/AgentBridge/pull/18)

[Prerelease notes](https://github.com/ironlegends/AgentBridge/releases/tag/v2.1.0-rc.1)

## [2.1.0-beta.1] - 2026-11-26

### Added

- **Desktop diagnostics:** Settings exposes the bounded MCP request audit. [#17](https://github.com/ironlegends/AgentBridge/pull/17)

[Prerelease notes](https://github.com/ironlegends/AgentBridge/releases/tag/v2.1.0-beta.1)

## [2.1.0-alpha.1] - 2026-11-26

### Added

- **Protocol compatibility:** Supports MCP 2026-07-28 discovery and the legacy initialization handshake.
- **External MCP extensions:** Streamable HTTP and stdio, profile-aware approvals, grouped imports and bounded session reuse.
- **Diagnostics and recovery:** Redacted request audit and release of stuck mission subtasks.

### Changed

- **Distribution:** Aligned CLI and desktop versioning, release-channel reporting and reproducibility. [#16](https://github.com/ironlegends/AgentBridge/pull/16)

[Prerelease notes](https://github.com/ironlegends/AgentBridge/releases/tag/v2.1.0-alpha.1)

## [2.0.0] - 2026-11-25

### Added

- **Windows portable desktop:** First stable Windows 10/11 x64 release with a native Tauri application and unified Rust MCP workstation.
- **Unified 46-tool catalogue:** Mission, desktop and diagnostic capabilities in one owner-controlled OAuth-bound catalogue.
- **Local operator controls:** Live access profiles within the startup ceiling, explicitly enabled direct process sessions, qualified isolated browser automation and optional Secure MCP Tunnel supervision.

[Release notes](https://github.com/ironlegends/AgentBridge/releases/tag/v2.0.0) | [Technical notes](docs/RELEASE-v2.0.0.md)
