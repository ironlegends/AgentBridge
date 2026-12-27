# Bounded Schedules and Approved Codex Code Reviews

Agent Bridge supports bounded recurring schedules inside the existing workstation runtime (`RuntimeAutomation`) paired with native-only, operator-approved read-only Codex Rust source reviews (`LocalAgentManager` and `MaintenanceReviewExecutor`).

This feature does **not** add new MCP tools, expose an arbitrary agent launcher, inject credentials, or invoke a shell. The public unified MCP catalogue remains unchanged at **46 tools**.

---

## 1. Private Operator Configuration

All schedule definitions, agent definitions, and persisted scheduler state live exclusively inside the operator-private settings directory (never inside the agent-writable workspace or repository):

- `<settings>/schedules.json` (read-only by runtime)
- `<settings>/agents.json` (read-only by runtime)
- `<settings>/schedules.state.json` (runtime-owned atomic state via `write_operator_setting_state`, up to 128 KiB for both the existing file and its replacement)
- `<settings>/agent-reviews.state.json` (runtime-owned, versioned, bounded redacted intent/cleanup ledger; fixed local-only storage target)

Initialize and validate locally while the workstation is stopped:

```powershell
agent-bridge settings init <private-directory>
agent-bridge agents init <private-directory>
agent-bridge agents review-home <private-directory> <definition-name>
agent-bridge agents validate <private-directory> <workspace>
```

- `agents init` creates a new empty `agents.json` (`max_concurrent: 1`) and refuses to overwrite an existing file.
- `agents review-home` provisions an isolated directory tree under `<settings>/agent-review/<definition-name>/` (`codex`, `work`, `profile`, `appdata`, `localappdata`, `temp`). The operator signs in separately inside the dedicated `CODEX_HOME`. Bridge checks only the metadata of a physical, single-link `auth.json`; it never reads or copies personal profiles or credentials. After the Job exits and Bridge saves its terminal receipt, Bridge empties the six pinned directories without following links, keeping only `codex/auth.json`. A failed receipt write skips that reset. If generated files remain after a failure or crash, the next launch refuses the dirty home (`AGENT_CODEX_HOME_NOT_CLEAN`). Stop Bridge before removing leftovers and keep `codex/auth.json`.
- `agents validate` verifies the catalogue schema, executable pins and Windows Authenticode publisher without launching Codex or starting inference. Its `codex_binary_validation` result reports binary and signature checks separately from the untested app-server handshake; it is diagnostic, not a launch ticket.

### Updating Codex (operator only)

With Bridge stopped, the operator obtains or updates the official native Windows Codex CLI. Select the actual `codex.exe` at an absolute physical path outside the agent-writable workspace and private settings, not a shim or PATH lookup. Its installation directory is not required to follow a package layout. Compute the exact binary hash (for example, `Get-FileHash -Algorithm SHA256 -LiteralPath <absolute-codex.exe-path>`), review the assignment, source pins, model, effort and arguments again, and explicitly update the corresponding `executable` and `sha256` fields in the protected `agents.json`. Run `agents validate` and re-establish the catalogue seal and schedule approvals as required before restarting. Bridge does not edit operator approvals, install packages, or automatically accept replacement binaries.

At explicit validation and on use of a selected definition, Bridge verifies the approved path and SHA-256 from the physically pinned image and validates that same opened image with Windows Authenticode (signer subject common name and organization both `OpenAI OpCo, LLC`). Windows certificate-chain and revocation checks still apply. No package registry, manifest layout, or required release number is involved. Missing or replaced binaries and invalid signatures refuse the selected review; the ordinary gateway and other approved reviews do not depend on that executable. Bridge neither updates nor launches Codex as part of gateway initialization. A separately admitted scheduled or manual review still requires the existing strict read-only app-server protocol gates before source is sent. The receipt's `cli_version`, when present, is bounded thread-reported metadata, not proof of a release or an admission condition.

Runtime `launch_available` and per-definition `can_start` report supervisor/profile or assignment eligibility, not executable or protocol qualification. `launch_validation: "on_use"` and runtime `pin_validation: "not_checked"` distinguish this from explicit validation; actual preparation and launch still check the selected definition.

### Catalogue & Schedule Limits

- **`agents.json`**: `version: 1`, `max_concurrent` (`1..=16`), up to 32 definitions. Each approved Codex review entry requires:
  - `approved: true`, `max_concurrent: 1`, lowercase identifier (`<= 64` chars)
  - Exact operator-approved absolute physical `codex.exe` path and its lowercase SHA-256; no release or binary hash is compiled into Bridge.
  - Exact arguments `["app-server", "--stdio"]` (no shell, URLs, tokens, or interpolation)
  - `maintenance: { "mission_id": "mis_...", "subtask_id": "sub_...", "source_review": { "files": [...] } }`
  - `1..=8` unique relative `.rs` paths (`<= 64 KiB` total, physical single-link files without context tokens)
  - Unique `(mission_id, subtask_id)` pairs across the catalogue
- **`schedules.json`**: `version: 1`, `max_concurrent` (`1..=16`), strict schema (`deny_unknown_fields`). Supports `every_minutes`, `daily_utc`, or `weekly_utc`, `missed_policy` (`skip` or `run_once_on_start`), `loop_limits`, and target (`existing_mission: { mission_id, subtask_id }` or `mission_template`).
- Handoffs inspect at most 20 subtask states, ordered by the latest event for each subtask, oldest first. Cancelled subtasks count toward that limit and appear in neither the open list nor the completed count. Any additional state marks the handoff as truncated.
- Recurring handoffs retain up to the newest three summaries beginning with the exact case-sensitive prefixes `loop:` or `handoff:`, in descending revision order, regardless of later ordinary notes. Each summary remains capped at 96 characters and the handoff at 4,096 bytes; ordinary notes are excluded and mission/subtask states remain authoritative.

---

## 2. Mandatory Review & Security Gates

Every scheduled or manual Codex review run must satisfy all gates before and during execution:

1. **Existing mission & subtask only**: `MaintenanceReviewExecutor` executes only `existing_mission` schedules matching the exact `mission_id` and `subtask_id` configured in `agents.json`. Fresh `mission_template` schedules are refused (`AGENT_MAINTENANCE_TEMPLATE_REFUSED` or `AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED`) before any mission, context, or subtask is created.
2. **Native consent & explicit mission grants (no auto-grant)**:
   - An attached mission member records a revision-bound `handoff: desktop-copy` checkpoint.
   - Native operator `prepare` creates the private worker context in memory and exposes only its public `context_id`.
   - The mission owner explicitly grants mission membership to that `context_id`.
   - Native operator `attach` accepts the existing invitation (`attached` member).
   - The mission owner explicitly assigns the target `subtask_id` (`status == "pending"`).
3. **Profile ceiling & live profile**: Both the startup ceiling and the live active profile must be `Full Control` or `Fully Unlocked`. Lowering the live profile immediately triggers `ProfileControl` revocation and stops active owned runs. A request for an existing mission that exceeds the active profile is refused before it claims a schedule slot.
4. **Durable intent & read-only protocol**:
   - Before spawning `codex.exe`, Bridge atomically persists an unresolved review record keyed by the approved subtask ID, then commits the existing durable `in_progress` update keyed by `codex-review-<subtask_id>`. Both must succeed. Older databases with the same intent key refuse another launch even without a new ledger record.
   - Scheduled admission carries an internal profile/stop generation and monotonic plus schedule-clock deadline, not native request fields. Slow image/signature/source qualification happens before final admission. Spawn and every private stdin write, including each partial source-bearing frame continuation, recheck the generation, stop state, deadline, exact membership/assignment/revision and live profile under the shared Core and admission gates. Nonblocking pipe writes never wait for capacity with the Core lock held.
   - `codex.exe` runs inside a hidden Windows Job (`OwnedChild`) with minimal environment, isolated empty `cwd`, `-c sandbox_mode="read-only"`, `-c approval_policy="never"`, `-c web_search="disabled"`, `mcp_servers={}`, `plugins={}`, disabled tools/shell features, ephemeral thread, and a closed structured JSON findings schema (`file`, `line`, `severity`, `category`, max 12 findings, no raw source text or model prose stored in receipts).
5. **Stop, cleanup confirmation, and no automatic relaunch**:
   - Global emergency stop (`emergency_stop` / native `stop_all`) shares a generation-local cancellation fence and the durable SQLite `scheduler_control` stop bit, including when schedules are absent. The scheduler reconciles prior stopped state on startup; only explicit local `resume_schedules` may clear the global bit, and a still-set legacy stop remains a refusal. Resume clears an existing `schedules.state.json` stop bit even without a schedule catalogue, without creating state for a never-configured scheduler. A stop request closes new admission before waiting for the transition gate. A failed persistence/cleanup request is not a confirmed stop; the in-process fence remains closed, and the operator must retry/reconcile before restart. Profile revocation, individual run stop, and ordinary shutdown do not clear or set the durable global bit.
   - Stop, shutdown, deadline exhaustion, or profile change fences further source writes and requests owned Job termination. Lifecycle shutdown signals without waiting for Core, a stop transition, or a final effect; an already admitted effect remains owned until it returns. The final spawn and each nonblocking pipe chunk retain their authorization gates, and cleanup still waits for admitted work. A successful cleanup receipt is recorded only after the root and descendants are confirmed gone. The private ledger stores only mission/subtask/run identifiers, revision, closed status, cleanup confirmation and optional exit code (no source, actor handles, provider prose, or credentials). Unresolved intent remains unresolved across restart; no missing process or lost acknowledgement proves cleanup. Failed terminal persistence blocks fresh launches and is retried without replaying the mission mutation or source dispatch.
   - The ledger retains up to 256 subtask records without silent eviction. Its absence is backward compatible; malformed state disables the optional review supervisor and refuses qualified completion verification, not ordinary gateway startup. A retained intent or the historical mission operation prevents another launch of the same subtask, even after reassignment or catalogue renaming. A qualified subtask's completed Core status is not accepted if its exact mission/subtask has an unresolved durable review receipt or an old manager intent without a cleanup ledger. A manually completed subtask without such intent remains valid. Reconcile uncertain work explicitly; use a newly approved subtask for a different review. The bounded structured findings remain in the existing mission summary, not the private ledger.
6. **Operator surfaces**:
   - `GET /api/automation` and `POST /api/automation/action` (`enable`, `disable`, `run_now`, `emergency_stop`, `resume_schedules`) require authenticated local operator headers.
   - Native `OperatorRead::Sessions` includes the attached operator `local_agents` snapshot alongside automation loop observations. The legacy authenticated `GET /api/sessions` handler shares the snapshot logic; a detached session view has no attached agent manager.
   - In **Missions** on a native Windows workstation, select **Prepare context** after the checkpoint. Give the displayed public context ID to the mission owner. After invitation, choose **Accept invitation**. After assignment, choose **Start review**. Check activity age, receipt or cleanup state. **Stop review** targets the displayed run. Emergency stop also blocks schedules.
   - The native IPC command `local_agent_action` binds each action to the displayed workstation generation. `OperatorWrite::LocalAgents` is unavailable over loopback HTTP and OAuth MCP.

---

## 3. Remaining Qualification Gaps

- **Live Codex CLI qualification**: The deterministic `agent_bridge_process_fixture` (`app-server`) uses a synthetic process identity, not evidence of an official CLI or remote inference. On 2026-12-16 the signed Windows CLI 0.177.1 ran on Windows 11 Home against a real dedicated login home. That run exercised a manual start, a second run, stopping a live run, a scheduled `run_now`, the restart refusal and the emergency stop. The account had no remaining quota, so Codex sent a usage-limit `error` notification, which Bridge refuses as `protocol_refused`. A completed review with remote inference is still unverified. An incompatible handshake refuses the review.
- **CLI compatibility**. Bridge checks up to eight feature pages. A required feature must appear once and be off. Repeated cursors stop the review. The signed Windows CLI 0.177.1 reported `unified_exec` enabled despite the requested setting. [Its managed feature resolution](https://github.com/openai/codex/blob/rust-v0.177.1/codex-rs/core/src/config/managed_features.rs#L194-L205) explains this behavior. Bridge refuses that configuration before sending any source. A machine-wide managed `requirements.toml` with `[features] unified_exec = false` made that CLI report the feature off.
- **Restart scope**. The scheduler can catch up one missed run while the worker remains attached. Restarting the workstation drops private context handles. Reconcile any unresolved run first. With no private context, a catch-up records `AGENT_PREPARATION_REQUIRED` and consumes that slot. The checkpoint and assignment stay intact. Prepare a new context and repeat the grant and assignment steps. A context without an invitation returns `AGENT_INVITATION_REQUIRED`. Loop limits apply to each run.
- **Unix platform support**. Process supervision and isolated directory pinning require Windows. On macOS and Linux, **Missions** shows `AGENT_PLATFORM_UNQUALIFIED` for a current native Codex review catalogue without offering review actions. A schedule targeting a pending subtask records that code in `last_result.reason` when it reaches this check. Earlier refusals such as an insufficient profile still take precedence. The scheduler emergency stop remains available.
