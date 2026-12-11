---
name: agent-bridge-web-dispatch
description: Assign and receive mission subtasks from an active MCP client. Optionally notify a filed ChatGPT Web or Gemini Web thread from Codex and read the worker's durable receipt.
---

# Agent Bridge Web Dispatch

For a web, CLI, IDE, or custom MCP host, use the [portable coordinator and worker example](../../docs/WEB-DISPATCH.md#use-the-portable-module). Its only dependency is the client's existing MCP connection. The Codex-specific examples below also send a prompt to an existing web conversation.

## Load in `functions.exec`

Run this once in `functions.exec` from a trusted checkout. Set `workdir` to its absolute path.

```js
const file = await tools.exec_command({
  cmd: "Get-Content -LiteralPath 'skills/agent-bridge-web-dispatch/dispatch.js' -Raw -Encoding UTF8 | ConvertTo-Json -Compress",
  workdir: "C:/src/AgentBridge",
  max_output_tokens: 20000,
});
if (file.exit_code !== 0) throw new Error("Could not load the local dispatch skill");
store("agentBridgeDispatch", JSON.parse(file.output));
```

Start each invocation below with `const dispatch = eval(load("agentBridgeDispatch"));` to load this local source.

## Invocation

Existing single-prompt dispatch (`mode: "single"`, default when omitted) is preserved for compatibility.

### Supervised remote attempts

Keep the `remoteAttempt` property present when the caller requires supervision. This dispatcher refuses the request before obtaining an actor handle, assigning a subtask, or contacting ChatGPT or Gemini. An options object returns `refused_remote_binding`. Passing `remoteAttempt: undefined` returns `refused_remote_options`. Treat either refusal as terminal for this invocation. Removing the property selects ordinary dispatch.

See [the host requirements for supervised delivery](../../docs/WEB-DISPATCH.md#supervised-remote-attempts).

### ChatGPT Web (`mcp__codex_app__send_message_to_thread`)

```js
const result = await dispatch(
  {
    actorContextHandle: coordinatorHandle, // or getActorContextHandle: () => coordinatorHandle
    missionId: "mis_...",
    subtaskId: "sub_...",
    assigneeContextId: "ctx_...",
    provider: "chatgpt",
    chatgpt: {
      threadId: "<thread-id>",
      connectorId: "<operatorConnector>",
    },
    // optional: mode ("single" | "two_stage"), ifRevision, idempotencyKey, pollAttempts (default 4), pollIntervalMs (default 2000), maxConcurrentPerProvider (default 1, max 4)
  },
  tools,
);
```

Sends `{ threadId, prompt }` prefixed with `@Agent Bridge Workstation [$agent-bridge](app://<operatorConnector>)`. Returned transport error objects or plain-text rate-limit/error responses are treated as `uncertain` (`send_failed_or_uncertain`) rather than `submitted`.

### Gemini Web (`mcp__node_repl__js` + `gemini.mjs`)

`browserId` defaults to `"iab"`. Operators may explicitly pass `browserId: "chrome"` to use an already-claimed Chrome tab matching the exact `tabId` and conversation `threadUrl` (`https://gemini.google.com/app/...` or `https://gemini.google.com/u/<n>/app/...`) with the requested model verified (`gemini.requestedModel`: `"neon_high"` default, or opt-in `"hydrogen_high"` for authentic on-demand Hydrogen High threads; verifies selected family and High effort before sending). Never creates or claims a personal tab implicitly, and never switches model families.

```js
const result = await dispatch(
  {
    actorContextHandle: coordinatorHandle,
    missionId: "mis_...",
    subtaskId: "sub_...",
    assigneeContextId: "ctx_...",
    provider: "gemini",
    gemini: {
      tabId: "<existing-tab-id>",
      threadUrl: "https://gemini.google.com/app/...",
      modulePath: "C:/path/to/skills/agent-bridge-web-dispatch/gemini.mjs",
      browserId: "iab", // or explicit "chrome"
      // requestedModel: "neon_high", // optional: "neon_high" (default) or "hydrogen_high"
      browserClientPath: "C:/.../plugins/.../browser/.../scripts/browser-client.mjs", // needed only if the browser runtime is not initialized
    },
  },
  tools,
);
```

In `"chrome"` mode, `gemini.mjs` selects the genuine connector chip via the native keyboard sequence on an empty composer (`ax.typeText(idx, '@')` -> wait `menuitem` -> `ax.typeText(null, 'Agent Bridge')` -> wait exact `Agent Bridge Workstation` `menuitem` -> `pressKey(null, 'Enter')` -> verify chip -> `ax.typeText(null, singleLineMessage)` -> verify chip + body + marker -> `pressKey(null, 'Enter')`), while refusing active user drafts (`draft_present`) and waiting boundedly when a stop button (`"Interrompre la réponse"`, `"Arrêter ..."`, `"Stop ..."`) is active (`responseIdleTimeoutMs`, default `0` for `single` / Stage 1 and `45000` for `two_stage` Stage 2). When `responseIdleTimeoutMs > 0` or `restoreNeonHigh: true`, `dispatch.js` passes `timeout_ms` to `mcp__node_repl__js` so the 30s default Node tool timeout is not exceeded.

### Opt-in Two-Stage Receipt-Gated Dispatch (`mode: "two_stage"`)

Pass `mode: "two_stage"` on a single host invocation to gate work execution on an authentic server `in_progress` receipt before asking the worker to read the goal and report a terminal state. In `two_stage` + `"chrome"`, you may also opt into `gemini.restoreNeonHigh: true` (Neon-only; rejected before assignment if combined with `requestedModel: "hydrogen_high"`) to restore **Neon High** effort if Gemini resets an already-selected idle **4 Neon** conversation to lower effort (never switches model families; legacy default still refuses `wrong_model`):

```js
const result = await dispatch(
  {
    actorContextHandle: coordinatorHandle,
    missionId: "mis_...",
    subtaskId: "sub_...",
    assigneeContextId: "ctx_...",
    provider: "gemini",
    mode: "two_stage",
    pollIntervalMs: 2000,
    inProgressPollAttempts: 15,
    completionPollAttempts: 30,
    gemini: {
      tabId: "<existing-claimed-chrome-tab-id>",
      threadUrl: "https://gemini.google.com/app/...",
      modulePath: "C:/path/to/skills/agent-bridge-web-dispatch/gemini.mjs",
      browserId: "chrome",
      responseIdleTimeoutMs: 45000,
      restoreNeonHigh: true,
    },
  },
  tools,
);
```

Stage flow in `two_stage`:
1. **Assign:** Atomically assigns an unassigned `pending` subtask (`replayed === false`). Existing assignments or replays (`polled_existing_assignment` / `polled_replayed_assignment`) poll only and send zero prompts.
2. **Stage 1 (`start`):** Sends `[ab-dispatch:v2:start:<subtaskId>:r<rev>]` (short local workstation prompt for Gemini; existing French prompt unchanged for ChatGPT) asking the worker ONLY to call `agent_bridge_mission_subtask_update` with `status: "in_progress"`, `if_revision`, and `idempotency_key: "ab56-start:<subtaskId>:r<rev>"`.
3. **Receipt Gate:** Polls `agent_bridge_mission_subtask_list` up to `inProgressPollAttempts`. For Gemini, records the Stage 1 turn's UI model evidence (up to 15 s) and then re-reads the subtask once, without delay or retry, both when the polls saw `in_progress` and when they timed out. A pickup during that observation therefore continues to Stage 2 exactly like a normal pass, and a timeout records the fresh state. If that single re-read fails after a timeout, the timeout is kept with the last known state and `error` set, and nothing is sent (mutations occurring later while Stage 2 idle-waits or sends remain a cross-system race). Proceeds to Stage 2 **only** when `status === "in_progress"`, `assignee_context_id === assigneeContextId`, and `revision === assigned.revision + 1`. If an initial observation skipped pickup, an early terminal `completed` or `blocked` receipt for `assigneeContextId` is accepted **only** at `revision === assigned.revision + 2` (any other revision returns `stopped_rival_change`) without sending Stage 2. Any timeout (`timed_out_waiting_in_progress`), send failure/uncertainty, cancellation (`stopped_cancelled`), owner release (`stopped_owner_released`), assignee change (`stopped_assignee_changed`), rival mutation (`stopped_rival_change`), early terminal state (`completed`/`blocked`), or poll error (`receipt_poll_failed`) stops immediately without sending Stage 2.
4. **Stage 2 (`work`):** Sends `[ab-dispatch:v2:work:<subtaskId>:r<inProgressRev>]` with fresh `if_revision` and `idempotency_key: "ab56-finish:<subtaskId>:r<inProgressRev>"`, instructing the worker to read the goal and report `"completed"` or `"blocked"`.
5. **Terminal Wait:** Polls up to `completionPollAttempts` until `completed` or `blocked` for `assigneeContextId` at exact `revision === inProgressRev + 1` (any other revision returns `stopped_rival_change`), or stops cleanly on `timed_out_waiting_terminal`, cancellation, owner release, assignee change, rival mutation, or poll error — returning the accurate last state without resending.

### Opt-in Gemini Stage 2 Recovery (`recoverWorkStage: true`)

Normal replay remains poll-only (`polled_existing_assignment`). Pass `recoverWorkStage: true` (restricted to `provider: "gemini"`, `mode: "two_stage"`) to resume Stage 2 (`work`) at most once when Stage 1 timed out (`timed_out_waiting_in_progress`) and the worker later moved the subtask to `in_progress`:

```js
const resumed = await dispatch({
  actorContextHandle: coordinatorHandle, missionId: "mis_...", subtaskId: "sub_...", assigneeContextId: "ctx_...",
  provider: "gemini", mode: "two_stage", recoverWorkStage: true,
  gemini: { tabId: "<current-tab-id-on-same-threadUrl>", threadUrl: "https://gemini.google.com/app/...", modulePath: "C:/path/to/skills/agent-bridge-web-dispatch/gemini.mjs", browserId: "chrome" },
}, tools);
```

- **Bounded eligibility:** Requires `in_progress` (`revision >= 3`), a single Stage 1 `start` checkpoint (`submitted` + `thread_hash`) strictly predating `subtask.mission_revision`, a single later `timed_out_waiting_in_progress` final checkpoint for the assigned revision (before or after the pickup: a timeout written right after the pickup still records `pending`), no `work`/claim record or other final checkpoint, thread verification (`verifyGeminiRecoveryThread`: matching SHA-256 of canonical thread ID, START user turn present, WORK absent; no raw URLs/tab IDs in checkpoints), and a single compare-and-swap `agent_bridge_mission_checkpoint` using `if_revision` set to the later of `subtask.mission_revision` and the timeout checkpoint's revision, both read from the server (never recomputed). The claim therefore succeeds only if the mission has not changed since the checkpoint list was read, so a second recovery always sees the first claim. Older unbound attempts or subsequent unrelated mission changes decline automatic delivery (`refused_recovery_ineligible` / `refused_recovery_claim`) for manual reconciliation.
- **Same thread URL:** `gemini.threadUrl` must be identical to the URL the tab currently shows, including any `/u/<n>/` account segment; the same conversation under another URL form refuses before sending. Pass the URL read from the tab, not a rewritten one.
- **Single use:** The claim checkpoint is written before the Stage 2 send, so a `blocked_before_work_send` during recovery (for example a quota notice visible before Enter) consumes the recovery although nothing was sent; reconcile manually.

## Invariants & Honest Limitations

- **Handle isolation:** `actor_context_handle` is passed only to authorized Agent Bridge mission calls; never placed in prompts, `node_repl` payloads, or return values, and scrubbed from error strings. No coordinator impersonation (`subtask_update` is never called by the dispatcher).
- **Single atomic claim:** Only a genuine first assignment (`agent_bridge_mission_subtask_assign` returning `replayed === false` on a previously unassigned `pending` subtask) sends.
- **No reassign, no auto-resend:**
  - Already assigned to another context -> refuses (`refused_assigned_to_other`).
  - Already assigned to `assigneeContextId` or `replayed === true` -> polls server readback only (`polled_existing_assignment` / `polled_replayed_assignment`).
  - **Limitation:** Normal retries never auto-resend. Only the explicit Gemini `two_stage` `recoverWorkStage: true` path above resumes Stage 2 once after a recorded `timed_out_waiting_in_progress` and later `in_progress` pickup; crash/transport ambiguities or unknown attempts still require manual inspection and reconciliation.
- **No arbitrary goal in prompt:** Prompts include only stage markers, IDs, observed revision, short operation key, and instructions to fetch the goal via `agent_bridge_mission_subtask_list`.
- **No new tools or server changes:** Preserves the 46-tool unified MCP catalogue, OAuth grants, SQLite schema, ChatGPT, and generic MCP clients.
- **Failure classes:** Replies set `failureClass` on send failures and receipt timeouts (Gemini reports `sign_in_required`, `consent_required`, `challenge_required`, and `quota_exceeded`). Gemini `quota` comes from a visible quota notice in an alert, status or snackbar outside the conversation (`not_sent` before Enter, `uncertain` after an unconfirmed Enter), or from a `two_stage` receipt timeout whose own stage-marker turn answered with a quota notice (`uiModelEvidence.<stage>.quotaNotice: true`); notices in earlier turns or in the prompt text never count. The English and French patterns live in `GEMINI_QUOTA_NOTICE_PATTERNS` in `gemini.mjs`; the marker turn, which can hold model prose or tool output, uses only the stricter possessive `GEMINI_TURN_QUOTA_NOTICE_PATTERNS` ("You've reached your … limit", "Vous avez atteint votre … limite"); they come from known or expected wording and are not yet verified against the live Gemini interface, so an unrecognized notice still reports `provider_error` or `inactivity`. On `sign_in`, `consent`, `challenge`, or `quota`, stop sending to that provider and let the operator act; the module never clicks sign-in, consent, challenge, offer or upgrade controls. See [Failure classes, stops and handoff](../../docs/WEB-DISPATCH.md#failure-classes-stops-and-handoff).
- **Provider concurrency:** `maxConcurrentPerProvider` (default `1`, max `4`) limits concurrent in-flight dispatches per provider among dispatches that share one `globalThis` and returns `refused_provider_busy` before any MCP call when busy or when the same `subtaskId` is already in flight. Separate invocations that do not share `globalThis` are not coordinated.

## Server Receipts & Provenance

If a delivery checkpoint cannot be saved, the result includes `checkpointError`. Inspect the existing thread and task before any further delivery.

Never treat chat output as a receipt. Acceptance comes only from `agent_bridge_mission_subtask_list` (`subtask.status` + `subtask.assignee_context_id` + `subtask.revision`):

- `pending` + matching assignee -> `pending_unacknowledged` (not yet started).
- `in_progress` + matching assignee -> `server_in_progress`.
- `completed` + matching assignee -> `server_completed`.
- `blocked` -> `server_blocked_assigned` (assignee kept) or `server_blocked_unassigned` (owner-released).
- `cancelled` -> `server_cancelled`.

For Gemini `two_stage`, immediate delivery checkpoints (`stage: "start"` / `"work"`) are preserved unchanged, and one final compact `agent_bridge_mission_checkpoint` (`phase: "final"`) plus the dispatch result record three facts separately using fixed normalized attributes only (never conversation text, account data, or an invisible serving model):

- `modelRequested` / `model_requested`: `"Gemini Neon High"` (default `neon_high`) or `"Gemini Hydrogen High"` (opt-in `hydrogen_high`).
- `uiModelEvidence` / `ui_model_evidence`: `{ start, work }` scoped to each unique `.conversation-container` matching the stage marker in `:scope > user-query`, inspecting only visible fixed provider text in `:scope > model-response-disclaimers` outside `model-response-content` (`unknown` when markup is absent or unidentifiable). `substitution` is `"explicit_fallback_banner"` **only** when an explicit different-model sentence appears (`"Un autre modèle a été utilisé pour cette réponse..."`); `demandNotice` (`"Pro est actuellement très demandé"`) and `subsequentSelector` (recorded only when the matched turn is still the last turn) never confirm substitution on their own. `quotaNotice` (`true`, `false`, or `"unknown"`) reports whether the visible `:scope > model-response` or disclaimer of that same turn is a Gemini quota notice; only this normalized attribute is stored, never the notice text.
- `receiptState` and `subtask` (`subtask_id`, `receipt_state`, `status`, `revision`): durable workstation subtask receipt from `agent_bridge_mission_subtask_list`. Prior-turn banners, chat prose, history, model attribution, timeouts, and plain submission never count as authenticated completion.

**Provenance limit:** `MissionSubtask` has no `updated_by` or actor-provenance field in the schema (`subtask_id`, `mission_id`, `goal`, `assignee_context_id`, `status`, `summary`, `release_reason`, `revision`, `created_revision`, `mission_revision`, `created_at`, `updated_at`). The Rust server enforces actor authorization per transition (`in_progress`/`completed` require the assigned context; `cancelled` requires the owner; `blocked` allows either assignee or owner release), so do not claim an unrecorded actor field from readback.
