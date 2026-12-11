# Worker handoff across MCP clients

## Handoff from any active MCP client

The coordinator and worker may use different software. Give each its own actor and connect both to the same Agent Bridge mission store. For simultaneous clients, connect both to a single running gateway. Independent `stdio` processes each own their boot and cannot concurrently open the same SQLite database.

| Who | MCP call | Evidence |
| --- | --- | --- |
| Coordinator | `agent_bridge_mission_grant` with the worker's public context ID | The worker is invited. Share the public mission ID with the worker on 2.6.0. |
| Worker | `agent_bridge_mission_observe`, then `agent_bridge_mission_attach` with the observed revision | The worker is attached. |
| Coordinator | `agent_bridge_mission_subtask_create`, then `agent_bridge_mission_subtask_assign` with the subtask revision | The pending task names the worker. Reuse the assignment's idempotency key for an identical retry. |
| Worker | Page `agent_bridge_mission_subtask_list` using `next_after_created_revision`. Select its own pending task and call `agent_bridge_mission_subtask_update` with `in_progress`. | A successful fresh transition claims the task. Reconcile an existing in-progress task before repeating any work. |
| Worker and coordinator | The worker performs the task and updates it to `completed` with a summary and current revision. The coordinator calls `agent_bridge_mission_subtask_list` with the subtask ID. | The coordinator sees the stored assignee, final status, summary, and revision. |

Two independent generic clients exercised these calls on the 2.6.0 binary. Two successive stdio clients read a fixture README and returned its contents. Two simultaneous clients on one loopback HTTP gateway read its status. Both runs returned a matching revision-4 completion and suppressed a duplicate assignment. These runs exercise the common MCP contract. Product-specific results are recorded separately in [issue #56](https://github.com/ironlegends/AgentBridge/issues/56).

### Find an invitation

Check the input schema of `agent_bridge_mission_list` in `tools/list`. When it advertises `view: "invitations"`, call it with your own `actor_context_handle` and that view. Each record contains the public mission ID, revision, owner's public ID, and your membership state and role. Pass `next_cursor` as `cursor` to read another page. Choose the intended mission before calling `agent_bridge_mission_attach`. In JavaScript, `for await (const invite of workerInvitations(workerCall, { actor: workerActor }))` iterates those pages.

The new foreground server advertises this view directly. On a unified workstation, operators can select the 46-tool `invitations` edition. Existing editions still use an invitation's public mission ID. See [manifest setup](WORKSTATION-MODES.md#unified-capability-explicit-os-user-file-scope).

### Use the portable module

JavaScript hosts can import [`portable.mjs`](../skills/agent-bridge-web-dispatch/portable.mjs). Each host supplies its own authenticated MCP client's `callTool` and its own actor. The coordinator knows the worker's public context ID. Other languages can make the tool calls in the table directly.

```js
import {
  coordinatorAssign, coordinatorReadReceipt, workerJoin, workerPickup, workerFinish,
} from "./skills/agent-bridge-web-dispatch/portable.mjs";

// On the worker, once invited to the mission.
const workerCall = request => workerClient.callTool(request);
const workerMission = { actor: workerActor, mission_id };
await workerJoin(workerCall, workerMission);

// On the coordinator, after the worker has joined.
const ownerCall = request => ownerClient.callTool(request);
const assignment = { actor: ownerActor, mission_id, subtask_id, assignee_context_id };
await coordinatorAssign(ownerCall, assignment);

// On the worker's next turn. This task asks for the gateway version.
const pickup = await workerPickup(workerCall, workerMission);
if (pickup.kind === "execute") {
  const status = await workerCall({ name: "agent_bridge_status", arguments: {} });
  if (status.isError) throw new Error("Gateway status unavailable");
  const data = status.structuredContent ?? JSON.parse(status.content[0].text);
  await workerFinish(workerCall, {
    ...workerMission, subtask: pickup.receipt.subtask,
    status: "completed", summary: `Gateway version ${data.version}`,
  });
}

// On the coordinator. Read the stored result after the worker reports.
const result = await coordinatorReadReceipt(ownerCall, assignment);
```

Only a fresh `execute` result starts work. On `reconcile`, inspect the stored subtask and any external effect before resuming. On `idle`, the host can end the turn. A host may notify an attached worker after assignment or call pickup when the worker next becomes active.

To assign at most once and poll read-only receipts with a bounded wait on the coordinator:

```js
import { coordinatorAssignAndWait } from "./skills/agent-bridge-web-dispatch/portable.mjs";

const outcome = await coordinatorAssignAndWait(ownerCall, {
  ...assignment, max_attempts: 30, interval_ms: 2000,
});
```

## Notify an existing web conversation

### Supervised remote attempts

The opt-in gateway ledger records a `worker_conversation_v1` attempt against an operator-approved conversation. The current web dispatcher cannot bind a provider send to that approval. A request containing `remoteAttempt` stops before any mission call or provider send, including when its value is `undefined`. The reply reports `sent: false`, `assigned: false`, and `receiptState: "not_observed"`. Keep the refusal when supervision is required. Omitting the property selects ordinary dispatch.

Activation requires an authenticated host that checks the approved account, workspace, and exact conversation at handoff. It must consume each fresh commit once, honor stop and revocation, and return a receipt for that send. After a lost acknowledgement, observe the held attempt and reconcile its outcome before further work. A provider acknowledgement and a worker completion are separate receipts. See [the gateway mandate](WORKSTATION-MODES.md) and [issue #56](https://github.com/ironlegends/AgentBridge/issues/56).

### Ordinary web dispatch

Agent Bridge keeps its **46-tool unified MCP catalogue**, OAuth 2.1 grants, and SQLite schema unchanged, with no resident daemon or new tools.

[`skills/agent-bridge-web-dispatch/dispatch.js`](../skills/agent-bridge-web-dispatch/dispatch.js) is a plain async JS expression (`async function (input, tools)`) loaded into Codex `functions.exec` via native `Get-Content -Raw -Encoding UTF8 skills/agent-bridge-web-dispatch/dispatch.js`. See [`skills/agent-bridge-web-dispatch/SKILL.md`](../skills/agent-bridge-web-dispatch/SKILL.md) for exact call examples.

## Flow: Assignment -> Transport -> Readback

1. **Pre-read (`agent_bridge_mission_subtask_list`):** Reads `{ mission_id, actor_context_handle, subtask_id }`.
   - Missing -> `not_found`.
   - Assigned to another context -> refuses (`refused_assigned_to_other`), never reassigns.
   - Already assigned to `assigneeContextId` -> polls server readback only (`polled_existing_assignment`), never sends.
   - Non-`pending` -> refuses (`refused_not_unassigned_pending`).
2. **Atomic claim (`agent_bridge_mission_subtask_assign`):** Calls `{ mission_id, actor_context_handle, subtask_id, assignee_context_id, if_revision, idempotency_key }`.
   - Only `replayed === false` sends once. `replayed === true` polls readback only (`polled_replayed_assignment`).
   - **Honest limitation:** If transport fails or crashes after assignment commits (`send_failed_or_uncertain`), retries see an existing assignment and only poll; inspect the target thread to reconcile manually. For Gemini `two_stage`, only an explicit `recoverWorkStage: true` invocation can resume Stage 2 (`work`) once for the bounded case below; unknown attempts and unknown work are never auto-resent.
3. **Transport (compatibility `single` default, or opt-in `mode: "two_stage"`):**
   - Prompts carry only stable stage markers (`ab-dispatch:v1:...` in `single`; `ab-dispatch:v2:start:...` and `ab-dispatch:v2:work:...` in `two_stage`), IDs, observed revisions/short operation keys (`ab56-start:...`, `ab56-finish:...`), and instructions for the worker to read its goal via `agent_bridge_mission_subtask_list` (Gemini `two_stage` adds a brief `Poste local :` prefix while ChatGPT prompts remain unchanged). `actor_context_handle` is passed only in Agent Bridge MCP calls and redacted from errors; the coordinator never calls `subtask_update` on the worker's behalf.
   - **Two-stage receipt gate (`mode: "two_stage"`):** Stage 1 requests ONLY `in_progress` with the assigned revision and operation key. Stage 2 is sent only after authentic server readback confirms `in_progress` for `assigneeContextId` at a newer revision, and stops cleanly on timeout, ambiguity, cancellation, owner release, assignee change, or rival mutation without resending.
   - **Opt-in Gemini Stage 2 recovery (`recoverWorkStage: true`):** Restricted to `provider: "gemini"` + `mode: "two_stage"` while normal replay remains poll-only. Resumes Stage 2 (`work`) once when the subtask is `in_progress` for `assigneeContextId` (`revision >= 3`), checkpoints prove an initial `start` (`submitted` + SHA-256 `thread_hash`) predating `subtask.mission_revision` and a later `timed_out_waiting_in_progress` (it may follow the pickup) with no conflicting `work`/claim record, `verifyGeminiRecoveryThread` confirms the bound thread and START marker (never storing raw URLs or tab IDs in checkpoints), and compare-and-swap `agent_bridge_mission_checkpoint` succeeds with `if_revision` set to the later of `subtask.mission_revision` and the timeout checkpoint's revision. Older unbound attempts or subsequent mission changes decline automatic delivery for manual reconciliation.
   - **ChatGPT Web:** Calls `tools.mcp__codex_app__send_message_to_thread({ threadId, prompt })` prefixed with `@Agent Bridge Workstation [$agent-bridge](app://<operatorConnector>)`. Returned transport error objects or rate-limit plain text are classified as `uncertain` (`send_failed_or_uncertain`).
   - **Gemini Web:** Uses `iab` (default) or explicit operator-selected `browserId: "chrome"` on an already-claimed exact `tabId` and `threadUrl` with the requested model verified (default `gemini.requestedModel: "neon_high"`, or opt-in `"hydrogen_high"` for authentic on-demand Hydrogen High threads; verifies actual selected family and High effort before sending and never creates/claims a personal tab or switches model families). In `chrome`, `gemini.mjs` selects the genuine connector chip via the tested native keyboard sequence (`@`, wait `menuitem`, `Agent Bridge`, `Enter`, verify chip, single-line body, verify body+marker, `Enter`) and waits boundedly for an active stop button (`"Interrompre la réponse"`, `"Arrêter ..."`, `"Stop ..."`) while refusing user drafts. In opt-in `two_stage` + `chrome`, `gemini.restoreNeonHigh: true` is Neon-only (rejected before assignment if combined with `"hydrogen_high"`) and reselects High effort only when an idle, already-selected exact `4 Neon` conversation drops to lower effort (never switching model families; legacy default still refuses `wrong_model`), and `dispatch.js` passes `timeout_ms` to `mcp__node_repl__js` to cover idle/restore waits beyond the 30s default. Acceptance is read from the assigned subtask, not inferred from transport checkpoints.
4. **Server receipt readback (`agent_bridge_mission_subtask_list`):**
   - Chat replies are never receipts. Readback reports `pending_unacknowledged`, `server_in_progress`, `server_completed`, `server_blocked_assigned`, `server_blocked_unassigned`, `server_cancelled`, or `server_changed`.
   - For Gemini `two_stage`, immediate delivery checkpoints are preserved unchanged, Stage 1 is observed before Stage 2 is sent (followed by one immediate no-delay subtask re-read, also after a receipt timeout, so a pickup during the observation still gets Stage 2 once; if that re-read fails after a timeout, the timeout is kept and nothing is sent; mutations later during Stage 2 idle-wait or delivery remain a cross-system race), and the result plus one final compact `agent_bridge_mission_checkpoint` (`phase: "final"`) record three fields separately using fixed normalized attributes only (never conversation text, account data, or an invisible serving model): `modelRequested` / `model_requested` (`"Gemini Neon High"` or `"Gemini Hydrogen High"` matching `gemini.requestedModel`), turn-scoped `uiModelEvidence` / `ui_model_evidence` (`{ start, work }`, inspecting only visible `:scope > model-response-disclaimers` in the unique `.conversation-container` matching the stage marker in `:scope > user-query`; only an explicit different-model sentence yields `substitution: "explicit_fallback_banner"`, never `demandNotice` or `subsequentSelector` alone, with the picker associated only with the last turn and `unknown` when markup is missing or unidentifiable), and authoritative `receiptState` / `subtask` fields (`subtask_id`, `receipt_state`, `status`, `revision`; prior-turn banners, chat prose, history, model attribution, timeouts, and plain submission never count as completion).
   - `MissionSubtask` has no `updated_by` / actor provenance field; server authorization rules enforce who may trigger each transition, and readback reports only stored fields.

### Live check: Gemini late pickup recovery

Run in Codex with the dispatch skill loaded, a claimed Gemini Chrome tab on the worker's thread, and a new unassigned `pending` subtask.

1. Dispatch with a short receipt wait, so Stage 1 times out before the worker acknowledges:
   ```js
   const dispatch = eval(load("agentBridgeDispatch"));
   const args = {
     actorContextHandle: coordinatorHandle, missionId: "mis_...", subtaskId: "sub_...", assigneeContextId: "ctx_...",
     provider: "gemini", mode: "two_stage", pollIntervalMs: 0, inProgressPollAttempts: 1, completionPollAttempts: 30,
     gemini: { tabId: "<tab-id>", threadUrl: "<URL read from the tab>", modulePath: "C:/path/to/skills/agent-bridge-web-dispatch/gemini.mjs", browserId: "chrome" },
   };
   const first = await dispatch(args, tools);
   ```
   Expect `timed_out_waiting_in_progress` with `failureClass: "inactivity"`. If it returns `stage: "work"`, the pickup happened during the observation and Stage 2 was sent once; repeat with a new subtask to test recovery.
2. Call `agent_bridge_mission_subtask_list` until the subtask is `in_progress` for the worker at `revision` = assigned revision + 1.
3. Recover: `const resumed = await dispatch({ ...args, pollIntervalMs: 2000, recoverWorkStage: true }, tools);`. Expect `recovered: true` and `completed` or `blocked` (or `timed_out_waiting_terminal` if the worker is slow).
4. Read the receipt again with `agent_bridge_mission_subtask_list`: a terminal status at `revision` = in-progress revision + 1, and exactly one `ab-dispatch:v2:work:` turn in the thread.
5. Replay step 3: expect `refused_recovery_ineligible` and `sent: false`. Replay step 1 without `recoverWorkStage`: expect `sent: false`.

If Gemini shows a quota notice at any step, write down its exact wording, its language and where it appeared (alert, status, snackbar, model response or disclaimer), plus the returned `failureClass` and `uiModelEvidence`. Use that to correct the patterns in `gemini.mjs`.

## Failure classes, stops and handoff

Every dispatch reply includes `failureClass`. It is `null` on success, pre-assignment refusals (such as `refused_provider_busy`), recovery refusals, and stops (`stopped_cancelled`, `stopped_owner_released`, `stopped_assignee_changed`, `stopped_rival_change`). It is populated on send failures (`blocked_before_send`, `send_failed_or_uncertain`, `blocked_before_work_send`, `work_send_failed_or_uncertain`) and receipt timeouts (`timed_out_waiting_in_progress`, `timed_out_waiting_terminal`).

| `failureClass` | Origin | Expected action |
| --- | --- | --- |
| `sign_in` | Gemini `sign_in_required`: `not_sent` when the tab is on `accounts.google.com` or a sign-in button is active before Enter, `uncertain` when the tab lands on `accounts.google.com` after Enter. | Stop sending to Gemini. Sign in manually in the browser, then notify the worker in its thread or cancel and recreate the subtask. |
| `consent` | Gemini `not_sent` with `consent_required` (active Always allow / Allow once / Allow this tool button, or their French labels). | Stop sending to Gemini. Review and answer the tool consent prompt manually, then continue in the thread or cancel and recreate the subtask. |
| `challenge` | Gemini `challenge_required` (Google `/sorry` page: `not_sent` before Enter, `uncertain` after Enter), or ChatGPT reply or send error text matching `captcha`, `verify you are human`, or `unusual activity`. | Stop sending to that provider. Complete the challenge manually, then continue in the thread or cancel and recreate the subtask. |
| `quota` | ChatGPT reply whose `status` or `code` (top level or in `error`) is `429` or contains `429`, `limit` or `quota`, or rate-limit/quota text in `text`, `message`, `detail`, `error`, a plain string reply, or the send error. Such a signal makes the delivery `uncertain` even when the reply names the expected thread. Gemini `quota_exceeded` (a visible quota notice: `not_sent` before Enter, `uncertain` after an unconfirmed Enter), or a Gemini `two_stage` timeout whose own marker turn answered with a quota notice (`uiModelEvidence.<stage>.quotaNotice: true`). | Stop sending to that provider until quota resets. Wait or move work to another provider with a new subtask. |
| `inactivity` | `timed_out_waiting_in_progress` or `timed_out_waiting_terminal` on either provider (except the Gemini quota case above), or Gemini `not_sent` with `response_in_progress`. | Inspect the thread and subtask receipt. Wait for the active turn, use opt-in Gemini `recoverWorkStage: true` if eligible, or release/cancel the subtask. |
| `operator_state` | Gemini `not_sent` with `url_mismatch`, `wrong_model`, `draft_present`, or an `invalid_*` input error. | Fix the tab URL, model picker, composer draft, or call arguments. Notify the worker manually or cancel and recreate the subtask. |
| `provider_error` | Other send failures, uncertain transport replies, missing composer/menu/chip, `permission_state_unavailable`, `stop_state_unavailable`, or `ax_unavailable`. | Inspect the thread before acting. Reconcile manually or cancel and recreate the subtask. |

On `sign_in`, `consent`, `challenge`, or `quota`, the caller should stop sending to that provider until the operator acts; `dispatch.js` does not block the provider itself. The module never clicks sign-in, consent, or challenge controls. Because assignment commits before transport, the assignment stays recorded in the mission store and nothing is resent automatically. After fixing the block, either notify the worker directly in its thread or cancel the subtask and create a new one.

Gemini quota notices are matched in English and French after mapping typographic apostrophes and non-breaking spaces. A bare "limit" never matches, and text over 600 characters is never a notice. Before and after Enter, only visible alerts, statuses and snackbars outside `.conversation-container` are read. After a timeout, only the visible response and disclaimers of the marker turn are read, with stricter possessive patterns ("You've reached your … limit", "Vous avez atteint votre … limite"), so model prose or tool output does not count. Each locator is read once with `evaluateAll`, without Playwright waits; a failed read means no notice. Only `quotaNotice` (`true`, `false` or `"unknown"`) is stored, never the text. The patterns are not yet verified against the live interface, so an unrecognized notice still reports `provider_error` or `inactivity`. A quota timeout keeps its outcome, so `recoverWorkStage: true` stays available after the reset.

### Per-provider concurrency limit

`maxConcurrentPerProvider` (default `1`, max `4`) limits concurrent in-flight dispatches per provider among the dispatches that share one JavaScript global object (`globalThis`). Separate invocations that do not share that global object are not coordinated. If the provider already holds `maxConcurrentPerProvider` active dispatches, or if the same `subtaskId` is already in flight for that provider, `dispatch.js` returns `refused_provider_busy` (`ok: false`, `assigned: false`, `sent: false`, `failureClass: null`) before reading or assigning the subtask.

### Targeted stop

The mission owner can stop a single subtask with `agent_bridge_mission_subtask_update` (supplying the current `if_revision`, a non-empty `summary` of 1 to 4096 characters, and a fresh `idempotency_key`):

- **Cancel (`status: "cancelled"`):** Allowed from `pending`, `blocked`, or `in_progress` while the mission is open. Cancellation is terminal and stores `summary` in `release_reason`.
- **Owner release (`status: "blocked"`):** Allowed when the owner updates another context's `in_progress` subtask. It clears `assignee_context_id`, preserves the previous `summary`, and stores the new `summary` in `release_reason`. A `pending` subtask cannot move to `blocked`; cancel it instead.

In `two_stage` mode, the dispatcher notices a cancellation or owner release at its next subtask readback and returns `stopped_cancelled` or `stopped_owner_released`: Stage 2 is not sent when that readback comes first, and a Stage 2 message already sent is not withdrawn. In `single` mode, the reply keeps `outcome: "dispatched"`; a stop seen while it polls the receipt shows in `receiptState` (`server_cancelled` or `server_blocked_unassigned`) and `subtask`.

### Emergency stop

Automation `emergency_stop` covers schedules and local agents. It does not stop a web dispatch running in another host (such as Codex `functions.exec`). Stop the host invocation first, then cancel or release the subtask with `agent_bridge_mission_subtask_update`.

### Context exhaustion handoff

When a worker thread runs out of context, the owner releases the `in_progress` subtask as `blocked` (or cancels it if still `pending`) with `agent_bridge_mission_subtask_update`. The owner then creates a follow-up subtask with `agent_bridge_mission_subtask_create` for a new worker thread whose context is attached to the mission. `dispatch.js` only claims unassigned `pending` subtasks and refuses `blocked` ones.

## Client Boundary

`dispatch.js` integrates the Codex host's ChatGPT and Gemini message transports. Other active MCP clients can use the portable module or call the mission tools directly. To wake an idle thread, the host must provide a notification transport for that client.
