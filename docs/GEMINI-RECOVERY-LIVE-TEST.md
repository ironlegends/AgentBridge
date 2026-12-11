# Live test: Gemini late pickup recovery

This test checks the opt-in `recoverWorkStage: true` path of [`dispatch.js`](../skills/agent-bridge-web-dispatch/dispatch.js) against the real Gemini Web interface. The goal is one terminal receipt (`server_completed`, subtask revision 4) reached through recovery. Until now, the only live attempt stopped on a Gemini quota ([issue #56](https://github.com/ironlegends/AgentBridge/issues/56)).

The test has five steps:

1. Send Stage 1 (`start`) with a very short wait, so the dispatcher stops with `timed_out_waiting_in_progress` before Gemini answers.
2. Let the worker move the subtask to `in_progress` later.
3. Run the dispatcher again with `recoverWorkStage: true`. It sends Stage 2 (`work`) once.
4. Read the terminal receipt and the final checkpoint.
5. Replay the dispatcher and prove that it sends nothing (`sent: false`).

[`scripts/live/gemini-recovery-live.js`](../scripts/live/gemini-recovery-live.js) runs these steps in Codex `functions.exec`. It never sends a stage twice, never clicks in Gemini, and prints one compact JSON summary. The summary contains no `actor_context_handle` and no URL.

**You answer every Gemini approval card yourself.** The script and the dispatcher never click an approval, consent, sign-in, offer or upgrade control.

## Prerequisites

- A Windows workstation running Agent Bridge 2.7.x.
- Codex with `functions.exec`, the Agent Bridge mission tools, and `mcp__node_repl__js`.
- Your own Chrome, connected to Codex, signed in to Gemini Web.
- One Gemini conversation that already uses the Agent Bridge Workstation connector. Approve the connector for this conversation before the test.
- The conversation shows the requested model: **Neon High** by default. For a Hydrogen High conversation, set `REQUESTED_MODEL = "hydrogen_high"` in the script.
- A trusted checkout of this repository on the workstation, for example `C:/src/AgentBridge`.

Codex names the Agent Bridge tools `mcp__codex_apps__agent_bridge_agent_bridge_<tool>`. This is the prefix that `dispatch.js` uses. If your Codex session lists another prefix, adapt the commands below.

The commands print with `console.log`. Use the output method of your Codex session if it differs.

## Preparation

Run each block once in `functions.exec`. Replace the values in angle brackets.

### P0. Load the dispatcher

Run the loader from [SKILL.md](../skills/agent-bridge-web-dispatch/SKILL.md#load-in-functionsexec). It stores `dispatch.js` under the key `agentBridgeDispatch`.

### P1. Coordinator context

If you already have a coordinator handle, store it and skip the call.

```js
const r = await tools.mcp__codex_apps__agent_bridge_agent_bridge_context_create({});
const c = JSON.parse(r.content[0].text);
store("agentBridgeCoordinatorHandle", c.context_handle);
console.log(JSON.stringify({ coordinator_context_id: c.context_id }));
```

Expected: one `ctx_...` public ID. The handle stays in the Codex store. Never paste the handle into Gemini or into a note.

### P2. Mission

```js
const handle = load("agentBridgeCoordinatorHandle");
const r = await tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_create({
  actor_context_handle: handle, goal: "Live test: Gemini late pickup recovery", idempotency_key: "live-gemini-recovery-<date>",
});
const m = JSON.parse(r.content[0].text);
console.log(JSON.stringify({ mission_id: m.mission_id, revision: m.revision }));
```

Note the `mission_id`.

### P3. Invite and attach the Gemini worker

1. In the Gemini conversation, ask the worker for its public context ID. If it has no context yet, ask it to call `agent_bridge_context_create`, keep the handle to itself, and reply with the public `ctx_...` ID only. Answer any approval card yourself.
2. In Codex, invite that ID:

```js
const handle = load("agentBridgeCoordinatorHandle");
const mission_id = "<mis_...>";
const call = async (name, args) => JSON.parse((await tools[`mcp__codex_apps__agent_bridge_agent_bridge_${name}`]({ actor_context_handle: handle, mission_id, ...args })).content[0].text);
const obs = await call("mission_observe", {});
const g = await call("mission_grant", { if_revision: obs.revision, target_context_id: "<worker ctx_...>" });
console.log(JSON.stringify({ granted_revision: g.revision ?? null }));
```

3. In the Gemini conversation, ask the worker to call `agent_bridge_mission_observe` for this mission, then `agent_bridge_mission_attach` with the observed revision. Answer any approval card yourself.

Expected: the worker reports that it is attached. `dispatch.js` refuses an assignee that is not attached.

### P4. Subtask

Create the subtask **without** `assignee_context_id`. The dispatcher assigns it.

```js
const handle = load("agentBridgeCoordinatorHandle");
const r = await tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_create({
  actor_context_handle: handle, mission_id: "<mis_...>",
  goal: "Call agent_bridge_status. Report the version and the number of tools in the summary.",
  idempotency_key: "live-gemini-recovery-sub-<date>",
});
const s = JSON.parse(r.content[0].text).subtask;
console.log(JSON.stringify({ subtask_id: s.subtask_id, status: s.status, revision: s.revision, assignee: s.assignee_context_id ?? null }));
```

Expected: `status: "pending"`, `revision: 1`, `assignee: null`. Note the `subtask_id`.

### P5. Tab ID and thread URL

```js
const out = await tools.mcp__node_repl__js({ code:
  `const br = await agent.browsers.get("chrome");
   const tabs = await br.tabs.list();
   nodeRepl.write(JSON.stringify(tabs.filter((t) => String(t.url || "").startsWith("https://gemini.google.com/")).map((t) => ({ id: t.id, url: t.url }))));` });
console.log(out.content[0].text);
```

Pick the tab of the test conversation. Copy its URL **exactly as the tab shows it**. If the tab shows `https://gemini.google.com/u/0/app/...`, use that form. A different form of the same conversation is refused (`refused_thread_verification`).

If `agent` is not defined, set `BROWSER_CLIENT_PATH` in the script to the absolute path of `browser-client.mjs`, as in SKILL.md.

### P6. Fill the script

Open `scripts/live/gemini-recovery-live.js`. Fill every `<FILL: ...>` value at the top:

| Parameter | Value |
| --- | --- |
| `MISSION_ID` | `mis_...` from P2 |
| `SUBTASK_ID` | `sub_...` from P4 |
| `ASSIGNEE_CONTEXT_ID` | the worker's public `ctx_...` from P3 |
| `TAB_ID` | the tab ID from P5 |
| `THREAD_URL` | the tab URL from P5 |
| `MODULE_PATH` | absolute path, for example `C:/src/AgentBridge/skills/agent-bridge-web-dispatch/gemini.mjs` |

Run each step below by setting `PHASE` and pasting the whole file into `functions.exec`. `PHASE = "run"` chains all five steps in one call. Use it only if your `functions.exec` call may last about ten minutes. Separate phases are safer, because you must answer approval cards between steps.

The script keeps its progress in the Codex store under `agentBridgeRecoveryLive:<subtask_id>`. Do not clear this key during the test.

## Step 1. Force the Stage 1 timeout

Before you start, make sure Gemini is idle: no answer is being written and the composer is empty.

**Command:** set `PHASE = "dispatch"` and run the script. It calls the dispatcher with `mode: "two_stage"`, `inProgressPollAttempts: 1` and `pollIntervalMs: 0`. The dispatcher reads the subtask once right after it sends Stage 1. It then reads the Stage 1 turn in Gemini (up to 15 seconds) and reads the subtask one last time.

**Do not answer** the Gemini approval card for the `in_progress` call until the script prints its summary. Then answer it. If the conversation shows no card, Gemini calls the tool by itself; this usually takes longer than the script's single read.

**Expected:**

- `ok: true`, `next: "...PHASE await_pickup."`
- `steps[0].outcome: "timed_out_waiting_in_progress"`, `failureClass: "inactivity"`, `sent: true`, `deliveryStatus: "submitted"`
- `receiptState: "pending_unacknowledged"`, `subtaskRevision: 2`
- Gemini shows one new prompt ending with `[ab-dispatch:v2:start:<subtask_id>:r2]`.

**Record:** the time, the summary line, whether an approval card appeared, the model label in the picker, and `startQuotaNotice`.

If `stop` is `quota`, follow [If Gemini shows a quota notice](#if-gemini-shows-a-quota-notice). If `stop` is `no_timeout_in_step1`, the worker answered too fast or the send failed. A pickup seen by the last read continues to Stage 2 on the normal path, so the outcome is a receipt such as `completed`, not a timeout. This run cannot test recovery. Create a new subtask (P4) and start again.

## Step 2. Wait for the late pickup

Answer the Gemini approval card now, if one is shown. Gemini then calls `agent_bridge_mission_subtask_update` with `in_progress`.

**Command:** set `PHASE = "await_pickup"` and run the script. It only reads the subtask, every 10 seconds for at most 5 minutes. You can also read it yourself:

```js
const handle = load("agentBridgeCoordinatorHandle");
const r = await tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list({ actor_context_handle: handle, mission_id: "<mis_...>", subtask_id: "<sub_...>" });
const s = JSON.parse(r.content[0].text).subtasks[0];
console.log(JSON.stringify({ status: s.status, revision: s.revision, assignee: s.assignee_context_id, mission_revision: s.mission_revision }));
```

**Expected:** `status: "in_progress"`, `revision: 3`, the worker's context ID as assignee.

**Record:** the time of the pickup and the subtask's `mission_revision`.

If the script stops with `pickup_not_seen_yet`, run this phase again. If it stops with `worker_finished_alone`, the worker did the work without Stage 2. Do not run recovery. Run step 4 to record it, then start again with a new subtask.

## Step 3. Recover the work stage

**Command:** set `PHASE = "recover"` and run the script. It checks first:

- the script's own record of step 1 is a timeout without quota;
- the latest final checkpoint on the server is `timed_out_waiting_in_progress` without a quota notice;
- no work stage or recovery claim exists yet;
- the subtask is `in_progress` for the worker.

It marks the recovery as attempted **before** it calls the dispatcher with `recoverWorkStage: true`. It never tries a second time. The dispatcher waits at most 45 seconds for Gemini to finish its previous answer. Then it reads the receipt every 4 seconds for at most 3 minutes.

Answer the approval cards for the worker's tool calls yourself while the script waits.

**Expected:**

- `steps[0].outcome: "completed"`, `recovered: true`, `sent: true`, `deliveryStatus: "submitted"`
- `receiptState: "server_completed"`, `subtaskRevision: 4`, `failureClass: null`
- Gemini shows exactly one new prompt ending with `[ab-dispatch:v2:work:<subtask_id>:r3]`.

**Record:** the summary line, the time, the number of approval cards, `workQuotaNotice` and `substitution`.

If the script stops with `recovery_not_terminal`, the worker has not reported yet. Do not run recovery again. Wait, then run step 4. If it stops with `quota`, follow the quota section. Any other stop: copy the summary and inspect the conversation before anything else.

## Step 4. Read the terminal receipt and the final checkpoint

**Command:** set `PHASE = "verify"` and run the script. It only reads.

**Expected:**

- `ok: true`, `status: "completed"`, `revision: 4`, `assignedRevision: 2`
- `sequence: ["start", "final:timed_out_waiting_in_progress", "work_recovery_claim", "work", "final:completed"]`
- `finalRecovered: true`, `finalReceiptState: "server_completed"`
- `workerSummary` reports the workstation version and the tool count.

You can read the checkpoints yourself:

```js
const handle = load("agentBridgeCoordinatorHandle");
const r = await tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoints({ actor_context_handle: handle, mission_id: "<mis_...>", limit: 20 });
console.log(JSON.stringify(JSON.parse(r.content[0].text).checkpoints.map((c) => ({ revision: c.revision, summary: JSON.parse(c.summary) }))));
```

**Record:** the verify step and the final checkpoint (`phase: "final"`, `recovered: true`, `model_requested`, `ui_model_evidence`, `subtask`).

## Step 5. Replay and prove `sent: false`

**Command:** set `PHASE = "replay"` and run the script. It runs only on a terminal subtask. It calls the dispatcher twice: once with `recoverWorkStage: true`, once without it.

**Expected:**

- `recoveryReplay: { outcome: "refused_recovery_ineligible", sent: false }`
- `plainReplay: { outcome: "polled_existing_assignment", sent: false, receiptState: "server_completed" }`
- `newCheckpoints: 0`
- Gemini shows no new prompt.

**Record:** the summary line and the number of prompts in the conversation (two: one START, one WORK).

## If Gemini shows a quota notice

1. Stop. Do not run another phase, and do not retry the stage.
2. Write down the notice **exactly as shown**, character for character, including punctuation and the reset time.
3. Note its language (English, French, other).
4. Note where it appears: in the model's answer to the stage prompt, in a banner, in a snackbar at the bottom of the page, or near the composer.
5. Take a screenshot if you can. Hide account details first.
6. Note the script's `failureClass`, `startQuotaNotice` and `workQuotaNotice`. `"unknown"` or `false` with a visible notice means that the patterns did not recognize it.
7. Wait until the quota resets.
8. Start again with a new subtask (P4), from step 1. A stage that Gemini answered with a quota notice is not resent, and the single recovery is used once it is claimed.

The exact text is needed to check `GEMINI_QUOTA_NOTICE_PATTERNS` in [`gemini.mjs`](../skills/agent-bridge-web-dispatch/gemini.mjs). Those patterns are not yet verified against the live interface. Report the text in [issue #56](https://github.com/ironlegends/AgentBridge/issues/56) without account details.

## Script stop codes

| `stop` | Meaning | What to do |
| --- | --- | --- |
| `fill_parameters` | A `<FILL: ...>` value is still empty. | Fill it (P6). |
| `store_coordinator_handle_first` | No handle under `agentBridgeCoordinatorHandle`. | Run P1. |
| `load_dispatch_first` | No `dispatch.js` under `agentBridgeDispatch`. | Run P0. |
| `step1_already_done` | Step 1 already ran for this subtask. | Continue with the next phase. |
| `subtask_not_unassigned_pending` | The subtask is assigned or not pending. | Create a new subtask (P4). |
| `no_timeout_in_step1` | Step 1 did not end with `timed_out_waiting_in_progress`. | Create a new subtask and start again. |
| `quota` | A quota notice was detected. | Follow the quota section. |
| `pickup_not_seen_yet` | The worker is still `pending`. | Answer the card, then run `await_pickup` again. |
| `worker_finished_alone` | The worker finished without Stage 2. | Do not recover. Run `verify`. |
| `recovery_already_attempted` | Recovery already ran once. | Never retry. Run `verify`. |
| `recovery_not_terminal` | Stage 2 was sent, but no terminal receipt yet. | Wait, then run `verify`. |
| `not_verified`, `replay_unexpected`, `recovery_unexpected`, `dispatch_threw`, `script_error` | Unexpected state. | Copy the summary. Inspect the conversation and the subtask before anything else. |

If recovery returns `refused_recovery_ineligible` although the worker picked up after step 1, read the checkpoints (step 4). Recovery needs exactly one Stage 1 `start` checkpoint written before the pickup's `mission_revision` (step 2) and exactly one `timed_out_waiting_in_progress` final checkpoint after it. That final checkpoint may come before or after the pickup. If it comes after the pickup, recovery reserves the work stage at the final checkpoint's revision instead of the pickup's. Any other mission change after both, such as another checkpoint, makes recovery stop with `refused_recovery_claim`.

## What to report

- Agent Bridge version, Codex version, Chrome version, the model label in the Gemini picker.
- The five summary lines, or the last one with its `stop` code.
- The number of approval cards per step.
- Any quota notice, with the details listed above.
