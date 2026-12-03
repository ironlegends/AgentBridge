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
  max_output_tokens: 10000,
});
if (file.exit_code !== 0) throw new Error("Could not load the local dispatch skill");
store("agentBridgeDispatch", JSON.parse(file.output));
```

Start each invocation below with `const dispatch = eval(load("agentBridgeDispatch"));` to load this local source.

## Invocation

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
    // optional: ifRevision, idempotencyKey, pollAttempts (default 4), pollIntervalMs (default 2000)
  },
  tools,
);
```

Sends `{ threadId, prompt }` prefixed with `@Agent Bridge Workstation [$agent-bridge](app://<operatorConnector>)`.

### Gemini Web (`mcp__node_repl__js` + `gemini.mjs`)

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
      browserId: "iab",
      browserClientPath: "C:/.../plugins/.../browser/.../scripts/browser-client.mjs", // needed only if the browser runtime is not initialized
    },
  },
  tools,
);
```

Gemini uses the dedicated `iab` tab selected by `tabId` and `threadUrl`, and the transport writes a separate checkpoint recording `submitted`, `not_sent`, or `uncertain`. Acceptance is read from the assigned subtask, not inferred from the transport checkpoint.

## Invariants & Honest Limitations

- **Handle isolation:** `actor_context_handle` is passed only to authorized Agent Bridge mission calls; never placed in prompts, `node_repl` payloads, or return values, and scrubbed from error strings.
- **Single atomic claim:** Only a genuine first assignment (`agent_bridge_mission_subtask_assign` returning `replayed === false` on a previously unassigned `pending` subtask) sends once.
- **No reassign, no auto-resend:**
  - Already assigned to another context -> refuses (`refused_assigned_to_other`).
  - Already assigned to `assigneeContextId` or `replayed === true` -> polls server readback only (`polled_existing_assignment` / `polled_replayed_assignment`).
  - **Limitation:** If a crash or transport failure occurs after `subtask_assign` commits (`send_failed_or_uncertain`), retries see the subtask already assigned in `pending` and only poll; the coordinator must inspect the target thread and reconcile manually.
- **No arbitrary goal in prompt:** Prompts include only `marker` (`ab-dispatch:v1:<missionId>:<subtaskId>:<assigneeContextId>`), IDs, and instructions to fetch the goal via `agent_bridge_mission_subtask_list`.

## Server Receipts & Provenance

If the delivery checkpoint cannot be saved, the result includes `checkpointError`. Inspect the existing thread and task before any further delivery.

Never treat chat output as a receipt. Acceptance comes only from `agent_bridge_mission_subtask_list` (`subtask.status` + `subtask.assignee_context_id` + `subtask.revision`):

- `pending` + matching assignee -> `pending_unacknowledged` (not yet started).
- `in_progress` + matching assignee -> `server_in_progress`.
- `completed` + matching assignee -> `server_completed`.
- `blocked` -> `server_blocked_assigned` (assignee kept) or `server_blocked_unassigned` (owner-released).
- `cancelled` -> `server_cancelled`.

**Provenance limit:** `MissionSubtask` has no `updated_by` or actor-provenance field in the schema (`subtask_id`, `mission_id`, `goal`, `assignee_context_id`, `status`, `summary`, `release_reason`, `revision`, `created_revision`, `mission_revision`, `created_at`, `updated_at`). The Rust server enforces actor authorization per transition (`in_progress`/`completed` require the assigned context; `cancelled` requires the owner; `blocked` allows either assignee or owner release), so do not claim an unrecorded actor field from readback.
