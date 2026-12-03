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

## Notify an existing web conversation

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
   - **Honest limitation:** If transport fails or crashes after assignment commits (`send_failed_or_uncertain`), retries see an existing assignment and only poll; inspect the target thread to reconcile manually.
3. **Transport (send once, no arbitrary goal text):**
   - Prompts carry only the stable marker (`ab-dispatch:v1:<missionId>:<subtaskId>:<assigneeContextId>`), IDs, and instructions for the worker to read its goal via `agent_bridge_mission_subtask_list`. `actor_context_handle` is passed only in Agent Bridge MCP calls and redacted from errors.
   - **ChatGPT Web:** Calls `tools.mcp__codex_app__send_message_to_thread({ threadId, prompt })` prefixed with `@Agent Bridge Workstation [$agent-bridge](app://<operatorConnector>)`.
   - **Gemini Web:** Gemini uses the dedicated `iab` tab selected by `tabId` and `threadUrl`, and the transport writes a separate checkpoint recording `submitted`, `not_sent`, or `uncertain`. Acceptance is read from the assigned subtask, not inferred from the transport checkpoint.
4. **Server receipt readback (`agent_bridge_mission_subtask_list`):**
   - Chat replies are never receipts. Readback reports `pending_unacknowledged`, `server_in_progress`, `server_completed`, `server_blocked_assigned`, `server_blocked_unassigned`, `server_cancelled`, or `server_changed`.
   - `MissionSubtask` has no `updated_by` / actor provenance field; server authorization rules enforce who may trigger each transition, and readback reports only stored fields.

## Client Boundary

`dispatch.js` integrates Codex `functions.exec` (`mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_*`, `mcp__codex_app__send_message_to_thread`, `mcp__node_repl__js`). Raw MCP clients (Claude Code, Codex CLI, Cursor, custom OAuth clients) share the exact same Mission MCP tools and must supply their own thread delivery transport.
