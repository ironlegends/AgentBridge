# Web Worker Dispatch (Codex Coordination)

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
   - Prompts carry only the stable marker (`ab-dispatch:v1:<missionId>:<subtaskId>:r<revision>`), IDs, and instructions for the worker to read its goal via `agent_bridge_mission_subtask_list`. `actor_context_handle` is passed only in Agent Bridge MCP calls and redacted from errors.
   - **ChatGPT Web:** Calls `tools.mcp__codex_app__send_message_to_thread({ threadId, prompt })` prefixed with `@Agent Bridge Workstation [$agent-bridge](app://<operatorConnector>)`.
   - **Gemini Web:** Calls `tools.mcp__node_repl__js` with quoted JSON args, bootstraps `browser-client.mjs` (`setupBrowserRuntime()`) if needed, verifies an existing internal tab by explicit `tabId` + `threadUrl`, reads `tab.dom_cua.get_visible_dom()`, and delegates to local sibling `skills/agent-bridge-web-dispatch/gemini.mjs`.
4. **Server receipt readback (`agent_bridge_mission_subtask_list`):**
   - Chat replies are never receipts. Readback reports `pending_unacknowledged`, `server_in_progress`, `server_completed`, `server_blocked_assigned`, `server_blocked_unassigned`, `server_cancelled`, or `server_changed`.
   - `MissionSubtask` has no `updated_by` / actor provenance field; server authorization rules enforce who may trigger each transition, and readback reports only stored fields.

## Client Boundary

`dispatch.js` integrates Codex `functions.exec` (`mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_*`, `mcp__codex_app__send_message_to_thread`, `mcp__node_repl__js`). Raw MCP clients (Claude Code, Codex CLI, Cursor, custom OAuth clients) share the exact same Mission MCP tools and must supply their own thread delivery transport.
