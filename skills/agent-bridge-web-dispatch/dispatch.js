(async function (input, tools) {
  "use strict";
  const cfg = input || {};
  const handle = typeof cfg.getActorContextHandle === "function" ? cfg.getActorContextHandle() : cfg.actorContextHandle;
  const redact = (v) => (handle && typeof v === "string" ? v.split(handle).join("[redacted]") : String(v ?? ""));
  const reqStr = (v, k) => { if (typeof v !== "string" || !v.trim()) throw new Error(`invalid_${k}`); return v.trim(); };
  const optInt = (v, d, lo, hi, k) => {
    if (v === undefined) return d;
    if (!Number.isSafeInteger(v) || v < lo || v > hi) throw new Error(`invalid_${k}`);
    return v;
  };
  if (typeof handle !== "string" || !handle.trim()) throw new Error("missing_actor_context_handle");

  const missionId = reqStr(cfg.missionId, "missionId");
  const subtaskId = reqStr(cfg.subtaskId, "subtaskId");
  const assigneeContextId = reqStr(cfg.assigneeContextId, "assigneeContextId");
  const provider = reqStr(cfg.provider, "provider");
  if (provider !== "chatgpt" && provider !== "gemini") throw new Error("invalid_provider");
  const ifRevision = cfg.ifRevision === undefined ? undefined : optInt(cfg.ifRevision, 0, 1, Number.MAX_SAFE_INTEGER, "ifRevision");
  const pollAttempts = optInt(cfg.pollAttempts, 4, 0, 20, "pollAttempts");
  const pollIntervalMs = optInt(cfg.pollIntervalMs, 2000, 0, 30000, "pollIntervalMs");

  const listTool = tools?.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list;
  const assignTool = tools?.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign;
  if (typeof listTool !== "function" || typeof assignTool !== "function") throw new Error("missing_subtask_mcp_tools");

  let chatgptCfg = null, geminiCfg = null, sendTool = null, replTool = null;
  if (provider === "chatgpt") {
    sendTool = tools?.mcp__codex_app__send_message_to_thread;
    if (typeof sendTool !== "function") throw new Error("missing_chatgpt_send_tool");
    const threadId = reqStr(cfg.chatgpt?.threadId ?? cfg.threadId, "threadId");
    const connectorId = reqStr(cfg.chatgpt?.connectorId ?? cfg.connectorId, "connectorId");
    if (/[\s[\]()]/.test(connectorId)) throw new Error("invalid_connectorId");
    chatgptCfg = { threadId, connectorId };
  } else {
    replTool = tools?.mcp__node_repl__js;
    if (typeof replTool !== "function") throw new Error("missing_node_repl_js_tool");
    const g = cfg.gemini || {};
    const tabId = reqStr(g.tabId ?? cfg.tabId, "tabId");
    const threadUrl = reqStr(g.threadUrl ?? cfg.threadUrl, "threadUrl");
    if (!threadUrl.startsWith("https://gemini.google.com/")) throw new Error("invalid_threadUrl");
    const modulePath = reqStr(g.modulePath ?? cfg.modulePath, "modulePath");
    if (!modulePath.endsWith("gemini.mjs") || modulePath.includes("\0")) throw new Error("invalid_modulePath");
    const browserId = g.browserId === undefined ? "iab" : reqStr(g.browserId, "browserId");
    if (browserId !== "iab" && browserId !== "dot") throw new Error("invalid_browserId");
    const bcp = g.browserClientPath ?? cfg.browserClientPath ?? null;
    if (bcp !== null && (typeof bcp !== "string" || !bcp.trim() || bcp.includes("\0"))) throw new Error("invalid_browserClientPath");
    geminiCfg = { tabId, threadUrl, modulePath, browserId, browserClientPath: bcp?.trim() || null };
  }

  const callMcp = async (fn, args, label, parseJson) => {
    const res = await fn(args);
    const raw = typeof res?.content?.[0]?.text === "string" ? res.content[0].text : null;
    if (res?.isError) throw new Error(`${label}:${redact(raw || "tool_error")}`);
    if (parseJson) {
      if (raw !== null) return JSON.parse(raw);
      if (res && typeof res.structuredContent === "object" && res.structuredContent !== null) return res.structuredContent;
      throw new Error(`${label}:missing_json_content`);
    }
    if (raw === null) return { text: "" };
    const t = raw.trim();
    try { return JSON.parse(t); } catch {
      try { return JSON.parse(t.split(/\r?\n/).pop() || ""); } catch { return { text: raw }; }
    }
  };

  const classify = (s) => {
    if (!s) return "missing";
    if (s.status === "pending" && s.assignee_context_id === assigneeContextId) return "pending_unacknowledged";
    if (s.status === "in_progress" && s.assignee_context_id === assigneeContextId) return "server_in_progress";
    if (s.status === "completed" && s.assignee_context_id === assigneeContextId) return "server_completed";
    if (s.status === "blocked") return s.assignee_context_id ? "server_blocked_assigned" : "server_blocked_unassigned";
    if (s.status === "cancelled") return "server_cancelled";
    return "server_changed";
  };
  const summarize = (s) => (!s ? null : {
    subtask_id: s.subtask_id, mission_id: s.mission_id, status: s.status, revision: s.revision,
    assignee_context_id: s.assignee_context_id ?? null, summary: s.summary ?? null,
    release_reason: s.release_reason ?? null, updated_at: s.updated_at,
  });
  const reply = (ok, outcome, extra) => ({
    ok, outcome, sent: false, assigned: false, replayed: false, provider, marker: null,
    receiptState: classify(extra?.subtask), ...extra, subtask: summarize(extra?.subtask), transport: extra?.transport ?? null,
  });

  const readSubtask = async () => {
    const page = await callMcp(listTool, { mission_id: missionId, actor_context_handle: handle, subtask_id: subtaskId }, "subtask_list", true);
    return Array.isArray(page?.subtasks) ? page.subtasks.find((s) => s && s.subtask_id === subtaskId) || null : null;
  };
  const sleep = (ms) => (ms > 0 && typeof setTimeout === "function" ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve());
  const pollReceipt = async (initial, delayFirst) => {
    let latest = initial;
    for (let i = 0; i < pollAttempts; i++) {
      if (i > 0 || delayFirst) await sleep(pollIntervalMs);
      latest = await readSubtask();
      if (!latest || latest.status !== "pending" || latest.assignee_context_id !== assigneeContextId) break;
    }
    return latest;
  };

  const current = await readSubtask();
  if (!current) return reply(false, "not_found", { subtask: null });
  const currentAssignee = current.assignee_context_id ?? null;
  if (currentAssignee && currentAssignee !== assigneeContextId) return reply(false, "refused_assigned_to_other", { subtask: current });
  if (currentAssignee === assigneeContextId) {
    const marker = `ab-dispatch:v1:${missionId}:${subtaskId}:r${current.revision}`;
    return reply(true, "polled_existing_assignment", { assigned: true, marker, subtask: await pollReceipt(current, false) });
  }
  if (current.status !== "pending") return reply(false, "refused_not_unassigned_pending", { subtask: current });
  if (ifRevision !== undefined && current.revision !== ifRevision) return reply(false, "revision_mismatch", { subtask: current });

  const idempotencyKey = typeof cfg.idempotencyKey === "string" && cfg.idempotencyKey.trim()
    ? cfg.idempotencyKey.trim()
    : `ab-web-dispatch:v1:${missionId}:${subtaskId}:r${current.revision}:${assigneeContextId}`;
  const assignRes = await callMcp(assignTool, {
    mission_id: missionId, actor_context_handle: handle, subtask_id: subtaskId,
    assignee_context_id: assigneeContextId, if_revision: current.revision, idempotency_key: idempotencyKey,
  }, "subtask_assign", true);

  const assigned = assignRes?.subtask;
  if (!assigned || assigned.subtask_id !== subtaskId || assigned.assignee_context_id !== assigneeContextId) {
    throw new Error("subtask_assign:invalid_response_subtask");
  }
  const marker = `ab-dispatch:v1:${missionId}:${subtaskId}:r${assigned.revision}`;
  if (assignRes.replayed !== false) {
    return reply(true, "polled_replayed_assignment", { assigned: true, replayed: true, marker, subtask: await pollReceipt(assigned, false) });
  }

  const body = [
    `Dispatch marker: ${marker}`, `Mission: ${missionId}`, `Subtask: ${subtaskId}`,
    `Assigned revision: ${assigned.revision}`, `Assignee context: ${assigneeContextId}`,
    `Read your assigned goal via agent_bridge_mission_subtask_list (mission_id=${missionId}, subtask_id=${subtaskId}), then report in_progress, blocked, or completed via agent_bridge_mission_subtask_update.`,
  ].join("\n");

  let transport = null;
  try {
    if (provider === "chatgpt") {
      const prompt = `@Agent Bridge Workstation [$agent-bridge](app://${chatgptCfg.connectorId})\n${body}`;
      transport = await callMcp(sendTool, { threadId: chatgptCfg.threadId, prompt }, "chatgpt_send", false);
    } else {
      const payload = { ...geminiCfg, marker, prompt: body, missionId, subtaskId, assignedRevision: assigned.revision, assigneeContextId };
      const code = `await (async () => {\n` +
        `  const cfg = ${JSON.stringify(payload)};\n` +
        `  const { pathToFileURL } = await import("node:url");\n` +
        `  const norm = (u) => String(u || "").split("#")[0].replace(/\\/+$/, "");\n` +
        `  let br = typeof browser !== "undefined" ? browser : (cfg.browserId === "iab" && typeof iab !== "undefined" ? iab : (cfg.browserId === "dot" && typeof dot !== "undefined" ? dot : null));\n` +
        `  if (!br) {\n` +
        `    let ag = typeof agent !== "undefined" ? agent : null;\n` +
        `    if (!ag) { if (!cfg.browserClientPath) throw new Error("missing_browser_client_path"); const { setupBrowserRuntime } = await import(pathToFileURL(cfg.browserClientPath).href); ag = await setupBrowserRuntime(); }\n` +
        `    br = await ag.browsers.get(cfg.browserId);\n` +
        `  }\n` +
        `  const meta = (await br.tabs.list()).find((t) => t && t.id === cfg.tabId);\n` +
        `  if (!meta) throw new Error("gemini_tab_not_found");\n` +
        `  if (norm(meta.url) !== norm(cfg.threadUrl)) throw new Error("gemini_tab_url_mismatch");\n` +
        `  const tab = await br.tabs.get(meta.id);\n` +
        `  const visibleDom = await tab.dom_cua.get_visible_dom();\n` +
        `  const mod = await import(pathToFileURL(cfg.modulePath).href);\n` +
        `  const fn = mod.sendGeminiAssignment || mod.deliver || mod.send || mod.default;\n` +
        `  if (typeof fn !== "function") throw new Error("gemini_module_missing_entrypoint");\n` +
        `  const result = await fn({ browser: br, tab, tabId: meta.id, url: meta.url || cfg.threadUrl, threadUrl: cfg.threadUrl, visibleDom, prompt: cfg.prompt, message: cfg.prompt, marker: cfg.marker, missionId: cfg.missionId, subtaskId: cfg.subtaskId, assignedRevision: cfg.assignedRevision, assigneeContextId: cfg.assigneeContextId });\n` +
        `  nodeRepl.write(JSON.stringify({ ok: true, tabId: meta.id, url: meta.url || cfg.threadUrl, result: result ?? null }));\n` +
        `})();`;
      transport = await callMcp(replTool, { code }, "gemini_send", false);
    }
  } catch (err) {
    return reply(false, "send_failed_or_uncertain", { assigned: true, marker, subtask: assigned, error: redact(err?.message || String(err)) });
  }
  if (provider === "gemini" && transport?.result?.ok === false) {
    const out = transport.result.status === "not_sent" ? "blocked_before_send" : "send_failed_or_uncertain";
    return reply(false, out, { assigned: true, marker, subtask: assigned, transport, error: String(transport.result.reasonCode || transport.result.status || "gemini_send_failed") });
  }
  return reply(true, "dispatched", { sent: true, assigned: true, marker, subtask: await pollReceipt(assigned, true), transport });
})
