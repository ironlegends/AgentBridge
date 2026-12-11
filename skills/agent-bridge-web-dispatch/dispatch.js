(async function (input, tools) {
  "use strict";
  const cfg = input || {};
  const unsent = { failureClass: null, sent: false, assigned: false, replayed: false, marker: null };
  // A caller requesting supervision must never enter a thread-only transport.
  if ("remoteAttempt" in Object(cfg)) {
    const options = cfg.remoteAttempt;
    const provider = cfg.provider;
    const hasOptions = options !== null && typeof options === "object" && !Array.isArray(options);
    return {
      ...unsent, ok: false, outcome: hasOptions ? "refused_remote_binding" : "refused_remote_options",
      provider: ["chatgpt", "gemini"].includes(provider) ? provider : null,
      supervised: true, transportInvoked: false, deliveryStatus: "not_sent",
      receiptState: "not_observed", subtask: null, transport: null,
    };
  }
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
  const mode = cfg.mode === undefined ? "single" : reqStr(cfg.mode, "mode");
  if (mode !== "single" && mode !== "two_stage") throw new Error("invalid_mode");
  if (cfg.recoverWorkStage !== undefined && typeof cfg.recoverWorkStage !== "boolean") throw new Error("invalid_recoverWorkStage");
  const recoverWorkStage = Boolean(cfg.recoverWorkStage);
  if (recoverWorkStage && (mode !== "two_stage" || provider !== "gemini")) throw new Error("invalid_recoverWorkStage");

  const ifRevision = cfg.ifRevision === undefined ? undefined : optInt(cfg.ifRevision, 0, 1, Number.MAX_SAFE_INTEGER, "ifRevision");
  const pollAttempts = optInt(cfg.pollAttempts, 4, 0, 20, "pollAttempts");
  const pollIntervalMs = optInt(cfg.pollIntervalMs, 2000, 0, 30000, "pollIntervalMs");
  const inProgressPollAttempts = optInt(cfg.inProgressPollAttempts, 15, 1, 120, "inProgressPollAttempts");
  const completionPollAttempts = optInt(cfg.completionPollAttempts, 30, 1, 300, "completionPollAttempts");
  const maxConcurrentPerProvider = optInt(cfg.maxConcurrentPerProvider, 1, 1, 4, "maxConcurrentPerProvider");

  const listTool = tools?.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list;
  const assignTool = tools?.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign;
  if (typeof listTool !== "function" || typeof assignTool !== "function") throw new Error("missing_subtask_mcp_tools");
  const checkpointsTool = tools?.mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoints;
  const checkpointTool = tools?.mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoint;
  if (recoverWorkStage && (typeof checkpointsTool !== "function" || typeof checkpointTool !== "function")) {
    throw new Error("missing_mission_checkpoint_tools");
  }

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
    const isLocalAbsFile = (p) => {
      if (typeof p !== "string" || !p || /[\x00-\x1f\x7f]/.test(p)) return false;
      if (!/^(?:[a-zA-Z]:[\\/]|\/(?!\/))/.test(p)) return false;
      if (/[\\/]$/.test(p)) return false;
      if (/(?:^|[\\/])\.\.?(?:[\\/]|$)/.test(p)) return false;
      return true;
    };
    const g = cfg.gemini || {};
    const tabId = reqStr(g.tabId ?? cfg.tabId, "tabId");
    const threadUrl = reqStr(g.threadUrl ?? cfg.threadUrl, "threadUrl");
    if (!/^https:\/\/gemini\.google\.com(?:\/u\/\d+)?\/app\/[A-Za-z0-9_-]+$/.test(threadUrl)) throw new Error("invalid_threadUrl");
    const modulePath = reqStr(g.modulePath ?? cfg.modulePath, "modulePath");
    if (!isLocalAbsFile(modulePath) || !modulePath.endsWith("gemini.mjs")) throw new Error("invalid_modulePath");
    const rawBrowserId = g.browserId !== undefined ? g.browserId : cfg.browserId;
    const browserId = rawBrowserId === undefined ? "iab" : reqStr(rawBrowserId, "browserId");
    if (browserId !== "iab" && browserId !== "chrome") throw new Error("invalid_browserId");
    const bcp = g.browserClientPath ?? cfg.browserClientPath ?? null;
    if (bcp !== null && (typeof bcp !== "string" || !isLocalAbsFile(bcp.trim()))) throw new Error("invalid_browserClientPath");
    const rawIdleTimeout = g.responseIdleTimeoutMs !== undefined ? g.responseIdleTimeoutMs : cfg.responseIdleTimeoutMs;
    const responseIdleTimeoutMs = rawIdleTimeout === undefined
      ? undefined
      : optInt(rawIdleTimeout, 0, 0, 180000, "responseIdleTimeoutMs");
    const rawRequestedModel = g.requestedModel !== undefined ? g.requestedModel : cfg.requestedModel;
    const requestedModel = rawRequestedModel === undefined ? "neon_high" : rawRequestedModel;
    if (requestedModel !== "neon_high" && requestedModel !== "hydrogen_high") throw new Error("invalid_requestedModel");
    const rawRestore = g.restoreNeonHigh !== undefined ? g.restoreNeonHigh : cfg.restoreNeonHigh;
    if (rawRestore !== undefined && typeof rawRestore !== "boolean") throw new Error("invalid_restoreNeonHigh");
    const restoreNeonHigh = Boolean(rawRestore);
    if (restoreNeonHigh && (mode !== "two_stage" || browserId !== "chrome" || requestedModel !== "neon_high")) throw new Error("invalid_restoreNeonHigh");
    geminiCfg = { tabId, threadUrl, modulePath, browserId, browserClientPath: bcp?.trim() || null, responseIdleTimeoutMs, requestedModel, restoreNeonHigh };
  }

  const CHATGPT_ERR_RE = /\b(?:rate[-_ ]?limit(?:ed)?|too many requests|429|usage[-_ ]?limit|quota[-_ ]?exceeded|temporarily unavailable|try again later|failed to send|unable to send)\b|^\s*error\b/i;
  const CHATGPT_CHALLENGE_RE = /\b(?:captcha|verify you are human|unusual activity)\b/i;
  const CHATGPT_QUOTA_RE = /\b(?:rate[-_ ]?limit(?:ed)?|too many requests|429|usage[-_ ]?limit|quota[-_ ]?exceeded)\b/i;
  const parseChatgptSignals = (transport, extraText = "") => {
    const isObj = Boolean(transport && typeof transport === "object" && !Array.isArray(transport));
    const texts = [
      typeof extraText === "string" ? extraText : "",
      typeof transport === "string" ? transport : "",
      ...(isObj ? [
        typeof transport.text === "string" ? transport.text : "",
        typeof transport.message === "string" ? transport.message : "",
        typeof transport.detail === "string" ? transport.detail : "",
        typeof transport.error === "string"
          ? transport.error
          : (typeof transport.error?.message === "string" ? transport.error.message : ""),
      ] : []),
    ].filter(Boolean);
    const statusVals = isObj ? [transport.status, transport.error?.status] : [];
    const codeVals = isObj ? [transport.code, transport.error?.code] : [];
    const allCodes = [...statusVals, ...codeVals];
    const isQuotaCode = (c) => c === 429 || (typeof c === "string" && /429|limit|quota/i.test(c));
    const challenge = texts.some((s) => CHATGPT_CHALLENGE_RE.test(s));
    const quota = allCodes.some(isQuotaCode) || texts.some((s) => CHATGPT_QUOTA_RE.test(s));
    const error = challenge || quota || texts.some((s) => CHATGPT_ERR_RE.test(s)) || (isObj && (
      transport.ok === false || Boolean(transport.error) || Boolean(transport.detail) || transport.isError === true ||
      statusVals.some((c) => typeof c === "string" && /^(?:error|failed)$/i.test(c)) ||
      codeVals.some((c) => typeof c === "string" && /err|fail|denied/i.test(c))
    ));
    return { isObj, error, challenge, quota };
  };
  const FAILURE_OUTCOMES = new Set([
    "blocked_before_send", "send_failed_or_uncertain",
    "blocked_before_work_send", "work_send_failed_or_uncertain",
    "timed_out_waiting_in_progress", "timed_out_waiting_terminal",
  ]);
  const GEMINI_OPERATOR_REASONS = new Set(["url_mismatch", "wrong_model", "draft_present"]);
  const classifyFailure = (prov, deliveryStatus, outcome, reason, transport = null) => {
    if (!FAILURE_OUTCOMES.has(outcome)) return null;
    if (outcome === "timed_out_waiting_in_progress" || outcome === "timed_out_waiting_terminal") return "inactivity";
    const text = typeof reason === "string" ? reason.trim() : "";
    if (prov === "gemini") {
      if (text === "sign_in_required") return "sign_in";
      if (text === "challenge_required") return "challenge";
      if (deliveryStatus === "not_sent") {
        if (text === "consent_required") return "consent";
        if (text === "response_in_progress") return "inactivity";
        if (GEMINI_OPERATOR_REASONS.has(text) || text.startsWith("invalid_")) return "operator_state";
      }
      return "provider_error";
    }
    const sig = parseChatgptSignals(transport, text);
    if (sig.challenge) return "challenge";
    if (sig.quota) return "quota";
    return "provider_error";
  };
  const GEMINI_REQUESTED_MODEL_LABELS = { neon_high: "Gemini Neon High", hydrogen_high: "Gemini Hydrogen High" };
  const geminiRequestedModelLabel = geminiCfg ? GEMINI_REQUESTED_MODEL_LABELS[geminiCfg.requestedModel] : null;
  const unknownUiEvidence = () => ({
    substitution: "unknown", demandNotice: false, subsequentSelector: "unknown", turnMatched: false, isLastTurn: false,
  });
  const sanitizeUiEvidence = (e) => (!e || typeof e !== "object" || Array.isArray(e) ? unknownUiEvidence() : {
    substitution: e.substitution === "explicit_fallback_banner" ? "explicit_fallback_banner" : "unknown",
    demandNotice: Boolean(e.demandNotice),
    subsequentSelector: /^(?:neon_high|neon_other_effort|hydrogen_high|hydrogen_other|other_mode|unknown)$/.test(e.subsequentSelector) ? e.subsequentSelector : "unknown",
    turnMatched: Boolean(e.turnMatched),
    isLastTurn: Boolean(e.isLastTurn),
  });

  const MCP_ERR_PAYLOAD = Symbol("mcpErrorPayload");
  const parseJsonObject = (raw) => {
    if (typeof raw !== "string") return null;
    const t = raw.trim();
    if (!t) return null;
    try {
      const p = JSON.parse(t);
      if (p && typeof p === "object" && !Array.isArray(p)) return p;
    } catch {}
    const last = t.split(/\r?\n/).pop() || "";
    if (last && last !== t) {
      try {
        const p = JSON.parse(last);
        if (p && typeof p === "object" && !Array.isArray(p)) return p;
      } catch {}
    }
    return null;
  };
  const callMcp = async (fn, args, label, parseJson) => {
    const res = await fn(args);
    const raw = typeof res?.content?.[0]?.text === "string" ? res.content[0].text : null;
    if (res?.isError) {
      const err = new Error(`${label}:${redact(raw || "tool_error")}`);
      const sc = res.structuredContent && typeof res.structuredContent === "object" && !Array.isArray(res.structuredContent)
        ? res.structuredContent
        : null;
      err[MCP_ERR_PAYLOAD] = parseJsonObject(raw) ?? sc;
      throw err;
    }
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
    if (s.status === "blocked") {
      if (s.assignee_context_id === assigneeContextId) return "server_blocked_assigned";
      return s.assignee_context_id ? "server_changed" : "server_blocked_unassigned";
    }
    if (s.status === "cancelled") return "server_cancelled";
    return "server_changed";
  };
  const summarize = (s) => (!s ? null : {
    subtask_id: s.subtask_id, mission_id: s.mission_id, status: s.status, revision: s.revision,
    assignee_context_id: s.assignee_context_id ?? null, summary: s.summary ?? null,
    release_reason: s.release_reason ?? null, updated_at: s.updated_at,
  });
  const reply = (ok, outcome, extra) => ({
    ...unsent, ok, outcome, provider,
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

  const runGeminiModuleRepl = async (payload, callLines, timeoutMs, label, classifyUrlMismatch = false) => {
    const urlCheckLines = classifyUrlMismatch
      ? `  const mod = await import(pathToFileURL(cfg.modulePath).href);\n` +
        `  if (norm(meta.url) !== norm(cfg.threadUrl)) {\n` +
        `    const reasonCode = (typeof mod.classifyMismatchUrl === "function" ? mod.classifyMismatchUrl(meta.url) : null) || "url_mismatch";\n` +
        `    nodeRepl.write(JSON.stringify({ ok: true, browserId: cfg.browserId, tabId: meta.id, result: { status: "not_sent", ok: false, uncertain: false, sendBoundaryCrossed: false, reasonCode } }));\n` +
        `    return;\n` +
        `  }\n` +
        `  const tab = await br.tabs.get(meta.id);\n`
      : `  if (norm(meta.url) !== norm(cfg.threadUrl)) throw new Error("gemini_tab_url_mismatch");\n` +
        `  const tab = await br.tabs.get(meta.id);\n` +
        `  const mod = await import(pathToFileURL(cfg.modulePath).href);\n`;
    const code = `await (async () => {\n` +
      `  const cfg = ${JSON.stringify(payload)};\n` +
      `  const { pathToFileURL } = await import("node:url");\n` +
      `  const norm = (u) => String(u || "").split("#")[0].replace(/\\/+$/, "");\n` +
      `  let ag = typeof agent !== "undefined" ? agent : null;\n` +
      `  if (!ag) { if (!cfg.browserClientPath) throw new Error("missing_browser_client_path"); const { setupBrowserRuntime } = await import(pathToFileURL(cfg.browserClientPath).href); ag = await setupBrowserRuntime(); }\n` +
      `  const br = await ag.browsers.get(cfg.browserId);\n` +
      `  if (!br) throw new Error(\`gemini_\${cfg.browserId}_browser_unavailable\`);\n` +
      `  const meta = (await br.tabs.list()).find((t) => t && t.id === cfg.tabId);\n` +
      `  if (!meta) throw new Error("gemini_tab_not_found");\n` +
      urlCheckLines +
      `  ${callLines}\n` +
      `  nodeRepl.write(JSON.stringify({ ok: true, browserId: cfg.browserId, tabId: meta.id, url: meta.url || cfg.threadUrl, result: result ?? null }));\n` +
      `})();`;
    const replArgs = timeoutMs ? { code, timeout_ms: timeoutMs } : { code };
    return callMcp(replTool, replArgs, label, false);
  };

  const observeGeminiTurn = async (marker) => {
    if (provider !== "gemini") return null;
    try {
      const payload = {
        tabId: geminiCfg.tabId, threadUrl: geminiCfg.threadUrl, modulePath: geminiCfg.modulePath,
        browserId: geminiCfg.browserId, browserClientPath: geminiCfg.browserClientPath, marker,
      };
      const callLines = `const result = typeof mod.observeGeminiModelEvidence === "function"` +
        ` ? await mod.observeGeminiModelEvidence({ tab, threadUrl: cfg.threadUrl, marker: cfg.marker }) : null;`;
      const res = await runGeminiModuleRepl(payload, callLines, 15000, "gemini_observe_model");
      return sanitizeUiEvidence(res?.result);
    } catch {
      return unknownUiEvidence();
    }
  };

  const verifyGeminiRecovery = (startMarker, workMarker, expectedThreadHash) => runGeminiModuleRepl({
    tabId: geminiCfg.tabId, threadUrl: geminiCfg.threadUrl, modulePath: geminiCfg.modulePath,
    browserId: geminiCfg.browserId, browserClientPath: geminiCfg.browserClientPath, startMarker, workMarker, expectedThreadHash,
  }, `if (typeof mod.verifyGeminiRecoveryThread !== "function") throw new Error("gemini_module_missing_recovery_verifier");\n  const result = await mod.verifyGeminiRecoveryThread({ tab, threadUrl: cfg.threadUrl, startMarker: cfg.startMarker, workMarker: cfg.workMarker, expectedThreadHash: cfg.expectedThreadHash });`, 15000, "gemini_verify_recovery").then((r) => (r?.result && typeof r.result === "object" && !Array.isArray(r.result) ? r.result : null));

  const deliverPrompt = async (marker, body, waitForIdleMs = 0) => {
    let transport = null, sendErr = null;
    try {
      if (provider === "chatgpt") {
        const prompt = `@Agent Bridge Workstation [$agent-bridge](app://${chatgptCfg.connectorId})\n${body}`;
        transport = await callMcp(sendTool, { threadId: chatgptCfg.threadId, prompt }, "chatgpt_send", false);
      } else {
        const payload = {
          tabId: geminiCfg.tabId, threadUrl: geminiCfg.threadUrl, modulePath: geminiCfg.modulePath,
          browserId: geminiCfg.browserId, browserClientPath: geminiCfg.browserClientPath,
          marker, message: body, waitForIdleMs, requestedModel: geminiCfg.requestedModel, restoreNeonHigh: geminiCfg.restoreNeonHigh,
        };
        const callLines = `if (typeof mod.sendGeminiAssignment !== "function") throw new Error("gemini_module_missing_entrypoint");\n` +
          `  const result = await mod.sendGeminiAssignment({ tab, threadUrl: cfg.threadUrl, marker: cfg.marker, message: cfg.message, browserId: cfg.browserId, waitForIdleMs: cfg.waitForIdleMs, requestedModel: cfg.requestedModel, restoreNeonHigh: cfg.restoreNeonHigh });`;
        const replTimeoutMs = waitForIdleMs > 0 || geminiCfg.restoreNeonHigh
          ? Math.min(240000, waitForIdleMs + (geminiCfg.restoreNeonHigh ? 40000 : 30000))
          : 0;
        transport = await runGeminiModuleRepl(payload, callLines, replTimeoutMs, "gemini_send", true);
      }
    } catch (err) {
      sendErr = err;
    }

    let deliveryStatus = "submitted", failureError = null;
    if (sendErr) {
      deliveryStatus = "uncertain";
      failureError = redact(sendErr?.message || String(sendErr));
    } else if (provider === "chatgpt") {
      const t = transport;
      const sig = parseChatgptSignals(t);
      const isObj = sig.isObj;
      const hasErr = !isObj || sig.error || sig.challenge || sig.quota;
      const replyThread = isObj ? (t.threadId ?? t.thread_id) : undefined;
      const threadMismatch = replyThread !== undefined && replyThread !== chatgptCfg.threadId;
      const nativeOk = !hasErr && replyThread === chatgptCfg.threadId;
      const legacyOk = !hasErr && replyThread === undefined && (
        t.ok === true || t.accepted === true || t.sent === true || t.submitted === true ||
        (typeof t.status === "string" && /^(?:ok|sent|submitted|accepted|queued)$/i.test(t.status))
      );
      if (!nativeOk && !legacyOk) {
        deliveryStatus = "uncertain";
        const errDetail = threadMismatch
          ? "chatgpt_thread_mismatch"
          : (typeof t === "string" && t.trim()) || (isObj && (
            (typeof t.error === "string" ? t.error : t.error?.message || (t.error ? JSON.stringify(t.error) : "")) ||
            (typeof t.detail === "string" ? t.detail : (t.detail ? JSON.stringify(t.detail) : "")) ||
            t.message || (typeof t.text === "string" ? t.text : "") || t.status || t.code
          )) || "unexpected_chatgpt_response";
        failureError = redact(String(errDetail));
      }
    } else {
      const gRes = transport?.result;
      const gStatus = gRes && typeof gRes === "object" && !Array.isArray(gRes) ? gRes.status : null;
      if (gStatus !== "submitted" || gRes.ok === false) {
        deliveryStatus = gStatus === "not_sent" ? "not_sent" : "uncertain";
        const errDetail = gRes && typeof gRes === "object"
          ? (gRes.reasonCode || gRes.reason || gRes.error || (deliveryStatus === "not_sent" ? "not_sent" : "unexpected_gemini_response"))
          : "unexpected_gemini_response";
        failureError = redact(String(errDetail));
      }
    }
    const errorTransport = provider === "chatgpt" ? (sendErr?.[MCP_ERR_PAYLOAD] ?? null) : null;
    return { transport, sendErr, deliveryStatus, failureError, errorTransport };
  };

  const recordCheckpoint = async (summaryObj) => {
    try {
      const observeTool = tools?.mcp__codex_apps__agent_bridge_agent_bridge_mission_observe;
      const checkpointTool = tools?.mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoint;
      if (typeof observeTool !== "function" || typeof checkpointTool !== "function") throw new Error("missing_mission_checkpoint_tools");
      const obs = await callMcp(observeTool, { mission_id: missionId, actor_context_handle: handle }, "mission_observe", true);
      const ifRev = obs?.revision;
      if (!Number.isSafeInteger(ifRev) || ifRev < 1) throw new Error("invalid_observed_revision");
      await callMcp(checkpointTool, {
        mission_id: missionId, actor_context_handle: handle, if_revision: ifRev, summary: JSON.stringify(summaryObj),
      }, "mission_checkpoint", true);
      return null;
    } catch (cpErr) {
      return redact(cpErr?.message || String(cpErr));
    }
  };

  const waitReceipt = async (waitFor, baselineRevision, maxAttempts, initialSubtask, delayMs = pollIntervalMs) => {
    const expectedTerminalRev = waitFor === "in_progress" ? baselineRevision + 2 : baselineRevision + 1;
    let latest = initialSubtask ?? null;
    for (let i = 0; i < maxAttempts; i++) {
      if (delayMs > 0) await sleep(delayMs);
      let s;
      try { s = await readSubtask(); } catch (err) {
        return { state: "receipt_poll_failed", subtask: latest, error: redact(err?.message || String(err)) };
      }
      latest = s;
      if (!s) return { state: "subtask_missing", subtask: null };
      if (s.status === "cancelled") return { state: "stopped_cancelled", subtask: s };
      if (s.status === "blocked") {
        if (s.assignee_context_id === assigneeContextId) {
          return { state: s.revision === expectedTerminalRev ? "blocked" : "stopped_rival_change", subtask: s };
        }
        return { state: s.assignee_context_id ? "stopped_assignee_changed" : "stopped_owner_released", subtask: s };
      }
      if (s.status === "completed") {
        if (s.assignee_context_id !== assigneeContextId) return { state: "stopped_assignee_changed", subtask: s };
        return { state: s.revision === expectedTerminalRev ? "completed" : "stopped_rival_change", subtask: s };
      }
      if (s.assignee_context_id !== assigneeContextId) return { state: "stopped_assignee_changed", subtask: s };
      if (waitFor === "in_progress") {
        if (s.status === "in_progress") return { state: s.revision === baselineRevision + 1 ? "in_progress" : "stopped_rival_change", subtask: s };
        if (s.status === "pending" && s.revision === baselineRevision) continue;
        return { state: "stopped_rival_change", subtask: s };
      }
      if (s.status === "in_progress" && s.revision === baselineRevision) continue;
      return { state: "stopped_rival_change", subtask: s };
    }
    return { state: "timeout", subtask: latest };
  };

  const IN_FLIGHT_KEY = Symbol.for("agent-bridge.web-dispatch.in-flight");
  const inFlight = globalThis[IN_FLIGHT_KEY] instanceof Map
    ? globalThis[IN_FLIGHT_KEY]
    : (globalThis[IN_FLIGHT_KEY] = new Map());
  let providerSlots = inFlight.get(provider);
  if (!(providerSlots instanceof Set)) {
    providerSlots = new Set();
    inFlight.set(provider, providerSlots);
  }
  if (providerSlots.has(subtaskId) || providerSlots.size >= maxConcurrentPerProvider) {
    return reply(false, "refused_provider_busy", { subtask: null });
  }
  providerSlots.add(subtaskId);
  try {
  const current = await readSubtask();
  if (!current) return reply(false, "not_found", { subtask: null });
  const currentAssignee = current.assignee_context_id ?? null;
  if (currentAssignee && currentAssignee !== assigneeContextId) return reply(false, "refused_assigned_to_other", { subtask: current });
  const legacyMarker = `ab-dispatch:v1:${missionId}:${subtaskId}:${assigneeContextId}`;
  if (currentAssignee === assigneeContextId && !recoverWorkStage) {
    return reply(true, "polled_existing_assignment", {
      assigned: true, marker: legacyMarker, ...(mode === "two_stage" ? { mode } : {}), subtask: await pollReceipt(current, false),
    });
  }

  const isGemini = provider === "gemini";
  let startEv = isGemini ? unknownUiEvidence() : null;
  let workEv = isGemini ? unknownUiEvidence() : null;

  if (recoverWorkStage) {
    const refuse = (outcome, extra = {}) => reply(false, outcome, {
      mode: "two_stage", stage: "work", assigned: currentAssignee === assigneeContextId,
      terminal: current.status === "completed" || current.status === "blocked" || current.status === "cancelled",
      subtask: current, ...extra,
    });
    if (currentAssignee !== assigneeContextId || current.status !== "in_progress" ||
      !Number.isSafeInteger(current.revision) || current.revision < 3 ||
      !Number.isSafeInteger(current.mission_revision) || current.mission_revision < 2) {
      return refuse("refused_recovery_ineligible");
    }
    const assignedRev = current.revision - 1, pickupMissionRev = current.mission_revision;
    const startMarker = `ab-dispatch:v2:start:${subtaskId}:r${assignedRev}`, workMarker = `ab-dispatch:v2:work:${subtaskId}:r${current.revision}`;

    let rawCps;
    try {
      const cpPage = await callMcp(checkpointsTool, { mission_id: missionId, actor_context_handle: handle, limit: 100 }, "mission_checkpoints", true);
      rawCps = Array.isArray(cpPage) ? cpPage : (Array.isArray(cpPage?.checkpoints) ? cpPage.checkpoints : null);
    } catch (err) {
      return refuse("refused_recovery_ineligible", { marker: workMarker, error: redact(err?.message || String(err)) });
    }
    if (!rawCps) return refuse("refused_recovery_ineligible", { marker: workMarker });

    const entries = rawCps.flatMap((cp) => {
      if (!cp || !Number.isSafeInteger(cp.revision) || cp.revision < 1 || typeof cp.summary !== "string") return [];
      try { const obj = JSON.parse(cp.summary); return obj && typeof obj === "object" && !Array.isArray(obj) ? [{ rev: cp.revision, obj }] : []; } catch { return []; }
    });
    const starts = entries.filter(({ rev, obj }) => rev < pickupMissionRev && obj.provider === "gemini" && obj.mode === "two_stage" && obj.stage === "start" && obj.marker === startMarker && obj.delivery_state === "submitted" && /^[0-9a-f]{64}$/.test(obj.thread_hash));
    if (starts.length !== 1) return refuse("refused_recovery_ineligible", { marker: workMarker });
    const startCp = starts[0];
    const timeouts = entries.filter(({ rev, obj }) => rev > startCp.rev && rev < pickupMissionRev && obj.provider === "gemini" && obj.mode === "two_stage" && obj.phase === "final" && obj.outcome === "timed_out_waiting_in_progress" && obj.subtask?.subtask_id === subtaskId && obj.subtask?.revision === assignedRev && obj.subtask?.status === "pending" && obj.subtask?.receipt_state === "pending_unacknowledged");
    if (timeouts.length !== 1) return refuse("refused_recovery_ineligible", { marker: workMarker });
    const timeoutCp = timeouts[0];
    if (entries.some(({ rev, obj }) =>
      (obj.stage === "work" && (obj.marker === workMarker || (rev > startCp.rev && typeof obj.marker === "string" && obj.marker.startsWith(`ab-dispatch:v2:work:${subtaskId}:`)))) ||
      (obj.stage === "work_recovery_claim" && (obj.marker === workMarker || obj.start_marker === startMarker)) ||
      (obj.phase === "final" && obj.subtask?.subtask_id === subtaskId && rev > startCp.rev && rev !== timeoutCp.rev)
    )) return refuse("refused_recovery_ineligible", { marker: workMarker });

    let threadCheck;
    try { threadCheck = await verifyGeminiRecovery(startMarker, workMarker, startCp.obj.thread_hash); } catch (err) {
      return refuse("refused_thread_verification", { marker: workMarker, error: redact(err?.message || String(err)) });
    }
    if (threadCheck?.ok !== true || threadCheck.threadHash !== startCp.obj.thread_hash) {
      return refuse("refused_thread_verification", { marker: workMarker, ...(threadCheck?.reasonCode ? { error: redact(String(threadCheck.reasonCode)) } : {}) });
    }
    startEv = sanitizeUiEvidence(threadCheck.uiModelEvidence);

    let claimRes;
    try {
      claimRes = await callMcp(checkpointTool, {
        mission_id: missionId, actor_context_handle: handle, if_revision: pickupMissionRev,
        summary: JSON.stringify({ provider: "gemini", mode: "two_stage", stage: "work_recovery_claim", subtask_id: subtaskId, in_progress_revision: current.revision, start_marker: startMarker, marker: workMarker }),
      }, "mission_checkpoint", true);
    } catch (err) {
      return refuse("refused_recovery_claim", { marker: workMarker, error: redact(err?.message || String(err)) });
    }
    if (!claimRes || typeof claimRes !== "object" || claimRes.revision !== pickupMissionRev + 1 || (claimRes.mission_id !== undefined && claimRes.mission_id !== missionId)) {
      return refuse("refused_recovery_claim", { marker: workMarker, error: "ambiguous_claim_revision" });
    }

    const recheck = await waitReceipt("in_progress", assignedRev, 1, current, 0);
    if (recheck.state !== "in_progress") {
      return refuse(recheck.state, {
        marker: workMarker, assigned: recheck.subtask?.assignee_context_id === assigneeContextId,
        terminal: recheck.state === "completed" || recheck.state === "blocked" || recheck.state === "stopped_cancelled",
        subtask: recheck.subtask, ...(recheck.error ? { error: recheck.error } : {}),
      });
    }
    return await runWorkStage(recheck.subtask, { marker: startMarker, operationKey: `ab56-start:${subtaskId}:r${assignedRev}`, sent: true, deliveryStatus: "submitted", recovered: true, transport: null, checkpointError: null, uiModelEvidence: startEv }, null);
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
  if (assignRes.replayed !== false) {
    return reply(true, "polled_replayed_assignment", {
      assigned: true, replayed: true, marker: legacyMarker, ...(mode === "two_stage" ? { mode } : {}), subtask: await pollReceipt(assigned, false),
    });
  }
  if (assigned.status !== "pending" || !Number.isSafeInteger(assigned.revision) || assigned.revision <= current.revision) {
    throw new Error("subtask_assign:invalid_response_subtask");
  }

  if (mode === "single") {
    const body = [
      `Dispatch marker: ${legacyMarker}`, `Mission: ${missionId}`, `Subtask: ${subtaskId}`,
      `Assigned revision: ${assigned.revision}`, `Assignee context: ${assigneeContextId}`,
      `Read your assigned goal via agent_bridge_mission_subtask_list (mission_id=${missionId}, subtask_id=${subtaskId}), then report in_progress, blocked, or completed via agent_bridge_mission_subtask_update.`,
    ].join("\n");
    const delivery = await deliverPrompt(legacyMarker, body, geminiCfg?.responseIdleTimeoutMs ?? 0);
    const checkpointError = await recordCheckpoint({ provider, marker: legacyMarker, delivery_state: delivery.deliveryStatus });
    if (delivery.deliveryStatus !== "submitted") {
      const failureOutcome = delivery.deliveryStatus === "not_sent" ? "blocked_before_send" : "send_failed_or_uncertain";
      return reply(false, failureOutcome, {
        failureClass: classifyFailure(provider, delivery.deliveryStatus, failureOutcome, delivery.failureError, delivery.sendErr ? delivery.errorTransport : delivery.transport),
        ...(delivery.sendErr ? {} : { sent: false, transport: delivery.transport }),
        deliveryStatus: delivery.deliveryStatus, assigned: true, marker: legacyMarker,
        subtask: assigned, error: delivery.failureError, checkpointError,
      });
    }
    return reply(true, "dispatched", {
      sent: true, deliveryStatus: delivery.deliveryStatus, assigned: true, marker: legacyMarker,
      subtask: await pollReceipt(assigned, true), transport: delivery.transport, checkpointError,
    });
  }

  async function finishTwoStage(ok, outcome, opts) {
    let cpErr = opts.checkpointError ?? null;
    if (isGemini) {
      const finalCpErr = await recordCheckpoint({
        provider, mode: "two_stage", phase: "final", outcome,
        ...(recoverWorkStage ? { recovered: true } : {}),
        model_requested: geminiRequestedModelLabel,
        ui_model_evidence: { start: startEv, work: workEv },
        subtask: {
          subtask_id: subtaskId,
          receipt_state: classify(opts.subtask),
          status: opts.subtask?.status ?? null,
          revision: Number.isSafeInteger(opts.subtask?.revision) ? opts.subtask.revision : null,
        },
      });
      cpErr = finalCpErr || cpErr;
    }
    return reply(ok, outcome, {
      failureClass: ok ? null : classifyFailure(provider, opts.deliveryStatus ?? null, outcome, opts.error ?? null, opts.classifyTransport ?? opts.transport ?? null),
      mode: "two_stage", stage: opts.stage, assigned: true, sent: opts.sent, marker: opts.marker,
      deliveryStatus: opts.deliveryStatus, terminal: Boolean(opts.terminal), timedOut: Boolean(opts.timedOut),
      ...(recoverWorkStage ? { recovered: true } : {}),
      subtask: opts.subtask, transport: opts.transport ?? null,
      stages: { start: opts.startStage, work: opts.workStage ?? null },
      ...(isGemini ? { modelRequested: geminiRequestedModelLabel, uiModelEvidence: { start: startEv, work: workEv } } : {}),
      ...(opts.error ? { error: opts.error } : {}),
      ...(cpErr ? { checkpointError: cpErr } : {}),
    });
  }

  const startMarker = `ab-dispatch:v2:start:${subtaskId}:r${assigned.revision}`;
  const startOpKey = `ab56-start:${subtaskId}:r${assigned.revision}`;
  const startBody = isGemini
    ? `Poste local : passe ${subtaskId} (${missionId}) en in_progress via agent_bridge_mission_subtask_update (if_revision ${assigned.revision}, idempotency_key "${startOpKey}", contexte ${assigneeContextId}), puis arrête-toi. [${startMarker}]`
    : `Appelle agent_bridge_mission_subtask_update pour commencer ${subtaskId} de ${missionId}, status in_progress, if_revision ${assigned.revision}, idempotency_key "${startOpKey}". Utilise ton contexte ${assigneeContextId} déjà rattaché. Arrête-toi après cet appel. [${startMarker}]`;
  const startDelivery = await deliverPrompt(startMarker, startBody, geminiCfg?.responseIdleTimeoutMs ?? 0);
  const startThreadHash = isGemini && typeof startDelivery.transport?.result?.threadHash === "string"
    ? startDelivery.transport.result.threadHash
    : null;
  const startCpErr = await recordCheckpoint({
    provider, mode: "two_stage", stage: "start", marker: startMarker, delivery_state: startDelivery.deliveryStatus,
    ...(startThreadHash ? { thread_hash: startThreadHash } : {}),
  });
  const startStage = {
    marker: startMarker, operationKey: startOpKey, sent: startDelivery.deliveryStatus === "submitted",
    deliveryStatus: startDelivery.deliveryStatus, transport: startDelivery.sendErr ? null : startDelivery.transport, checkpointError: startCpErr,
  };
  if (!startStage.sent) {
    if (isGemini) startStage.uiModelEvidence = startEv;
    return await finishTwoStage(false, startDelivery.deliveryStatus === "not_sent" ? "blocked_before_send" : "send_failed_or_uncertain", {
      stage: "start", sent: false, marker: startMarker, deliveryStatus: startDelivery.deliveryStatus,
      subtask: assigned, transport: startStage.transport,
      ...(startDelivery.sendErr ? { classifyTransport: startDelivery.errorTransport } : {}),
      startStage, error: startDelivery.failureError, checkpointError: startCpErr,
    });
  }

  let gate = await waitReceipt("in_progress", assigned.revision, inProgressPollAttempts, assigned);
  if (isGemini) {
    startEv = await observeGeminiTurn(startMarker);
    startStage.uiModelEvidence = startEv;
    if (gate.state === "in_progress") {
      gate = await waitReceipt("in_progress", assigned.revision, 1, gate.subtask, 0);
    }
  }
  if (gate.state !== "in_progress") {
    const isTerminal = gate.state === "completed" || gate.state === "blocked";
    const timedOut = gate.state === "timeout";
    return await finishTwoStage(isTerminal, timedOut ? "timed_out_waiting_in_progress" : gate.state, {
      stage: "start", sent: true, marker: startMarker, deliveryStatus: startDelivery.deliveryStatus,
      terminal: isTerminal, timedOut, subtask: gate.subtask, transport: startStage.transport, startStage,
      error: gate.error, checkpointError: startCpErr,
    });
  }

  return await runWorkStage(gate.subtask, startStage, startCpErr);

  async function runWorkStage(inProgress, startStage, startCpErr) {
    const workMarker = `ab-dispatch:v2:work:${subtaskId}:r${inProgress.revision}`;
    const workOpKey = `ab56-finish:${subtaskId}:r${inProgress.revision}`;
    const workBody = isGemini
      ? `Poste local : lis ${subtaskId} (${missionId}) via agent_bridge_mission_subtask_list, exécute-la, puis enregistre completed ou blocked avec summary via agent_bridge_mission_subtask_update (if_revision ${inProgress.revision}, idempotency_key "${workOpKey}", contexte ${assigneeContextId}). [${workMarker}]`
      : `Lis ta tâche ${subtaskId} de ${missionId} via agent_bridge_mission_subtask_list, exécute sa demande, puis appelle agent_bridge_mission_subtask_update avec status completed ou blocked, if_revision ${inProgress.revision}, idempotency_key "${workOpKey}" et summary (contexte ${assigneeContextId}). [${workMarker}]`;
    const workDelivery = await deliverPrompt(workMarker, workBody, geminiCfg ? (geminiCfg.responseIdleTimeoutMs ?? 45000) : 0);
    const workCpErr = await recordCheckpoint({
      provider, mode: "two_stage", stage: "work", marker: workMarker, delivery_state: workDelivery.deliveryStatus,
      ...(recoverWorkStage ? { recovered: true } : {}),
    });
    const cpErr = workCpErr || startCpErr;
    const workStage = {
      marker: workMarker, operationKey: workOpKey, sent: workDelivery.deliveryStatus === "submitted",
      deliveryStatus: workDelivery.deliveryStatus, transport: workDelivery.sendErr ? null : workDelivery.transport, checkpointError: workCpErr,
    };
    if (!workStage.sent) {
      let latest = inProgress;
      try { latest = (await readSubtask()) ?? inProgress; } catch {}
      if (isGemini) workStage.uiModelEvidence = workEv;
      return await finishTwoStage(false, workDelivery.deliveryStatus === "not_sent" ? "blocked_before_work_send" : "work_send_failed_or_uncertain", {
        stage: "work", sent: !recoverWorkStage, marker: workMarker, deliveryStatus: workDelivery.deliveryStatus,
        subtask: latest, transport: workStage.transport,
        ...(workDelivery.sendErr ? { classifyTransport: workDelivery.errorTransport } : {}),
        startStage, workStage, error: workDelivery.failureError, checkpointError: cpErr,
      });
    }

    const term = await waitReceipt("terminal", inProgress.revision, completionPollAttempts, inProgress);
    if (isGemini) {
      workEv = await observeGeminiTurn(workMarker);
      workStage.uiModelEvidence = workEv;
    }
    const ok = term.state === "completed" || term.state === "blocked";
    const timedOut = term.state === "timeout";
    return await finishTwoStage(ok, timedOut ? "timed_out_waiting_terminal" : term.state, {
      stage: "work", sent: true, marker: workMarker, deliveryStatus: workDelivery.deliveryStatus,
      terminal: ok, timedOut, subtask: term.subtask, transport: workStage.transport, startStage, workStage,
      error: term.error, checkpointError: cpErr,
    });
  }
  } finally {
    providerSlots.delete(subtaskId);
    if (providerSlots.size === 0 && inFlight.get(provider) === providerSlots) inFlight.delete(provider);
  }
})
