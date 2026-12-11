(/** @type {WebDispatch.Dispatch} */ (async function (input, tools) {
  "use strict";
  /** @type {WebDispatch.JsonObject} */
  const cfg = input || {};
  /** @param {unknown} value @returns {value is WebDispatch.JsonObject} */
  const isRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
  /** @type {(value: unknown) => WebDispatch.JsonObject} */
  const asRecord = (value) => isRecord(value) ? value : {};
  /** @param {unknown} value @returns {WebDispatch.JsonObject} */
  const asOptions = (value) => /** @type {WebDispatch.JsonObject} */ (Object(value ?? {}));
  /** @param {unknown} value @returns {value is () => unknown} */
  const isHandleGetter = (value) => typeof value === "function";
  /** @param {unknown} err */
  const errorMessage = (err) => asRecord(err).message || String(err);
  const unsent = { failureClass: null, sent: false, assigned: false, replayed: false, marker: null };
  // A caller requesting supervision must never enter a thread-only transport.
  if ("remoteAttempt" in Object(cfg)) {
    const options = cfg.remoteAttempt;
    const provider = cfg.provider;
    const hasOptions = options !== null && typeof options === "object" && !Array.isArray(options);
    return {
      ...unsent, ok: false, outcome: hasOptions ? "refused_remote_binding" : "refused_remote_options",
      provider: provider === "chatgpt" || provider === "gemini" ? provider : null,
      supervised: true, transportInvoked: false, deliveryStatus: "not_sent",
      receiptState: "not_observed", subtask: null, transport: null,
    };
  }
  const getHandle = cfg.getActorContextHandle;
  const handle = isHandleGetter(getHandle) ? Reflect.apply(getHandle, cfg, []) : cfg.actorContextHandle;
  /** @param {unknown} v */
  const redact = (v) => (typeof handle === "string" && handle && typeof v === "string" ? v.split(handle).join("[redacted]") : String(v ?? ""));
  /** @param {unknown} v @param {string} k */
  const reqStr = (v, k) => { if (typeof v !== "string" || !v.trim()) throw new Error(`invalid_${k}`); return v.trim(); };
  /** @param {unknown} v @param {number} d @param {number} lo @param {number} hi @param {string} k */
  const optInt = (v, d, lo, hi, k) => {
    if (v === undefined) return d;
    if (typeof v !== "number" || !Number.isSafeInteger(v) || v < lo || v > hi) throw new Error(`invalid_${k}`);
    return v;
  };
  if (typeof handle !== "string" || !handle.trim()) throw new Error("missing_actor_context_handle");

  const missionId = reqStr(cfg.missionId, "missionId");
  const subtaskId = reqStr(cfg.subtaskId, "subtaskId");
  const assigneeContextId = reqStr(cfg.assigneeContextId, "assigneeContextId");
  const providerValue = reqStr(cfg.provider, "provider");
  if (providerValue !== "chatgpt" && providerValue !== "gemini") throw new Error("invalid_provider");
  /** @type {WebDispatch.Provider} */
  const provider = providerValue;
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

  /** @type {WebDispatch.ChatgptConfig | null} */
  let chatgptCfg = null;
  /** @type {WebDispatch.GeminiConfig | null} */
  let geminiCfg = null;
  /** @type {WebDispatch.Tool | undefined} */
  let sendTool;
  /** @type {WebDispatch.Tool | undefined} */
  let replTool;
  if (provider === "chatgpt") {
    sendTool = tools?.mcp__codex_app__send_message_to_thread;
    if (typeof sendTool !== "function") throw new Error("missing_chatgpt_send_tool");
    const chatgpt = asOptions(cfg.chatgpt);
    const threadId = reqStr(chatgpt.threadId ?? cfg.threadId, "threadId");
    const connectorId = reqStr(chatgpt.connectorId ?? cfg.connectorId, "connectorId");
    if (/[\s[\]()]/.test(connectorId)) throw new Error("invalid_connectorId");
    chatgptCfg = { threadId, connectorId };
  } else {
    replTool = tools?.mcp__node_repl__js;
    if (typeof replTool !== "function") throw new Error("missing_node_repl_js_tool");
    /** @param {unknown} p */
    const isLocalAbsFile = (p) => {
      if (typeof p !== "string" || !p || /[\x00-\x1f\x7f]/.test(p)) return false;
      if (!/^(?:[a-zA-Z]:[\\/]|\/(?!\/))/.test(p)) return false;
      if (/[\\/]$/.test(p)) return false;
      if (/(?:^|[\\/])\.\.?(?:[\\/]|$)/.test(p)) return false;
      return true;
    };
    const g = asOptions(cfg.gemini || {});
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
  /** @param {unknown} value @returns {value is DispatchGemini.PickerMode} */
  const isPickerMode = (value) => typeof value === "string" && /^(?:neon_high|neon_other_effort|hydrogen_high|hydrogen_other|other_mode|unknown)$/.test(value);
  /** @param {unknown} transport @param {string} [extraText] */
  const parseChatgptSignals = (transport, extraText = "") => {
    const response = isRecord(transport) ? transport : null;
    const nestedError = response ? asRecord(response.error) : {};
    const isObj = response !== null;
    const texts = [
      typeof extraText === "string" ? extraText : "",
      typeof transport === "string" ? transport : "",
      ...(response ? [
        typeof response.text === "string" ? response.text : "",
        typeof response.message === "string" ? response.message : "",
        typeof response.detail === "string" ? response.detail : "",
        typeof response.error === "string"
          ? response.error
          : (typeof nestedError.message === "string" ? nestedError.message : ""),
      ] : []),
    ].filter(Boolean);
    const statusVals = response ? [response.status, nestedError.status] : [];
    const codeVals = response ? [response.code, nestedError.code] : [];
    const allCodes = [...statusVals, ...codeVals];
    /** @param {unknown} c */
    const isQuotaCode = (c) => c === 429 || (typeof c === "string" && /429|limit|quota/i.test(c));
    const challenge = texts.some((s) => CHATGPT_CHALLENGE_RE.test(s));
    const quota = allCodes.some(isQuotaCode) || texts.some((s) => CHATGPT_QUOTA_RE.test(s));
    const error = challenge || quota || texts.some((s) => CHATGPT_ERR_RE.test(s)) || (response !== null && (
      response.ok === false || Boolean(response.error) || Boolean(response.detail) || response.isError === true ||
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
  /** @param {WebDispatch.Provider} prov @param {WebDispatch.DeliveryStatus | null} deliveryStatus @param {string} outcome @param {unknown} reason @param {unknown} [transport] @param {unknown} [quotaNotice] @returns {WebDispatch.FailureClass | null} */
  const classifyFailure = (prov, deliveryStatus, outcome, reason, transport = null, quotaNotice = false) => {
    if (!FAILURE_OUTCOMES.has(outcome)) return null;
    if (outcome === "timed_out_waiting_in_progress" || outcome === "timed_out_waiting_terminal") {
      // Gemini : le tour du marqueur de l'étape a répondu par un avis de quota → quota, pas inactivité.
      return prov === "gemini" && quotaNotice === true ? "quota" : "inactivity";
    }
    const text = typeof reason === "string" ? reason.trim() : "";
    if (prov === "gemini") {
      if (text === "sign_in_required") return "sign_in";
      if (text === "challenge_required") return "challenge";
      // Avis de quota visible avant Entrée (not_sent) ou après Entrée sans tour confirmé (uncertain).
      if (text === "quota_exceeded") return "quota";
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
  /** @returns {WebDispatch.UiEvidence} */
  const unknownUiEvidence = () => ({
    substitution: "unknown", demandNotice: false, subsequentSelector: "unknown", turnMatched: false, isLastTurn: false,
    quotaNotice: "unknown",
  });
  /** @param {unknown} e @returns {WebDispatch.UiEvidence} */
  const sanitizeUiEvidence = (e) => {
    if (!isRecord(e)) return unknownUiEvidence();
    const selector = e.subsequentSelector;
    return {
      substitution: e.substitution === "explicit_fallback_banner" ? "explicit_fallback_banner" : "unknown",
      demandNotice: Boolean(e.demandNotice),
      subsequentSelector: isPickerMode(selector) ? selector : "unknown",
      turnMatched: Boolean(e.turnMatched),
      isLastTurn: Boolean(e.isLastTurn),
      // Attribut normalisé seulement : jamais de texte de conversation dans le résultat ni les checkpoints.
      quotaNotice: typeof e.quotaNotice === "boolean" ? e.quotaNotice : "unknown",
    };
  };

  const MCP_ERR_PAYLOAD = Symbol("mcpErrorPayload");
  /** @type {(value: unknown) => WebDispatch.JsonObject | null} */
  const getMcpErrorPayload = (value) => {
    if (!(value instanceof Error)) return null;
    /** @type {Error & { [MCP_ERR_PAYLOAD]?: WebDispatch.JsonObject | null }} */
    const tagged = value;
    return tagged[MCP_ERR_PAYLOAD] ?? null;
  };
  /** @param {unknown} raw @returns {WebDispatch.JsonObject | null} */
  const parseJsonObject = (raw) => {
    if (typeof raw !== "string") return null;
    const t = raw.trim();
    if (!t) return null;
    try {
      /** @type {unknown} */
      const p = JSON.parse(t);
      if (isRecord(p)) return p;
    } catch {}
    const last = t.split(/\r?\n/).pop() || "";
    if (last && last !== t) {
      try {
        /** @type {unknown} */
        const p = JSON.parse(last);
        if (isRecord(p)) return p;
      } catch {}
    }
    return null;
  };
  /** @param {WebDispatch.Tool} fn @param {WebDispatch.JsonObject} args @param {string} label @param {boolean} parseJson @returns {Promise<unknown>} */
  const callMcp = async (fn, args, label, parseJson) => {
    const res = await fn(args);
    const response = asRecord(res);
    const firstContent = Array.isArray(response.content) ? asRecord(response.content[0]) : {};
    const raw = typeof firstContent.text === "string" ? firstContent.text : null;
    if (response.isError) {
      const err = new Error(`${label}:${redact(raw || "tool_error")}`);
      const sc = isRecord(response.structuredContent)
        ? response.structuredContent
        : null;
      /** @type {Error & { [MCP_ERR_PAYLOAD]?: WebDispatch.JsonObject | null }} */
      const taggedError = err;
      taggedError[MCP_ERR_PAYLOAD] = parseJsonObject(raw) ?? sc;
      throw err;
    }
    if (parseJson) {
      if (raw !== null) { /** @type {unknown} */ const parsed = JSON.parse(raw); return parsed; }
      if (response.structuredContent !== null && typeof response.structuredContent === "object") return response.structuredContent;
      throw new Error(`${label}:missing_json_content`);
    }
    if (raw === null) return { text: "" };
    const t = raw.trim();
    try { /** @type {unknown} */ const parsed = JSON.parse(t); return parsed; } catch {
      try { /** @type {unknown} */ const parsed = JSON.parse(t.split(/\r?\n/).pop() || ""); return parsed; } catch { return { text: raw }; }
    }
  };

  /** @param {unknown} s @returns {WebDispatch.ReceiptState} */
  const classify = (s) => {
    if (!s) return "missing";
    const subtask = asRecord(s);
    if (subtask.status === "pending" && subtask.assignee_context_id === assigneeContextId) return "pending_unacknowledged";
    if (subtask.status === "in_progress" && subtask.assignee_context_id === assigneeContextId) return "server_in_progress";
    if (subtask.status === "completed" && subtask.assignee_context_id === assigneeContextId) return "server_completed";
    if (subtask.status === "blocked") {
      if (subtask.assignee_context_id === assigneeContextId) return "server_blocked_assigned";
      return subtask.assignee_context_id ? "server_changed" : "server_blocked_unassigned";
    }
    if (subtask.status === "cancelled") return "server_cancelled";
    return "server_changed";
  };
  /** @param {unknown} s @returns {WebDispatch.JsonObject | null} */
  const summarize = (s) => {
    if (!s) return null;
    const subtask = asRecord(s);
    return {
      subtask_id: subtask.subtask_id, mission_id: subtask.mission_id, status: subtask.status, revision: subtask.revision,
      assignee_context_id: subtask.assignee_context_id ?? null, summary: subtask.summary ?? null,
      release_reason: subtask.release_reason ?? null, updated_at: subtask.updated_at,
    };
  };
  /** @param {boolean} ok @param {string} outcome @param {WebDispatch.ReplyExtra} extra @returns {WebDispatch.Result} */
  const reply = (ok, outcome, extra) => {
    const result = {
      ...unsent, ok, outcome, provider,
      receiptState: classify(extra.subtask), ...extra, subtask: summarize(extra.subtask), transport: extra.transport ?? null,
    };
    return { ...result, failureClass: result.failureClass ?? null };
  };

  /** @param {unknown} value @returns {value is WebDispatch.JsonObject} */
  const isMatchingSubtask = (value) => isRecord(value) && value.subtask_id === subtaskId;
  /** @param {WebDispatch.JsonObject} value @param {number} revision @returns {value is WebDispatch.InProgressSubtask} */
  const isInProgressAtRevision = (value, revision) => typeof value.revision === "number" && value.revision === revision;
  const readSubtask = async () => {
    const page = asRecord(await callMcp(listTool, { mission_id: missionId, actor_context_handle: handle, subtask_id: subtaskId }, "subtask_list", true));
    if (!Array.isArray(page.subtasks)) return null;
    const subtasks = /** @type {unknown[]} */ (page.subtasks);
    return subtasks.find(isMatchingSubtask) || null;
  };
  /** @param {number} ms */
  const sleep = (ms) => (ms > 0 && typeof setTimeout === "function" ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve());
  /** @param {WebDispatch.JsonObject | null} initial @param {boolean} delayFirst */
  const pollReceipt = async (initial, delayFirst) => {
    let latest = initial;
    for (let i = 0; i < pollAttempts; i++) {
      if (i > 0 || delayFirst) await sleep(pollIntervalMs);
      latest = await readSubtask();
      if (!latest || latest.status !== "pending" || latest.assignee_context_id !== assigneeContextId) break;
    }
    return latest;
  };

  /** @param {WebDispatch.JsonObject} payload @param {string} callLines @param {number} timeoutMs @param {string} label @param {boolean} [classifyUrlMismatch] */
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
    return callMcp(/** @type {WebDispatch.Tool} */ (replTool), replArgs, label, false);
  };

  /** @param {string} marker */
  const observeGeminiTurn = async (marker) => {
    if (provider !== "gemini") return null;
    const activeGeminiCfg = /** @type {WebDispatch.GeminiConfig} */ (geminiCfg);
    try {
      const payload = {
        tabId: activeGeminiCfg.tabId, threadUrl: activeGeminiCfg.threadUrl, modulePath: activeGeminiCfg.modulePath,
        browserId: activeGeminiCfg.browserId, browserClientPath: activeGeminiCfg.browserClientPath, marker,
      };
      const callLines = `const result = typeof mod.observeGeminiModelEvidence === "function"` +
        ` ? await mod.observeGeminiModelEvidence({ tab, threadUrl: cfg.threadUrl, marker: cfg.marker }) : null;`;
      const res = await runGeminiModuleRepl(payload, callLines, 15000, "gemini_observe_model");
      return sanitizeUiEvidence(asRecord(res).result);
    } catch {
      return unknownUiEvidence();
    }
  };

  /** @param {string} startMarker @param {string} workMarker @param {string} expectedThreadHash */
  const verifyGeminiRecovery = (startMarker, workMarker, expectedThreadHash) => {
    const activeGeminiCfg = /** @type {WebDispatch.GeminiConfig} */ (geminiCfg);
    return runGeminiModuleRepl({
      tabId: activeGeminiCfg.tabId, threadUrl: activeGeminiCfg.threadUrl, modulePath: activeGeminiCfg.modulePath,
      browserId: activeGeminiCfg.browserId, browserClientPath: activeGeminiCfg.browserClientPath, startMarker, workMarker, expectedThreadHash,
    }, `if (typeof mod.verifyGeminiRecoveryThread !== "function") throw new Error("gemini_module_missing_recovery_verifier");\n  const result = await mod.verifyGeminiRecoveryThread({ tab, threadUrl: cfg.threadUrl, startMarker: cfg.startMarker, workMarker: cfg.workMarker, expectedThreadHash: cfg.expectedThreadHash });`, 15000, "gemini_verify_recovery").then((r) => {
      const result = asRecord(r).result;
      return isRecord(result) ? result : null;
    });
  };

  /** @param {string} marker @param {string} body @param {number} [waitForIdleMs] @returns {Promise<WebDispatch.DeliveryResult>} */
  const deliverPrompt = async (marker, body, waitForIdleMs = 0) => {
    let transport = null, sendErr = null;
    try {
      if (provider === "chatgpt") {
        const activeChatgptCfg = /** @type {WebDispatch.ChatgptConfig} */ (chatgptCfg);
        const prompt = `@Agent Bridge Workstation [$agent-bridge](app://${activeChatgptCfg.connectorId})\n${body}`;
        transport = await callMcp(/** @type {WebDispatch.Tool} */ (sendTool), { threadId: activeChatgptCfg.threadId, prompt }, "chatgpt_send", false);
      } else {
        const activeGeminiCfg = /** @type {WebDispatch.GeminiConfig} */ (geminiCfg);
        const payload = {
          tabId: activeGeminiCfg.tabId, threadUrl: activeGeminiCfg.threadUrl, modulePath: activeGeminiCfg.modulePath,
          browserId: activeGeminiCfg.browserId, browserClientPath: activeGeminiCfg.browserClientPath,
          marker, message: body, waitForIdleMs, requestedModel: activeGeminiCfg.requestedModel, restoreNeonHigh: activeGeminiCfg.restoreNeonHigh,
        };
        const callLines = `if (typeof mod.sendGeminiAssignment !== "function") throw new Error("gemini_module_missing_entrypoint");\n` +
          `  const result = await mod.sendGeminiAssignment({ tab, threadUrl: cfg.threadUrl, marker: cfg.marker, message: cfg.message, browserId: cfg.browserId, waitForIdleMs: cfg.waitForIdleMs, requestedModel: cfg.requestedModel, restoreNeonHigh: cfg.restoreNeonHigh });`;
        const replTimeoutMs = waitForIdleMs > 0 || activeGeminiCfg.restoreNeonHigh
          ? Math.min(240000, waitForIdleMs + (activeGeminiCfg.restoreNeonHigh ? 40000 : 30000))
          : 0;
        transport = await runGeminiModuleRepl(payload, callLines, replTimeoutMs, "gemini_send", true);
      }
    } catch (err) {
      sendErr = err;
    }

    /** @type {WebDispatch.DeliveryStatus} */
    let deliveryStatus = "submitted";
    let failureError = null;
    if (sendErr) {
      deliveryStatus = "uncertain";
      failureError = redact(errorMessage(sendErr));
    } else if (provider === "chatgpt") {
      const activeChatgptCfg = /** @type {WebDispatch.ChatgptConfig} */ (chatgptCfg);
      const t = transport;
      const sig = parseChatgptSignals(t);
      const isObj = sig.isObj;
      const hasErr = !isObj || sig.error || sig.challenge || sig.quota;
      const response = asRecord(t);
      const replyThread = isObj ? (response.threadId ?? response.thread_id) : undefined;
      const threadMismatch = replyThread !== undefined && replyThread !== activeChatgptCfg.threadId;
      const nativeOk = !hasErr && replyThread === activeChatgptCfg.threadId;
      const legacyOk = !hasErr && replyThread === undefined && (
        response.ok === true || response.accepted === true || response.sent === true || response.submitted === true ||
        (typeof response.status === "string" && /^(?:ok|sent|submitted|accepted|queued)$/i.test(response.status))
      );
      if (!nativeOk && !legacyOk) {
        deliveryStatus = "uncertain";
        const errDetail = threadMismatch
          ? "chatgpt_thread_mismatch"
          : (typeof t === "string" && t.trim()) || (isObj && (
            (typeof response.error === "string" ? response.error : asRecord(response.error).message || (response.error ? JSON.stringify(response.error) : "")) ||
            (typeof response.detail === "string" ? response.detail : (response.detail ? JSON.stringify(response.detail) : "")) ||
            response.message || (typeof response.text === "string" ? response.text : "") || response.status || response.code
          )) || "unexpected_chatgpt_response";
        failureError = redact(String(errDetail));
      }
    } else {
      const gRes = asRecord(asRecord(transport).result);
      const gStatus = gRes.status;
      if (gStatus !== "submitted" || gRes.ok === false) {
        deliveryStatus = gStatus === "not_sent" ? "not_sent" : "uncertain";
        const errDetail = isRecord(asRecord(transport).result)
          ? (gRes.reasonCode || gRes.reason || gRes.error || (deliveryStatus === "not_sent" ? "not_sent" : "unexpected_gemini_response"))
          : "unexpected_gemini_response";
        failureError = redact(String(errDetail));
      }
    }
    const errorTransport = provider === "chatgpt" ? getMcpErrorPayload(sendErr) : null;
    return { transport, sendErr, deliveryStatus, failureError, errorTransport };
  };

  /** @param {WebDispatch.JsonObject} summaryObj */
  const recordCheckpoint = async (summaryObj) => {
    try {
      const observeTool = tools?.mcp__codex_apps__agent_bridge_agent_bridge_mission_observe;
      const checkpointTool = tools?.mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoint;
      if (typeof observeTool !== "function" || typeof checkpointTool !== "function") throw new Error("missing_mission_checkpoint_tools");
      const obs = asRecord(await callMcp(observeTool, { mission_id: missionId, actor_context_handle: handle }, "mission_observe", true));
      const ifRev = obs?.revision;
      if (typeof ifRev !== "number" || !Number.isSafeInteger(ifRev) || ifRev < 1) throw new Error("invalid_observed_revision");
      await callMcp(checkpointTool, {
        mission_id: missionId, actor_context_handle: handle, if_revision: ifRev, summary: JSON.stringify(summaryObj),
      }, "mission_checkpoint", true);
      return null;
    } catch (cpErr) {
      return redact(errorMessage(cpErr));
    }
  };

  /** @param {"in_progress" | "terminal"} waitFor @param {number} baselineRevision @param {number} maxAttempts @param {WebDispatch.JsonObject | null} initialSubtask @param {number} [delayMs] @returns {Promise<WebDispatch.WaitResult>} */
  const waitReceipt = async (waitFor, baselineRevision, maxAttempts, initialSubtask, delayMs = pollIntervalMs) => {
    const expectedTerminalRev = waitFor === "in_progress" ? baselineRevision + 2 : baselineRevision + 1;
    let latest = initialSubtask ?? null;
    for (let i = 0; i < maxAttempts; i++) {
      if (delayMs > 0) await sleep(delayMs);
      /** @type {WebDispatch.JsonObject | null} */
      let s;
      try { s = await readSubtask(); } catch (err) {
        return { state: "receipt_poll_failed", subtask: latest, error: redact(errorMessage(err)) };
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
        if (s.status === "in_progress") return isInProgressAtRevision(s, baselineRevision + 1)
          ? { state: "in_progress", subtask: s }
          : { state: "stopped_rival_change", subtask: s };
        if (s.status === "pending" && s.revision === baselineRevision) continue;
        return { state: "stopped_rival_change", subtask: s };
      }
      if (s.status === "in_progress" && s.revision === baselineRevision) continue;
      return { state: "stopped_rival_change", subtask: s };
    }
    return { state: "timeout", subtask: latest };
  };

  const IN_FLIGHT_KEY = Symbol.for("agent-bridge.web-dispatch.in-flight");
  /** @type {typeof globalThis & { [IN_FLIGHT_KEY]?: Map<string, Set<string>> }} */
  const dispatchGlobal = globalThis;
  const inFlight = dispatchGlobal[IN_FLIGHT_KEY] instanceof Map
    ? dispatchGlobal[IN_FLIGHT_KEY]
    : (dispatchGlobal[IN_FLIGHT_KEY] = new Map());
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
    /** @param {string} outcome @param {WebDispatch.ReplyExtra} [extra] */
    const refuse = (outcome, extra = {}) => reply(false, outcome, {
      mode: "two_stage", stage: "work", assigned: currentAssignee === assigneeContextId,
      terminal: current.status === "completed" || current.status === "blocked" || current.status === "cancelled",
      subtask: current, ...extra,
    });
    if (currentAssignee !== assigneeContextId || current.status !== "in_progress" ||
      typeof current.revision !== "number" || !Number.isSafeInteger(current.revision) || current.revision < 3 ||
      typeof current.mission_revision !== "number" || !Number.isSafeInteger(current.mission_revision) || current.mission_revision < 2) {
      return refuse("refused_recovery_ineligible");
    }
    const assignedRev = current.revision - 1, pickupMissionRev = current.mission_revision;
    const startMarker = `ab-dispatch:v2:start:${subtaskId}:r${assignedRev}`, workMarker = `ab-dispatch:v2:work:${subtaskId}:r${current.revision}`;

    /** @type {unknown[] | null} */
    let rawCps;
    try {
      const cpPage = await callMcp(/** @type {WebDispatch.Tool} */ (checkpointsTool), { mission_id: missionId, actor_context_handle: handle, limit: 100 }, "mission_checkpoints", true);
      const cpPageRecord = asRecord(cpPage);
      rawCps = Array.isArray(cpPage) ? cpPage : (Array.isArray(cpPageRecord.checkpoints) ? cpPageRecord.checkpoints : null);
    } catch (err) {
      return refuse("refused_recovery_ineligible", { marker: workMarker, error: redact(errorMessage(err)) });
    }
    if (!rawCps) return refuse("refused_recovery_ineligible", { marker: workMarker });

    const entries = rawCps.flatMap((rawCp) => {
      const cp = asRecord(rawCp);
      if (typeof cp.revision !== "number" || !Number.isSafeInteger(cp.revision) || cp.revision < 1 || typeof cp.summary !== "string") return [];
      try {
        /** @type {unknown} */
        const obj = JSON.parse(cp.summary);
        return isRecord(obj) ? [{ rev: cp.revision, obj }] : [];
      } catch { return []; }
    });
    const starts = entries.filter(({ rev, obj }) => rev < pickupMissionRev && obj.provider === "gemini" && obj.mode === "two_stage" && obj.stage === "start" && obj.marker === startMarker && obj.delivery_state === "submitted" && typeof obj.thread_hash === "string" && /^[0-9a-f]{64}$/.test(obj.thread_hash));
    if (starts.length !== 1) return refuse("refused_recovery_ineligible", { marker: workMarker });
    const startCp = starts[0];
    const timeouts = entries.filter(({ rev, obj }) => {
      const subtask = asRecord(obj.subtask);
      return rev > startCp.rev && obj.provider === "gemini" && obj.mode === "two_stage" && obj.phase === "final" && obj.outcome === "timed_out_waiting_in_progress" && subtask.subtask_id === subtaskId && subtask.revision === assignedRev && subtask.status === "pending" && subtask.receipt_state === "pending_unacknowledged";
    });
    if (timeouts.length !== 1) return refuse("refused_recovery_ineligible", { marker: workMarker });
    const timeoutCp = timeouts[0];
    // Le timeout peut être écrit juste après la prise en charge (état pending relu un instant avant) :
    // la réservation se fait alors sur la plus récente des deux révisions, ce qui garde le même CAS.
    const claimBaseRev = Math.max(pickupMissionRev, timeoutCp.rev);
    if (entries.some(({ rev, obj }) => {
      const subtask = asRecord(obj.subtask);
      return (obj.stage === "work" && (obj.marker === workMarker || (rev > startCp.rev && typeof obj.marker === "string" && obj.marker.startsWith(`ab-dispatch:v2:work:${subtaskId}:`)))) ||
        (obj.stage === "work_recovery_claim" && (obj.marker === workMarker || obj.start_marker === startMarker)) ||
        (obj.phase === "final" && subtask.subtask_id === subtaskId && rev > startCp.rev && rev !== timeoutCp.rev);
    })) return refuse("refused_recovery_ineligible", { marker: workMarker });

    const startThreadHash = startCp.obj.thread_hash;
    if (typeof startThreadHash !== "string") return refuse("refused_recovery_ineligible", { marker: workMarker });
    /** @type {WebDispatch.JsonObject} */
    let threadCheck = {};
    try { threadCheck = asRecord(await verifyGeminiRecovery(startMarker, workMarker, startThreadHash)); } catch (err) {
      return refuse("refused_thread_verification", { marker: workMarker, error: redact(errorMessage(err)) });
    }
    if (threadCheck.ok !== true || threadCheck.threadHash !== startThreadHash) {
      return refuse("refused_thread_verification", { marker: workMarker, ...(threadCheck?.reasonCode ? { error: redact(String(threadCheck.reasonCode)) } : {}) });
    }
    startEv = sanitizeUiEvidence(threadCheck.uiModelEvidence);

    /** @type {unknown} */
    let claimRes;
    try {
      claimRes = await callMcp(/** @type {WebDispatch.Tool} */ (checkpointTool), {
        mission_id: missionId, actor_context_handle: handle, if_revision: claimBaseRev,
        summary: JSON.stringify({ provider: "gemini", mode: "two_stage", stage: "work_recovery_claim", subtask_id: subtaskId, in_progress_revision: current.revision, start_marker: startMarker, marker: workMarker }),
      }, "mission_checkpoint", true);
    } catch (err) {
      return refuse("refused_recovery_claim", { marker: workMarker, error: redact(errorMessage(err)) });
    }
    const claim = asRecord(claimRes);
    if (!isRecord(claimRes) || claim.revision !== claimBaseRev + 1 || (claim.mission_id !== undefined && claim.mission_id !== missionId)) {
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
  const assignRes = asRecord(await callMcp(/** @type {WebDispatch.Tool} */ (assignTool), {
    mission_id: missionId, actor_context_handle: handle, subtask_id: subtaskId,
    assignee_context_id: assigneeContextId, if_revision: current.revision, idempotency_key: idempotencyKey,
  }, "subtask_assign", true));

  const assigned = asRecord(assignRes.subtask);
  if (!isRecord(assignRes.subtask) || assigned.subtask_id !== subtaskId || assigned.assignee_context_id !== assigneeContextId) {
    throw new Error("subtask_assign:invalid_response_subtask");
  }
  if (assignRes.replayed !== false) {
    return reply(true, "polled_replayed_assignment", {
      assigned: true, replayed: true, marker: legacyMarker, ...(mode === "two_stage" ? { mode } : {}), subtask: await pollReceipt(assigned, false),
    });
  }
  if (assigned.status !== "pending" || typeof assigned.revision !== "number" || !Number.isSafeInteger(assigned.revision) || assigned.revision <= Number(current.revision)) {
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

  /** @param {boolean} ok @param {string} outcome @param {WebDispatch.FinishOptions} opts */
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
          revision: typeof opts.subtask?.revision === "number" && Number.isSafeInteger(opts.subtask.revision) ? opts.subtask.revision : null,
        },
      });
      cpErr = finalCpErr || cpErr;
    }
    return reply(ok, outcome, {
      failureClass: ok ? null : classifyFailure(
        provider, opts.deliveryStatus ?? null, outcome, opts.error ?? null, opts.classifyTransport ?? opts.transport ?? null,
        // Seul le tour qui porte le marqueur de l'étape échue compte pour le quota.
        (opts.stage === "work" ? workEv : startEv)?.quotaNotice,
      ),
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
  const startResult = asRecord(asRecord(startDelivery.transport).result);
  const startThreadHash = isGemini && typeof startResult.threadHash === "string"
    ? startResult.threadHash
    : null;
  const startCpErr = await recordCheckpoint({
    provider, mode: "two_stage", stage: "start", marker: startMarker, delivery_state: startDelivery.deliveryStatus,
    ...(startThreadHash ? { thread_hash: startThreadHash } : {}),
  });
  /** @type {WebDispatch.Stage} */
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
    // Une seule relecture, sans délai, après l'observation (jusqu'à 15 s) : un worker qui prend la
    // tâche pendant cette fenêtre mène à l'étape work comme sur le chemin normal, et un timeout
    // n'enregistre plus un état pending périmé.
    if (gate.state === "in_progress" || gate.state === "timeout") {
      const recheck = await waitReceipt("in_progress", assigned.revision, 1, gate.subtask, 0);
      // Relecture en échec après un timeout : on garde le timeout (aucun envoi work) pour que la
      // reprise opt-in reste possible.
      gate = gate.state === "timeout" && recheck.state === "receipt_poll_failed" ? { ...gate, error: recheck.error } : recheck;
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

  /** @param {WebDispatch.InProgressSubtask} inProgress @param {WebDispatch.Stage} startStage @param {string | null} startCpErr */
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
    /** @type {WebDispatch.Stage} */
    const workStage = {
      marker: workMarker, operationKey: workOpKey, sent: workDelivery.deliveryStatus === "submitted",
      deliveryStatus: workDelivery.deliveryStatus, transport: workDelivery.sendErr ? null : workDelivery.transport, checkpointError: workCpErr,
    };
    if (!workStage.sent) {
      /** @type {WebDispatch.JsonObject | null} */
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
}))
