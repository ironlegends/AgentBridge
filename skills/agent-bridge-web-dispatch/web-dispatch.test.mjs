import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const DIR = path.dirname(fileURLToPath(import.meta.url));
const loadDispatch = () => (0, eval)(readFileSync(path.join(DIR, "dispatch.js"), "utf8"));
const {
  sendGeminiAssignment, observeGeminiModelEvidence, verifyGeminiRecoveryThread,
  isGeminiQuotaNotice, isGeminiTurnQuotaNotice, GEMINI_QUOTA_NOTICE_PATTERNS, GEMINI_TURN_QUOTA_NOTICE_PATTERNS,
  GEMINI_QUOTA_NOTICE_MAX_CHARS,
} = await import(pathToFileURL(path.join(DIR, "gemini.mjs")).href);

const MIS = "mis_11111111111111111111111111111111";
const SUB = "sub_22222222222222222222222222222222";
const CTX = "ctx_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const RIVAL = "ctx_cccccccccccccccccccccccccccccccc";
const HANDLE = "ctx_secret_owner_handle_9999";
const URL = "https://gemini.google.com/app/thread12345";

// Élément DOM simulé pour evaluateAll : boîte non vide si visible, ancêtre .conversation-container si inConversation.
const pageElement = (item) => {
  const { text = "", visible = true, inConversation = false } = typeof item === "string" ? { text: item } : (item ?? {});
  return {
    innerText: text,
    checkVisibility: () => visible,
    getBoundingClientRect: () => (visible ? { width: 100, height: 20 } : { width: 0, height: 0 }),
    closest: (sel) => (inConversation && sel === ".conversation-container" ? {} : null),
  };
};

test("a requested remote attempt cannot fall back to legacy delivery", async (t) => {
  const dispatch = loadDispatch();
  const { tools } = makeStore();
  const getHandle = t.mock.fn(() => HANDLE);
  const send = t.mock.fn(async ({ threadId }) => ({
    content: [{ type: "text", text: JSON.stringify({ threadId }) }],
  }));
  const list = t.mock.fn(tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list);
  const host = {
    ...tools,
    mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list: list,
    mcp__codex_app__send_message_to_thread: send,
  };
  const chat = {
    provider: "chatgpt", chatgpt: { threadId: "t1", connectorId: "bridge" },
    missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    getActorContextHandle: getHandle, pollAttempts: 0,
  };
  for (const [remoteAttempt, outcome] of [
    [{ bindingId: "test-thread" }, "refused_remote_binding"],
    [undefined, "refused_remote_options"],
  ]) {
    const result = await dispatch({ ...chat, remoteAttempt }, host);
    assert.equal(send.mock.callCount(), 0, "the thread-only adapter must never receive the prompt");
    assert.equal(result.outcome, outcome);
    assert.equal(result.sent, false);
    assert.equal(result.assigned, false);
  }
  const inherited = Object.create({ remoteAttempt: { bindingId: "test-thread" } });
  const getProvider = t.mock.fn(() => "gemini");
  Object.defineProperty(inherited, "provider", { get: getProvider });
  Object.assign(inherited, { mode: "two_stage", getActorContextHandle: getHandle });
  const gemini = await dispatch(inherited, {});
  assert.equal(gemini.outcome, "refused_remote_binding");
  assert.equal(getProvider.mock.callCount(), 1);
  assert.equal(gemini.provider, "gemini");
  assert.equal(gemini.transportInvoked, false);
  assert.equal(list.mock.callCount(), 0);
  assert.equal(getHandle.mock.callCount(), 0);

  const legacy = await dispatch(chat, host);
  assert.equal(legacy.outcome, "dispatched");
  assert.equal(send.mock.callCount(), 1);
});

function makeTab({ snapshotLines, stopCount = 0, url = URL, recordSent = false, onSend = null, blockingButtons = [], onUrlRead = null }) {
  let value = "", menu = false, stops = stopCount;
  const loc = (cnt) => ({ count: async () => cnt(), nth: () => ({ isVisible: async () => cnt() > 0, isEnabled: async () => cnt() > 0 }) });
  return {
    url: async () => { if (onUrlRead) onUrlRead(); return url; },
    ax: {
      get: async () => `12 button "Open mode picker, currently Neon High"\n42 text entry area (settable) Description: Enter a prompt for Gemini Value:${value ? ` ${value}` : ""}`,
      typeText: async (idx, txt) => { if (idx === 42 && txt === "@") menu = true; else if (idx === null && txt !== "Agent Bridge") value += txt; },
      pressKey: async (_idx, key) => {
        if (key !== "Enter") return;
        if (menu) { menu = false; value = "Agent Bridge Workstation "; return; }
        if (recordSent && value) snapshotLines.push(`  - 'heading "Vous avez dit ${value}" [level=5]'`);
        if (onSend && value) onSend(value);
        value = "";
      },
    },
    playwright: {
      getByRole: (role, opts = {}) => {
        if (role === "menuitem") return loc(() => (menu && (!opts.name || opts.name === "Agent Bridge Workstation") ? 1 : 0));
        if (role === "button" && opts.name instanceof RegExp) {
          if (blockingButtons.some((label) => opts.name.test(label))) return loc(() => 1);
          if (opts.name.test("Interrompre la réponse")) {
            const active = stops > 0;
            if (active) stops -= 1;
            return loc(() => (active ? 1 : 0));
          }
          if (opts.name.test("Open mode picker, currently Neon High")) return loc(() => 1);
        }
        return loc(() => 0);
      },
      domSnapshot: async () => snapshotLines.join("\n"),
    },
  };
}

function makeStore(subId = SUB) {
  let rev = 1, missionRev = 10;
  let task = { subtask_id: subId, mission_id: MIS, status: "pending", revision: 1, mission_revision: missionRev, assignee_context_id: null, updated_at: "2026-12-03T04:00:00Z" };
  const checkpoints = [], rawCheckpoints = [];
  const json = (o) => ({ isError: false, content: [{ type: "text", text: JSON.stringify(o) }] });
  const addCp = (summary, r = ++missionRev) => {
    missionRev = Math.max(missionRev, r);
    const cp = { checkpoint_id: `cp_${rawCheckpoints.length + 1}`, mission_id: MIS, summary, revision: r };
    rawCheckpoints.push(cp);
    try { checkpoints.push(JSON.parse(summary)); } catch {}
    return cp;
  };
  return {
    checkpoints, rawCheckpoints, addCp, getMissionRev: () => missionRev,
    mutate: (p) => { missionRev += 1; task = { ...task, ...p, revision: p.revision ?? task.revision + 1, mission_revision: missionRev }; },
    tools: {
      mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list: async () => json({ subtasks: [{ ...task }] }),
      mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign: async ({ assignee_context_id }) => {
        rev += 1; missionRev += 1; task = { ...task, assignee_context_id, status: "pending", revision: rev, mission_revision: missionRev }; return json({ subtask: { ...task }, replayed: false });
      },
      mcp__codex_apps__agent_bridge_agent_bridge_mission_observe: async () => json({ mission_id: MIS, revision: missionRev }),
      mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoints: async ({ limit = 20 } = {}) => json({ checkpoints: [...rawCheckpoints].reverse().slice(0, limit) }),
      mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoint: async ({ summary, if_revision }) => {
        if (if_revision !== missionRev) return { isError: true, content: [{ type: "text", text: "CONFLICT_REVISION" }] };
        const cp = addCp(summary);
        return json({ mission_id: MIS, revision: cp.revision });
      },
    },
  };
}

const AsyncFn = Object.getPrototypeOf(async function () {}).constructor;
const runRepl = (tabs) => async ({ code }) => {
  let out = "";
  const agent = { browsers: { get: async (id) => (id !== "chrome" ? null : { tabs: { list: async () => [...tabs].map(([tid, t]) => ({ id: tid, url: t.url })), get: async (tid) => tabs.get(tid)?.tab } }) } };
  await new AsyncFn("agent", "nodeRepl", code)(agent, { write: (s) => { out += s; } });
  return { isError: false, content: [{ type: "text", text: out }] };
};

test("YAML-quoted user heading confirms marker while Gemini heading alone does not", async () => {
  const marker = `ab-dispatch:v2:start:${SUB}:r2`;
  const okRes = await sendGeminiAssignment({
    tab: makeTab({ snapshotLines: [`  - 'heading "Vous avez dit @Agent Bridge Workstation [${marker}] ..." [level=5]'`] }),
    threadUrl: URL, marker, message: `[${marker}] Stage 1`, browserId: "chrome", sleep: async () => {},
  });
  assert.equal(okRes.status, "submitted");

  const badRes = await sendGeminiAssignment({
    tab: makeTab({ snapshotLines: ["  - 'heading \"Gemini a dit\" [level=5]'", `  - paragraph ${marker}`] }),
    threadUrl: URL, marker, message: `[${marker}] Stage 1`, browserId: "chrome", sleep: async () => {},
  });
  assert.equal(badRes.status, "uncertain");
  assert.equal(badRes.reasonCode, "unconfirmed_after_enter");
});

test("French stop button Interrompre la réponse waits boundedly or refuses", async () => {
  const marker = `ab-dispatch:v2:work:${SUB}:r3`;
  const cleared = await sendGeminiAssignment({
    tab: makeTab({ snapshotLines: [`  - 'heading "Vous avez dit [${marker}]" [level=5]'`], stopCount: 1 }),
    threadUrl: URL, marker, message: `[${marker}] Work`, browserId: "chrome",
    waitForIdleMs: 5000, now: (() => { let t = 0; return () => (t += 500); })(), sleep: async () => {},
  });
  assert.equal(cleared.status, "submitted");

  const blocked = await sendGeminiAssignment({
    tab: makeTab({ snapshotLines: [], stopCount: 5 }),
    threadUrl: URL, marker, message: `[${marker}] Work`, browserId: "chrome",
    waitForIdleMs: 1000, now: (() => { let t = 0; return () => (t += 600); })(), sleep: async () => {},
  });
  assert.equal(blocked.status, "not_sent");
  assert.equal(blocked.reasonCode, "response_in_progress");

  for (const [blockingButtons, expectedReason] of [
    [["Se connecter"], "sign_in_required"],
    [["Sign in"], "sign_in_required"],
    [["Toujours autoriser"], "consent_required"],
    [["Allow once"], "consent_required"],
    [["Se connecter", "Toujours autoriser"], "sign_in_required"],
  ]) {
    let sentWhileBlocked = 0;
    const res = await sendGeminiAssignment({
      tab: makeTab({ snapshotLines: [], blockingButtons, onSend: () => { sentWhileBlocked += 1; } }),
      threadUrl: URL, marker, message: `[${marker}] Work`, browserId: "chrome", sleep: async () => {},
    });
    assert.equal(res.status, "not_sent");
    assert.equal(res.reasonCode, expectedReason);
    assert.equal(sentWhileBlocked, 0);
  }

  for (const [badUrl, expectedReason] of [
    ["https://accounts.google.com/v3/signin/identifier", "sign_in_required"],
    ["https://www.google.com/sorry/index?continue=https://gemini.google.com/", "challenge_required"],
    ["https://www.google.fr/sorry/index", "challenge_required"],
    ["https://gemini.google.com/app/other999", "url_mismatch"],
  ]) {
    let urlReads = 0, sentOnBadUrl = 0;
    const res = await sendGeminiAssignment({
      tab: makeTab({ snapshotLines: [], url: badUrl, onUrlRead: () => { urlReads += 1; }, onSend: () => { sentOnBadUrl += 1; } }),
      threadUrl: URL, marker, message: `[${marker}] Work`, browserId: "chrome", sleep: async () => {},
    });
    assert.equal(res.status, "not_sent");
    assert.equal(res.reasonCode, expectedReason);
    assert.equal(urlReads, 1);
    assert.equal(sentOnBadUrl, 0);
  }

  // Blocker appearing right before final submit Enter (chrome path)
  const lateChromeBlockers = [];
  let lateChromeSends = 0, lateChromeEnters = 0;
  const lateChromeTab = makeTab({
    snapshotLines: [],
    blockingButtons: lateChromeBlockers,
    onSend: () => { lateChromeSends += 1; },
  });
  const origChromeType = lateChromeTab.ax.typeText;
  lateChromeTab.ax.typeText = async (idx, txt) => {
    await origChromeType(idx, txt);
    if (idx === null && txt !== "Agent Bridge") lateChromeBlockers.push("Toujours autoriser");
  };
  const origChromeKey = lateChromeTab.ax.pressKey;
  lateChromeTab.ax.pressKey = async (idx, key) => {
    if (key === "Enter") lateChromeEnters += 1;
    return origChromeKey(idx, key);
  };
  const lateChromeRes = await sendGeminiAssignment({
    tab: lateChromeTab, threadUrl: URL, marker, message: `[${marker}] Work`, browserId: "chrome", sleep: async () => {},
  });
  assert.equal(lateChromeRes.status, "not_sent");
  assert.equal(lateChromeRes.reasonCode, "consent_required");
  assert.equal(lateChromeSends, 0);
  assert.equal(lateChromeEnters, 1);

  // Blocker appearing before connector filter, during connector filtering (before Enter), and after chip select (before body typing)
  for (const [blockerLabel, expectedReason] of [
    ["Toujours autoriser", "consent_required"],
    ["Se connecter", "sign_in_required"],
  ]) {
    // 1) Blocker appears after @ trigger, before connector filter typeText(null, "Agent Bridge")
    const preFilterBlockers = [];
    let filterTyped = 0, preFilterBodyTyped = 0, preFilterEnters = 0, preFilterSends = 0;
    const preFilterTab = makeTab({
      snapshotLines: [],
      blockingButtons: preFilterBlockers,
      onSend: () => { preFilterSends += 1; },
    });
    const origPreFilterType = preFilterTab.ax.typeText;
    preFilterTab.ax.typeText = async (idx, txt) => {
      if (idx === null && txt === "Agent Bridge") filterTyped += 1;
      else if (idx === null) preFilterBodyTyped += 1;
      await origPreFilterType(idx, txt);
      if (idx === 42 && txt === "@") preFilterBlockers.push(blockerLabel);
    };
    const origPreFilterKey = preFilterTab.ax.pressKey;
    preFilterTab.ax.pressKey = async (idx, key) => {
      if (key === "Enter") preFilterEnters += 1;
      return origPreFilterKey(idx, key);
    };
    const preFilterRes = await sendGeminiAssignment({
      tab: preFilterTab, threadUrl: URL, marker, message: `[${marker}] Work`, browserId: "chrome", sleep: async () => {},
    });
    assert.equal(preFilterRes.status, "not_sent");
    assert.equal(preFilterRes.reasonCode, expectedReason);
    assert.equal(filterTyped, 0);
    assert.equal(preFilterEnters, 0);
    assert.equal(preFilterBodyTyped, 0);
    assert.equal(preFilterSends, 0);

    // 2) Blocker appears during connector filtering, before connector-selection Enter
    const filterBlockers = [];
    let filterEnters = 0, filterBodyTyped = 0, filterSends = 0;
    const filterTab = makeTab({
      snapshotLines: [],
      blockingButtons: filterBlockers,
      onSend: () => { filterSends += 1; },
    });
    const origFilterType = filterTab.ax.typeText;
    filterTab.ax.typeText = async (idx, txt) => {
      if (idx === null && txt !== "Agent Bridge") filterBodyTyped += 1;
      await origFilterType(idx, txt);
      if (idx === null && txt === "Agent Bridge") filterBlockers.push(blockerLabel);
    };
    const origFilterKey = filterTab.ax.pressKey;
    filterTab.ax.pressKey = async (idx, key) => {
      if (key === "Enter") filterEnters += 1;
      return origFilterKey(idx, key);
    };
    const filterRes = await sendGeminiAssignment({
      tab: filterTab, threadUrl: URL, marker, message: `[${marker}] Work`, browserId: "chrome", sleep: async () => {},
    });
    assert.equal(filterRes.status, "not_sent");
    assert.equal(filterRes.reasonCode, expectedReason);
    assert.equal(filterEnters, 0);
    assert.equal(filterBodyTyped, 0);
    assert.equal(filterSends, 0);

    // 3) Blocker appears after connector chip is selected, before message body typing
    const chipBlockers = [];
    let chipEnters = 0, chipBodyTyped = 0, chipSends = 0;
    const chipTab = makeTab({
      snapshotLines: [],
      blockingButtons: chipBlockers,
      onSend: () => { chipSends += 1; },
    });
    const origChipType = chipTab.ax.typeText;
    chipTab.ax.typeText = async (idx, txt) => {
      if (idx === null && txt !== "Agent Bridge") chipBodyTyped += 1;
      return origChipType(idx, txt);
    };
    const origChipKey = chipTab.ax.pressKey;
    chipTab.ax.pressKey = async (idx, key) => {
      if (key === "Enter") chipEnters += 1;
      await origChipKey(idx, key);
      if (key === "Enter") chipBlockers.push(blockerLabel);
    };
    const chipRes = await sendGeminiAssignment({
      tab: chipTab, threadUrl: URL, marker, message: `[${marker}] Work`, browserId: "chrome", sleep: async () => {},
    });
    assert.equal(chipRes.status, "not_sent");
    assert.equal(chipRes.reasonCode, expectedReason);
    assert.equal(chipEnters, 1);
    assert.equal(chipBodyTyped, 0);
    assert.equal(chipSends, 0);
  }

  // Blocker appearing right before final submit Enter (iab path)
  const lateIabBlockers = [];
  let iabValue = "", iabPastes = 0, iabEnters = 0;
  const iabLoc = (matchFn, onClick) => ({
    count: async () => (matchFn() ? 1 : 0),
    nth: () => ({ isVisible: async () => matchFn(), isEnabled: async () => matchFn() }),
    click: async () => { if (onClick) onClick(); },
  });
  const lateIabTab = {
    url: async () => URL,
    ax: {
      get: async () => `12 button "Open mode picker, currently Neon High"\n42 text entry area (settable) Description: Enter a prompt for Gemini Value:${iabValue ? ` ${iabValue}` : ""}`,
      paste: async (_idx, txt) => {
        iabPastes += 1;
        if (iabPastes >= 2) {
          iabValue += txt;
          lateIabBlockers.push("Se connecter");
        }
      },
      pressKey: async (_idx, key) => { if (key === "Enter") iabEnters += 1; },
    },
    playwright: {
      getByRole: (role, opts = {}) => {
        if (role === "menuitem") return iabLoc(() => opts.name === "Agent Bridge Workstation", () => { iabValue = "Agent Bridge Workstation "; });
        if (role === "button" && opts.name instanceof RegExp) {
          if (lateIabBlockers.some((label) => opts.name.test(label))) return iabLoc(() => 1);
          if (opts.name.test("Open mode picker, currently Neon High")) return iabLoc(() => 1);
        }
        return iabLoc(() => 0);
      },
      domSnapshot: async () => "",
    },
  };
  const lateIabRes = await sendGeminiAssignment({
    tab: lateIabTab, threadUrl: URL, marker, message: `[${marker}] Work`, browserId: "iab", sleep: async () => {},
  });
  assert.equal(lateIabRes.status, "not_sent");
  assert.equal(lateIabRes.reasonCode, "sign_in_required");
  assert.equal(iabEnters, 0);
});

test("ChatGPT error objects, detail throttles, unknown/mismatched replies, and rate-limit plain text return uncertain and block Stage 2", async () => {
  for (const [payload, expectedClass] of [
    [{ detail: "Too many requests" }, "quota"],
    [{ error: "rate_limited" }, "quota"],
    [{ status: "rate_limited", message: "slow down" }, "quota"],
    [{ code: "HTTP_429", error: "blocked" }, "quota"],
    [{ threadId: "other" }, "provider_error"],
    [{}, "provider_error"],
    ["Rate limit exceeded, try again later", "quota"],
    [{ text: "Please verify you are human", threadId: "t1" }, "challenge"],
    [{ threadId: "t1", message: "rate_limited" }, "quota"],
    [{ threadId: "t1", text: "", message: "Please verify you are human" }, "challenge"],
    [JSON.stringify("rate_limited"), "quota"],
    [JSON.stringify("Please verify you are human"), "challenge"],
    [{ error: { code: 429, message: "slow down" } }, "quota"],
  ]) {
    const store = makeStore();
    let sends = 0;
    const res = await loadDispatch()({
      actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
      provider: "chatgpt", mode: "two_stage", chatgpt: { threadId: "t1", connectorId: "c1" },
      pollIntervalMs: 0, inProgressPollAttempts: 2,
    }, {
      ...store.tools,
      mcp__codex_app__send_message_to_thread: async () => {
        sends += 1;
        return { isError: false, content: [{ type: "text", text: typeof payload === "string" ? payload : JSON.stringify(payload) }] };
      },
    });
    assert.equal(res.ok, false);
    assert.equal(res.outcome, "send_failed_or_uncertain");
    assert.equal(res.deliveryStatus, "uncertain");
    assert.equal(res.failureClass, expectedClass);
    assert.equal(sends, 1);
    assert.equal(store.checkpoints[0]?.delivery_state, "uncertain");
  }

  for (const [mcpErrRes, structuredOnly] of [
    [{ isError: true, content: [{ type: "text", text: JSON.stringify({ error: { code: "insufficient_quota" } }) }] }, false],
    [{ isError: true, content: [{ type: "text", text: JSON.stringify({ status: "quota_exhausted" }) }] }, false],
    [{ isError: true, content: [], structuredContent: { error: { code: "insufficient_quota" } } }, true],
    [{ isError: true, content: [{ type: "text", text: JSON.stringify({ error: { code: 429 } }) }] }, false],
  ]) {
    const sSingle = makeStore();
    let singleSends = 0;
    const singleRes = await loadDispatch()({
      actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
      provider: "chatgpt", mode: "single", chatgpt: { threadId: "t1", connectorId: "c1" },
      pollAttempts: 0, pollIntervalMs: 0,
    }, {
      ...sSingle.tools,
      mcp__codex_app__send_message_to_thread: async () => { singleSends += 1; return mcpErrRes; },
    });
    assert.equal(singleRes.ok, false);
    assert.equal(singleRes.outcome, "send_failed_or_uncertain");
    assert.equal(singleRes.deliveryStatus, "uncertain");
    assert.equal(singleRes.failureClass, "quota");
    assert.equal(singleRes.transport, null);
    assert.equal(singleSends, 1);
    assert.equal(sSingle.checkpoints[0]?.delivery_state, "uncertain");
    if (structuredOnly) {
      assert.equal(JSON.stringify(singleRes).includes("insufficient_quota"), false);
      assert.equal(JSON.stringify(sSingle.checkpoints).includes("insufficient_quota"), false);
    }

    const sTwo = makeStore();
    let twoSends = 0;
    const twoRes = await loadDispatch()({
      actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
      provider: "chatgpt", mode: "two_stage", chatgpt: { threadId: "t1", connectorId: "c1" },
      pollIntervalMs: 0, inProgressPollAttempts: 2,
    }, {
      ...sTwo.tools,
      mcp__codex_app__send_message_to_thread: async () => { twoSends += 1; return mcpErrRes; },
    });
    assert.equal(twoRes.ok, false);
    assert.equal(twoRes.outcome, "send_failed_or_uncertain");
    assert.equal(twoRes.deliveryStatus, "uncertain");
    assert.equal(twoRes.failureClass, "quota");
    assert.equal(twoRes.transport, null);
    assert.equal(twoRes.stages.start.transport, null);
    assert.equal(twoSends, 1);
    assert.equal(sTwo.checkpoints[0]?.delivery_state, "uncertain");
    if (structuredOnly) {
      assert.equal(JSON.stringify(twoRes).includes("insufficient_quota"), false);
      assert.equal(JSON.stringify(sTwo.checkpoints).includes("insufficient_quota"), false);
    }
  }

  // two_stage Stage 2 send failure preserves structured isError payload for classification only
  const sStage2 = makeStore();
  let stage2Sends = 0;
  const stage2Res = await loadDispatch()({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "chatgpt", mode: "two_stage", chatgpt: { threadId: "t1", connectorId: "c1" },
    pollIntervalMs: 0, inProgressPollAttempts: 2, completionPollAttempts: 2,
  }, {
    ...sStage2.tools,
    mcp__codex_app__send_message_to_thread: async () => {
      stage2Sends += 1;
      if (stage2Sends === 1) {
        sStage2.mutate({ status: "in_progress" });
        return { isError: false, content: [{ type: "text", text: JSON.stringify({ threadId: "t1" }) }] };
      }
      return { isError: true, content: [], structuredContent: { error: { code: "insufficient_quota" } } };
    },
  });
  assert.equal(stage2Res.ok, false);
  assert.equal(stage2Res.outcome, "work_send_failed_or_uncertain");
  assert.equal(stage2Res.deliveryStatus, "uncertain");
  assert.equal(stage2Res.failureClass, "quota");
  assert.equal(stage2Res.transport, null);
  assert.equal(stage2Res.stages.work.transport, null);
  assert.equal(stage2Sends, 2);
  assert.equal(JSON.stringify(stage2Res).includes("insufficient_quota"), false);
  assert.equal(JSON.stringify(sStage2.checkpoints).includes("insufficient_quota"), false);
});

test("two_stage uses concise op keys without handle leakage and stops on timeout or changed assignee", async () => {
  const store = makeStore(), prompts = [];
  const res = await loadDispatch()({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "chatgpt", mode: "two_stage", chatgpt: { threadId: "t2", connectorId: "c2" },
    pollIntervalMs: 0, inProgressPollAttempts: 2, completionPollAttempts: 2,
  }, {
    ...store.tools,
    mcp__codex_app__send_message_to_thread: async ({ prompt }) => {
      prompts.push(prompt);
      if (prompts.length === 1) store.mutate({ status: "in_progress" });
      else store.mutate({ status: "completed", summary: "ok" });
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ ok: true }) }] };
    },
  });
  assert.equal(res.ok, true);
  assert.equal(res.failureClass, null);
  assert.equal(res.stages.start.operationKey, `ab56-start:${SUB}:r2`);
  assert.equal(res.stages.work.operationKey, `ab56-finish:${SUB}:r3`);
  assert.match(prompts[0], new RegExp(`Appelle agent_bridge_mission_subtask_update.*\\[${res.stages.start.marker}\\]$`));
  assert.match(prompts[1], new RegExp(`Lis ta tâche.*agent_bridge_mission_subtask_list.*agent_bridge_mission_subtask_update.*\\[${res.stages.work.marker}\\]$`));
  assert.equal(prompts.some((p) => p.includes(HANDLE)), false);

  const sto = makeStore();
  let sCount = 0;
  const toRes = await loadDispatch()({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "chatgpt", mode: "two_stage", chatgpt: { threadId: "t3", connectorId: "c3" },
    pollIntervalMs: 0, inProgressPollAttempts: 2,
  }, { ...sto.tools, mcp__codex_app__send_message_to_thread: async () => (++sCount, { isError: false, content: [{ type: "text", text: JSON.stringify({ threadId: "t3" }) }] }) });
  assert.equal(toRes.outcome, "timed_out_waiting_in_progress");
  assert.equal(toRes.failureClass, "inactivity");
  assert.equal(sCount, 1);

  const swa = makeStore();
  let aCount = 0;
  const waRes = await loadDispatch()({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "chatgpt", mode: "two_stage", chatgpt: { threadId: "t4", connectorId: "c4" },
    pollIntervalMs: 0, inProgressPollAttempts: 2,
  }, {
    ...swa.tools,
    mcp__codex_app__send_message_to_thread: async () => (++aCount, swa.mutate({ status: "in_progress", assignee_context_id: RIVAL }), { isError: false, content: [{ type: "text", text: JSON.stringify({ threadId: "t4" }) }] }),
  });
  assert.equal(waRes.outcome, "stopped_assignee_changed");
  assert.equal(waRes.failureClass, null);
  assert.equal(aCount, 1);
});

function makeNeonPickerTab({
  pickerLabel = "Ouvrir le sélecteur de mode, actuellement Neon",
  neonChecked = true,
  highEnabled = true,
  snapshotLines = [],
  axPickerLine = null,
  failModelRole = false,
} = {}) {
  let currentLabel = pickerLabel, pickerOpen = false, effortOpen = false, highVisible = false, value = "", menu = false, sent = false;
  const events = [];
  const makeLoc = (matchFn, opts = {}) => {
    const self = {
      first: () => self,
      count: async () => (matchFn() ? 1 : 0),
      nth: () => self,
      isVisible: async () => matchFn(),
      isEnabled: async () => {
        if (opts.requireVisibleFirst && !highVisible) throw new Error("isEnabled_before_waitFor_visible");
        return opts.isEnabled ? opts.isEnabled() : true;
      },
      isChecked: async () => (opts.isChecked ? opts.isChecked() : false),
      waitFor: async ({ state }) => {
        if (state === "visible" && opts.onWaitVisible) opts.onWaitVisible();
        if (!matchFn()) throw new Error("waitFor_timeout");
      },
      click: async () => { if (opts.onClick) opts.onClick(); },
    };
    return self;
  };
  return {
    events,
    tab: {
      url: async () => URL,
      ax: {
        get: async () => `${axPickerLine ?? `12 button "${currentLabel}"`}\n42 text entry area (settable) Description: Enter a prompt for Gemini Value:${value ? ` ${value}` : ""}`,
        typeText: async (idx, txt) => { if (idx === 42 && txt === "@") menu = true; else if (idx === null && txt !== "Agent Bridge") value += txt; },
        pressKey: async (_idx, key) => {
          if (key === "Escape") { pickerOpen = false; effortOpen = false; events.push("escape"); return; }
          if (key !== "Enter") return;
          if (menu) { menu = false; value = "Agent Bridge Workstation "; } else { value = ""; sent = true; }
        },
      },
      playwright: {
        getByRole: (role, opts = {}) => {
          const name = opts.name;
          if (role === "button" && name instanceof RegExp) {
            if (failModelRole && !name.test("Se connecter") && !name.test("Toujours autoriser") && !name.test("Interrompre la réponse")) throw new Error("role_unavailable");
            return makeLoc(() => name.test(currentLabel), {
              onClick: () => { pickerOpen = true; events.push("open_picker"); },
            });
          }
          if (role === "menuitemradio" && name instanceof RegExp) {
            if (name.test("Sélectionné Analyse plus approfondie 4 Neon")) {
              return makeLoc(() => pickerOpen, { isChecked: () => neonChecked });
            }
            if (name.test("Élevé Très poussé")) {
              return makeLoc(() => highVisible, {
                requireVisibleFirst: true,
                onWaitVisible: () => { if (effortOpen) highVisible = true; events.push("wait_high_visible"); },
                isEnabled: () => highEnabled,
                onClick: () => {
                  events.push("click_high");
                  pickerOpen = false; effortOpen = false;
                  currentLabel = "Ouvrir le sélecteur de mode, actuellement Neon Élevé";
                },
              });
            }
          }
          if (role === "menuitem") {
            if (name instanceof RegExp && name.test("Niveau de réflexion")) {
              return makeLoc(() => pickerOpen, { onClick: () => { effortOpen = true; events.push("open_effort"); } });
            }
            return makeLoc(() => menu && (!name || name === "Agent Bridge Workstation"));
          }
          return makeLoc(() => false);
        },
        domSnapshot: async () => (sent ? snapshotLines.join("\n") : ""),
      },
    },
  };
}

test("opt-in restoreNeonHigh recovers lower Neon effort in Chrome while legacy default and non-Neon refuse", async () => {
  const marker = `ab-dispatch:v2:work:${SUB}:r3`;
  const restored = makeNeonPickerTab({ snapshotLines: [`  - 'heading "Vous avez dit [${marker}]" [level=5]'`] });
  const ok = await sendGeminiAssignment({
    tab: restored.tab, threadUrl: URL, marker, message: `[${marker}] Stage 2`,
    browserId: "chrome", restoreNeonHigh: true, sleep: async () => {},
  });
  assert.equal(ok.status, "submitted");
  assert.equal(ok.modelRestored, true);
  assert.deepEqual(restored.events, ["open_picker", "open_effort", "wait_high_visible", "click_high"]);

  const legacy = makeNeonPickerTab();
  const legRes = await sendGeminiAssignment({
    tab: legacy.tab, threadUrl: URL, marker, message: `[${marker}] Stage 2`, browserId: "chrome", sleep: async () => {},
  });
  assert.equal(legRes.reasonCode, "wrong_model");
  assert.deepEqual(legacy.events, []);

  for (const cfg of [{ pickerLabel: "Ouvrir le sélecteur de mode, actuellement Rapide" }, { neonChecked: false }]) {
    const wrong = makeNeonPickerTab(cfg);
    const wRes = await sendGeminiAssignment({
      tab: wrong.tab, threadUrl: URL, marker, message: `[${marker}] Stage 2`,
      browserId: "chrome", restoreNeonHigh: true, sleep: async () => {},
    });
    assert.equal(wRes.reasonCode, "wrong_model");
  }

  const disabled = makeNeonPickerTab({ highEnabled: false });
  const disRes = await sendGeminiAssignment({
    tab: disabled.tab, threadUrl: URL, marker, message: `[${marker}] Stage 2`,
    browserId: "chrome", restoreNeonHigh: true, sleep: async () => {},
  });
  assert.equal(disRes.reasonCode, "neon_high_unavailable");
  assert.ok(disabled.events.includes("escape"));
});

test("requestedModel hydrogen_high verifies genuine picker control (role or AX) and refuses mismatches", async () => {
  const marker = `ab-dispatch:v2:work:${SUB}:r3`;
  for (const cfg of [
    { pickerLabel: "Ouvrir le sélecteur de mode, actuellement Hydrogen Élevé" },
    { failModelRole: true, axPickerLine: "193 pop up button (collapsed) Description: Ouvrir le sélecteur de mode, actuellement Hydrogen Élevé, Secondary Actions: Expand" },
  ]) {
    const okTab = makeNeonPickerTab({ ...cfg, snapshotLines: [`  - 'heading "Vous avez dit [${marker}]" [level=5]'`] });
    const ok = await sendGeminiAssignment({
      tab: okTab.tab, threadUrl: URL, marker, message: `[${marker}] Work`,
      browserId: "chrome", requestedModel: "hydrogen_high", sleep: async () => {},
    });
    assert.deepEqual({ status: ok.status, reasonCode: ok.reasonCode, deduped: ok.deduped, crossed: ok.sendBoundaryCrossed }, { status: "submitted", reasonCode: "sent", deduped: false, crossed: true });
    assert.deepEqual(okTab.events, []);
  }

  for (const [cfg, requestedModel] of [
    [{ pickerLabel: "Ouvrir le sélecteur de mode, actuellement Neon Élevé" }, "hydrogen_high"],
    [{ pickerLabel: "Ouvrir le sélecteur de mode, actuellement Hydrogen Élevé" }, undefined],
    [{ pickerLabel: "Ouvrir le sélecteur de mode, actuellement Hydrogen" }, "hydrogen_high"],
    [{ pickerLabel: "currently Hydrogen High" }, "hydrogen_high"],
    [{ pickerLabel: "Copy: Ouvrir le sélecteur de mode, actuellement Hydrogen Élevé" }, "hydrogen_high"],
    [{ pickerLabel: "currently Neon High" }, undefined],
    [{ failModelRole: true, axPickerLine: '88 button "currently Hydrogen High"' }, "hydrogen_high"],
    [{ failModelRole: true, axPickerLine: '205 static text "193 pop up button (collapsed) Description: Ouvrir le sélecteur de mode, actuellement Hydrogen Élevé, Secondary Actions: Expand"' }, "hydrogen_high"],
    [{ failModelRole: true, axPickerLine: '205 static text "193 pop up button (collapsed) Description: Ouvrir le sélecteur de mode, actuellement Neon Élevé, Secondary Actions: Expand"' }, undefined],
  ]) {
    const wrong = makeNeonPickerTab(cfg);
    const res = await sendGeminiAssignment({
      tab: wrong.tab, threadUrl: URL, marker, message: `[${marker}] Work`,
      browserId: "chrome", ...(requestedModel ? { requestedModel } : {}), sleep: async () => {},
    });
    assert.equal(res.status, "not_sent");
    assert.equal(res.reasonCode, "wrong_model");
    assert.deepEqual(wrong.events, []);
  }

  const badCombo = await sendGeminiAssignment({
    tab: makeNeonPickerTab({ pickerLabel: "Ouvrir le sélecteur de mode, actuellement Hydrogen Élevé" }).tab,
    threadUrl: URL, marker, message: `[${marker}] Work`,
    browserId: "chrome", requestedModel: "hydrogen_high", restoreNeonHigh: true, sleep: async () => {},
  });
  assert.equal(badCombo.status, "not_sent");
  assert.equal(badCombo.reasonCode, "invalid_restore_neon_high");

  const badModel = await sendGeminiAssignment({
    tab: makeNeonPickerTab().tab, threadUrl: URL, marker, message: `[${marker}] Work`,
    browserId: "chrome", requestedModel: "fast", sleep: async () => {},
  });
  assert.equal(badModel.status, "not_sent");
  assert.equal(badModel.reasonCode, "invalid_requested_model");
});

test("dispatch.js restricts restoreNeonHigh to two_stage chrome, sizes timeout_ms, and propagates requestedModel", async () => {
  const dispatch = loadDispatch();
  for (const [mode, geminiExtra, errRe] of [
    ["single", { restoreNeonHigh: true }, /invalid_restoreNeonHigh/],
    ["two_stage", { requestedModel: "hydrogen_high", restoreNeonHigh: true }, /invalid_restoreNeonHigh/],
    ["two_stage", { requestedModel: "fast" }, /invalid_requestedModel/],
  ]) {
    const baseStore = makeStore();
    let badAssigns = 0;
    await assert.rejects(
      () => dispatch({
        actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
        provider: "gemini", mode,
        gemini: { tabId: "t1", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome", ...geminiExtra },
      }, {
        ...baseStore.tools,
        mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign: async (a) => (++badAssigns, baseStore.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign(a)),
        mcp__node_repl__js: async () => ({}),
      }),
      errRe,
    );
    assert.equal(badAssigns, 0);
  }

  const runTwoStage = async (geminiExtra, selector, onObserveStart = null) => {
    const sendCalls = [], events = [], store = makeStore();
    const res = await dispatch({
      actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
      provider: "gemini", mode: "two_stage", pollIntervalMs: 0, inProgressPollAttempts: 2, completionPollAttempts: 2,
      gemini: { tabId: "t1", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome", ...geminiExtra },
    }, {
      ...store.tools,
      mcp__node_repl__js: async (args) => {
        if (args.code.includes("observeGeminiModelEvidence")) {
          const isWork = args.code.includes("ab-dispatch:v2:work:");
          events.push(isWork ? "observe:work" : "observe:start");
          if (!isWork && onObserveStart) onObserveStart(store);
          return { isError: false, content: [{ type: "text", text: JSON.stringify({ ok: true, result: { substitution: "unknown", demandNotice: false, subsequentSelector: selector, turnMatched: true, isLastTurn: true } }) }] };
        }
        sendCalls.push(args);
        events.push(`send:${sendCalls.length}`);
        if (sendCalls.length === 1) store.mutate({ status: "in_progress" });
        else store.mutate({ status: "completed", summary: "ok" });
        return { isError: false, content: [{ type: "text", text: JSON.stringify({ ok: true, result: { status: "submitted", ok: true } }) }] };
      },
    });
    return { res, sendCalls, events, store };
  };

  const { res, sendCalls, events, store } = await runTwoStage({ responseIdleTimeoutMs: 45000, restoreNeonHigh: true }, "neon_high");
  assert.equal(res.ok, true);
  assert.equal(res.failureClass, null);
  assert.deepEqual(events, ["send:1", "observe:start", "send:2", "observe:work"]);
  assert.match(sendCalls[0].code, /"restoreNeonHigh":true/);
  assert.ok(sendCalls[0].timeout_ms >= 75000);
  assert.ok(sendCalls[1].timeout_ms >= 75000);
  assert.equal(res.modelRequested, "Gemini Neon High");
  assert.equal(res.uiModelEvidence.work.substitution, "unknown");
  assert.equal(res.uiModelEvidence.work.subsequentSelector, "neon_high");
  assert.equal(res.receiptState, "server_completed");
  assert.equal(store.checkpoints.length, 3);
  assert.equal(store.checkpoints[0].stage, "start");
  assert.equal(store.checkpoints[1].stage, "work");
  assert.deepEqual(store.checkpoints[2], {
    provider: "gemini", mode: "two_stage", phase: "final", outcome: "completed",
    model_requested: "Gemini Neon High",
    ui_model_evidence: res.uiModelEvidence,
    subtask: { subtask_id: SUB, receipt_state: "server_completed", status: "completed", revision: 4 },
  });

  const { res: hRes, sendCalls: hCalls, store: hStore } = await runTwoStage({ requestedModel: "hydrogen_high" }, "hydrogen_high");
  assert.equal(hRes.ok, true);
  assert.match(hCalls[0].code, /"requestedModel":"hydrogen_high"/);
  assert.match(hCalls[1].code, /requestedModel:\s*cfg\.requestedModel/);
  assert.equal(hRes.modelRequested, "Gemini Hydrogen High");
  assert.equal(hRes.uiModelEvidence.work.subsequentSelector, "hydrogen_high");
  assert.equal(hRes.receiptState, "server_completed");
  assert.equal(hStore.checkpoints[2].model_requested, "Gemini Hydrogen High");

  const { res: relRes, sendCalls: relCalls, events: relEvents, store: relStore } = await runTwoStage(
    { requestedModel: "hydrogen_high" },
    "hydrogen_high",
    (st) => st.mutate({ status: "blocked", assignee_context_id: null }),
  );
  assert.equal(relRes.ok, false);
  assert.equal(relRes.outcome, "stopped_owner_released");
  assert.equal(relRes.failureClass, null);
  assert.equal(relRes.receiptState, "server_blocked_unassigned");
  assert.equal(relCalls.length, 1);
  assert.deepEqual(relEvents, ["send:1", "observe:start"]);
  assert.equal(relRes.stages.work, null);
  assert.equal(relStore.checkpoints.at(-1).outcome, "stopped_owner_released");
  assert.equal(relStore.checkpoints.at(-1).model_requested, "Gemini Hydrogen High");

  for (const [reasonCode, expectedClass] of [
    ["sign_in_required", "sign_in"],
    ["consent_required", "consent"],
    ["challenge_required", "challenge"],
    ["response_in_progress", "inactivity"],
    ["wrong_model", "operator_state"],
    ["composer_missing", "provider_error"],
  ]) {
    const fStore = makeStore();
    const fRes = await dispatch({
      actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
      provider: "gemini", mode: "single", pollIntervalMs: 0,
      gemini: { tabId: "t1", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome" },
    }, {
      ...fStore.tools,
      mcp__node_repl__js: async () => ({ isError: false, content: [{ type: "text", text: JSON.stringify({ ok: true, result: { status: "not_sent", ok: false, reasonCode } }) }] }),
    });
    assert.equal(fRes.ok, false);
    assert.equal(fRes.outcome, "blocked_before_send");
    assert.equal(fRes.failureClass, expectedClass);
  }

  for (const [foreignUrl, expectedReason, expectedClass] of [
    ["https://accounts.google.com/v3/signin/identifier?hint=example", "sign_in_required", "sign_in"],
    ["https://www.google.com/sorry/index?continue=https://gemini.google.com/", "challenge_required", "challenge"],
    ["https://gemini.google.com/app/otherconversation999", "url_mismatch", "operator_state"],
  ]) {
    let sendsOnMismatch = 0;
    const mismatchTab = makeTab({ snapshotLines: [], onSend: () => { sendsOnMismatch += 1; } });
    const mStore = makeStore();
    const mRes = await dispatch({
      actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
      provider: "gemini", mode: "single", pollIntervalMs: 0,
      gemini: { tabId: "t1", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome" },
    }, {
      ...mStore.tools,
      mcp__node_repl__js: runRepl(new Map([["t1", { url: foreignUrl, tab: mismatchTab }]])),
    });
    assert.equal(mRes.ok, false);
    assert.equal(mRes.outcome, "blocked_before_send");
    assert.equal(mRes.deliveryStatus, "not_sent");
    assert.equal(mRes.failureClass, expectedClass);
    assert.equal(mRes.error, expectedReason);
    assert.equal(sendsOnMismatch, 0);
    assert.equal(JSON.stringify(mRes).includes(foreignUrl), false);
  }

  for (const [redirectUrl, expectedReason, expectedClass] of [
    ["https://accounts.google.com/v3/signin/identifier", "sign_in_required", "sign_in"],
    ["https://www.google.com/sorry/index?continue=https://gemini.google.com/", "challenge_required", "challenge"],
    ["https://gemini.google.com/app/other999", "url_changed_after_enter", "provider_error"],
  ]) {
    let activeUrl = URL;
    const redirTab = makeTab({
      snapshotLines: [],
      onSend: () => { activeUrl = redirectUrl; },
    });
    redirTab.url = async () => activeUrl;
    const rStore = makeStore();
    const rRes = await dispatch({
      actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
      provider: "gemini", mode: "single", pollIntervalMs: 0,
      gemini: { tabId: "t1", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome" },
    }, {
      ...rStore.tools,
      mcp__node_repl__js: runRepl(new Map([["t1", { url: URL, tab: redirTab }]])),
    });
    assert.equal(rRes.ok, false);
    assert.equal(rRes.outcome, "send_failed_or_uncertain");
    assert.equal(rRes.deliveryStatus, "uncertain");
    assert.equal(rRes.error, expectedReason);
    assert.equal(rRes.failureClass, expectedClass);
    assert.equal(rRes.transport?.result?.status, "uncertain");
    assert.equal(rRes.transport?.result?.reasonCode, expectedReason);
  }

  for (const uncertainOnlyReason of ["consent_required", "response_in_progress", "url_mismatch"]) {
    const uStore = makeStore();
    const uRes = await dispatch({
      actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
      provider: "gemini", mode: "single", pollIntervalMs: 0,
      gemini: { tabId: "t1", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome" },
    }, {
      ...uStore.tools,
      mcp__node_repl__js: async () => ({ isError: false, content: [{ type: "text", text: JSON.stringify({ ok: true, result: { status: "uncertain", ok: false, reasonCode: uncertainOnlyReason } }) }] }),
    });
    assert.equal(uRes.outcome, "send_failed_or_uncertain");
    assert.equal(uRes.deliveryStatus, "uncertain");
    assert.equal(uRes.failureClass, "provider_error");
  }
});

test("two_stage enforces exact revision increments (rejects release/reassign rev2->rev5 with 0 stage-2 sends)", async () => {
  const dispatch = loadDispatch();
  const s1 = makeStore();
  let sends1 = 0;
  const r1 = await dispatch({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "chatgpt", mode: "two_stage", chatgpt: { threadId: "t5", connectorId: "c5" },
    pollIntervalMs: 0, inProgressPollAttempts: 2,
  }, {
    ...s1.tools,
    mcp__codex_app__send_message_to_thread: async () => {
      sends1 += 1;
      s1.mutate({ status: "in_progress", assignee_context_id: CTX, revision: 5 });
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ threadId: "t5" }) }] };
    },
  });
  assert.equal(r1.ok, false);
  assert.equal(r1.outcome, "stopped_rival_change");
  assert.equal(sends1, 1);

  const s2 = makeStore();
  let sends2 = 0;
  const r2 = await dispatch({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "chatgpt", mode: "two_stage", chatgpt: { threadId: "t6", connectorId: "c6" },
    pollIntervalMs: 0, inProgressPollAttempts: 2, completionPollAttempts: 2,
  }, {
    ...s2.tools,
    mcp__codex_app__send_message_to_thread: async () => {
      sends2 += 1;
      if (sends2 === 1) s2.mutate({ status: "in_progress" });
      else s2.mutate({ status: "completed", assignee_context_id: CTX, revision: 6, summary: "rival" });
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ threadId: "t6" }) }] };
    },
  });
  assert.equal(r2.ok, false);
  assert.equal(r2.outcome, "stopped_rival_change");
  assert.equal(sends2, 2);

  const s3 = makeStore();
  let sends3 = 0;
  const r3 = await dispatch({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "chatgpt", mode: "two_stage", chatgpt: { threadId: "t7", connectorId: "c7" },
    pollIntervalMs: 0, inProgressPollAttempts: 2,
  }, {
    ...s3.tools,
    mcp__codex_app__send_message_to_thread: async () => {
      sends3 += 1;
      s3.mutate({ status: "completed", assignee_context_id: CTX, revision: 4, summary: "done" });
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ threadId: "t7" }) }] };
    },
  });
  assert.equal(r3.ok, true);
  assert.equal(r3.outcome, "completed");
  assert.equal(sends3, 1);

  const s4 = makeStore();
  let sends4 = 0;
  const r4 = await dispatch({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "chatgpt", mode: "two_stage", chatgpt: { threadId: "t8", connectorId: "c8" },
    pollIntervalMs: 0, inProgressPollAttempts: 2,
  }, {
    ...s4.tools,
    mcp__codex_app__send_message_to_thread: async () => {
      sends4 += 1;
      s4.mutate({ status: "completed", assignee_context_id: CTX, revision: 5, summary: "rival" });
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ threadId: "t8" }) }] };
    },
  });
  assert.equal(r4.ok, false);
  assert.equal(r4.outcome, "stopped_rival_change");
  assert.equal(sends4, 1);
});

test("model evidence inspects turn disclaimers only (isolates prior turn, prose, demand-only, non-last, and timeout)", async () => {
  const m1 = `ab-dispatch:v2:work:${SUB}:r3`;
  const mPrev = `ab-dispatch:v2:start:${SUB}:r2`;
  const mNext = `ab-dispatch:v2:work:${SUB}:r9`;
  const listLoc = (items, mapItem = (v) => v) => ({
    count: async () => items.length,
    nth: (i) => mapItem(items[i]),
    first: () => mapItem(items[0]),
    evaluateAll: async (fn, arg) => fn(items.map(pageElement), arg),
  });
  const textNode = (text, visible = true) => ({ isVisible: async () => visible, innerText: async () => text });
  const mkDomTab = (turns, pickerLabel = "Ouvrir le sélecteur de mode, actuellement Neon Élevé") => ({
    url: async () => URL,
    playwright: {
      getByRole: (role, opts = {}) => {
        const hit = role === "button" && opts.name instanceof RegExp && opts.name.test(pickerLabel);
        return { count: async () => (hit ? 1 : 0) };
      },
      locator: (sel) => (sel === ".conversation-container" ? listLoc(turns, (t) => ({
        locator: (sub) => {
          if (sub === ":scope > user-query") return listLoc(t.query ? [t.query] : [], (q) => textNode(q));
          if (sub === ":scope > model-response-disclaimers") return listLoc(t.disclaimers ?? [], (d) => textNode(d.text, d.visible !== false));
          return listLoc([]);
        },
      })) : listLoc([])),
    },
  });

  // Prior turn fallback + prose-only on target turn -> unknown
  const priorAndProse = await observeGeminiModelEvidence({
    tab: mkDomTab([
      { query: `[${mPrev}]`, disclaimers: [{ text: "Un autre modèle a été utilisé pour cette réponse. Cela n'a pas été comptabilisé dans votre limite." }] },
      { query: `[${m1}]`, prose: "Pro est actuellement très demandé. Un autre modèle a été utilisé pour cette réponse.", disclaimers: [{ text: "" }] },
    ]),
    threadUrl: URL, marker: m1,
  });
  assert.deepEqual(priorAndProse, { substitution: "unknown", demandNotice: false, subsequentSelector: "neon_high", turnMatched: true, isLastTurn: true, quotaNotice: "unknown" });

  // Demand-only + Hydrogen Élevé picker -> demandNotice true, substitution still unknown
  const demandOnly = await observeGeminiModelEvidence({
    tab: mkDomTab(
      [{ query: `[${m1}]`, disclaimers: [{ text: "Pro est actuellement très demandé" }] }],
      "Ouvrir le sélecteur de mode, actuellement Hydrogen Élevé",
    ),
    threadUrl: URL, marker: m1,
  });
  assert.deepEqual(demandOnly, { substitution: "unknown", demandNotice: true, subsequentSelector: "hydrogen_high", turnMatched: true, isLastTurn: true, quotaNotice: false });

  // Explicit different-model sentence confirms substitution; hidden/later-turn/missing-disclaimer stay unknown
  const explicitSub = await observeGeminiModelEvidence({
    tab: mkDomTab(
      [{ query: `[${m1}]`, disclaimers: [{ text: "Un autre modèle a été utilisé pour cette réponse. Cela n'a pas été comptabilisé dans votre limite." }] }],
      "Ouvrir le sélecteur de mode, actuellement Hydrogen Élevé",
    ),
    threadUrl: URL, marker: m1,
  });
  assert.deepEqual(explicitSub, { substitution: "explicit_fallback_banner", demandNotice: false, subsequentSelector: "hydrogen_high", turnMatched: true, isLastTurn: true, quotaNotice: false });

  const nonLast = await observeGeminiModelEvidence({
    tab: mkDomTab([
      { query: `[${m1}]`, disclaimers: [{ text: "Pro est actuellement très demandé" }] },
      { query: `[${mNext}]`, disclaimers: [{ text: "Un autre modèle a été utilisé pour cette réponse." }] },
    ], "Ouvrir le sélecteur de mode, actuellement Hydrogen Élevé"),
    threadUrl: URL, marker: m1,
  });
  assert.deepEqual(nonLast, { substitution: "unknown", demandNotice: true, subsequentSelector: "unknown", turnMatched: true, isLastTurn: false, quotaNotice: false });

  const noMarkup = await observeGeminiModelEvidence({ tab: mkDomTab([{ query: `[${m1}]` }]), threadUrl: URL, marker: m1 });
  assert.deepEqual(noMarkup, { substitution: "unknown", demandNotice: false, subsequentSelector: "unknown", turnMatched: false, isLastTurn: false, quotaNotice: "unknown" });

  // Timeout with explicit substitution never masquerades as authenticated completion
  const store = makeStore(), codes = [];
  const res = await loadDispatch()({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "gemini", mode: "two_stage", pollIntervalMs: 0, inProgressPollAttempts: 2,
    gemini: { tabId: "t1", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome" },
  }, {
    ...store.tools,
    mcp__node_repl__js: async ({ code }) => {
      codes.push(code);
      if (code.includes("observeGeminiModelEvidence")) {
        return { isError: false, content: [{ type: "text", text: JSON.stringify({ ok: true, result: explicitSub }) }] };
      }
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ ok: true, result: { status: "submitted", ok: true } }) }] };
    },
  });
  assert.equal(res.ok, false);
  assert.equal(res.outcome, "timed_out_waiting_in_progress");
  assert.equal(res.failureClass, "inactivity");
  assert.equal(res.receiptState, "pending_unacknowledged");
  assert.equal(res.modelRequested, "Gemini Neon High");
  assert.equal(res.uiModelEvidence.start.substitution, "explicit_fallback_banner");
  assert.match(codes[0], /^[\s\S]*Poste local : passe .* \[ab-dispatch:v2:start:/);
  assert.equal(codes.some((c) => c.includes(HANDLE)), false);
  assert.equal(store.checkpoints.at(-1).subtask.receipt_state, "pending_unacknowledged");
});

test("verifyGeminiRecoveryThread binds canonical thread ID via SHA-256 and rejects copied, prose-only, or completed turns", async () => {
  const startMarker = `ab-dispatch:v2:start:${SUB}:r2`, workMarker = `ab-dispatch:v2:work:${SUB}:r3`, lines = [];
  const sent = await sendGeminiAssignment({ tab: makeTab({ snapshotLines: lines, recordSent: true }), threadUrl: URL, marker: startMarker, message: `[${startMarker}] Stage 1`, browserId: "chrome", sleep: async () => {} });
  assert.match(sent.threadHash, /^[0-9a-f]{64}$/);
  const canonUrl = "https://gemini.google.com/u/0/app/thread12345";
  const ok = await verifyGeminiRecoveryThread({ tab: makeTab({ snapshotLines: lines, url: canonUrl }), threadUrl: canonUrl, startMarker, workMarker, expectedThreadHash: sent.threadHash });
  assert.equal(ok.ok, true);
  assert.equal((await verifyGeminiRecoveryThread({ tab: makeTab({ snapshotLines: lines, url: `${URL}x` }), threadUrl: `${URL}x`, startMarker, workMarker, expectedThreadHash: sent.threadHash })).reasonCode, "thread_mismatch");
  assert.equal((await verifyGeminiRecoveryThread({ tab: makeTab({ snapshotLines: lines, url: `${URL}x` }), threadUrl: URL, startMarker, workMarker, expectedThreadHash: sent.threadHash })).reasonCode, "url_mismatch");
  assert.equal((await verifyGeminiRecoveryThread({ tab: makeTab({ snapshotLines: ["  - 'heading \"Gemini a dit\" [level=5]'", `  - paragraph ${startMarker}`] }), threadUrl: URL, startMarker, workMarker, expectedThreadHash: sent.threadHash })).reasonCode, "start_marker_missing");
  assert.equal((await verifyGeminiRecoveryThread({ tab: makeTab({ snapshotLines: [...lines, `  - 'heading "Vous avez dit [${workMarker}]" [level=5]'`] }), threadUrl: URL, startMarker, workMarker, expectedThreadHash: sent.threadHash })).reasonCode, "work_already_in_thread");
  let reads = 0;
  const flakyTab = makeTab({ snapshotLines: lines });
  flakyTab.playwright.domSnapshot = async () => {
    if (++reads === 1) throw new Error("snapshot_failed");
    return lines.join("\n");
  };
  const flaky = await verifyGeminiRecoveryThread({ tab: flakyTab, threadUrl: URL, startMarker, workMarker, expectedThreadHash: sent.threadHash });
  assert.deepEqual({ ok: flaky.ok, reasonCode: flaky.reasonCode, reads }, { ok: false, reasonCode: "user_turns_unavailable", reads: 1 });
});

test("recoverWorkStage resumes once across reopened tab after timeout while normal replay stays poll-only", async () => {
  const dispatch = loadDispatch(), store = makeStore(), lines = [], sent = [];
  const tab = makeTab({ snapshotLines: lines, recordSent: true, onSend: (m) => { sent.push(m); if (m.includes("ab-dispatch:v2:work:")) store.mutate({ status: "completed", summary: "done" }); } });
  const tabs = new Map([["tab-orig", { url: URL, tab }]]);
  const base = { actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX, provider: "gemini", mode: "two_stage", pollIntervalMs: 0, inProgressPollAttempts: 2, completionPollAttempts: 2 };
  const tools = { ...store.tools, mcp__node_repl__js: runRepl(tabs) };
  const first = await dispatch({ ...base, gemini: { tabId: "tab-orig", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome", responseIdleTimeoutMs: 0 } }, tools);
  assert.equal(first.outcome, "timed_out_waiting_in_progress");
  store.mutate({ status: "in_progress" });
  tabs.delete("tab-orig");
  tabs.set("tab-reopened", { url: URL, tab });
  const cpsBefore = store.rawCheckpoints.length;
  const replay = await dispatch({ ...base, gemini: { tabId: "tab-reopened", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome", responseIdleTimeoutMs: 0 } }, tools);
  assert.deepEqual({ outcome: replay.outcome, sent: replay.sent, receiptState: replay.receiptState }, { outcome: "polled_existing_assignment", sent: false, receiptState: "server_in_progress" });
  assert.equal(store.rawCheckpoints.length, cpsBefore);
  const resumed = await dispatch({ ...base, recoverWorkStage: true, gemini: { tabId: "tab-reopened", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome", responseIdleTimeoutMs: 0 } }, tools);
  assert.deepEqual({ ok: resumed.ok, outcome: resumed.outcome, recovered: resumed.recovered, sent: resumed.sent, rev: resumed.subtask.revision }, { ok: true, outcome: "completed", recovered: true, sent: true, rev: 4 });
  assert.equal(sent.filter((m) => m.includes("ab-dispatch:v2:work:")).length, 1);
  assert.ok(sent.every((m) => /^Agent Bridge Workstation  \S/.test(m)));
  for (const cp of store.rawCheckpoints) {
    for (const forbidden of [URL, "gemini.google.com", "tab-orig", "tab-reopened", HANDLE]) assert.equal(cp.summary.includes(forbidden), false);
  }
  assert.equal((await dispatch({ ...base, recoverWorkStage: true, gemini: { tabId: "tab-reopened", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome", responseIdleTimeoutMs: 0 } }, tools)).outcome, "refused_recovery_ineligible");
});

test("recoverWorkStage enforces immutable mission_revision CAS, thread binding, and eligibility gates", async () => {
  const dispatch = loadDispatch();
  const base = {
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX, provider: "gemini", mode: "two_stage",
    recoverWorkStage: true, pollIntervalMs: 0, inProgressPollAttempts: 2, completionPollAttempts: 2,
    gemini: { tabId: "t1", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome", responseIdleTimeoutMs: 0 },
  };
  for (const bad of [{ ...base, provider: "chatgpt", chatgpt: { threadId: "t", connectorId: "c" } }, { ...base, mode: "single" }, { ...base, recoverWorkStage: "yes" }]) {
    await assert.rejects(() => dispatch(bad, { ...makeStore().tools, mcp__codex_app__send_message_to_thread: async () => ({}), mcp__node_repl__js: async () => ({}) }), /invalid_recoverWorkStage/);
  }
  const setup = async (onWork) => {
    const store = makeStore(), lines = [], sent = [];
    const tab = makeTab({ snapshotLines: lines, recordSent: true, onSend: (m) => { sent.push(m); if (onWork && m.includes("ab-dispatch:v2:work:")) onWork(store); } });
    const tools = { ...store.tools, mcp__node_repl__js: runRepl(new Map([["t1", { url: URL, tab }]])) };
    await dispatch({ ...base, recoverWorkStage: false }, tools);
    store.mutate({ status: "in_progress" });
    return { store, lines, sent, tools };
  };
  const copied = await setup(), otherUrl = `${URL}x`, cps0 = copied.store.rawCheckpoints.length;
  assert.equal((await dispatch({ ...base, gemini: { ...base.gemini, threadUrl: otherUrl } }, { ...copied.tools, mcp__node_repl__js: runRepl(new Map([["t1", { url: otherUrl, tab: makeTab({ snapshotLines: copied.lines, url: otherUrl }) }]])) })).outcome, "refused_thread_verification");
  assert.equal(copied.store.rawCheckpoints.length, cps0);

  const race = await setup((s) => s.mutate({ status: "completed", summary: "ok" }));
  let arrived = 0, release;
  const gate = new Promise((r) => { release = r; });
  const raceTools = { ...race.tools, mcp__node_repl__js: async (a) => { const r = await race.tools.mcp__node_repl__js(a); if (a.code.includes("verifyGeminiRecoveryThread")) { if (++arrived === 2) release(); await gate; } return r; } };
  const p1 = dispatch(base, raceTools);
  // Two separate hosts race on the server CAS; each host process has its own in-flight registry.
  globalThis[Symbol.for("agent-bridge.web-dispatch.in-flight")]?.clear();
  const p2 = dispatch(base, raceTools);
  const [r1, r2] = await Promise.all([p1, p2]);
  assert.deepEqual([r1.outcome, r2.outcome].sort(), ["completed", "refused_recovery_claim"]);
  assert.equal(race.sent.filter((m) => m.includes("ab-dispatch:v2:work:")).length, 1);

  const amb = await setup();
  assert.equal((await dispatch(base, { ...amb.tools, mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoint: async (a) => { await amb.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoint(a); throw new Error("timeout"); } })).outcome, "refused_recovery_claim");
  assert.equal((await dispatch(base, { ...amb.tools, mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoints: async () => ({ isError: false, content: [{ type: "text", text: JSON.stringify({ checkpoints: amb.store.rawCheckpoints.slice(0, 2) }) }] }) })).outcome, "refused_recovery_claim");
  assert.equal(amb.sent.filter((m) => m.includes("ab-dispatch:v2:work:")).length, 0);

  const drifted = await setup();
  drifted.store.addCp(JSON.stringify({ note: "unrelated" }));
  assert.equal((await dispatch(base, drifted.tools)).outcome, "refused_recovery_claim");
  const cancelled = await setup();
  assert.equal((await dispatch(base, { ...cancelled.tools, mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoint: async (a) => { const r = await cancelled.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoint(a); cancelled.store.mutate({ status: "cancelled" }); return r; } })).outcome, "stopped_cancelled");
  assert.equal(cancelled.sent.filter((m) => m.includes("ab-dispatch:v2:work:")).length, 0);

  const startCp = (h) => JSON.stringify({ provider: "gemini", mode: "two_stage", stage: "start", marker: `ab-dispatch:v2:start:${SUB}:r2`, delivery_state: "submitted", ...(h ? { thread_hash: h } : {}) });
  const toCp = JSON.stringify({ provider: "gemini", mode: "two_stage", phase: "final", outcome: "timed_out_waiting_in_progress", subtask: { subtask_id: SUB, receipt_state: "pending_unacknowledged", status: "pending", revision: 2 } });
  for (const seed of [
    (s) => { s.addCp(startCp(), 11); s.addCp(toCp, 12); s.mutate({ status: "in_progress", revision: 3 }); },
    (s) => { s.addCp(startCp("a".repeat(64)), 11); s.mutate({ status: "in_progress", revision: 3 }); },
    // START enregistré seulement après la prise en charge : pas de preuve d'envoi antérieur.
    (s) => { s.mutate({ status: "in_progress", revision: 3 }); s.addCp(startCp("a".repeat(64)), 20); s.addCp(toCp, 21); },
  ]) {
    const st = makeStore();
    st.mutate({ assignee_context_id: CTX, status: "pending", revision: 2 });
    seed(st);
    assert.equal((await dispatch(base, { ...st.tools, mcp__node_repl__js: runRepl(new Map([["t1", { url: URL, tab: makeTab({ snapshotLines: [] }) }]])) })).outcome, "refused_recovery_ineligible");
  }
  // Timeout écrit après la prise en charge : admis par les checkpoints (la réservation se ferait sur sa
  // révision), mais ce fil factice n'a pas de tour START, donc arrêt à la vérification sans réservation.
  const late = makeStore();
  late.mutate({ assignee_context_id: CTX, status: "pending", revision: 2 });
  late.addCp(startCp("a".repeat(64)), 11); late.mutate({ status: "in_progress", revision: 3 }); late.addCp(toCp, 20);
  const lateCps = late.rawCheckpoints.length;
  assert.equal((await dispatch(base, { ...late.tools, mcp__node_repl__js: runRepl(new Map([["t1", { url: URL, tab: makeTab({ snapshotLines: [] }) }]])) })).outcome, "refused_thread_verification");
  assert.equal(late.rawCheckpoints.length, lateCps);
});

test("dispatch.js bounds concurrency per provider, isolates providers, and releases slot on completion or throw", async () => {
  const dispatch = loadDispatch();
  const registrySym = Symbol.for("agent-bridge.web-dispatch.in-flight");
  for (const badMax of [0, 5, 1.5, "1"]) {
    await assert.rejects(() => dispatch({
      actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
      provider: "chatgpt", chatgpt: { threadId: "t_bad", connectorId: "c_bad" }, maxConcurrentPerProvider: badMax,
    }, { ...makeStore().tools, mcp__codex_app__send_message_to_thread: async () => ({}) }), /invalid_maxConcurrentPerProvider/);
  }

  const s1 = makeStore();
  let enteredSend, releaseSend;
  const inSend = new Promise((r) => { enteredSend = r; });
  const gateSend = new Promise((r) => { releaseSend = r; });
  const firstPromise = dispatch({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "chatgpt", mode: "single", chatgpt: { threadId: "t_c1", connectorId: "c1" }, pollAttempts: 0, pollIntervalMs: 0,
  }, {
    ...s1.tools,
    mcp__codex_app__send_message_to_thread: async () => {
      enteredSend();
      await gateSend;
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ threadId: "t_c1" }) }] };
    },
  });
  await inSend;

  const sub2 = "sub_33333333333333333333333333333333";
  let busyMcpCalls = 0;
  const countWrap = (fn) => async (...args) => { busyMcpCalls += 1; return fn(...args); };
  const sBusy = makeStore();
  const busyRes = await dispatch({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: sub2, assigneeContextId: CTX,
    provider: "chatgpt", mode: "single", chatgpt: { threadId: "t_c2", connectorId: "c2" }, pollAttempts: 0, pollIntervalMs: 0,
  }, {
    mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list: countWrap(sBusy.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list),
    mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign: countWrap(sBusy.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign),
    mcp__codex_app__send_message_to_thread: countWrap(async () => ({})),
  });
  assert.deepEqual({ ok: busyRes.ok, outcome: busyRes.outcome, failureClass: busyRes.failureClass, busyMcpCalls }, {
    ok: false, outcome: "refused_provider_busy", failureClass: null, busyMcpCalls: 0,
  });

  const sGem = makeStore();
  const gemRes = await dispatch({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "gemini", mode: "single", pollAttempts: 0, pollIntervalMs: 0,
    gemini: { tabId: "t1", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome" },
  }, {
    ...sGem.tools,
    mcp__node_repl__js: async () => ({ isError: false, content: [{ type: "text", text: JSON.stringify({ ok: true, result: { status: "submitted", ok: true } }) }] }),
  });
  assert.equal(gemRes.ok, true);
  assert.equal(gemRes.failureClass, null);

  releaseSend();
  const firstRes = await firstPromise;
  assert.equal(firstRes.ok, true);
  assert.equal(firstRes.failureClass, null);

  const sAfterOk = makeStore();
  const afterOk = await dispatch({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "chatgpt", mode: "single", chatgpt: { threadId: "t_c3", connectorId: "c3" }, pollAttempts: 0, pollIntervalMs: 0,
  }, {
    ...sAfterOk.tools,
    mcp__codex_app__send_message_to_thread: async () => ({ isError: false, content: [{ type: "text", text: JSON.stringify({ threadId: "t_c3" }) }] }),
  });
  assert.equal(afterOk.ok, true);

  const sErr = makeStore();
  await assert.rejects(() => dispatch({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "chatgpt", mode: "single", chatgpt: { threadId: "t_err", connectorId: "c_err" }, pollAttempts: 0, pollIntervalMs: 0,
  }, {
    ...sErr.tools,
    mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list: async () => { throw new Error("boom_subtask_list"); },
    mcp__codex_app__send_message_to_thread: async () => ({}),
  }), /boom_subtask_list/);

  const sAfterErr = makeStore();
  const afterErr = await dispatch({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "chatgpt", mode: "single", chatgpt: { threadId: "t_c4", connectorId: "c4" }, pollAttempts: 0, pollIntervalMs: 0,
  }, {
    ...sAfterErr.tools,
    mcp__codex_app__send_message_to_thread: async () => ({ isError: false, content: [{ type: "text", text: JSON.stringify({ threadId: "t_c4" }) }] }),
  });
  assert.equal(afterErr.ok, true);

  // maxConcurrentPerProvider=2 admits two distinct subtasks, refuses duplicate subtaskId while slot is free, and refuses a third
  let enteredA, releaseA, enteredB, releaseB;
  const inA = new Promise((r) => { enteredA = r; });
  const gateA = new Promise((r) => { releaseA = r; });
  const inB = new Promise((r) => { enteredB = r; });
  const gateB = new Promise((r) => { releaseB = r; });
  const pA = dispatch({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "chatgpt", mode: "single", chatgpt: { threadId: "t_2a", connectorId: "c_2a" },
    pollAttempts: 0, pollIntervalMs: 0, maxConcurrentPerProvider: 2,
  }, {
    ...makeStore(SUB).tools,
    mcp__codex_app__send_message_to_thread: async () => {
      enteredA();
      await gateA;
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ threadId: "t_2a" }) }] };
    },
  });
  await inA;

  let dupMcpCalls = 0;
  const dupWrap = (fn) => async (...args) => { dupMcpCalls += 1; return fn(...args); };
  const sDup = makeStore(SUB);
  const dupRes = await dispatch({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "chatgpt", mode: "single", chatgpt: { threadId: "t_dup", connectorId: "c_dup" },
    pollAttempts: 0, pollIntervalMs: 0, maxConcurrentPerProvider: 2,
  }, {
    mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list: dupWrap(sDup.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list),
    mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign: dupWrap(sDup.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign),
    mcp__codex_app__send_message_to_thread: dupWrap(async () => ({})),
  });
  assert.deepEqual({ ok: dupRes.ok, outcome: dupRes.outcome, failureClass: dupRes.failureClass, dupMcpCalls }, {
    ok: false, outcome: "refused_provider_busy", failureClass: null, dupMcpCalls: 0,
  });

  const pB = dispatch({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: sub2, assigneeContextId: CTX,
    provider: "chatgpt", mode: "single", chatgpt: { threadId: "t_2b", connectorId: "c_2b" },
    pollAttempts: 0, pollIntervalMs: 0, maxConcurrentPerProvider: 2,
  }, {
    ...makeStore(sub2).tools,
    mcp__codex_app__send_message_to_thread: async () => {
      enteredB();
      await gateB;
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ threadId: "t_2b" }) }] };
    },
  });
  await inB;

  const sub3 = "sub_44444444444444444444444444444444";
  let thirdMcpCalls = 0;
  const thirdWrap = (fn) => async (...args) => { thirdMcpCalls += 1; return fn(...args); };
  const sThird = makeStore(sub3);
  const thirdRes = await dispatch({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: sub3, assigneeContextId: CTX,
    provider: "chatgpt", mode: "single", chatgpt: { threadId: "t_2c", connectorId: "c_2c" },
    pollAttempts: 0, pollIntervalMs: 0, maxConcurrentPerProvider: 2,
  }, {
    mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list: thirdWrap(sThird.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list),
    mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign: thirdWrap(sThird.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign),
    mcp__codex_app__send_message_to_thread: thirdWrap(async () => ({})),
  });
  assert.deepEqual({ ok: thirdRes.ok, outcome: thirdRes.outcome, failureClass: thirdRes.failureClass, thirdMcpCalls }, {
    ok: false, outcome: "refused_provider_busy", failureClass: null, thirdMcpCalls: 0,
  });

  releaseA();
  releaseB();
  const [resA, resB] = await Promise.all([pA, pB]);
  assert.equal(resA.ok, true);
  assert.equal(resB.ok, true);

  // two_stage dispatch suspended inside the work stage still holds its slot until completion
  const sTwo = makeStore(SUB);
  let twoSends = 0, enteredWorkWait, releaseWorkWait;
  const inWorkWait = new Promise((r) => { enteredWorkWait = r; });
  const gateWorkWait = new Promise((r) => { releaseWorkWait = r; });
  const twoPromise = dispatch({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "chatgpt", mode: "two_stage", chatgpt: { threadId: "t_2s", connectorId: "c_2s" },
    pollIntervalMs: 0, inProgressPollAttempts: 2, completionPollAttempts: 2,
  }, {
    ...sTwo.tools,
    mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list: async (a) => {
      if (twoSends === 2) {
        enteredWorkWait();
        await gateWorkWait;
      }
      return sTwo.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list(a);
    },
    mcp__codex_app__send_message_to_thread: async () => {
      twoSends += 1;
      if (twoSends === 1) sTwo.mutate({ status: "in_progress" });
      else sTwo.mutate({ status: "completed", summary: "done" });
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ threadId: "t_2s" }) }] };
    },
  });
  await inWorkWait;

  let workHoldMcpCalls = 0;
  const holdWrap = (fn) => async (...args) => { workHoldMcpCalls += 1; return fn(...args); };
  const sHold = makeStore(sub2);
  const holdRes = await dispatch({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: sub2, assigneeContextId: CTX,
    provider: "chatgpt", mode: "single", chatgpt: { threadId: "t_hold", connectorId: "c_hold" },
    pollAttempts: 0, pollIntervalMs: 0,
  }, {
    mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list: holdWrap(sHold.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list),
    mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign: holdWrap(sHold.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign),
    mcp__codex_app__send_message_to_thread: holdWrap(async () => ({})),
  });
  assert.deepEqual({ ok: holdRes.ok, outcome: holdRes.outcome, failureClass: holdRes.failureClass, workHoldMcpCalls }, {
    ok: false, outcome: "refused_provider_busy", failureClass: null, workHoldMcpCalls: 0,
  });

  releaseWorkWait();
  const twoRes = await twoPromise;
  assert.equal(twoRes.ok, true);
  assert.equal(twoRes.outcome, "completed");

  const afterTwo = await dispatch({
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "chatgpt", mode: "single", chatgpt: { threadId: "t_after2", connectorId: "c_after2" },
    pollAttempts: 0, pollIntervalMs: 0,
  }, {
    ...makeStore(SUB).tools,
    mcp__codex_app__send_message_to_thread: async () => ({ isError: false, content: [{ type: "text", text: JSON.stringify({ threadId: "t_after2" }) }] }),
  });
  assert.equal(afterTwo.ok, true);

  // Gemini two_stage returns that await finishTwoStage or runWorkStage keep holding the provider slot until those calls settle
  const gemCfg = { tabId: "t1", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome", responseIdleTimeoutMs: 0 };
  const gemTwoStageBase = {
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX,
    provider: "gemini", mode: "two_stage", pollIntervalMs: 0, inProgressPollAttempts: 2, completionPollAttempts: 2,
    gemini: gemCfg,
  };
  const suspendFinalCheckpoint = (store) => {
    let entered, release;
    const inGate = new Promise((r) => { entered = r; });
    const gate = new Promise((r) => { release = r; });
    return {
      inGate,
      release,
      checkpointTool: async (a) => {
        if (JSON.parse(a.summary).phase === "final") {
          entered();
          await gate;
        }
        return store.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoint(a);
      },
    };
  };
  const assertGeminiBusy = async () => {
    let mcpCalls = 0;
    const wrap = (fn) => async (...args) => { mcpCalls += 1; return fn(...args); };
    const sProbe = makeStore(sub2);
    const probeRes = await dispatch({
      actorContextHandle: HANDLE, missionId: MIS, subtaskId: sub2, assigneeContextId: CTX,
      provider: "gemini", mode: "single", pollAttempts: 0, pollIntervalMs: 0, gemini: gemCfg,
    }, {
      mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list: wrap(sProbe.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list),
      mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign: wrap(sProbe.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign),
      mcp__codex_apps__agent_bridge_agent_bridge_mission_observe: wrap(sProbe.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_observe),
      mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoint: wrap(sProbe.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoint),
      mcp__node_repl__js: wrap(async () => ({ isError: false, content: [{ type: "text", text: JSON.stringify({ ok: true, result: { status: "submitted", ok: true } }) }] })),
    });
    assert.deepEqual({ ok: probeRes.ok, outcome: probeRes.outcome, failureClass: probeRes.failureClass, mcpCalls }, {
      ok: false, outcome: "refused_provider_busy", failureClass: null, mcpCalls: 0,
    });
  };
  const assertGeminiAdmitted = async () => {
    assert.equal(globalThis[registrySym]?.has("gemini") ?? false, false);
    const sFree = makeStore(sub2);
    const freeRes = await dispatch({
      actorContextHandle: HANDLE, missionId: MIS, subtaskId: sub2, assigneeContextId: CTX,
      provider: "gemini", mode: "single", pollAttempts: 0, pollIntervalMs: 0, gemini: gemCfg,
    }, {
      ...sFree.tools,
      mcp__node_repl__js: async () => ({ isError: false, content: [{ type: "text", text: JSON.stringify({ ok: true, result: { status: "submitted", ok: true } }) }] }),
    });
    assert.equal(freeRes.ok, true);
    assert.equal(freeRes.outcome, "dispatched");
    assert.equal(globalThis[registrySym]?.has("gemini") ?? false, false);
  };

  // Stage 1 not_sent: finishTwoStage awaits the final checkpoint
  const sNotSent = makeStore(SUB);
  const gNotSent = suspendFinalCheckpoint(sNotSent);
  const pNotSent = dispatch(gemTwoStageBase, {
    ...sNotSent.tools,
    mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoint: gNotSent.checkpointTool,
    mcp__node_repl__js: async () => ({ isError: false, content: [{ type: "text", text: JSON.stringify({ ok: true, result: { status: "not_sent", ok: false, reasonCode: "wrong_model" } }) }] }),
  });
  try {
    await gNotSent.inGate;
    await assertGeminiBusy();
  } finally {
    gNotSent.release();
  }
  const notSentRes = await pNotSent;
  assert.equal(notSentRes.ok, false);
  assert.equal(notSentRes.outcome, "blocked_before_send");
  assert.equal(notSentRes.failureClass, "operator_state");
  await assertGeminiAdmitted();

  // Stage 1 receipt wait timeout: finishTwoStage awaits the final checkpoint
  const sTimeout = makeStore(SUB);
  const gTimeout = suspendFinalCheckpoint(sTimeout);
  const pTimeout = dispatch(gemTwoStageBase, {
    ...sTimeout.tools,
    mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoint: gTimeout.checkpointTool,
    mcp__node_repl__js: async ({ code }) => ({
      isError: false,
      content: [{
        type: "text",
        text: JSON.stringify({
          ok: true,
          result: code.includes("observeGeminiModelEvidence")
            ? { substitution: "unknown", demandNotice: false, subsequentSelector: "neon_high", turnMatched: true, isLastTurn: true }
            : { status: "submitted", ok: true },
        }),
      }],
    }),
  });
  try {
    await gTimeout.inGate;
    await assertGeminiBusy();
  } finally {
    gTimeout.release();
  }
  const timeoutRes = await pTimeout;
  assert.equal(timeoutRes.ok, false);
  assert.equal(timeoutRes.outcome, "timed_out_waiting_in_progress");
  assert.equal(timeoutRes.failureClass, "inactivity");
  await assertGeminiAdmitted();

  // Work stage recovery (recoverWorkStage: true): runWorkStage awaits the final checkpoint
  const sRec = makeStore(SUB), recLines = [];
  const recTab = makeTab({
    snapshotLines: recLines,
    recordSent: true,
    onSend: (m) => { if (m.includes("ab-dispatch:v2:work:")) sRec.mutate({ status: "completed", summary: "done" }); },
  });
  const recRepl = runRepl(new Map([["t1", { url: URL, tab: recTab }]]));
  const recSetup = await dispatch(gemTwoStageBase, { ...sRec.tools, mcp__node_repl__js: recRepl });
  assert.equal(recSetup.outcome, "timed_out_waiting_in_progress");
  sRec.mutate({ status: "in_progress" });

  const gRec = suspendFinalCheckpoint(sRec);
  const pRec = dispatch({ ...gemTwoStageBase, recoverWorkStage: true }, {
    ...sRec.tools,
    mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoint: gRec.checkpointTool,
    mcp__node_repl__js: recRepl,
  });
  try {
    await gRec.inGate;
    await assertGeminiBusy();
  } finally {
    gRec.release();
  }
  const recRes = await pRec;
  assert.equal(recRes.ok, true);
  assert.equal(recRes.outcome, "completed");
  assert.equal(recRes.recovered, true);
  await assertGeminiAdmitted();

  assert.equal(globalThis[registrySym]?.size ?? 0, 0);
});

// --- Avis de quota Gemini (libellés non encore relevés sur l'interface réelle) ---

const QUOTA_EN = "You’ve reached your limit for 2.5 Pro. Your limit resets at 3:00 PM.";
const QUOTA_FR = "Vous avez atteint votre limite pour 2.5 Pro. Elle sera réinitialisée le 12 déc. à 15 h.";
const listLoc = (items, mapItem = (v) => v) => ({
  count: async () => items.length,
  nth: (i) => mapItem(items[i]),
  first: () => mapItem(items[0]),
  evaluateAll: async (fn, arg) => fn(items.map(pageElement), arg),
});
const textNode = (text, visible = true) => ({ isVisible: async () => visible, innerText: async () => text });
// Élément global (alerte, statut) ; la lecture passe par evaluateAll (pageElement gère inConversation).
const noticeNode = ({ text, visible = true }) => textNode(text, visible);

// Onglet Chrome simulé avec alertes globales dynamiques et tours DOM pour l'observation.
function makeQuotaTab({ alerts = () => [], snackbars = () => [], turns = [], responseFor = () => "", onSend = null, snapshotLines = [] } = {}) {
  const tab = makeTab({
    snapshotLines, recordSent: true,
    onSend: (value) => { turns.push({ query: value, response: responseFor(value) }); if (onSend) onSend(value); },
  });
  const baseGetByRole = tab.playwright.getByRole;
  tab.playwright.getByRole = (role, opts = {}) => {
    if (role === "alert" || role === "status") return listLoc(alerts().filter((a) => (a.role ?? "alert") === role), noticeNode);
    return baseGetByRole(role, opts);
  };
  tab.playwright.locator = (sel) => {
    if (sel === ".conversation-container") {
      return listLoc(turns, (t) => ({
        locator: (sub) => {
          if (sub === ":scope > user-query") return listLoc([t.query], (q) => textNode(q));
          if (sub === ":scope > model-response") return listLoc(t.response ? [t.response] : [], (r) => textNode(r));
          return listLoc([]);
        },
      }));
    }
    if (sel.includes("snack-bar")) return listLoc(snackbars(), noticeNode);
    return listLoc([]);
  };
  return tab;
}

test("quota notice patterns match anchored English and French phrasing but not a bare limit", () => {
  assert.ok(Array.isArray(GEMINI_QUOTA_NOTICE_PATTERNS) && Object.isFrozen(GEMINI_QUOTA_NOTICE_PATTERNS));
  for (const text of [
    QUOTA_EN, QUOTA_FR,
    "You've reached your limit",
    "You have reached your Pro limit. Try again later.",
    "Limit resets tomorrow",
    "Usage limit reached",
    "0 remaining",
    "Deep Research: 0 remaining",
    "Vous avez atteint la limite quotidienne",
    "Vous avez atteint votre limite d’utilisation",
    "Votre limite sera réinitialisée demain",
    "Limite atteinte",
    "0 requêtes restantes",
  ]) assert.equal(isGeminiQuotaNotice(text), true, text);
  for (const text of [
    "", "limit", "Limite", "There is no limit to what we can do.",
    "Rate limit details are in the API docs.",
    "10 remaining", "1.0 remaining", "Il reste 20 places, 10 restantes.",
    "Un autre modèle a été utilisé pour cette réponse. Cela n’a pas été comptabilisé dans votre limite.",
    "Another model was used for this response. This didn’t count toward your limit.",
    `${"x".repeat(GEMINI_QUOTA_NOTICE_MAX_CHARS)} You've reached your limit`,
  ]) assert.equal(isGeminiQuotaNotice(text), false, text);
});

test("visible Gemini quota notice before Enter returns not_sent quota_exceeded and never sends", async () => {
  const marker = `ab-dispatch:v2:work:${SUB}:r3`;
  for (const [alerts, snackbars] of [
    [[{ text: QUOTA_EN }], []],
    [[{ text: QUOTA_FR, role: "status" }], []],
    [[], [{ text: "Deep Research : 0 restant" }]],
  ]) {
    let sends = 0;
    const res = await sendGeminiAssignment({
      tab: makeQuotaTab({ alerts: () => alerts, snackbars: () => snackbars, onSend: () => { sends += 1; } }),
      threadUrl: URL, marker, message: `[${marker}] Work`, browserId: "chrome", sleep: async () => {},
    });
    assert.deepEqual({ status: res.status, reasonCode: res.reasonCode, sendBoundaryCrossed: res.sendBoundaryCrossed, sends },
      { status: "not_sent", reasonCode: "quota_exceeded", sendBoundaryCrossed: false, sends: 0 });
  }

  // Avis apparu après la sélection du connecteur : la re-vérification juste avant Entrée le voit.
  let late = false, lateSends = 0;
  const lateTab = makeQuotaTab({ alerts: () => (late ? [{ text: QUOTA_EN }] : []), onSend: () => { lateSends += 1; } });
  const baseTypeText = lateTab.ax.typeText;
  lateTab.ax.typeText = async (idx, txt) => { await baseTypeText(idx, txt); if (idx === null && txt.includes(marker)) late = true; };
  const lateRes = await sendGeminiAssignment({ tab: lateTab, threadUrl: URL, marker, message: `[${marker}] Work`, browserId: "chrome", sleep: async () => {} });
  assert.deepEqual({ status: lateRes.status, reasonCode: lateRes.reasonCode, lateSends }, { status: "not_sent", reasonCode: "quota_exceeded", lateSends: 0 });

  // Ignorés : avis masqué, avis dans un tour du fil, simple mot « limit » dans une alerte.
  for (const alerts of [
    [{ text: QUOTA_EN, visible: false }],
    [{ text: QUOTA_EN, inConversation: true }],
    [{ text: "Your message mentions a limit." }],
  ]) {
    const res = await sendGeminiAssignment({
      tab: makeQuotaTab({ alerts: () => alerts }), threadUrl: URL, marker, message: `[${marker}] Work`, browserId: "chrome", sleep: async () => {},
    });
    assert.equal(res.status, "submitted");
    assert.equal(res.reasonCode, "sent");
  }

  // Tour non confirmé après Entrée avec un avis de quota apparu : uncertain quota_exceeded.
  let sent = false;
  const afterTab = makeQuotaTab({ alerts: () => (sent ? [{ text: QUOTA_EN }] : []), onSend: () => { sent = true; } });
  afterTab.playwright.domSnapshot = async () => "";
  const afterRes = await sendGeminiAssignment({ tab: afterTab, threadUrl: URL, marker, message: `[${marker}] Work`, browserId: "chrome", sleep: async () => {} });
  assert.deepEqual({ status: afterRes.status, reasonCode: afterRes.reasonCode }, { status: "uncertain", reasonCode: "quota_exceeded" });
});

test("dispatch.js maps Gemini quota_exceeded to quota before and after Enter without touching other classes", async () => {
  const dispatch = loadDispatch();
  const gem = { tabId: "t1", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome" };
  const base = { actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX, provider: "gemini", pollIntervalMs: 0, gemini: gem };

  for (const mode of ["single", "two_stage"]) {
    let sends = 0;
    const store = makeStore();
    const tab = makeQuotaTab({ alerts: () => [{ text: QUOTA_FR }], onSend: () => { sends += 1; } });
    const res = await dispatch({ ...base, mode }, { ...store.tools, mcp__node_repl__js: runRepl(new Map([["t1", { url: URL, tab }]])) });
    assert.deepEqual({ outcome: res.outcome, failureClass: res.failureClass, error: res.error, deliveryStatus: res.deliveryStatus, sends },
      { outcome: "blocked_before_send", failureClass: "quota", error: "quota_exceeded", deliveryStatus: "not_sent", sends: 0 });
    for (const cp of store.rawCheckpoints) assert.equal(/limite|limit/i.test(cp.summary), false);
  }

  const uStore = makeStore();
  const uRes = await dispatch({ ...base, mode: "single" }, {
    ...uStore.tools,
    mcp__node_repl__js: async () => ({ isError: false, content: [{ type: "text", text: JSON.stringify({ ok: true, result: { status: "uncertain", ok: false, reasonCode: "quota_exceeded" } }) }] }),
  });
  assert.deepEqual({ outcome: uRes.outcome, deliveryStatus: uRes.deliveryStatus, failureClass: uRes.failureClass },
    { outcome: "send_failed_or_uncertain", deliveryStatus: "uncertain", failureClass: "quota" });
});

test("Gemini timeout becomes quota only when the stage marker turn itself answers with a quota notice", async () => {
  const dispatch = loadDispatch();
  const gem = { tabId: "t1", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome", responseIdleTimeoutMs: 0 };
  const base = {
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX, provider: "gemini", mode: "two_stage",
    pollIntervalMs: 0, inProgressPollAttempts: 2, completionPollAttempts: 2, gemini: gem,
  };
  const run = async ({ startReply, workReply, startAck = true, query = (v) => v }) => {
    const store = makeStore(), turns = [];
    const tab = makeQuotaTab({
      turns,
      responseFor: (v) => (v.includes("ab-dispatch:v2:start:") ? startReply : workReply),
      onSend: (v) => {
        turns.at(-1).query = query(v);
        if (startAck && v.includes("ab-dispatch:v2:start:")) store.mutate({ status: "in_progress" });
      },
    });
    const res = await dispatch(base, { ...store.tools, mcp__node_repl__js: runRepl(new Map([["t1", { url: URL, tab }]])) });
    return { res, store };
  };
  const checkNoText = (store, res) => {
    for (const cp of store.rawCheckpoints) assert.equal(/reached|atteint|remaining|limit/i.test(cp.summary), false, cp.summary);
    assert.equal(/reached your|atteint votre/i.test(JSON.stringify(res)), false);
  };

  // Étape start : la réponse du tour start est un avis de quota (anglais, apostrophe typographique).
  const start = await run({ startReply: QUOTA_EN, startAck: false });
  assert.deepEqual({ outcome: start.res.outcome, failureClass: start.res.failureClass, quotaNotice: start.res.uiModelEvidence.start.quotaNotice },
    { outcome: "timed_out_waiting_in_progress", failureClass: "quota", quotaNotice: true });
  assert.equal(start.store.checkpoints.at(-1).ui_model_evidence.start.quotaNotice, true);
  checkNoText(start.store, start.res);

  // Étape work : la réponse du tour work est un avis de quota (français).
  const work = await run({ startReply: "D'accord.", workReply: QUOTA_FR });
  assert.deepEqual({ outcome: work.res.outcome, failureClass: work.res.failureClass, start: work.res.uiModelEvidence.start.quotaNotice, work: work.res.uiModelEvidence.work.quotaNotice },
    { outcome: "timed_out_waiting_terminal", failureClass: "quota", start: false, work: true });
  checkNoText(work.store, work.res);

  // Avis de quota sur le tour antérieur (start) seulement : l'expiration de work reste inactivity.
  const prior = await run({ startReply: QUOTA_EN, workReply: "Je lis la sous-tâche." });
  assert.deepEqual({ outcome: prior.res.outcome, failureClass: prior.res.failureClass, work: prior.res.uiModelEvidence.work.quotaNotice },
    { outcome: "timed_out_waiting_terminal", failureClass: "inactivity", work: false });

  // Texte utilisateur (user-query) qui parle de limite : jamais lu pour le quota.
  const prose = await run({ startReply: "D'accord.", workReply: "Je lis la sous-tâche.", query: (v) => `${v} You’ve reached your limit. Vous avez atteint votre limite. 0 remaining` });
  assert.deepEqual({ failureClass: prose.res.failureClass, work: prose.res.uiModelEvidence.work.quotaNotice },
    { failureClass: "inactivity", work: false });

  // Expiration sans aucune réponse lisible : inactivity, quotaNotice inconnu.
  const silent = await run({ startReply: "", startAck: false });
  assert.deepEqual({ outcome: silent.res.outcome, failureClass: silent.res.failureClass, quotaNotice: silent.res.uiModelEvidence.start.quotaNotice },
    { outcome: "timed_out_waiting_in_progress", failureClass: "inactivity", quotaNotice: "unknown" });

  // Ancien module sans quotaNotice : normalisé en « unknown », la classe reste inactivity.
  const legacyStore = makeStore();
  const legacy = await dispatch(base, {
    ...legacyStore.tools,
    mcp__node_repl__js: async ({ code }) => ({ isError: false, content: [{ type: "text", text: JSON.stringify({ ok: true, result: code.includes("observeGeminiModelEvidence")
      ? { substitution: "unknown", demandNotice: false, subsequentSelector: "neon_high", turnMatched: true, isLastTurn: true, quotaNotice: "yes" }
      : { status: "submitted", ok: true } }) }] }),
  });
  assert.deepEqual({ failureClass: legacy.failureClass, quotaNotice: legacy.uiModelEvidence.start.quotaNotice }, { failureClass: "inactivity", quotaNotice: "unknown" });
});

test("recoverWorkStage classifies a quota answer on the recovered work turn as quota", async () => {
  const dispatch = loadDispatch(), store = makeStore(), turns = [], lines = [];
  const tab = makeQuotaTab({ turns, snapshotLines: lines, responseFor: (v) => (v.includes("ab-dispatch:v2:work:") ? QUOTA_EN : "") });
  const tools = { ...store.tools, mcp__node_repl__js: runRepl(new Map([["t1", { url: URL, tab }]])) };
  const base = {
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX, provider: "gemini", mode: "two_stage",
    pollIntervalMs: 0, inProgressPollAttempts: 2, completionPollAttempts: 2,
    gemini: { tabId: "t1", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome", responseIdleTimeoutMs: 0 },
  };
  const first = await dispatch(base, tools);
  assert.deepEqual({ outcome: first.outcome, failureClass: first.failureClass }, { outcome: "timed_out_waiting_in_progress", failureClass: "inactivity" });
  store.mutate({ status: "in_progress" });
  const resumed = await dispatch({ ...base, recoverWorkStage: true }, tools);
  assert.deepEqual({ outcome: resumed.outcome, recovered: resumed.recovered, failureClass: resumed.failureClass, work: resumed.uiModelEvidence.work.quotaNotice },
    { outcome: "timed_out_waiting_terminal", recovered: true, failureClass: "quota", work: true });
  for (const cp of store.rawCheckpoints) assert.equal(/reached|limit/i.test(cp.summary), false);
});

// Phrases de prose du modèle ou de résultats d'outils qui ne doivent jamais classer un tour en quota.
const TURN_PROSE_NEGATIVES = [
  "Tests: 12 passed, 0 remaining.",
  "Done: 4 files migrated, 0 left.",
  "Terminé. 3 étapes faites, 0 restante.",
  "It looks like you've hit the rate limit of the GitHub API",
  "You have reached the limit of 3 retries",
  "Il semble que vous avez atteint la limite de tentatives",
  "The API rate limit resets every hour.",
  "rate limit exceeded",
  "Le compteur délimite les blocs ; il est réinitialisé",
  "Limite atteinte pour la boucle",
];

test("turn quota patterns keep only possessive notices and ignore model prose or tool output", () => {
  assert.ok(Array.isArray(GEMINI_TURN_QUOTA_NOTICE_PATTERNS) && Object.isFrozen(GEMINI_TURN_QUOTA_NOTICE_PATTERNS));
  for (const text of [
    QUOTA_EN, QUOTA_FR,
    "You've reached your limit",
    "You have reached your Pro limit. Try again later.",
    "You’ve hit your usage limit for Deep Research.",
    "Vous avez atteint votre limite d’utilisation",
    "Vous avez épuisé votre quota",
  ]) assert.equal(isGeminiTurnQuotaNotice(text), true, text);
  for (const text of [
    ...TURN_PROSE_NEGATIVES,
    "", "limit", "Usage limit reached", "Limit resets tomorrow", "0 remaining", "0 requêtes restantes",
    "Vous avez atteint la limite quotidienne",
    "Un autre modèle a été utilisé pour cette réponse. Cela n’a pas été comptabilisé dans votre limite.",
    `${"x".repeat(GEMINI_QUOTA_NOTICE_MAX_CHARS)} You've reached your limit`,
  ]) assert.equal(isGeminiTurnQuotaNotice(text), false, text);
  // Garde Unicode : « dé|limite » n'est pas le mot « limite », y compris pour les zones globales.
  for (const text of ["Le compteur délimite les blocs ; il est réinitialisé", "Ces zones délimitées sont réinitialisées", "Prélimite atteinte"]) {
    assert.equal(isGeminiQuotaNotice(text), false, text);
  }
});

test("Gemini timeout stays inactivity when the marked turn only holds prose or tool output about limits", async () => {
  const dispatch = loadDispatch();
  const base = {
    actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX, provider: "gemini", mode: "two_stage",
    pollIntervalMs: 0, inProgressPollAttempts: 2, completionPollAttempts: 2,
    gemini: { tabId: "t1", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome", responseIdleTimeoutMs: 0 },
  };
  for (const workReply of TURN_PROSE_NEGATIVES) {
    const store = makeStore(), turns = [];
    const tab = makeQuotaTab({
      turns,
      responseFor: (v) => (v.includes("ab-dispatch:v2:start:") ? "D'accord." : workReply),
      onSend: (v) => { if (v.includes("ab-dispatch:v2:start:")) store.mutate({ status: "in_progress" }); },
    });
    const res = await dispatch(base, { ...store.tools, mcp__node_repl__js: runRepl(new Map([["t1", { url: URL, tab }]])) });
    assert.deepEqual({ outcome: res.outcome, failureClass: res.failureClass, work: res.uiModelEvidence.work.quotaNotice },
      { outcome: "timed_out_waiting_terminal", failureClass: "inactivity", work: false }, workReply);
  }
});

// Échoue si la promesse ne se résout pas en 2 s (lecture Playwright qui attendrait indéfiniment).
const within = (promise, ms = 2000) => Promise.race([
  promise,
  new Promise((_, reject) => { const t = setTimeout(() => reject(new Error("lecture bloquée")), ms); t.unref?.(); }),
]);

test("quota reads never wait on Playwright innerText or isVisible of an ephemeral element", async () => {
  const marker = `ab-dispatch:v2:work:${SUB}:r3`;
  const never = () => new Promise(() => {});
  // Locator dont innerText() et isVisible() ne se résolvent jamais (snackbar disparue entre count() et la lecture).
  const hangingLoc = (items, withEvaluate) => ({
    count: async () => items.length,
    nth: () => ({ isVisible: never, innerText: never, textContent: never, locator: () => ({ count: never }) }),
    first: () => ({ isVisible: never, innerText: never }),
    ...(withEvaluate ? { evaluateAll: async (fn, arg) => fn(items.map(pageElement), arg) } : {}),
  });
  const send = (tab) => within(sendGeminiAssignment({ tab, threadUrl: URL, marker, message: `[${marker}] Work`, browserId: "chrome", sleep: async () => {} }));

  // Avec evaluateAll : l'avis est lu dans la page, sans appeler innerText().
  const withEval = makeQuotaTab();
  withEval.playwright.getByRole = ((base) => (role, opts) => (role === "alert" ? hangingLoc([{ text: QUOTA_EN }], true) : base(role, opts)))(withEval.playwright.getByRole);
  assert.deepEqual(await send(withEval).then((r) => [r.status, r.reasonCode]), ["not_sent", "quota_exceeded"]);

  // Sans evaluateAll : repli sûr (aucun avis), l'envoi se poursuit sans attendre.
  const noEval = makeQuotaTab();
  noEval.playwright.getByRole = ((base) => (role, opts) => (role === "alert" || role === "status" ? hangingLoc([{ text: QUOTA_EN }], false) : base(role, opts)))(noEval.playwright.getByRole);
  const baseLocator = noEval.playwright.locator;
  noEval.playwright.locator = (sel) => (sel.includes("snack-bar") ? hangingLoc([{ text: QUOTA_EN }], false) : baseLocator(sel));
  assert.deepEqual(await send(noEval).then((r) => [r.status, r.reasonCode]), ["submitted", "sent"]);

  // Tour marqué : la réponse est lue par evaluateAll ; sans evaluateAll, quotaNotice reste inconnu.
  for (const [withEvaluate, expected] of [[true, true], [false, "unknown"]]) {
    const turnTab = {
      url: async () => URL,
      playwright: {
        getByRole: () => ({ count: async () => 0 }),
        locator: (sel) => (sel === ".conversation-container" ? listLoc([{}], () => ({
          locator: (sub) => {
            if (sub === ":scope > user-query") return listLoc([`[${marker}] Work`], (q) => textNode(q));
            if (sub === ":scope > model-response") return hangingLoc([{ text: QUOTA_EN }], withEvaluate);
            return listLoc([]);
          },
        })) : listLoc([])),
      },
    };
    const ev = await within(observeGeminiModelEvidence({ tab: turnTab, threadUrl: URL, marker }));
    assert.equal(ev.quotaNotice, expected);
  }
});

test("the 20-element read cap counts only kept elements outside the conversation", async () => {
  const marker = `ab-dispatch:v2:work:${SUB}:r3`;
  const alerts = [...Array.from({ length: 25 }, () => ({ text: "Réponse précédente", inConversation: true })), { text: QUOTA_EN }];
  const res = await sendGeminiAssignment({
    tab: makeQuotaTab({ alerts: () => alerts }), threadUrl: URL, marker, message: `[${marker}] Work`, browserId: "chrome", sleep: async () => {},
  });
  assert.deepEqual([res.status, res.reasonCode], ["not_sent", "quota_exceeded"]);
  // Les éléments masqués ne consomment pas non plus la limite.
  const hidden = [...Array.from({ length: 25 }, () => ({ text: "x", visible: false })), { text: QUOTA_FR }];
  const res2 = await sendGeminiAssignment({
    tab: makeQuotaTab({ alerts: () => hidden }), threadUrl: URL, marker, message: `[${marker}] Work`, browserId: "chrome", sleep: async () => {},
  });
  assert.deepEqual([res2.status, res2.reasonCode], ["not_sent", "quota_exceeded"]);
});

test("ChatGPT classification is unchanged by Gemini quota detection", async () => {
  const dispatch = loadDispatch();
  const chat = { actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX, provider: "chatgpt", chatgpt: { threadId: "t9", connectorId: "c9" }, pollIntervalMs: 0 };
  for (const [reply, expected] of [
    [{ threadId: "t9", message: "rate_limited" }, "quota"],
    ["You’ve reached your limit", "provider_error"],
    [{ threadId: "t9", status: "quota_exceeded" }, "quota"],
  ]) {
    const store = makeStore();
    const res = await dispatch({ ...chat, mode: "single" }, {
      ...store.tools,
      mcp__codex_app__send_message_to_thread: async () => ({ isError: false, content: [{ type: "text", text: typeof reply === "string" ? reply : JSON.stringify(reply) }] }),
    });
    assert.equal(res.failureClass, expected, JSON.stringify(reply));
  }
  const store = makeStore();
  const toRes = await dispatch({ ...chat, mode: "two_stage", inProgressPollAttempts: 2 }, {
    ...store.tools,
    mcp__codex_app__send_message_to_thread: async () => ({ isError: false, content: [{ type: "text", text: JSON.stringify({ threadId: "t9" }) }] }),
  });
  assert.deepEqual({ outcome: toRes.outcome, failureClass: toRes.failureClass, ev: toRes.uiModelEvidence }, { outcome: "timed_out_waiting_in_progress", failureClass: "inactivity", ev: undefined });
});
