import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const DIR = path.dirname(fileURLToPath(import.meta.url));
const loadDispatch = () => (0, eval)(readFileSync(path.join(DIR, "dispatch.js"), "utf8"));
const { sendGeminiAssignment, observeGeminiModelEvidence, verifyGeminiRecoveryThread, isGeminiQuotaNotice } = await import(pathToFileURL(path.join(DIR, "gemini.mjs")).href);

const MIS = "mis_11111111111111111111111111111111";
const SUB = "sub_22222222222222222222222222222222";
const CTX = "ctx_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const RIVAL = "ctx_cccccccccccccccccccccccccccccccc";
const HANDLE = "ctx_secret_owner_handle_9999";
const URL = "https://gemini.google.com/app/thread12345";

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
        if (role === "textbox") return { evaluateAll: async fn => fn([{ tagName: "DIV", value: "", innerText: value }]) };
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
        if (if_revision !== missionRev) return { isError: true, content: [{ type: "text", text: "CORE_CONFLICT_REVISION: Mission changed since observation." }] };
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

test("Chrome accepts an exact focus reminder but refuses an ambiguous editor", async () => {
  const marker = "ab-dispatch:v2:start:" + SUB + ":r2";
  for (const [scenario, expected] of [
    ["same row", "sent"], ["indented CRLF", "sent"],
    ["different index", "composer_missing"], ["reversed", "composer_missing"],
    ["changed text", "composer_missing"], ["second editor", "composer_missing"],
    ["focus only", "composer_missing"], ["third copy", "composer_missing"], ["multiline draft", "draft_present"],
  ]) {
    const sent = [];
    const tab = makeTab({ snapshotLines: [], recordSent: true, onSend: text => sent.push(text) });
    const read = tab.ax.get;
    tab.ax.get = async () => {
      const state = await read();
      const row = state.split("\n").at(-1);
      const focus = "The focused UI element is " + row;
      switch (scenario) {
        case "indented CRLF": return state.replaceAll("\n", "\r\n    ") + "\r\n" + focus + "\r\n";
        case "reversed": return focus + "\n" + state;
        case "multiline draft": return state + "\nExisting draft\n" + focus + "\nExisting draft";
        case "different index": return state + "\n" + focus.replace("42 text", "43 text");
        case "changed text": return state + "\n" + focus + " changed";
        case "second editor": return state + "\n" + row.replace("42 text", "43 text");
        case "focus only": return focus;
        case "third copy": return state + "\n" + focus + "\n" + focus;
        default: return state + "\n" + focus;
      }
    };
    if (scenario === "multiline draft") {
      const getByRole = tab.playwright.getByRole;
      tab.playwright.getByRole = (role, opts) => role === "textbox"
        ? { evaluateAll: async fn => fn([{ tagName: "DIV", innerText: "\nExisting draft" }]) }
        : getByRole(role, opts);
    }
    const result = await sendGeminiAssignment({
      tab, threadUrl: URL, browserId: "chrome", marker, message: "Test " + marker, sleep: async () => {},
    });
    assert.equal(result.status, expected === "sent" ? "submitted" : "not_sent", scenario);
    assert.equal(result.reasonCode, expected, scenario);
    assert.equal(sent.length, expected === "sent" ? 1 : 0, scenario);
  }
});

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
        if (role === "textbox") return { evaluateAll: async fn => fn([{ tagName: "TEXTAREA", value: iabValue, innerText: "" }]) };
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

  lateIabBlockers.length = 0;
  for (const pasted of [`[${marker}] Work\nextra`, "wrong", `[${marker}] truncated`, `[${marker}] Work extra`, `[${marker}] Work`]) {
    iabValue = "";
    lateIabTab.ax.paste = async (_idx, txt) => { if (txt !== "@") iabValue += pasted; };
    const result = await sendGeminiAssignment({
      tab: lateIabTab, threadUrl: URL, marker, message: `[${marker}]\nWork`, browserId: "iab", sleep: async () => {},
    });
    const entered = pasted === `[${marker}] Work`;
    assert.equal(iabEnters, Number(entered), pasted);
    assert.equal(result.reasonCode, entered ? "unconfirmed_after_enter" : "message_not_verified");
    assert.equal(result.sendBoundaryCrossed, entered);
  }
});

test("ChatGPT error objects, detail throttles, unknown/mismatched replies, and rate-limit plain text return uncertain and block Stage 2", async () => {
  for (const [payload, expectedClass, structuredContent, more = [], isError = false] of [
    [null, "provider_error"], [undefined, "provider_error"],
    [{ status: "captcha" }, "challenge", { code: 429 }, [], true],
    [{ error: { code: "captcha" } }, "challenge", null, [], true],
    [{ detail: { message: "Too many requests" } }, "quota", null, [], true],
    [{ threadId: "t1" }, "challenge", { status: "captcha" }],
    [{ detail: "Too many requests" }, "quota"],
    [{ error: "rate_limited" }, "quota"],
    [{ status: "rate_limited", message: "slow down" }, "quota"],
    [{ code: "HTTP_429", error: "blocked" }, "quota"],
    [{ threadId: "other" }, "provider_error"],
    [{ threadId: "t1", thread_id: "other" }, "provider_error"],
    [{ threadId: null, accepted: true }, "provider_error"],
    [{ threadId: "t1", accepted: false }, "provider_error"],
    [{ threadId: "t1", isError: "true" }, "provider_error"],
    [{ code: 429 }, "quota", {}],
    [{ message: "Please verify you are human" }, "challenge", { threadId: "other" }],
    [{ code: 429 }, "challenge", { message: "Please verify you are human" }],
    [{ ok: true, sent: false }, "provider_error"],
    [{ thread_id: "t1", submitted: false }, "provider_error"],
    [{ threadId: "t1", status: 503 }, "provider_error"],
    [{ threadId: "t1", status: [200] }, "provider_error"],
    [{ threadId: "t1", code: "HTTP_403" }, "provider_error"],
    [{ threadId: "t1", status: "rejected" }, "provider_error"],
    [{ threadId: "t1" }, "provider_error", { threadId: "other" }],
    [{ threadId: "t1" }, "challenge", { code: 429 }, [{ type: "text", text: "captcha" }]],
    [{ thread_id: "t1" }, "quota", { code: 429 }],
    ['error\n{"threadId":"t1"}', "provider_error"],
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
        if (payload == null) {
          store.mutate({ status: "in_progress" });
          throw payload;
        }
        return { isError, structuredContent, content: [{ type: "text", text: typeof payload === "string" ? payload : JSON.stringify(payload) }, ...more] };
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
          if (role === "textbox") return { evaluateAll: async fn => fn([{ tagName: "DIV", value: "", innerText: value }]) };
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
    provider: "gemini", mode: "two_stage", phase: "final", stage: "work", outcome: "completed",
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
  assert.deepEqual(demandOnly, { substitution: "unknown", demandNotice: true, subsequentSelector: "hydrogen_high", turnMatched: true, isLastTurn: true, quotaNotice: "unknown" });

  // Explicit different-model sentence confirms substitution; hidden/later-turn/missing-disclaimer stay unknown
  const explicitSub = await observeGeminiModelEvidence({
    tab: mkDomTab(
      [{ query: `[${m1}]`, disclaimers: [{ text: "Un autre modèle a été utilisé pour cette réponse. Cela n'a pas été comptabilisé dans votre limite." }] }],
      "Ouvrir le sélecteur de mode, actuellement Hydrogen Élevé",
    ),
    threadUrl: URL, marker: m1,
  });
  assert.deepEqual(explicitSub, { substitution: "explicit_fallback_banner", demandNotice: false, subsequentSelector: "hydrogen_high", turnMatched: true, isLastTurn: true, quotaNotice: "unknown" });

  const nonLast = await observeGeminiModelEvidence({
    tab: mkDomTab([
      { query: `[${m1}]`, disclaimers: [{ text: "Pro est actuellement très demandé" }] },
      { query: `[${mNext}]`, disclaimers: [{ text: "Un autre modèle a été utilisé pour cette réponse." }] },
    ], "Ouvrir le sélecteur de mode, actuellement Hydrogen Élevé"),
    threadUrl: URL, marker: m1,
  });
  assert.deepEqual(nonLast, { substitution: "unknown", demandNotice: true, subsequentSelector: "unknown", turnMatched: true, isLastTurn: false, quotaNotice: "unknown" });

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
  const workPollCp = JSON.stringify({ provider: "gemini", mode: "two_stage", phase: "final", stage: "work", outcome: "receipt_poll_failed", subtask: { subtask_id: SUB, receipt_state: "server_in_progress", status: "in_progress", revision: 3 } });
  for (const seed of [
    (s) => { s.addCp(startCp("a".repeat(64)), 11); s.mutate({ status: "in_progress", revision: 3 }); s.addCp(workPollCp); },
    (s) => { s.addCp(startCp(), 11); s.addCp(toCp, 12); s.mutate({ status: "in_progress", revision: 3 }); },
    (s) => { s.addCp(startCp("a".repeat(64)), 11); s.mutate({ status: "in_progress", revision: 3 }); },
    (s) => { s.mutate({ status: "in_progress", revision: 3 }); s.addCp(startCp("a".repeat(64)), 20); s.addCp(toCp, 21); },
    (s) => { s.addCp(startCp("a".repeat(64)), 11); s.mutate({ status: "in_progress", revision: 3 }); s.addCp("{}"); s.addCp(toCp); },
  ]) {
    const st = makeStore();
    st.mutate({ assignee_context_id: CTX, status: "pending", revision: 2 });
    seed(st);
    assert.equal((await dispatch(base, { ...st.tools, mcp__node_repl__js: runRepl(new Map([["t1", { url: URL, tab: makeTab({ snapshotLines: [] }) }]])) })).outcome, "refused_recovery_ineligible");
  }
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

// --- Avis de quota Gemini et reprise tardive ---

const QUOTA_INLINE = "Limite atteinte. Réinitialisation\u00a0: 17:47\nLimite atteinte · Réinitialisation\u00a0: 17:47\nVoir l’utilisation\nForfait supérieur";
const QUOTA_EN = "You’ve reached your limit for 2.5 Pro. Your limit resets at 3:00 PM.";
const QUOTA_FR = "Vous avez atteint votre limite pour 2.5 Pro. Elle sera réinitialisée le 12 déc. à 15 h.";
const never = () => new Promise(() => {});
// Locator lu par evaluateAll (éléments DOM simulés) ; `noEval` retire evaluateAll et fait bloquer toute autre lecture.
const pageLoc = (items) => ({
  count: async () => items.length,
  nth: () => ({ isVisible: never, innerText: never }),
  ...(items.some((i) => i.noEval) ? {} : items.some((i) => i.readError) ? {
    evaluateAll: async () => { throw new Error("locator unavailable"); },
  } : {
    evaluateAll: async (fn, arg) => fn(items.map(({ text = "", visible = true, transparent = false, inThread = false, wrapsTurn = false }) => ({
      innerText: text, checkVisibility: (options) => visible && !(transparent && options?.opacityProperty),
      getBoundingClientRect: () => ({ width: visible ? 9 : 0, height: 9 }),
      closest: (sel) => (inThread && sel === ".conversation-container" ? {} : null), querySelector: () => (wrapsTurn ? {} : null),
    })), arg),
  }),
});
// Onglet Chrome simulé : avis globaux (alerte, statut, snackbar ou bannière du composeur) et tours DOM avec la réponse du modèle.
function makeQuotaTab({ alerts = () => [], replyFor = () => "", onSend = null, recordSent = true } = {}) {
  const turns = [];
  const tab = makeTab({ snapshotLines: [], recordSent, onSend: (v) => { turns.push({ query: v, reply: replyFor(v) }); onSend?.(v); } });
  const getByRole = tab.playwright.getByRole;
  const zone = (role) => pageLoc(alerts().filter((a) => (a.role ?? "alert") === role));
  tab.playwright.getByRole = (role, opts) => (role === "alert" || role === "status" ? zone(role) : getByRole(role, opts));
  const notices = (sel) => pageLoc(alerts().filter(({ role }) =>
    (role === "snackbar" && sel.includes("snack-bar")) ||
    (role === "inline" && sel.includes("input-area-v2 .input-area > .inline-upgrade-banner-row"))));
  tab.playwright.locator = (sel) => (sel !== ".conversation-container" ? notices(sel) : {
    count: async () => turns.length,
    nth: (i) => ({ locator: (sub) => (sub === ":scope > user-query"
      ? { ...pageLoc([{ text: QUOTA_EN }]), count: async () => 1, first: () => ({ innerText: async () => turns[i].query }) }
      : pageLoc(sub === ":scope > model-response" && turns[i].reply ? [{ text: turns[i].reply }] : [])) }),
  });
  return tab;
}
const geminiBase = {
  actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX, provider: "gemini", mode: "two_stage",
  pollIntervalMs: 0, inProgressPollAttempts: 2, completionPollAttempts: 2,
  gemini: { tabId: "t1", threadUrl: URL, modulePath: path.join(DIR, "gemini.mjs"), browserId: "chrome", responseIdleTimeoutMs: 0 },
};
const noQuotaText = (store) => { for (const cp of store.rawCheckpoints) assert.equal(/reached|atteint|remaining|limit/i.test(cp.summary), false, cp.summary); };

test("Gemini section layout uses prompt content, the selected model and a real connector mention", async () => {
  const marker = "ab-dispatch:v2:start:" + SUB + ":r2", work = "ab-dispatch:v2:work:" + SUB + ":r3";
  const high = "Modèle sélectionné : Neon Élevé";
  const queries = ["Earlier prompt"], replies = ["Quoted [" + marker + "]"];
  let picker = high, busy = false, mention = true, incomplete = false, sends = 0, gap = 0;
  const tab = makeTab({ snapshotLines: [], onSend: (body) => {
    sends++;
    queries.push(body);
    replies.push("Quoted [" + work + "]");
  } });
  const ax = tab.ax.get, role = tab.playwright.getByRole;
  tab.ax.get = async () => {
    const row = (await ax()).split("\n").at(-1).replace("Enter a prompt for Gemini", "Demandez à Gemini,");
    return row + "\nThe focused UI element is " + row;
  };
  tab.playwright.getByRole = (kind, opts = {}) => {
    const matches = kind === "button" && (opts.name?.test(picker) || (busy && opts.name?.test("Arrête de répondre")));
    if (kind === "button") return { count: async () => Number(matches), nth: () => ({ isVisible: async () => true }) };
    const el = role(kind, opts);
    if (kind !== "textbox") return el;
    assert.equal(opts.name, "Demandez à Gemini");
    return { evaluateAll: (fn, arg) => el.evaluateAll(([editor]) => fn([{ ...editor, querySelectorAll: (selector) => {
        assert.equal(selector, '[data-at-mention-chip="true"]');
        return mention && editor.innerText ? [{ innerText: "Agent Bridge Workstation" }] : [];
      },
    }], arg)) };
  };
  const label = (name, i) => name + (i + gap ? " (tour " + (i + gap + 1) + ")" : "");
  const snapshot = async () => queries.map((q, i) =>
    '  - region "' + label("Vous", i) + '":\n    - paragraph: ' + q +
    '\n  - region "' + label("Gemini", i) + '":\n    - paragraph: ' + replies[i]).join("\n");
  tab.playwright.domSnapshot = snapshot;
  tab.playwright.locator = (sel) => {
    if (sel.includes(":has(")) return {
      count: async () => queries.length,
      nth: (i) => ({ locator: (sub) => sub.includes("user-prompt-content")
        ? { count: async () => 1, innerText: async () => queries[i] }
        : pageLoc(sub.includes("model-response") ? [{ text: replies[i] }] : []) }),
    };
    if (sel.includes("user-query")) return {
      evaluateAll: async (fn, arg) => fn(queries.flatMap((q, i) => [
        {
          getAttribute: (key) => key === "aria-label" ? label("Vous", i) : "user-query",
          querySelectorAll: (selector) => {
            assert.equal(selector, '[data-testid="user-prompt-content"]');
            return incomplete ? [] : [{ innerText: q }];
          },
        },
        ...(sel.includes("model-response") ? [{
          getAttribute: (key) => key === "aria-label" ? label("Gemini", i) : "model-response",
        }] : []),
      ]), arg),
    };
    return pageLoc([]);
  };
  const send = () => sendGeminiAssignment({ tab, threadUrl: URL, browserId: "chrome", marker, message: "[" + marker + "] Test", sleep: async () => {} });
  busy = true;
  assert.equal((await send()).reasonCode, "response_in_progress");
  busy = false;
  picker = "Modèle sélectionné : Neon";
  assert.equal((await send()).reasonCode, "wrong_model");
  picker = high;
  const first = await send();
  assert.equal(first.reasonCode, "sent");
  assert.equal((await send()).reasonCode, "deduped");
  const verify = () => verifyGeminiRecoveryThread({ tab, threadUrl: URL, startMarker: marker, workMarker: work, expectedThreadHash: first.threadHash });
  const match = await verify();
  assert.equal(match.reasonCode, "verified");
  assert.equal(match.uiModelEvidence.subsequentSelector, "neon_high");
  assert.equal(match.uiModelEvidence.turnMatched, true);
  for (const fragment of [
    "", '  - region "Gemini":\n    - heading "Vous avez dit [' + marker + ']"',
    '  - heading "Vous avez dit [' + work + ']"\n' + await snapshot(),
  ]) {
    tab.playwright.domSnapshot = async () => fragment;
    assert.equal((await send()).reasonCode, "user_turns_unavailable", fragment);
    assert.equal((await verify()).reasonCode, "user_turns_unavailable", fragment);
  }
  tab.playwright.domSnapshot = undefined;
  assert.equal((await send()).reasonCode, "user_turns_unavailable");
  tab.playwright.domSnapshot = async () => { throw new Error("snapshot unavailable"); };
  assert.equal((await send()).reasonCode, "user_turns_unavailable");
  tab.playwright.domSnapshot = snapshot;
  gap = 1;
  assert.equal((await verify()).reasonCode, "user_turns_unavailable");
  assert.equal((await send()).reasonCode, "user_turns_unavailable");
  gap = 0;
  replies[replies.length - 1] = "You've reached your limit for Neon.";
  assert.equal((await verify()).uiModelEvidence.quotaNotice, true);
  queries.push("[" + work + "]");
  replies.push("Done");
  assert.equal((await verify()).reasonCode, "work_already_in_thread");
  incomplete = true;
  assert.equal((await verify()).reasonCode, "user_turns_unavailable");
  assert.equal((await send()).reasonCode, "user_turns_unavailable");
  incomplete = false;
  mention = false;
  queries.splice(1);
  replies.splice(1);
  assert.equal((await send()).reasonCode, "connector_not_selected");
  assert.equal(sends, 1);
});

test("Gemini quota patterns: anchored EN/FR notices, strict possessive turn subset, no bare limit", () => {
  // [texte, avis global (alerte/statut/snackbar), avis dans la réponse du tour marqué]
  for (const [text, global, turn] of [
    [QUOTA_EN, true, true], [QUOTA_FR, true, true], [QUOTA_INLINE, true, false],
    ["You have reached your Pro limit. Try again later.", true, true],
    ["You’ve hit your usage limit for Deep Research.", true, true], ["You've hit your daily cap.", true, true],
    ["Vous avez atteint votre limite d’utilisation", true, true],
    ["Vous avez épuisé votre quota", true, true],
    ["Limit resets tomorrow", true, false], ["Usage limit reached", true, false], ["Deep Research: 0 remaining", true, false],
    ["Vous avez atteint la limite quotidienne", true, false], ["Votre limite sera réinitialisée demain", true, false],
    ["Limite atteinte", true, false], ["0 requêtes restantes", true, false],
    ["It looks like you've hit the rate limit of the GitHub API", true, false],
    ["The API rate limit resets every hour.", true, false], ["Tests: 12 passed, 0 remaining.", true, false],
    ["", false, false], ["limit", false, false], ["There is no limit to what we can do.", false, false],
    ["Rate limit details are in the API docs.", false, false], ["10 remaining", false, false], ["1.0 remaining", false, false],
    ["Ces zones délimitées sont réinitialisées", false, false], ["Prélimite atteinte", false, false],
    ["You have used up your free trial. The limit is 3.", false, false], ["Vous avez utilisé votre essai gratuit. La limite est 3.", false, false],
    ["Another model was used for this response. This didn’t count toward your limit.", false, false],
    ["Un autre modèle a été utilisé pour cette réponse. Cela n’a pas été comptabilisé dans votre limite.", false, false],
    [`${"x".repeat(600)} You've reached your limit`, false, false],
  ]) assert.deepEqual([isGeminiQuotaNotice(text), isGeminiQuotaNotice(text, true)], [global, turn], text);
});

test("Gemini quota notice before or after Enter returns quota_exceeded and dispatch reports quota", { timeout: 10000 }, async () => {
  const marker = `ab-dispatch:v2:work:${SUB}:r3`;
  const send = (tab) => sendGeminiAssignment({ tab, threadUrl: URL, marker, message: `[${marker}] Work`, browserId: "chrome", sleep: async () => {} });
  for (const [alert, expected] of [
    [{ text: QUOTA_EN }, "not_sent:quota_exceeded:0"],
    [{ text: QUOTA_FR, role: "status" }, "not_sent:quota_exceeded:0"],
    [{ text: "Deep Research : 0 restant", role: "snackbar" }, "not_sent:quota_exceeded:0"],
    [{ text: QUOTA_INLINE, role: "inline" }, "not_sent:quota_exceeded:0"],
    [{ text: QUOTA_INLINE, role: "inline", visible: false }, "submitted:sent:1"],
    [{ text: QUOTA_INLINE, role: "inline", transparent: true }, "submitted:sent:1"],
    [{ text: QUOTA_INLINE, role: "inline", inThread: true }, "submitted:sent:1"],
    [{ text: QUOTA_INLINE, role: "inline", wrapsTurn: true }, "submitted:sent:1"],
    [{ text: QUOTA_INLINE, role: "inline", readError: true }, "submitted:sent:1"],
    [{ text: "Voir l’utilisation\nForfait supérieur", role: "inline" }, "submitted:sent:1"],
    [{ text: QUOTA_EN, visible: false }, "submitted:sent:1"],
    [{ text: QUOTA_EN, inThread: true }, "submitted:sent:1"],
    [{ text: "Your message mentions a limit." }, "submitted:sent:1"],
    [{ text: QUOTA_EN, noEval: true }, "submitted:sent:1"],
    [{ text: QUOTA_EN, wrapsTurn: true }, "submitted:sent:1"],
    // Apparu pendant la frappe : pas d'abandon avec le corps et le marqueur dans le composeur.
    [{ text: QUOTA_EN, late: true }, "submitted:sent:1"],
  ]) {
    let sends = 0, typed = false;
    const tab = makeQuotaTab({ alerts: () => (alert.late && !typed ? [] : [alert]), onSend: () => { sends += 1; } });
    const typeText = tab.ax.typeText;
    tab.ax.typeText = (...a) => { typed = true; return typeText(...a); };
    const res = await send(tab);
    if (res.status === "not_sent") assert.equal(typed, false);
    assert.equal(`${res.status}:${res.reasonCode}:${sends}`, expected, JSON.stringify(alert));
  }
  for (const notice of [{ text: QUOTA_EN }, { text: QUOTA_INLINE, role: "inline" }]) {
    let sent = false;
    const after = await send(makeQuotaTab({ recordSent: false, alerts: () => (sent ? [notice] : []), onSend: () => { sent = true; } }));
    assert.deepEqual([after.status, after.reasonCode], ["uncertain", "quota_exceeded"]);
  }

  const dispatch = loadDispatch(), store = makeStore();
  const tab = makeQuotaTab({ alerts: () => [{ text: QUOTA_INLINE, role: "inline" }] });
  const res = await dispatch(geminiBase, { ...store.tools, mcp__node_repl__js: runRepl(new Map([["t1", { url: URL, tab }]])) });
  assert.deepEqual([res.outcome, res.deliveryStatus, res.failureClass, res.error], ["blocked_before_send", "not_sent", "quota", "quota_exceeded"]);
  noQuotaText(store);
  const uRes = await dispatch({ ...geminiBase, mode: "single" }, {
    ...makeStore().tools,
    mcp__node_repl__js: async () => ({ isError: false, content: [{ type: "text", text: JSON.stringify({ ok: true, result: { status: "uncertain", ok: false, reasonCode: "quota_exceeded" } }) }] }),
  });
  assert.deepEqual([uRes.outcome, uRes.failureClass], ["send_failed_or_uncertain", "quota"]);
});

test("Gemini timeout is quota only when the timed-out stage's own marker turn answers with a quota notice", async () => {
  for (const [startReply, ack, workReply, expected] of [
    [QUOTA_EN, false, "", ["timed_out_waiting_in_progress", "quota", true, "unknown"]],
    ["", false, "", ["timed_out_waiting_in_progress", "inactivity", "unknown", "unknown"]],
    ["D'accord.", true, QUOTA_FR, ["timed_out_waiting_terminal", "quota", false, true]],
    // Avis sur le tour start seulement, prose d'outil sur le tour work : inactivity.
    [QUOTA_EN, true, "Tests: 12 passed, 0 remaining.", ["timed_out_waiting_terminal", "inactivity", true, false]],
  ]) {
    const store = makeStore();
    const tab = makeQuotaTab({
      replyFor: (v) => (v.includes(":start:") ? startReply : workReply),
      onSend: (v) => { if (ack && v.includes(":start:")) store.mutate({ status: "in_progress" }); },
    });
    const res = await loadDispatch()(geminiBase, { ...store.tools, mcp__node_repl__js: runRepl(new Map([["t1", { url: URL, tab }]])) });
    const ev = res.uiModelEvidence;
    assert.deepEqual([res.outcome, res.failureClass, ev.start.quotaNotice, ev.work.quotaNotice], expected, startReply + workReply);
    assert.deepEqual(store.checkpoints.at(-1).ui_model_evidence, ev);
    noQuotaText(store);
  }
});

test("Gemini pickup races and failed readbacks never lose a send or send work twice", async () => {
  const workSends = (sent) => sent.filter((m) => m.includes(":work:")).length;
  const setup = (hooks = {}) => {
    const store = makeStore(), sent = [];
    const tab = makeQuotaTab({ onSend: (v) => { sent.push(v); if (v.includes(":work:")) store.mutate({ status: "completed", summary: "ok" }); } });
    const repl = runRepl(new Map([["t1", { url: URL, tab }]]));
    let observed = false;
    const tools = {
      ...store.tools,
      mcp__node_repl__js: async (a) => {
        if (!observed && a.code.includes("mod.observeGeminiModelEvidence(") && a.code.includes(":start:")) { observed = true; hooks.onObserve?.(store); }
        return repl(a);
      },
    };
    for (const name of ["subtask_list", "observe"]) {
      const key = `mcp__codex_apps__agent_bridge_agent_bridge_mission_${name}`, orig = tools[key];
      tools[key] = async (a) => (await hooks[name]?.(store)) ?? orig(a);
    }
    return { store, sent, tools };
  };
  const recover = (tools) => loadDispatch()({ ...geminiBase, recoverWorkStage: true }, tools);

  // Prise en charge pendant l'observation du tour START : la relecture unique mène à une seule étape work.
  const a = setup({ onObserve: (s) => s.mutate({ status: "in_progress" }) });
  const resA = await loadDispatch()(geminiBase, a.tools);
  assert.deepEqual([resA.ok, resA.outcome, resA.stage, resA.receiptState, resA.subtask.revision], [true, "completed", "work", "server_completed", 4]);
  assert.equal(workSends(a.sent), 1);
  assert.equal((await recover(a.tools)).outcome, "refused_recovery_ineligible");

  // Relecture en échec après le timeout : timeout gardé, aucun envoi, reprise possible ensuite.
  let fail = false;
  const b = setup({ onObserve: () => { fail = true; }, subtask_list: () => (fail ? ((fail = false), { isError: true, content: [{ type: "text", text: "UPSTREAM_UNAVAILABLE" }] }) : null) });
  const resB = await loadDispatch()(geminiBase, b.tools);
  assert.deepEqual([resB.outcome, resB.failureClass, workSends(b.sent)], ["timed_out_waiting_in_progress", "inactivity", 0]);
  assert.match(resB.error, /UPSTREAM_UNAVAILABLE/);
  b.store.mutate({ status: "in_progress" });
  assert.deepEqual([(await recover(b.tools)).outcome, workSends(b.sent)], ["completed", 1]);

  // Pickup just before or just after the timeout checkpoint observes the mission (the latter is a CAS conflict): resumed once.
  for (const late of [false, true]) {
    let observes = 0;
    const c = setup({ observe: async (s) => {
      if (++observes !== 2) return null;
      const seen = late ? await s.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_observe() : null;
      s.mutate({ status: "in_progress" });
      return seen;
    } });
    const resC = await loadDispatch()(geminiBase, c.tools);
    assert.deepEqual([resC.outcome, resC.subtask.status, resC.checkpointError], ["timed_out_waiting_in_progress", "pending", undefined]);
    const timeoutRev = c.store.rawCheckpoints.at(-1).revision;
    const resumed = await recover(c.tools);
    assert.deepEqual([resumed.outcome, resumed.recovered, workSends(c.sent)], ["completed", true, 1]);
    assert.equal(c.store.rawCheckpoints.find((cp) => cp.summary.includes("work_recovery_claim")).revision, timeoutRev + 1);
    assert.equal((await recover(c.tools)).outcome, "refused_recovery_ineligible");
    assert.equal(workSends(c.sent), 1);
  }

  // A failed Stage 1 readback, after or before the pickup, sends no work and is resumed once.
  const unavailable = { isError: true, content: [{ type: "text", text: "UPSTREAM_UNAVAILABLE" }] };
  for (const [pickedUp, failure] of [[true, unavailable], [false, unavailable], [true, { structuredContent: {} }]]) {
    let lists = 0;
    const e = setup({ subtask_list: (s) => {
      if (++lists === 2 && pickedUp) s.mutate({ status: "in_progress" });
      return lists === (pickedUp ? 3 : 2) ? failure : null;
    } });
    const resE = await loadDispatch()(geminiBase, e.tools);
    assert.deepEqual([resE.outcome, resE.failureClass, resE.sent, resE.receiptState, workSends(e.sent)],
      ["receipt_poll_failed", null, true, pickedUp ? "server_in_progress" : "pending_unacknowledged", 0]);
    assert.match(resE.error, /^subtask_list:/);
    if (!pickedUp) e.store.mutate({ status: "in_progress" });
    assert.deepEqual([(await recover(e.tools)).outcome, workSends(e.sent)], ["completed", 1]);
  }

  // A pickup racing the first checkpoint leaves no earlier bound START, even after the CAS retry.
  let observes = 0, reads = 0;
  const early = setup({
    observe: async (s) => {
      if (++observes !== 1) return null;
      const seen = await s.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_observe();
      s.mutate({ status: "in_progress" });
      return seen;
    },
    subtask_list: () => ++reads === 2 ? unavailable : null,
  });
  const stopped = await loadDispatch()(geminiBase, early.tools);
  assert.deepEqual([stopped.outcome, stopped.checkpointError], ["receipt_poll_failed", undefined]);
  assert.deepEqual([(await recover(early.tools)).outcome, workSends(early.sent)], ["refused_recovery_ineligible", 0]);

  // Single mode keeps the submitted send and the last known receipt when the readback fails.
  let armed = false;
  const f = setup({ observe: () => { armed = true; return null; }, subtask_list: () => (armed ? unavailable : null) });
  const resF = await loadDispatch()({ ...geminiBase, mode: "single" }, f.tools);
  assert.deepEqual([resF.outcome, resF.sent, resF.receiptState, f.sent.length], ["dispatched", true, "pending_unacknowledged", 1]);
  assert.match(resF.error, /UPSTREAM_UNAVAILABLE/);
});
