import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const DIR = path.dirname(fileURLToPath(import.meta.url));
const loadDispatch = () => (0, eval)(readFileSync(path.join(DIR, "dispatch.js"), "utf8"));
const { sendGeminiAssignment, observeGeminiModelEvidence } = await import(pathToFileURL(path.join(DIR, "gemini.mjs")).href);

const MIS = "mis_11111111111111111111111111111111";
const SUB = "sub_22222222222222222222222222222222";
const CTX = "ctx_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const RIVAL = "ctx_cccccccccccccccccccccccccccccccc";
const HANDLE = "ctx_secret_owner_handle_9999";
const URL = "https://gemini.google.com/app/thread12345";

function makeTab({ snapshotLines, stopCount = 0 }) {
  let value = "", menu = false, stops = stopCount;
  const loc = (cnt) => ({ count: async () => cnt(), nth: () => ({ isVisible: async () => cnt() > 0, isEnabled: async () => cnt() > 0 }) });
  return {
    url: async () => URL,
    ax: {
      get: async () => `12 button "Open mode picker, currently Neon High"\n42 text entry area (settable) Description: Enter a prompt for Gemini Value:${value ? ` ${value}` : ""}`,
      typeText: async (idx, txt) => { if (idx === 42 && txt === "@") menu = true; else if (idx === null && txt !== "Agent Bridge") value += txt; },
      pressKey: async (_idx, key) => { if (key !== "Enter") return; if (menu) { menu = false; value = "Agent Bridge Workstation "; } else value = ""; },
    },
    playwright: {
      getByRole: (role, opts = {}) => {
        if (role === "menuitem") return loc(() => (menu && (!opts.name || opts.name === "Agent Bridge Workstation") ? 1 : 0));
        if (role === "button" && opts.name instanceof RegExp) {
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

function makeStore() {
  let rev = 1, task = { subtask_id: SUB, mission_id: MIS, status: "pending", revision: 1, assignee_context_id: null, updated_at: "2026-12-03T04:00:00Z" };
  const checkpoints = [];
  const json = (o) => ({ isError: false, content: [{ type: "text", text: JSON.stringify(o) }] });
  return {
    checkpoints,
    mutate: (p) => { task = { ...task, ...p, revision: p.revision ?? task.revision + 1 }; },
    tools: {
      mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list: async () => json({ subtasks: [{ ...task }] }),
      mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign: async ({ assignee_context_id }) => {
        rev += 1; task = { ...task, assignee_context_id, status: "pending", revision: rev }; return json({ subtask: { ...task }, replayed: false });
      },
      mcp__codex_apps__agent_bridge_agent_bridge_mission_observe: async () => json({ mission_id: MIS, revision: 10 }),
      mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoint: async ({ summary }) => {
        checkpoints.push(JSON.parse(summary));
        return json({ mission_id: MIS, revision: 11 });
      },
    },
  };
}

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
});

test("ChatGPT error objects, detail throttles, unknown/mismatched replies, and rate-limit plain text return uncertain and block Stage 2", async () => {
  for (const payload of [{ detail: "Too many requests" }, { error: "rate_limited" }, { threadId: "other" }, {}, "Rate limit exceeded, try again later"]) {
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
    assert.equal(sends, 1);
    assert.equal(store.checkpoints[0]?.delivery_state, "uncertain");
  }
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
            if (failModelRole && !name.test("Se connecter") && !name.test("Interrompre la réponse")) throw new Error("role_unavailable");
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
  assert.equal(relRes.receiptState, "server_blocked_unassigned");
  assert.equal(relCalls.length, 1);
  assert.deepEqual(relEvents, ["send:1", "observe:start"]);
  assert.equal(relRes.stages.work, null);
  assert.equal(relStore.checkpoints.at(-1).outcome, "stopped_owner_released");
  assert.equal(relStore.checkpoints.at(-1).model_requested, "Gemini Hydrogen High");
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
  assert.deepEqual(priorAndProse, { substitution: "unknown", demandNotice: false, subsequentSelector: "neon_high", turnMatched: true, isLastTurn: true });

  // Demand-only + Hydrogen Élevé picker -> demandNotice true, substitution still unknown
  const demandOnly = await observeGeminiModelEvidence({
    tab: mkDomTab(
      [{ query: `[${m1}]`, disclaimers: [{ text: "Pro est actuellement très demandé" }] }],
      "Ouvrir le sélecteur de mode, actuellement Hydrogen Élevé",
    ),
    threadUrl: URL, marker: m1,
  });
  assert.deepEqual(demandOnly, { substitution: "unknown", demandNotice: true, subsequentSelector: "hydrogen_high", turnMatched: true, isLastTurn: true });

  // Explicit different-model sentence confirms substitution; hidden/later-turn/missing-disclaimer stay unknown
  const explicitSub = await observeGeminiModelEvidence({
    tab: mkDomTab(
      [{ query: `[${m1}]`, disclaimers: [{ text: "Un autre modèle a été utilisé pour cette réponse. Cela n'a pas été comptabilisé dans votre limite." }] }],
      "Ouvrir le sélecteur de mode, actuellement Hydrogen Élevé",
    ),
    threadUrl: URL, marker: m1,
  });
  assert.deepEqual(explicitSub, { substitution: "explicit_fallback_banner", demandNotice: false, subsequentSelector: "hydrogen_high", turnMatched: true, isLastTurn: true });

  const nonLast = await observeGeminiModelEvidence({
    tab: mkDomTab([
      { query: `[${m1}]`, disclaimers: [{ text: "Pro est actuellement très demandé" }] },
      { query: `[${mNext}]`, disclaimers: [{ text: "Un autre modèle a été utilisé pour cette réponse." }] },
    ], "Ouvrir le sélecteur de mode, actuellement Hydrogen Élevé"),
    threadUrl: URL, marker: m1,
  });
  assert.deepEqual(nonLast, { substitution: "unknown", demandNotice: true, subsequentSelector: "unknown", turnMatched: true, isLastTurn: false });

  const noMarkup = await observeGeminiModelEvidence({ tab: mkDomTab([{ query: `[${m1}]` }]), threadUrl: URL, marker: m1 });
  assert.deepEqual(noMarkup, { substitution: "unknown", demandNotice: false, subsequentSelector: "unknown", turnMatched: false, isLastTurn: false });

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
  assert.equal(res.receiptState, "pending_unacknowledged");
  assert.equal(res.modelRequested, "Gemini Neon High");
  assert.equal(res.uiModelEvidence.start.substitution, "explicit_fallback_banner");
  assert.match(codes[0], /^[\s\S]*Poste local : passe .* \[ab-dispatch:v2:start:/);
  assert.equal(codes.some((c) => c.includes(HANDLE)), false);
  assert.equal(store.checkpoints.at(-1).subtask.receipt_state, "pending_unacknowledged");
});
