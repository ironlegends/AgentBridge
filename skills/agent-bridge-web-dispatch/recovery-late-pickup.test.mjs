// Scénario hors ligne de bout en bout : prise en charge tardive d'un worker Gemini puis
// reprise opt-in de l'étape « work » (recoverWorkStage: true).
// Complète web-dispatch.test.mjs sans le dupliquer : séquence exacte des checkpoints, reçu
// terminal, rejeu sans envoi, reprise refusée (pending, terminé seul), onglet rouvert, quota
// pendant la reprise, et fenêtre de course entre le dernier sondage et le checkpoint final.
// La dernière partie charge scripts/live/gemini-recovery-live.js contre de faux outils Codex.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(DIR, "../..");
const DISPATCH_SOURCE = readFileSync(path.join(DIR, "dispatch.js"), "utf8");
const loadDispatch = () => (0, eval)(DISPATCH_SOURCE);
const LIVE_SCRIPT = readFileSync(path.join(REPO, "scripts/live/gemini-recovery-live.js"), "utf8");
const MODULE_PATH = path.join(DIR, "gemini.mjs");

const MIS = "mis_11111111111111111111111111111111";
const SUB = "sub_22222222222222222222222222222222";
const CTX = "ctx_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const HANDLE = "ctx_secret_owner_handle_9999";
const THREAD_ID = "thread12345";
const URL = `https://gemini.google.com/app/${THREAD_ID}`;
const URL_U0 = `https://gemini.google.com/u/0/app/${THREAD_ID}`;
const QUOTA_EN = "You’ve reached your limit for 2.5 Pro. Your limit resets at 3:00 PM.";
const START_MARKER = `ab-dispatch:v2:start:${SUB}:r2`;
const WORK_MARKER = `ab-dispatch:v2:work:${SUB}:r3`;
const AsyncFn = Object.getPrototypeOf(async function () {}).constructor;

// --- Faux serveur Agent Bridge (même contrat que makeStore dans web-dispatch.test.mjs) ---

function makeStore() {
  let missionRev = 10;
  let task = { subtask_id: SUB, mission_id: MIS, status: "pending", revision: 1, mission_revision: missionRev, assignee_context_id: null, summary: null, updated_at: "2026-12-11T04:00:00Z" };
  const rawCheckpoints = [];
  const calls = { list: 0, assign: 0, observe: 0, checkpoints: 0, checkpoint: 0 };
  const json = (o) => ({ isError: false, content: [{ type: "text", text: JSON.stringify(o) }] });
  const addCp = (summary) => {
    missionRev += 1;
    const cp = { checkpoint_id: `cp_${rawCheckpoints.length + 1}`, mission_id: MIS, summary, revision: missionRev };
    rawCheckpoints.push(cp);
    return cp;
  };
  return {
    rawCheckpoints, calls,
    get task() { return { ...task }; },
    getMissionRev: () => missionRev,
    // Transition du worker : chaque mutation avance la révision du sous-tâche et de la mission.
    mutate: (p) => { missionRev += 1; task = { ...task, ...p, revision: p.revision ?? task.revision + 1, mission_revision: missionRev }; },
    parsedCheckpoints: () => rawCheckpoints.map((cp) => ({ rev: cp.revision, ...JSON.parse(cp.summary) })),
    tools: {
      mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list: async () => { calls.list += 1; return json({ subtasks: [{ ...task }] }); },
      mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign: async ({ assignee_context_id, if_revision }) => {
        calls.assign += 1;
        if (if_revision !== task.revision) return { isError: true, content: [{ type: "text", text: "CONFLICT_REVISION" }] };
        missionRev += 1;
        task = { ...task, assignee_context_id, status: "pending", revision: task.revision + 1, mission_revision: missionRev };
        return json({ subtask: { ...task }, replayed: false });
      },
      mcp__codex_apps__agent_bridge_agent_bridge_mission_observe: async () => { calls.observe += 1; return json({ mission_id: MIS, revision: missionRev }); },
      mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoints: async ({ limit = 20 } = {}) => {
        calls.checkpoints += 1;
        return json({ checkpoints: [...rawCheckpoints].reverse().slice(0, limit) });
      },
      mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoint: async ({ summary, if_revision }) => {
        calls.checkpoint += 1;
        if (if_revision !== missionRev) return { isError: true, content: [{ type: "text", text: "CONFLICT_REVISION" }] };
        const cp = addCp(summary);
        return json({ mission_id: MIS, revision: cp.revision });
      },
    },
  };
}

// --- Faux onglet Chrome Gemini : composeur AX, tours DOM, alertes globales, URL modifiable ---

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
const listLoc = (items, mapItem = (v) => v) => ({
  count: async () => items.length, nth: (i) => mapItem(items[i]), first: () => mapItem(items[0]),
  evaluateAll: async (fn, arg) => fn(items.map(pageElement), arg),
});
const textNode = (text, visible = true) => ({ isVisible: async () => visible, innerText: async () => text });
const noticeNode = ({ text }) => ({ ...textNode(text), locator: () => listLoc([]) });

function makeGeminiTab({ url = URL, onSend = null, responseFor = () => "D'accord.", alerts = () => [] } = {}) {
  let value = "", menu = false;
  const state = { url, sent: [], turns: [], snapshotLines: [] };
  const loc = (cnt) => ({ count: async () => cnt(), nth: () => ({ isVisible: async () => cnt() > 0, isEnabled: async () => cnt() > 0 }) });
  const tab = {
    url: async () => state.url,
    ax: {
      get: async () => `12 button "Open mode picker, currently Neon High"\n42 text entry area (settable) Description: Enter a prompt for Gemini Value:${value ? ` ${value}` : ""}`,
      typeText: async (idx, txt) => { if (idx === 42 && txt === "@") menu = true; else if (idx === null && txt !== "Agent Bridge") value += txt; },
      pressKey: async (_idx, key) => {
        if (key !== "Enter") return;
        if (menu) { menu = false; value = "Agent Bridge Workstation "; return; }
        if (!value) return;
        // Le tour utilisateur apparaît dans le fil, puis la réponse simulée du modèle.
        state.snapshotLines.push(`  - 'heading "Vous avez dit ${value}" [level=5]'`);
        state.turns.push({ query: value, response: responseFor(value) });
        state.sent.push(value);
        const sentValue = value;
        value = "";
        if (onSend) onSend(sentValue);
      },
    },
    playwright: {
      getByRole: (role, opts = {}) => {
        if (role === "alert" || role === "status") return listLoc(alerts().filter((a) => (a.role ?? "alert") === role), noticeNode);
        if (role === "menuitem") return loc(() => (menu && (!opts.name || opts.name === "Agent Bridge Workstation") ? 1 : 0));
        if (role === "button" && opts.name instanceof RegExp && opts.name.test("Open mode picker, currently Neon High")) return loc(() => 1);
        return loc(() => 0);
      },
      locator: (sel) => {
        if (sel !== ".conversation-container") return listLoc([]);
        return listLoc(state.turns, (t) => ({
          locator: (sub) => {
            if (sub === ":scope > user-query") return listLoc([t.query], (q) => textNode(q));
            if (sub === ":scope > model-response") return listLoc(t.response ? [t.response] : [], (r) => textNode(r));
            return listLoc([]);
          },
        }));
      },
      domSnapshot: async () => state.snapshotLines.join("\n"),
    },
  };
  return { tab, state };
}

// node_repl simulé : exécute le code généré par dispatch.js contre un navigateur « chrome » factice.
function makeRepl(tabs, { beforeCall = null } = {}) {
  const codes = [];
  const fn = async (args) => {
    codes.push(args.code);
    if (beforeCall) await beforeCall(args.code);
    let out = "";
    const agent = { browsers: { get: async (id) => (id !== "chrome" ? null : {
      tabs: { list: async () => [...tabs].map(([tid, t]) => ({ id: tid, url: t.state.url })), get: async (tid) => tabs.get(tid)?.tab },
    }) } };
    await new AsyncFn("agent", "nodeRepl", args.code)(agent, { write: (s) => { out += s; } });
    return { isError: false, content: [{ type: "text", text: out }] };
  };
  fn.codes = codes;
  return fn;
}

const gem = (tabId = "tab-1", threadUrl = URL) => ({ tabId, threadUrl, modulePath: MODULE_PATH, browserId: "chrome", responseIdleTimeoutMs: 0 });
const base = {
  actorContextHandle: HANDLE, missionId: MIS, subtaskId: SUB, assigneeContextId: CTX, provider: "gemini", mode: "two_stage",
  pollIntervalMs: 0, inProgressPollAttempts: 2, completionPollAttempts: 2, pollAttempts: 1,
};
const workSends = (state) => state.sent.filter((m) => m.includes("ab-dispatch:v2:work:"));
const startSends = (state) => state.sent.filter((m) => m.includes("ab-dispatch:v2:start:"));

// Première exécution two_stage : le worker ne répond pas à temps → timed_out_waiting_in_progress.
async function firstRunTimesOut({ store, repl, tabId = "tab-1", threadUrl = URL }) {
  const dispatch = loadDispatch();
  const first = await dispatch({ ...base, gemini: gem(tabId, threadUrl) }, { ...store.tools, mcp__node_repl__js: repl });
  assert.equal(first.outcome, "timed_out_waiting_in_progress");
  return first;
}

// --- 1. Scénario complet ---

test("late pickup: timeout, in_progress later, one recovered work send, server_completed r4, final checkpoint, replay sends nothing", async () => {
  const store = makeStore();
  const { tab, state } = makeGeminiTab({ onSend: (m) => { if (m.includes(WORK_MARKER)) store.mutate({ status: "completed", summary: "done" }); } });
  const tabs = new Map([["tab-1", { tab, state }]]);
  const repl = makeRepl(tabs);
  const tools = { ...store.tools, mcp__node_repl__js: repl };
  const dispatch = loadDispatch();

  // Étape 1 : envoi START puis expiration de l'attente d'in_progress.
  const first = await dispatch({ ...base, gemini: gem() }, tools);
  assert.deepEqual(
    { ok: first.ok, outcome: first.outcome, failureClass: first.failureClass, stage: first.stage, sent: first.sent, timedOut: first.timedOut, receiptState: first.receiptState, rev: first.subtask.revision },
    { ok: false, outcome: "timed_out_waiting_in_progress", failureClass: "inactivity", stage: "start", sent: true, timedOut: true, receiptState: "pending_unacknowledged", rev: 2 },
  );
  assert.equal(startSends(state).length, 1);
  assert.equal(workSends(state).length, 0);
  const afterFirst = store.parsedCheckpoints();
  assert.equal(afterFirst.length, 2, "checkpoint start puis checkpoint final de timeout");
  assert.deepEqual(
    { stage: afterFirst[0].stage, marker: afterFirst[0].marker, delivery: afterFirst[0].delivery_state, hash: /^[0-9a-f]{64}$/.test(afterFirst[0].thread_hash) },
    { stage: "start", marker: START_MARKER, delivery: "submitted", hash: true },
  );
  assert.deepEqual(
    { phase: afterFirst[1].phase, outcome: afterFirst[1].outcome, subtask: afterFirst[1].subtask, recovered: afterFirst[1].recovered },
    { phase: "final", outcome: "timed_out_waiting_in_progress", subtask: { subtask_id: SUB, receipt_state: "pending_unacknowledged", status: "pending", revision: 2 }, recovered: undefined },
  );
  assert.ok(afterFirst[0].rev < afterFirst[1].rev);

  // Étape 2 : le worker passe en in_progress bien après la fin de la première exécution.
  store.mutate({ status: "in_progress", assignee_context_id: CTX });
  const pickupMissionRev = store.task.mission_revision;
  assert.equal(store.task.revision, 3);

  // Étape 3 : reprise opt-in, une seule étape work.
  const resumed = await dispatch({ ...base, recoverWorkStage: true, gemini: gem() }, tools);
  assert.deepEqual(
    { ok: resumed.ok, outcome: resumed.outcome, failureClass: resumed.failureClass, recovered: resumed.recovered, stage: resumed.stage, sent: resumed.sent, deliveryStatus: resumed.deliveryStatus, terminal: resumed.terminal, timedOut: resumed.timedOut },
    { ok: true, outcome: "completed", failureClass: null, recovered: true, stage: "work", sent: true, deliveryStatus: "submitted", terminal: true, timedOut: false },
  );
  assert.equal(resumed.receiptState, "server_completed");
  assert.deepEqual({ status: resumed.subtask.status, revision: resumed.subtask.revision, assignee: resumed.subtask.assignee_context_id }, { status: "completed", revision: 4, assignee: CTX });
  assert.deepEqual({ startMarker: resumed.stages.start.marker, startRecovered: resumed.stages.start.recovered, workMarker: resumed.stages.work.marker, workKey: resumed.stages.work.operationKey },
    { startMarker: START_MARKER, startRecovered: true, workMarker: WORK_MARKER, workKey: `ab56-finish:${SUB}:r3` });
  assert.equal(resumed.modelRequested, "Gemini Neon High");
  assert.equal(workSends(state).length, 1, "une seule étape work envoyée");
  assert.equal(startSends(state).length, 1, "aucun START renvoyé");
  assert.match(workSends(state)[0], /if_revision 3, idempotency_key "ab56-finish:sub_2+:r3"/);

  // Étape 4 : checkpoints réservation (CAS), work, puis final terminal.
  const all = store.parsedCheckpoints();
  const [claim, work, final] = all.slice(2);
  assert.equal(all.length, 5);
  assert.deepEqual(
    { rev: claim.rev, stage: claim.stage, inProgressRev: claim.in_progress_revision, start: claim.start_marker, marker: claim.marker },
    { rev: pickupMissionRev + 1, stage: "work_recovery_claim", inProgressRev: 3, start: START_MARKER, marker: WORK_MARKER },
  );
  assert.deepEqual({ stage: work.stage, marker: work.marker, delivery: work.delivery_state, recovered: work.recovered }, { stage: "work", marker: WORK_MARKER, delivery: "submitted", recovered: true });
  assert.deepEqual(
    { phase: final.phase, outcome: final.outcome, recovered: final.recovered, model: final.model_requested, subtask: final.subtask },
    { phase: "final", outcome: "completed", recovered: true, model: "Gemini Neon High", subtask: { subtask_id: SUB, receipt_state: "server_completed", status: "completed", revision: 4 } },
  );
  assert.deepEqual({ startQuota: final.ui_model_evidence.start.quotaNotice, workQuota: final.ui_model_evidence.work.quotaNotice }, { startQuota: false, workQuota: false });

  // Aucune fuite : ni handle dans le résultat, ni URL / onglet / handle dans les checkpoints ni dans le code node_repl.
  assert.equal(JSON.stringify(resumed).includes(HANDLE), false);
  for (const cp of store.rawCheckpoints) for (const bad of [URL, "gemini.google.com", "tab-1", HANDLE]) assert.equal(cp.summary.includes(bad), false, bad);
  assert.equal(repl.codes.some((c) => c.includes(HANDLE)), false);

  // Étape 5 : rejeu de la reprise puis rejeu normal : rien n'est envoyé ni écrit.
  const cps = store.rawCheckpoints.length, replCalls = repl.codes.length;
  const replay = await dispatch({ ...base, recoverWorkStage: true, gemini: gem() }, tools);
  assert.deepEqual(
    { ok: replay.ok, outcome: replay.outcome, sent: replay.sent, terminal: replay.terminal, receiptState: replay.receiptState, failureClass: replay.failureClass },
    { ok: false, outcome: "refused_recovery_ineligible", sent: false, terminal: true, receiptState: "server_completed", failureClass: null },
  );
  const plain = await dispatch({ ...base, gemini: gem() }, tools);
  assert.deepEqual({ outcome: plain.outcome, sent: plain.sent, receiptState: plain.receiptState }, { outcome: "polled_existing_assignment", sent: false, receiptState: "server_completed" });
  assert.equal(store.rawCheckpoints.length, cps);
  assert.equal(repl.codes.length, replCalls, "aucun accès au navigateur pendant les rejeux");
  assert.equal(state.sent.length, 2);
});

// --- 2. Reprise trop tôt ou inutile ---

test("recovery while the worker is still pending is refused without touching the browser or writing", async () => {
  const store = makeStore();
  const { tab, state } = makeGeminiTab();
  const repl = makeRepl(new Map([["tab-1", { tab, state }]]));
  await firstRunTimesOut({ store, repl });
  const replCalls = repl.codes.length, cps = store.rawCheckpoints.length, cpReads = store.calls.checkpoints;
  const res = await loadDispatch()({ ...base, recoverWorkStage: true, gemini: gem() }, { ...store.tools, mcp__node_repl__js: repl });
  assert.deepEqual(
    { ok: res.ok, outcome: res.outcome, sent: res.sent, assigned: res.assigned, terminal: res.terminal, receiptState: res.receiptState, failureClass: res.failureClass, rev: res.subtask.revision },
    { ok: false, outcome: "refused_recovery_ineligible", sent: false, assigned: true, terminal: false, receiptState: "pending_unacknowledged", failureClass: null, rev: 2 },
  );
  assert.equal(repl.codes.length, replCalls);
  assert.equal(store.rawCheckpoints.length, cps);
  assert.equal(store.calls.checkpoints, cpReads, "refus avant même la lecture des checkpoints");
  assert.equal(workSends(state).length, 0);

  // Le worker finit par prendre la tâche : la reprise reste disponible (le refus n'a rien consommé).
  store.mutate({ status: "in_progress" });
  const later = await loadDispatch()({ ...base, recoverWorkStage: true, gemini: gem() }, { ...store.tools, mcp__node_repl__js: repl });
  assert.equal(later.outcome, "timed_out_waiting_terminal");
  assert.equal(workSends(state).length, 1);
});

test("recovery after the worker finished on its own sends nothing (completed or blocked)", async () => {
  for (const [terminal, receiptState] of [["completed", "server_completed"], ["blocked", "server_blocked_assigned"]]) {
    const store = makeStore();
    const { tab, state } = makeGeminiTab();
    const repl = makeRepl(new Map([["tab-1", { tab, state }]]));
    await firstRunTimesOut({ store, repl });
    store.mutate({ status: "in_progress" });
    store.mutate({ status: terminal, summary: "fait sans étape work" });
    const replCalls = repl.codes.length, cps = store.rawCheckpoints.length;
    const res = await loadDispatch()({ ...base, recoverWorkStage: true, gemini: gem() }, { ...store.tools, mcp__node_repl__js: repl });
    assert.deepEqual(
      { outcome: res.outcome, sent: res.sent, terminal: res.terminal, receiptState: res.receiptState, rev: res.subtask.revision, failureClass: res.failureClass },
      { outcome: "refused_recovery_ineligible", sent: false, terminal: true, receiptState, rev: 4, failureClass: null },
      terminal,
    );
    assert.equal(repl.codes.length, replCalls);
    assert.equal(store.rawCheckpoints.length, cps);
    assert.equal(workSends(state).length, 0);
  }
});

// --- 3. Onglet rouvert sur la même conversation ---

test("reopened tab: canonical /u/0/ address recovers, a stale tab ID or a URL form mismatch refuses before any claim", async () => {
  // a) Nouvel onglet affichant la forme /u/0/ de la même conversation, passée telle quelle : le hachage
  //    porte sur l'identifiant de conversation, donc la reprise est acceptée.
  {
    const store = makeStore();
    const { tab, state } = makeGeminiTab({ onSend: (m) => { if (m.includes(WORK_MARKER)) store.mutate({ status: "completed", summary: "ok" }); } });
    const tabs = new Map([["tab-old", { tab, state }]]);
    const repl = makeRepl(tabs);
    await firstRunTimesOut({ store, repl, tabId: "tab-old" });
    store.mutate({ status: "in_progress" });
    tabs.delete("tab-old");
    state.url = URL_U0;
    tabs.set("tab-new", { tab, state });
    const res = await loadDispatch()({ ...base, recoverWorkStage: true, gemini: gem("tab-new", URL_U0) }, { ...store.tools, mcp__node_repl__js: repl });
    assert.deepEqual({ outcome: res.outcome, receiptState: res.receiptState, rev: res.subtask.revision }, { outcome: "completed", receiptState: "server_completed", rev: 4 });
    assert.equal(workSends(state).length, 1);
  }

  // b) Même onglet rouvert en /u/0/ mais l'appel garde l'ancienne forme d'URL : refus, aucune réservation.
  // c) Ancien identifiant d'onglet fermé : refus, aucune réservation.
  for (const [label, tabId, threadUrl] of [["url_form_mismatch", "tab-new", URL], ["stale_tab_id", "tab-old", URL_U0]]) {
    const store = makeStore();
    const { tab, state } = makeGeminiTab();
    const tabs = new Map([["tab-old", { tab, state }]]);
    const repl = makeRepl(tabs);
    await firstRunTimesOut({ store, repl, tabId: "tab-old" });
    store.mutate({ status: "in_progress" });
    tabs.delete("tab-old");
    state.url = URL_U0;
    tabs.set("tab-new", { tab, state });
    const cps = store.rawCheckpoints.length;
    const res = await loadDispatch()({ ...base, recoverWorkStage: true, gemini: gem(tabId, threadUrl) }, { ...store.tools, mcp__node_repl__js: repl });
    assert.deepEqual({ outcome: res.outcome, sent: res.sent }, { outcome: "refused_thread_verification", sent: false }, label);
    assert.match(res.error, label === "stale_tab_id" ? /gemini_tab_not_found/ : /gemini_tab_url_mismatch/);
    assert.equal(store.rawCheckpoints.length, cps, `${label}: aucune réservation consommée`);
    assert.equal(workSends(state).length, 0);
    // Corrigé par l'opérateur (bon onglet et forme d'URL affichée) : la reprise reste possible.
    const fixed = await loadDispatch()({ ...base, recoverWorkStage: true, gemini: gem("tab-new", URL_U0) }, { ...store.tools, mcp__node_repl__js: repl });
    assert.equal(fixed.outcome, "timed_out_waiting_terminal", label);
    assert.equal(workSends(state).length, 1);
  }
});

// --- 4. Quota pendant la reprise ---

test("recovered work stage hitting a quota is classified quota and is never retried automatically", async () => {
  // a) La réponse du tour WORK est un avis de quota : expiration classée quota, puis plus aucune reprise.
  {
    const store = makeStore();
    const { tab, state } = makeGeminiTab({ responseFor: (v) => (v.includes(WORK_MARKER) ? QUOTA_EN : "D'accord.") });
    const repl = makeRepl(new Map([["tab-1", { tab, state }]]));
    await firstRunTimesOut({ store, repl });
    store.mutate({ status: "in_progress" });
    const dispatch = loadDispatch();
    const res = await dispatch({ ...base, recoverWorkStage: true, gemini: gem() }, { ...store.tools, mcp__node_repl__js: repl });
    assert.deepEqual(
      { outcome: res.outcome, failureClass: res.failureClass, recovered: res.recovered, sent: res.sent, receiptState: res.receiptState, workQuota: res.uiModelEvidence.work.quotaNotice },
      { outcome: "timed_out_waiting_terminal", failureClass: "quota", recovered: true, sent: true, receiptState: "server_in_progress", workQuota: true },
    );
    const final = store.parsedCheckpoints().at(-1);
    assert.deepEqual({ phase: final.phase, outcome: final.outcome, recovered: final.recovered, workQuota: final.ui_model_evidence.work.quotaNotice, rev: final.subtask.revision },
      { phase: "final", outcome: "timed_out_waiting_terminal", recovered: true, workQuota: true, rev: 3 });
    for (const cp of store.rawCheckpoints) assert.equal(/reached|limit/i.test(cp.summary), false);

    const cps = store.rawCheckpoints.length, replCalls = repl.codes.length;
    const again = await dispatch({ ...base, recoverWorkStage: true, gemini: gem() }, { ...store.tools, mcp__node_repl__js: repl });
    assert.deepEqual({ outcome: again.outcome, sent: again.sent, failureClass: again.failureClass }, { outcome: "refused_recovery_ineligible", sent: false, failureClass: null });
    assert.equal(store.rawCheckpoints.length, cps);
    assert.equal(repl.codes.length, replCalls, "refus sur les checkpoints, avant toute vérification du fil");
    assert.equal(workSends(state).length, 1);
  }

  // b) Avis de quota visible avant Entrée pendant la reprise : not_sent, rien n'atteint Gemini, mais la
  //    réservation unique est consommée ; une seconde reprise est refusée (réconciliation manuelle).
  {
    const store = makeStore();
    let quotaVisible = false;
    const { tab, state } = makeGeminiTab({ alerts: () => (quotaVisible ? [{ text: QUOTA_EN }] : []) });
    const repl = makeRepl(new Map([["tab-1", { tab, state }]]));
    await firstRunTimesOut({ store, repl });
    store.mutate({ status: "in_progress" });
    quotaVisible = true;
    const dispatch = loadDispatch();
    const res = await dispatch({ ...base, recoverWorkStage: true, gemini: gem() }, { ...store.tools, mcp__node_repl__js: repl });
    assert.deepEqual(
      { outcome: res.outcome, failureClass: res.failureClass, sent: res.sent, deliveryStatus: res.deliveryStatus, error: res.error, recovered: res.recovered },
      { outcome: "blocked_before_work_send", failureClass: "quota", sent: false, deliveryStatus: "not_sent", error: "quota_exceeded", recovered: true },
    );
    assert.equal(workSends(state).length, 0);
    const stages = store.parsedCheckpoints().slice(2).map((c) => c.stage ?? c.phase);
    assert.deepEqual(stages, ["work_recovery_claim", "work", "final"]);
    assert.equal(store.parsedCheckpoints().at(-2).delivery_state, "not_sent");

    quotaVisible = false; // Remise à zéro du quota : la reprise automatique reste pourtant consommée.
    const again = await dispatch({ ...base, recoverWorkStage: true, gemini: gem() }, { ...store.tools, mcp__node_repl__js: repl });
    assert.deepEqual({ outcome: again.outcome, sent: again.sent }, { outcome: "refused_recovery_ineligible", sent: false });
    assert.equal(workSends(state).length, 0);
  }
});

// --- 5. Fenêtre de course : prise en charge entre le dernier sondage et le checkpoint final ---

// Déclenche `onObserve` au moment où dispatch.js observe le tour START (après le dernier sondage du gate).
const observeStartHook = (onObserve) => {
  let fired = false;
  return { beforeCall: (code) => { if (!fired && code.includes("observeGeminiModelEvidence") && code.includes(START_MARKER)) { fired = true; onObserve(); } } };
};

test("pickup during the START observation is caught by one fresh read: single work send and terminal receipt", async () => {
  // Correction : sur timeout du gate, dispatch.js relit une fois le sous-tâche après l'observation du
  // tour START (jusqu'à 15 s en réel). Une prise en charge dans cette fenêtre mène à l'étape work.
  const store = makeStore();
  const { tab, state } = makeGeminiTab({ onSend: (m) => { if (m.includes(WORK_MARKER)) store.mutate({ status: "completed", summary: "fait" }); } });
  const events = [];
  const repl = makeRepl(new Map([["tab-1", { tab, state }]]), observeStartHook(() => { events.push("observe:start"); store.mutate({ status: "in_progress" }); }));
  const list = store.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list;
  const tools = { ...store.tools, mcp__node_repl__js: repl, mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list: async (a) => { events.push("read"); return list(a); } };
  const res = await loadDispatch()({ ...base, gemini: gem() }, tools);
  assert.deepEqual(
    { ok: res.ok, outcome: res.outcome, failureClass: res.failureClass, stage: res.stage, sent: res.sent, terminal: res.terminal, timedOut: res.timedOut, receiptState: res.receiptState, rev: res.subtask.revision },
    { ok: true, outcome: "completed", failureClass: null, stage: "work", sent: true, terminal: true, timedOut: false, receiptState: "server_completed", rev: 4 },
  );
  // Sondages du gate (2), observation, relecture unique, puis sondage de l'étape work.
  assert.deepEqual(events.slice(0, 5), ["read", "read", "read", "observe:start", "read"]);
  assert.equal(startSends(state).length, 1);
  assert.equal(workSends(state).length, 1, "une seule étape work");
  assert.match(workSends(state)[0], /if_revision 3, idempotency_key "ab56-finish:sub_2+:r3"/);
  const cps = store.parsedCheckpoints();
  assert.deepEqual(cps.map((c) => c.stage ?? `final:${c.outcome}`), ["start", "work", "final:completed"]);

  // Plus aucun checkpoint de timeout : une reprise est refusée et n'envoie rien.
  const again = await loadDispatch()({ ...base, recoverWorkStage: true, gemini: gem() }, tools);
  assert.deepEqual({ outcome: again.outcome, sent: again.sent }, { outcome: "refused_recovery_ineligible", sent: false });
  assert.equal(workSends(state).length, 1);
});

test("worker finishing during the START observation follows the early terminal rule without any work send", async () => {
  const store = makeStore();
  const { tab, state } = makeGeminiTab();
  const repl = makeRepl(new Map([["tab-1", { tab, state }]]), observeStartHook(() => {
    store.mutate({ status: "in_progress" });
    store.mutate({ status: "completed", summary: "fait dès le début" });
  }));
  const res = await loadDispatch()({ ...base, gemini: gem() }, { ...store.tools, mcp__node_repl__js: repl });
  assert.deepEqual(
    { ok: res.ok, outcome: res.outcome, stage: res.stage, terminal: res.terminal, timedOut: res.timedOut, receiptState: res.receiptState, rev: res.subtask.revision },
    { ok: true, outcome: "completed", stage: "start", terminal: true, timedOut: false, receiptState: "server_completed", rev: 4 },
  );
  assert.equal(workSends(state).length, 0);
  assert.equal(store.parsedCheckpoints().at(-1).outcome, "completed");
});

test("a failed fresh read keeps the timeout, sends no work, and leaves recovery available", async () => {
  const store = makeStore();
  const { tab, state } = makeGeminiTab({ onSend: (m) => { if (m.includes(WORK_MARKER)) store.mutate({ status: "completed", summary: "ok" }); } });
  let failNextRead = false;
  const repl = makeRepl(new Map([["tab-1", { tab, state }]]), observeStartHook(() => { failNextRead = true; }));
  const list = store.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list;
  const tools = {
    ...store.tools, mcp__node_repl__js: repl,
    mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list: async (a) => {
      if (failNextRead) { failNextRead = false; return { isError: true, content: [{ type: "text", text: "UPSTREAM_UNAVAILABLE" }] }; }
      return list(a);
    },
  };
  const first = await loadDispatch()({ ...base, gemini: gem() }, tools);
  assert.deepEqual(
    { outcome: first.outcome, failureClass: first.failureClass, sent: first.sent, timedOut: first.timedOut, receiptState: first.receiptState },
    { outcome: "timed_out_waiting_in_progress", failureClass: "inactivity", sent: true, timedOut: true, receiptState: "pending_unacknowledged" },
  );
  assert.match(first.error, /subtask_list:UPSTREAM_UNAVAILABLE/);
  assert.equal(workSends(state).length, 0);
  assert.equal(store.parsedCheckpoints().at(-1).outcome, "timed_out_waiting_in_progress");

  store.mutate({ status: "in_progress" });
  const resumed = await loadDispatch()({ ...base, recoverWorkStage: true, gemini: gem() }, tools);
  assert.deepEqual({ outcome: resumed.outcome, recovered: resumed.recovered, rev: resumed.subtask.revision }, { outcome: "completed", recovered: true, rev: 4 });
  assert.equal(workSends(state).length, 1);
});

test("a rival change seen by the fresh read stops without any work send or recovery", async () => {
  // a) in_progress à une révision inattendue ; b) remise en pending (réassignation) au même assignee.
  for (const [label, change, receiptState] of [
    ["in_progress_wrong_revision", { status: "in_progress", revision: 5 }, "server_in_progress"],
    ["reassigned_pending", { status: "pending" }, "pending_unacknowledged"],
  ]) {
    const store = makeStore();
    const { tab, state } = makeGeminiTab();
    const repl = makeRepl(new Map([["tab-1", { tab, state }]]), observeStartHook(() => store.mutate(change)));
    const res = await loadDispatch()({ ...base, gemini: gem() }, { ...store.tools, mcp__node_repl__js: repl });
    assert.deepEqual(
      { ok: res.ok, outcome: res.outcome, failureClass: res.failureClass, stage: res.stage, timedOut: res.timedOut, receiptState: res.receiptState },
      { ok: false, outcome: "stopped_rival_change", failureClass: null, stage: "start", timedOut: false, receiptState },
      label,
    );
    assert.equal(workSends(state).length, 0, label);
    assert.equal(store.parsedCheckpoints().at(-1).outcome, "stopped_rival_change", label);
    const rec = await loadDispatch()({ ...base, recoverWorkStage: true, gemini: gem() }, { ...store.tools, mcp__node_repl__js: repl });
    assert.deepEqual({ outcome: rec.outcome, sent: rec.sent }, { outcome: "refused_recovery_ineligible", sent: false }, label);
    assert.equal(workSends(state).length, 0, label);
  }
});

test("no pickup: the fresh read still sees pending, the timeout records it, and recovery later succeeds", async () => {
  const store = makeStore();
  const { tab, state } = makeGeminiTab({ onSend: (m) => { if (m.includes(WORK_MARKER)) store.mutate({ status: "completed", summary: "ok" }); } });
  const events = [];
  const repl = makeRepl(new Map([["tab-1", { tab, state }]]), observeStartHook(() => events.push("observe:start")));
  const list = store.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list;
  const tools = { ...store.tools, mcp__node_repl__js: repl, mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list: async (a) => { events.push("read"); return list(a); } };
  const first = await loadDispatch()({ ...base, gemini: gem() }, tools);
  assert.equal(first.outcome, "timed_out_waiting_in_progress");
  assert.equal(first.error, undefined);
  assert.deepEqual(events, ["read", "read", "read", "observe:start", "read"], "une seule relecture, après l'observation");
  const final = store.parsedCheckpoints().at(-1);
  assert.deepEqual({ outcome: final.outcome, subtask: final.subtask }, { outcome: "timed_out_waiting_in_progress", subtask: { subtask_id: SUB, receipt_state: "pending_unacknowledged", status: "pending", revision: 2 } });

  store.mutate({ status: "in_progress" });
  assert.ok(final.rev < store.task.mission_revision);
  const resumed = await loadDispatch()({ ...base, recoverWorkStage: true, gemini: gem() }, tools);
  assert.deepEqual({ outcome: resumed.outcome, recovered: resumed.recovered }, { outcome: "completed", recovered: true });
  assert.equal(workSends(state).length, 1);
});

test("pickup just after the fresh read but before the timeout checkpoint still allows one recovery", async () => {
  // La relecture voit pending ; le worker prend la tâche avant l'écriture du checkpoint final.
  // Le checkpoint de timeout est alors postérieur à la prise en charge : la réservation se fait sur sa
  // révision (CAS inchangé dans son principe) et l'étape work n'est envoyée qu'une fois.
  const store = makeStore();
  const { tab, state } = makeGeminiTab({ onSend: (m) => { if (m.includes(WORK_MARKER)) store.mutate({ status: "completed", summary: "ok" }); } });
  let observes = 0;
  const observe = store.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_observe;
  const tools = {
    ...store.tools, mcp__node_repl__js: makeRepl(new Map([["tab-1", { tab, state }]])),
    // 1er appel : checkpoint START ; 2e appel : checkpoint final, juste après la relecture.
    mcp__codex_apps__agent_bridge_agent_bridge_mission_observe: async (a) => { if (++observes === 2) store.mutate({ status: "in_progress" }); return observe(a); },
  };
  const first = await loadDispatch()({ ...base, gemini: gem() }, tools);
  assert.deepEqual({ outcome: first.outcome, status: first.subtask.status }, { outcome: "timed_out_waiting_in_progress", status: "pending" });
  const pickupMissionRev = store.task.mission_revision;
  const timeoutCp = store.parsedCheckpoints().at(-1);
  assert.ok(timeoutCp.rev > pickupMissionRev, "checkpoint de timeout postérieur à la prise en charge");

  const resumed = await loadDispatch()({ ...base, recoverWorkStage: true, gemini: gem() }, tools);
  assert.deepEqual({ ok: resumed.ok, outcome: resumed.outcome, recovered: resumed.recovered, rev: resumed.subtask.revision }, { ok: true, outcome: "completed", recovered: true, rev: 4 });
  const claim = store.parsedCheckpoints().find((c) => c.stage === "work_recovery_claim");
  assert.equal(claim.rev, timeoutCp.rev + 1);
  assert.equal(workSends(state).length, 1);
  const again = await loadDispatch()({ ...base, recoverWorkStage: true, gemini: gem() }, tools);
  assert.deepEqual({ outcome: again.outcome, sent: again.sent }, { outcome: "refused_recovery_ineligible", sent: false });
  assert.equal(workSends(state).length, 1);
});

// --- 6. Script de test réel scripts/live/gemini-recovery-live.js contre de faux outils ---

const LIVE_PARAMS = {
  "<FILL: missionId>": MIS,
  "<FILL: subtaskId>": SUB,
  "<FILL: assigneeContextId>": CTX,
  "<FILL: tabId>": "tab-1",
  "<FILL: threadUrl>": URL,
  "<FILL: modulePath>": MODULE_PATH,
};
// Remplit les paramètres marqués et fixe la phase ; les attentes réelles sont ramenées à 0 ms.
function liveSource({ phase, overrides = {} }) {
  let src = LIVE_SCRIPT;
  for (const [k, v] of Object.entries(LIVE_PARAMS)) src = src.split(JSON.stringify(k)).join(JSON.stringify(v));
  src = src.replace(/const PHASE = "[a-z_]+";/, `const PHASE = ${JSON.stringify(phase)};`);
  for (const [name, value] of Object.entries({ PICKUP_POLL_MS: 0, RECOVERY_POLL_INTERVAL_MS: 0, PICKUP_POLL_ATTEMPTS: 3, ...overrides })) {
    const re = new RegExp(`const ${name} = [^;]+;`);
    assert.match(src, re, name);
    src = src.replace(re, `const ${name} = ${JSON.stringify(value)};`);
  }
  return src;
}
function makeHost(store, repl) {
  const kv = new Map([["agentBridgeDispatch", DISPATCH_SOURCE], ["agentBridgeCoordinatorHandle", HANDLE]]);
  const out = [];
  const host = {
    tools: { ...store.tools, mcp__node_repl__js: repl },
    store: (k, v) => { kv.set(k, v); },
    load: (k) => kv.get(k),
    text: (s) => { out.push(s); },
    out, kv,
  };
  host.run = async (src) => {
    out.length = 0;
    await new AsyncFn("tools", "store", "load", "text", src)(host.tools, host.store, host.load, host.text);
    assert.equal(out.length, 1, "un seul résumé JSON par exécution");
    for (const bad of [HANDLE, "gemini.google.com", "https://"]) assert.equal(out[0].includes(bad), false, bad);
    return JSON.parse(out[0]);
  };
  return host;
}

test("live script refuses unfilled parameters", async () => {
  const store = makeStore(), host = makeHost(store, makeRepl(new Map()));
  await new AsyncFn("tools", "store", "load", "text", LIVE_SCRIPT)(host.tools, host.store, host.load, host.text);
  const summary = JSON.parse(host.out[0]);
  assert.deepEqual({ ok: summary.ok, stop: summary.stop }, { ok: false, stop: "fill_parameters" });
  assert.equal(store.calls.list + store.calls.assign, 0);
});

test("live script chains dispatch, pickup wait, single recovery, verification and replay", async () => {
  const store = makeStore();
  const { tab, state } = makeGeminiTab({ onSend: (m) => { if (m.includes(WORK_MARKER)) store.mutate({ status: "completed", summary: "Version 2.7.1, 46 outils" }); } });
  // Le worker prend la tâche au deuxième sondage de la phase d'attente (lecture seule).
  let pickupReads = 0;
  const host = makeHost(store, makeRepl(new Map([["tab-1", { tab, state }]])));
  const list = host.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list;
  host.tools.mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list = async (a) => {
    const live = host.kv.get(`agentBridgeRecoveryLive:${SUB}`);
    if (live && JSON.parse(live).step1 && store.task.status === "pending" && ++pickupReads === 2) store.mutate({ status: "in_progress" });
    return list(a);
  };
  const summary = await host.run(liveSource({ phase: "run" }));
  assert.equal(summary.ok, true, JSON.stringify(summary));
  assert.deepEqual(summary.steps.map((s) => s.phase), ["dispatch", "await_pickup", "recover", "verify", "replay"]);
  const [d, p, r, v, rp] = summary.steps;
  assert.deepEqual({ outcome: d.outcome, failureClass: d.failureClass }, { outcome: "timed_out_waiting_in_progress", failureClass: "inactivity" });
  assert.deepEqual({ status: p.status, revision: p.revision }, { status: "in_progress", revision: 3 });
  assert.deepEqual({ outcome: r.outcome, receiptState: r.receiptState, revision: r.subtaskRevision, recovered: r.recovered }, { outcome: "completed", receiptState: "server_completed", revision: 4, recovered: true });
  assert.equal(v.ok, true, JSON.stringify(v));
  assert.deepEqual(v.sequence, ["start", "final:timed_out_waiting_in_progress", "work_recovery_claim", "work", "final:completed"]);
  assert.deepEqual({ recoverySent: rp.recoveryReplay.sent, recoveryOutcome: rp.recoveryReplay.outcome, plainSent: rp.plainReplay.sent, newCheckpoints: rp.newCheckpoints },
    { recoverySent: false, recoveryOutcome: "refused_recovery_ineligible", plainSent: false, newCheckpoints: 0 });
  assert.equal(workSends(state).length, 1);
  assert.equal(startSends(state).length, 1);

  // Relancer le script complet : il s'arrête dès la phase dispatch, sans rien envoyer.
  const again = await host.run(liveSource({ phase: "run" }));
  assert.deepEqual({ ok: again.ok, stop: again.stop }, { ok: false, stop: "step1_already_done" });
  assert.equal(state.sent.length, 2);
});

test("live script stops without recovery on a Stage 1 quota, an unexpected first outcome, or a second recovery attempt", async () => {
  // a) Quota sur le tour START : arrêt, aucune reprise, consigne de relever le libellé.
  {
    const store = makeStore();
    const { tab, state } = makeGeminiTab({ responseFor: (v) => (v.includes(START_MARKER) ? QUOTA_EN : "") });
    const host = makeHost(store, makeRepl(new Map([["tab-1", { tab, state }]])));
    const s = await host.run(liveSource({ phase: "run" }));
    assert.deepEqual({ ok: s.ok, stop: s.stop, failureClass: s.steps[0].failureClass }, { ok: false, stop: "quota", failureClass: "quota" });
    assert.equal(s.steps.length, 1);
    // Même en phase « recover » isolée (nouvelle session sans mémoire locale), le checkpoint serveur bloque.
    host.kv.delete(`agentBridgeRecoveryLive:${SUB}`);
    store.mutate({ status: "in_progress" });
    const r = await host.run(liveSource({ phase: "recover" }));
    assert.deepEqual({ ok: r.ok, stop: r.stop }, { ok: false, stop: "quota" });
    assert.equal(workSends(state).length, 0);
  }

  // b) Le worker répond trop vite (chemin normal sans timeout) : la reprise n'est jamais tentée.
  {
    const store = makeStore();
    const { tab, state } = makeGeminiTab({ onSend: (m) => { if (m.includes(START_MARKER)) store.mutate({ status: "in_progress" }); else store.mutate({ status: "completed", summary: "ok" }); } });
    const host = makeHost(store, makeRepl(new Map([["tab-1", { tab, state }]])));
    const s = await host.run(liveSource({ phase: "run" }));
    assert.deepEqual({ ok: s.ok, stop: s.stop, outcome: s.steps[0].outcome }, { ok: false, stop: "no_timeout_in_step1", outcome: "completed" });
    const r = await host.run(liveSource({ phase: "recover" }));
    assert.deepEqual({ ok: r.ok, stop: r.stop }, { ok: false, stop: "no_timeout_in_step1" });
    assert.equal(workSends(state).length, 1, "seule l'étape work normale a été envoyée");
  }

  // c) Une reprise déjà tentée (marque locale) n'est jamais relancée par le script.
  {
    const store = makeStore();
    const { tab, state } = makeGeminiTab();
    const host = makeHost(store, makeRepl(new Map([["tab-1", { tab, state }]])));
    const d = await host.run(liveSource({ phase: "dispatch" }));
    assert.equal(d.steps[0].outcome, "timed_out_waiting_in_progress");
    store.mutate({ status: "in_progress" });
    const r1 = await host.run(liveSource({ phase: "recover" }));
    assert.equal(r1.steps[0].outcome, "timed_out_waiting_terminal");
    assert.equal(r1.stop, "recovery_not_terminal");
    const r2 = await host.run(liveSource({ phase: "recover" }));
    assert.deepEqual({ ok: r2.ok, stop: r2.stop }, { ok: false, stop: "recovery_already_attempted" });
    assert.equal(workSends(state).length, 1);
  }
});
