// Test réel de la reprise Gemini (recoverWorkStage) pour Codex `functions.exec`.
// Mode d'emploi : docs/GEMINI-RECOVERY-LIVE-TEST.md. Coller tout ce fichier dans `functions.exec`
// après avoir chargé dispatch.js comme l'indique skills/agent-bridge-web-dispatch/SKILL.md
// (clé `agentBridgeDispatch`) et rangé le handle du coordinateur sous `agentBridgeCoordinatorHandle`.
//
// Garanties : n'envoie jamais deux fois (gardes locale et serveur), ne lance la reprise qu'après un
// `timed_out_waiting_in_progress` sans quota, s'arrête au premier résultat inattendu et imprime un
// seul résumé JSON compact, sans `actor_context_handle` ni URL. Ne clique jamais dans Gemini.

// ===================== Paramètres à remplir =====================
const MISSION_ID = "<FILL: missionId>";                  // mis_...
const SUBTASK_ID = "<FILL: subtaskId>";                  // sub_... (pending, non assignée)
const ASSIGNEE_CONTEXT_ID = "<FILL: assigneeContextId>"; // ctx_... public du worker Gemini attaché
const TAB_ID = "<FILL: tabId>";                          // onglet Chrome déjà contrôlé par Codex
const THREAD_URL = "<FILL: threadUrl>";                  // https://gemini.google.com/app/... (forme affichée par l'onglet)
const MODULE_PATH = "<FILL: modulePath>";                // C:/.../skills/agent-bridge-web-dispatch/gemini.mjs
// Phase : "run" enchaîne tout ; sinon "dispatch", "await_pickup", "recover", "verify" ou "replay".
const PHASE = "run";
// ===================== Réglages (facultatifs) =====================
const REQUESTED_MODEL = "neon_high";       // ou "hydrogen_high" pour une conversation Hydrogen High
const BROWSER_CLIENT_PATH = null;          // chemin absolu de browser-client.mjs, seulement si le runtime navigateur n'est pas initialisé
const HANDLE_STORE_KEY = "agentBridgeCoordinatorHandle";
const DISPATCH_STORE_KEY = "agentBridgeDispatch";
const PICKUP_POLL_MS = 10000;              // attente entre deux lectures de la prise en charge
const PICKUP_POLL_ATTEMPTS = 30;           // 30 x 10 s = 5 min au plus
const RECOVERY_POLL_INTERVAL_MS = 4000;    // sondage du reçu terminal après l'étape work
const RECOVERY_COMPLETION_POLL_ATTEMPTS = 45; // 45 x 4 s = 3 min au plus
const RECOVERY_IDLE_TIMEOUT_MS = 45000;    // attente bornée si Gemini répond encore avant l'étape work
// =================================================================

const LIVE_STATE_KEY = `agentBridgeRecoveryLive:${SUBTASK_ID}`;
const TOOL_PREFIX = "mcp__codex_apps__agent_bridge_agent_bridge_mission_";
let coordinatorHandle = null;

// Nettoie toute chaîne avant impression : ni handle, ni URL.
const clean = (value) => {
  if (value === undefined || value === null) return null;
  let s = String(value);
  if (typeof coordinatorHandle === "string" && coordinatorHandle) s = s.split(coordinatorHandle).join("[redacted]");
  return s.replace(/https?:\/\/\S+/gi, "[url]").replace(/gemini\.google\.com\S*/gi, "[url]").slice(0, 300);
};
const emit = (summary) => {
  const line = JSON.stringify(summary);
  if (typeof text === "function") text(line); else console.log(line);
};
// Sans minuterie, on refuse d'attendre plutôt que de sonder en rafale.
const sleep = (ms) => {
  if (!(ms > 0)) return Promise.resolve();
  if (typeof setTimeout !== "function") throw new Error("no_timer_run_phases_separately");
  return new Promise((r) => setTimeout(r, ms));
};
const readState = () => {
  try {
    const raw = typeof load === "function" ? load(LIVE_STATE_KEY) : null;
    return typeof raw === "string" && raw ? JSON.parse(raw) : {};
  } catch { return {}; }
};
const writeState = (patch) => {
  const next = { ...readState(), ...patch };
  if (typeof store === "function") store(LIVE_STATE_KEY, JSON.stringify(next));
  return next;
};

// Appel direct d'un outil de mission (lecture seule ici) ; le handle reste dans l'appel.
async function callMission(name, args) {
  const fn = tools?.[`${TOOL_PREFIX}${name}`];
  if (typeof fn !== "function") throw new Error(`missing_tool_${name}`);
  const res = await fn({ mission_id: MISSION_ID, actor_context_handle: coordinatorHandle, ...args });
  const first = Array.isArray(res?.content) ? res.content[0] : null;
  if (res?.isError) throw new Error(`${name}:${clean(first?.text || "tool_error")}`);
  if (typeof first?.text === "string") return JSON.parse(first.text);
  if (res?.structuredContent && typeof res.structuredContent === "object") return res.structuredContent;
  throw new Error(`${name}:missing_json_content`);
}
async function readSubtask() {
  const page = await callMission("subtask_list", { subtask_id: SUBTASK_ID });
  return (Array.isArray(page?.subtasks) ? page.subtasks : []).find((s) => s?.subtask_id === SUBTASK_ID) || null;
}
// Checkpoints de ce sous-tâche, du plus ancien au plus récent (résumés JSON seulement).
async function readCheckpoints() {
  const page = await callMission("checkpoints", { limit: 100 });
  const list = Array.isArray(page) ? page : (Array.isArray(page?.checkpoints) ? page.checkpoints : []);
  const mine = [];
  for (const cp of list) {
    let obj = null;
    try { obj = JSON.parse(cp.summary); } catch { continue; }
    if (!obj || typeof obj !== "object") continue;
    const markerHit = typeof obj.marker === "string" && obj.marker.includes(`:${SUBTASK_ID}:`);
    const ownsIt = markerHit || obj.subtask_id === SUBTASK_ID || obj.subtask?.subtask_id === SUBTASK_ID;
    if (ownsIt) mine.push({ rev: cp.revision, obj });
  }
  return { total: list.length, mine: mine.sort((a, b) => a.rev - b.rev) };
}
const label = ({ obj }) => (obj.phase === "final" ? `final:${obj.outcome}` : String(obj.stage));

// Résumé compact d'un résultat de dispatch.js (jamais `transport`, qui contient l'URL et l'onglet).
const compact = (phase, r) => ({
  phase, ok: r.ok, outcome: r.outcome, failureClass: r.failureClass ?? null, sent: r.sent,
  deliveryStatus: r.deliveryStatus ?? null, stage: r.stage ?? null, recovered: Boolean(r.recovered),
  receiptState: r.receiptState, subtaskStatus: r.subtask?.status ?? null, subtaskRevision: r.subtask?.revision ?? null,
  startQuotaNotice: r.uiModelEvidence?.start?.quotaNotice ?? null, workQuotaNotice: r.uiModelEvidence?.work?.quotaNotice ?? null,
  substitution: r.uiModelEvidence?.work?.substitution ?? r.uiModelEvidence?.start?.substitution ?? null,
  checkpointError: Boolean(r.checkpointError), error: clean(r.error),
});
const geminiConfig = (extra = {}) => ({
  tabId: TAB_ID, threadUrl: THREAD_URL, modulePath: MODULE_PATH, browserId: "chrome", requestedModel: REQUESTED_MODEL,
  ...(BROWSER_CLIENT_PATH ? { browserClientPath: BROWSER_CLIENT_PATH } : {}), ...extra,
});
const dispatchInput = (extra) => ({
  getActorContextHandle: () => coordinatorHandle,
  missionId: MISSION_ID, subtaskId: SUBTASK_ID, assigneeContextId: ASSIGNEE_CONTEXT_ID,
  provider: "gemini", mode: "two_stage", pollAttempts: 1,
  gemini: geminiConfig(),
  ...extra,
});

async function main() {
  const steps = [];
  const stop = (code, next, extra = {}) => ({ ok: false, phase: PHASE, stop: code, next, steps, ...extra });
  const params = [MISSION_ID, SUBTASK_ID, ASSIGNEE_CONTEXT_ID, TAB_ID, THREAD_URL, MODULE_PATH];
  if (params.some((p) => typeof p !== "string" || !p.trim() || p.startsWith("<FILL"))) {
    return stop("fill_parameters", "Fill every <FILL: ...> value at the top of the script.");
  }
  if (!["run", "dispatch", "await_pickup", "recover", "verify", "replay"].includes(PHASE)) {
    return stop("invalid_phase", "Use run, dispatch, await_pickup, recover, verify or replay.");
  }
  try { coordinatorHandle = typeof load === "function" ? load(HANDLE_STORE_KEY) : null; } catch { coordinatorHandle = null; }
  if (typeof coordinatorHandle !== "string" || !coordinatorHandle.trim()) {
    return stop("store_coordinator_handle_first", `Store the coordinator handle under ${HANDLE_STORE_KEY} (preparation step P1).`);
  }
  let dispatch = null;
  try {
    const source = typeof load === "function" ? load(DISPATCH_STORE_KEY) : null;
    if (typeof source === "string" && source.trim()) dispatch = eval(source);
  } catch { dispatch = null; }
  if (typeof dispatch !== "function") {
    return stop("load_dispatch_first", "Run the SKILL.md loader so agentBridgeDispatch holds dispatch.js.");
  }
  const run = PHASE === "run";

  // ---------- Étape 1 : two_stage volontairement court → timed_out_waiting_in_progress ----------
  if (run || PHASE === "dispatch") {
    if (readState().step1) return stop("step1_already_done", "Step 1 already ran for this subtask. Continue with PHASE await_pickup, recover, verify or replay.");
    const before = await readSubtask();
    if (!before || before.status !== "pending" || before.assignee_context_id) {
      return stop("subtask_not_unassigned_pending", "Create a fresh unassigned pending subtask (preparation step P4).",
        { subtaskStatus: before?.status ?? null, subtaskRevision: before?.revision ?? null });
    }
    writeState({ step1Started: true });
    let r;
    try {
      r = await dispatch(dispatchInput({ pollIntervalMs: 0, inProgressPollAttempts: 1, completionPollAttempts: 1 }), tools);
    } catch (err) {
      return stop("dispatch_threw", "Inspect the subtask and the Gemini thread before anything else.", { error: clean(err?.message ?? err) });
    }
    const s = compact("dispatch", r);
    steps.push(s);
    writeState({ step1: { outcome: r.outcome, failureClass: r.failureClass ?? null, assignedRevision: r.subtask?.revision ?? null } });
    if (r.failureClass === "quota") {
      return stop("quota", "Gemini showed a quota notice. Note its exact text, language and place, wait for the reset, then restart with a new subtask (see the quota section).");
    }
    if (r.outcome !== "timed_out_waiting_in_progress") {
      return stop("no_timeout_in_step1", "Step 1 did not time out. Recovery is not tested by this run; create a new subtask and retry.");
    }
    if (!run) return { ok: true, phase: PHASE, next: "Answer any Gemini approval card yourself, then run PHASE await_pickup.", steps };
  }

  // ---------- Étape 2 : attendre (lecture seule) que le worker passe en in_progress ----------
  if (run || PHASE === "await_pickup") {
    const st = readState();
    let last = null, polls = 0;
    for (let i = 0; i < PICKUP_POLL_ATTEMPTS; i++) {
      if (i > 0) await sleep(PICKUP_POLL_MS);
      polls += 1;
      last = await readSubtask();
      if (!last || last.status !== "pending" || last.assignee_context_id !== ASSIGNEE_CONTEXT_ID) break;
    }
    steps.push({ phase: "await_pickup", status: last?.status ?? null, revision: last?.revision ?? null, assigneeMatches: last?.assignee_context_id === ASSIGNEE_CONTEXT_ID, polls });
    if (!last) return stop("subtask_missing", "The subtask is gone. Stop and inspect the mission.");
    if (last.assignee_context_id !== ASSIGNEE_CONTEXT_ID) return stop("assignee_changed", "Someone changed the assignee. Stop and inspect the mission.");
    if (last.status === "pending") return stop("pickup_not_seen_yet", "Answer the Gemini approval card if one is shown, then run PHASE await_pickup again.");
    if (last.status === "completed" || last.status === "blocked") return stop("worker_finished_alone", "The worker finished without the work stage. Recovery must not run. Run PHASE verify to record it.");
    if (last.status !== "in_progress") return stop("unexpected_status", "Stop and inspect the subtask.");
    const assignedRev = st.step1?.assignedRevision;
    if (typeof assignedRev === "number" && last.revision !== assignedRev + 1) return stop("rival_change", "The revision moved by more than one step. Stop and inspect the subtask.");
    if (!run) return { ok: true, phase: PHASE, next: "Run PHASE recover.", steps };
  }

  // ---------- Étape 3 : reprise opt-in, une seule fois ----------
  if (run || PHASE === "recover") {
    const st = readState();
    if (st.recoveryAttempted) return stop("recovery_already_attempted", "Recovery already ran once from this host. Never retry; run PHASE verify.");
    // Porte locale puis porte serveur : la première exécution doit être un timeout sans quota.
    if (st.step1 && st.step1.outcome !== "timed_out_waiting_in_progress") return stop("no_timeout_in_step1", "Step 1 did not time out; recovery is refused.");
    if (st.step1?.failureClass === "quota") return stop("quota", "Step 1 ended on a quota notice; recovery is refused.");
    const cps = await readCheckpoints();
    const finals = cps.mine.filter((c) => c.obj.phase === "final");
    const lastFinal = finals.at(-1);
    if (!lastFinal || lastFinal.obj.outcome !== "timed_out_waiting_in_progress" || lastFinal.obj.recovered) {
      return stop("no_timeout_in_step1", "The server has no step 1 timeout as the latest final checkpoint; recovery is refused.");
    }
    if (lastFinal.obj.ui_model_evidence?.start?.quotaNotice === true) return stop("quota", "The step 1 turn answered with a quota notice; recovery is refused.");
    if (cps.mine.some((c) => c.obj.stage === "work" || c.obj.stage === "work_recovery_claim")) {
      return stop("recovery_already_attempted", "A work stage or recovery claim already exists. Never retry; run PHASE verify.");
    }
    const now = await readSubtask();
    if (!now || now.assignee_context_id !== ASSIGNEE_CONTEXT_ID) return stop("assignee_changed", "Stop and inspect the mission.");
    if (now.status === "pending") return stop("worker_not_in_progress", "The worker has not picked up yet. Run PHASE await_pickup.");
    if (now.status !== "in_progress") return stop("worker_finished_alone", "The subtask is no longer in progress. Recovery must not run. Run PHASE verify.");
    // Marque locale posée AVANT l'appel : un plantage ici n'autorise jamais un second envoi.
    writeState({ recoveryAttempted: true });
    let r;
    try {
      r = await dispatch(dispatchInput({
        recoverWorkStage: true, pollIntervalMs: RECOVERY_POLL_INTERVAL_MS, inProgressPollAttempts: 1,
        completionPollAttempts: RECOVERY_COMPLETION_POLL_ATTEMPTS,
        gemini: geminiConfig({ responseIdleTimeoutMs: RECOVERY_IDLE_TIMEOUT_MS }),
      }), tools);
    } catch (err) {
      return stop("dispatch_threw", "Inspect the subtask and the Gemini thread. Never retry recovery.", { error: clean(err?.message ?? err) });
    }
    steps.push(compact("recover", r));
    writeState({ recovery: { outcome: r.outcome, failureClass: r.failureClass ?? null } });
    if (r.failureClass === "quota") {
      return stop("quota", "Gemini showed a quota notice on the work stage. Note its exact text, language and place. Do not retry recovery; wait for the reset and run PHASE verify.");
    }
    if (r.outcome === "timed_out_waiting_terminal") {
      return stop("recovery_not_terminal", "The worker has not reported yet. Do not retry; run PHASE verify later.");
    }
    if (r.outcome !== "completed") return stop("recovery_unexpected", "Unexpected recovery outcome. Inspect the thread and the subtask.");
    if (!run) return { ok: true, phase: PHASE, next: "Run PHASE verify.", steps };
  }

  // ---------- Étape 4 : reçu terminal et checkpoint final ----------
  if (run || PHASE === "verify") {
    const sub = await readSubtask();
    const cps = await readCheckpoints();
    const sequence = cps.mine.map(label);
    const startCp = cps.mine.find((c) => c.obj.stage === "start");
    const assignedRev = Number(/:r(\d+)$/.exec(startCp?.obj.marker ?? "")?.[1] ?? NaN);
    const lastFinal = cps.mine.filter((c) => c.obj.phase === "final").at(-1)?.obj ?? null;
    const expected = ["start", "final:timed_out_waiting_in_progress", "work_recovery_claim", "work", "final:completed"];
    const verified = sub?.status === "completed" && sub?.assignee_context_id === ASSIGNEE_CONTEXT_ID &&
      sub?.revision === assignedRev + 2 && JSON.stringify(sequence) === JSON.stringify(expected) &&
      lastFinal?.recovered === true && lastFinal?.subtask?.receipt_state === "server_completed" && lastFinal?.subtask?.revision === sub?.revision;
    steps.push({
      phase: "verify", ok: verified, status: sub?.status ?? null, revision: sub?.revision ?? null, assignedRevision: Number.isNaN(assignedRev) ? null : assignedRev,
      sequence, finalRecovered: lastFinal?.recovered === true, finalReceiptState: lastFinal?.subtask?.receipt_state ?? null,
      finalWorkQuotaNotice: lastFinal?.ui_model_evidence?.work?.quotaNotice ?? null, modelRequested: lastFinal?.model_requested ?? null,
      workerSummary: clean(sub?.summary),
    });
    if (!verified) return stop("not_verified", "Record the verify step as is and inspect the thread. Replay only runs once the subtask is completed.");
    if (!run) return { ok: true, phase: PHASE, next: "Run PHASE replay.", steps };
  }

  // ---------- Étape 5 : rejeu, preuve de sent: false ----------
  if (run || PHASE === "replay") {
    const sub = await readSubtask();
    if (!sub || (sub.status !== "completed" && sub.status !== "blocked")) return stop("not_terminal", "Replay runs only on a terminal subtask.");
    const before = (await readCheckpoints()).total;
    let rec, plain;
    try {
      rec = await dispatch(dispatchInput({ recoverWorkStage: true, pollIntervalMs: 0 }), tools);
      plain = await dispatch(dispatchInput({ pollIntervalMs: 0 }), tools);
    } catch (err) {
      return stop("dispatch_threw", "Inspect the subtask and the Gemini thread.", { error: clean(err?.message ?? err) });
    }
    const after = (await readCheckpoints()).total;
    const ok = rec.sent === false && rec.outcome === "refused_recovery_ineligible" &&
      plain.sent === false && plain.outcome === "polled_existing_assignment" && after === before;
    steps.push({
      phase: "replay", ok, newCheckpoints: after - before,
      recoveryReplay: { outcome: rec.outcome, sent: rec.sent, receiptState: rec.receiptState },
      plainReplay: { outcome: plain.outcome, sent: plain.sent, receiptState: plain.receiptState },
    });
    if (!ok) return stop("replay_unexpected", "Replay did not behave as expected. Check the thread for an extra prompt.");
  }
  return { ok: true, phase: PHASE, next: "Done. Copy this summary into the test record.", steps };
}

try {
  emit(await main());
} catch (err) {
  emit({ ok: false, phase: PHASE, stop: "script_error", next: "Inspect the subtask and the Gemini thread before anything else.", error: clean(err?.message ?? err) });
}
