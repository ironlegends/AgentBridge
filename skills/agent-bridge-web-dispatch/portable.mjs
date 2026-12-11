const PREFIX = "agent_bridge_mission_";
/** @param {unknown} n @returns {n is number} */
const validRevision = n => typeof n === "number" && Number.isSafeInteger(n) && n > 0;
/** @param {string} id */
const validContext = id => /^ctx_[0-9a-f]{32}$/.test(id);
/** @param {unknown} id */
const validSubtask = id => /^sub_[0-9a-f]{32}$/.test(`${id}`);
/** @param {unknown} value @returns {value is PortableDispatch.Fields} */
const isObject = value => value !== null && typeof value === "object";
/** @param {unknown} value @returns {value is unknown[]} */
const isList = value => Array.isArray(value);

/** @param {PortableDispatch.CallTool} callTool @param {string} action @param {PortableDispatch.Actor} actor
 * @param {string | undefined} mission_id @param {PortableDispatch.Fields} args */
async function invoke(callTool, action, actor, mission_id, args = {}) {
  if (!validContext(actor.context_id) || !actor.context_handle) {
    throw new Error("A valid authenticated actor is required.");
  }
  const result = await callTool({
    name: PREFIX + action,
    arguments: {
      actor_context_handle: actor.context_handle,
      ...(mission_id == null ? {} : { mission_id }),
      ...args,
    },
  });
  if (!result || result.isError) throw new Error("MCP operation failed.");
  /** @type {unknown} */
  const data = result.structuredContent ??
    JSON.parse(result.content?.[0]?.text ?? "null");
  if (!isObject(data) || data.error || data.ok === false) {
    throw new Error("Invalid or refused MCP result.");
  }
  return data;
}

/** @param {unknown} task @param {string} mission_id @returns {task is PortableDispatch.Task} */
function validTask(task, mission_id) {
  return isObject(task) && validSubtask(task.subtask_id) &&
    validRevision(task.revision) &&
    (task.mission_id === undefined || task.mission_id === mission_id);
}

/** @param {PortableDispatch.CallTool} callTool @param {PortableDispatch.Actor} actor @param {string} mission_id @param {unknown} subtask_id */
async function readTask(callTool, actor, mission_id, subtask_id) {
  if (!validSubtask(subtask_id)) throw new Error("Invalid subtask ID.");
  const page = await invoke(callTool, "subtask_list", actor, mission_id, {
    subtask_id, limit: 1,
  });
  if (!isList(page.subtasks)) throw new Error("Invalid subtask list.");
  if (page.subtasks.length === 0) return null;
  const task = page.subtasks[0];
  if (page.subtasks.length !== 1 || !validTask(task, mission_id) ||
      task.subtask_id !== subtask_id) {
    throw new Error("Unexpected subtask identity.");
  }
  return task;
}

/** @param {PortableDispatch.CallTool} callTool @param {PortableDispatch.Actor} actor @param {string} mission_id
 * @param {unknown} subtask_id @param {PortableDispatch.Fields | undefined} receipt @returns {Promise<PortableDispatch.Reconcile>} */
async function reconcile(callTool, actor, mission_id, subtask_id, receipt) {
  let subtask = null;
  try {
    subtask = await readTask(callTool, actor, mission_id, subtask_id);
  } catch {
    // An unavailable observation is not proof of failure or success.
  }
  return { kind: "reconcile", subtask_id, subtask, receipt };
}

/** @template {string} K
 * @param {PortableDispatch.CallTool} callTool @param {PortableDispatch.Actor} actor @param {string} mission_id
 * @param {PortableDispatch.Task} before @param {string} action @param {PortableDispatch.Fields} args
 * @param {K} kind @param {(task: PortableDispatch.Task) => boolean} matches @returns {Promise<PortableDispatch.Changed<K> | PortableDispatch.Reconcile>} */
async function change(callTool, actor, mission_id, before, action, args,
                      kind, matches) {
  let receipt;
  try {
    receipt = await invoke(callTool, action, actor, mission_id, {
      subtask_id: before.subtask_id,
      if_revision: before.revision,
      ...args,
    });
    const task = receipt.subtask;
    if (receipt.replayed === false && validTask(task, mission_id) &&
        task.subtask_id === before.subtask_id &&
        task.revision > before.revision && matches(task)) {
      return { kind, receipt: /** @type {PortableDispatch.Changed<K>["receipt"]} */ (receipt) };
    }
  } catch {
    // Never retry a mutation blindly after a lost reply or CAS refusal.
  }
  return reconcile(callTool, actor, mission_id, before.subtask_id, receipt);
}

/** Assign only pending, unassigned work. Does not contact or wake the worker.
 * @param {PortableDispatch.CallTool} callTool @param {PortableDispatch.Assignment} target @returns {Promise<PortableDispatch.Decision<"assigned">>} */
export async function coordinatorAssign(callTool, {
  actor, mission_id, subtask_id, assignee_context_id,
}) {
  if (!validContext(assignee_context_id)) throw new Error("Invalid assignee.");
  const task = await readTask(callTool, actor, mission_id, subtask_id);
  if (task?.status === "completed") return { kind: "idle" };
  if (!task || task.status !== "pending" || task.assignee_context_id != null) {
    return { kind: "reconcile", subtask: task };
  }
  return change(callTool, actor, mission_id, task, "subtask_assign", {
    assignee_context_id,
    idempotency_key: `portable:assign:${subtask_id}:${task.revision}:${assignee_context_id}`,
  }, "assigned", t => t.status === "pending" &&
    t.assignee_context_id === assignee_context_id);
}

/** Discover invitations without accepting them or waking any host.
 * @param {PortableDispatch.CallTool} callTool @param {{ actor: PortableDispatch.Actor }} target */
export async function* workerInvitations(callTool, { actor }) {
  let cursor;
  const seen = new Set();

  for (;;) {
    const page = await invoke(callTool, "list", actor, undefined, {
      view: "invitations",
      limit: 20,
      ...(cursor === undefined ? {} : { cursor }),
    });

    if (!isList(page.invitations))
      throw new Error("Invalid invitation page.");

    const next = page.next_cursor;
    if (next != null) {
      if (typeof next !== "string" ||
          !/^mis_[0-9a-f]{32}$/.test(next) || seen.has(next))
        throw new Error("Invalid or repeated invitation cursor.");
      seen.add(next);
    }

    yield* page.invitations;

    if (next == null) return;
    cursor = next;
  }
}

/** Join a known mission using the worker's existing identity and invitation.
 * @param {PortableDispatch.CallTool} callTool @param {PortableDispatch.Mission} target */
export async function workerJoin(callTool, { actor, mission_id }) {
  const observe = () => invoke(callTool, "observe", actor, mission_id);
  const observation = await observe();
  if (!validRevision(observation.revision) || observation.caller_state == null) {
    throw new Error("Invalid mission observation.");
  }
  try {
    const receipt = await invoke(callTool, "attach", actor, mission_id, {
      if_revision: observation.revision,
    });
    return { kind: "joined", receipt };
  } catch {
    return { kind: "reconcile", observation: await observe() };
  }
}

/**
 * Return work to the host only after a fresh, non-replayed CAS transition.
 * Idle means no eligible pending work was observed, not that future work
 * is impossible. The host must arrange another call; no polling or wakeup.
 * An existing in-progress assignment requires reconciliation, never replay.
 * @param {PortableDispatch.CallTool} callTool @param {PortableDispatch.Mission} target
 * @returns {Promise<PortableDispatch.Decision<"execute">>}
 */
export async function workerPickup(callTool, { actor, mission_id }) {
  let cursor = 0, pending = null;
  for (;;) {
    const page = await invoke(callTool, "subtask_list", actor, mission_id, {
      limit: 20, after_created_revision: cursor,
    });
    if (!isList(page.subtasks)) throw new Error("Invalid subtask page.");
    for (const task of page.subtasks) {
      if (!validTask(task, mission_id)) throw new Error("Invalid subtask.");
      if (task.assignee_context_id !== actor.context_id) continue;
      if (task.status === "in_progress") return { kind: "reconcile", subtask: task };
      if (task.status === "pending" && !pending) pending = task;
    }
    const next = page.next_after_created_revision;
    if (next == null) break;
    if (!validRevision(next) || next <= cursor) throw new Error("Invalid cursor.");
    cursor = next;
  }
  if (!pending) return { kind: "idle" };
  return change(callTool, actor, mission_id, pending, "subtask_update", {
    status: "in_progress",
    idempotency_key: `portable:start:${pending.subtask_id}:${pending.revision}:${actor.context_id}`,
  }, "execute", t => t.status === "in_progress" &&
    t.assignee_context_id === actor.context_id);
}

/**
 * Report an actual host outcome using the observed in-progress revision.
 * Retry with identical arguments only. Never rerun effects to obtain a receipt.
 * The host remains responsible for effect authorization and reconciliation.
 * @param {PortableDispatch.CallTool} callTool
 * @param {PortableDispatch.Mission & { subtask: unknown; status: "completed" | "blocked"; summary: string }} report
 */
export async function workerFinish(callTool, {
  actor, mission_id, subtask, status, summary,
}) {
  if (!validTask(subtask, mission_id) || subtask.status !== "in_progress" ||
      subtask.assignee_context_id !== actor.context_id ||
      !["completed", "blocked"].includes(status) ||
      typeof summary !== "string" || !summary.trim() || summary.length > 4096) {
    throw new Error("Invalid work report.");
  }
  return change(callTool, actor, mission_id, subtask, "subtask_update", {
    status, summary,
    idempotency_key: `portable:${status}:${subtask.subtask_id}:${subtask.revision}:${actor.context_id}`,
  }, "reported", t => t.status === status && t.summary === summary &&
    t.assignee_context_id === actor.context_id);
}

/** Read durable assignment status and summary, including completed work.
 * @param {PortableDispatch.CallTool} callTool @param {PortableDispatch.Assignment} target
 * @returns {Promise<{ kind: "observed"; subtask: PortableDispatch.Task } | PortableDispatch.Reconcile>} */
export async function coordinatorReadReceipt(callTool, {
  actor, mission_id, subtask_id, assignee_context_id,
}) {
  if (!validContext(assignee_context_id))
    throw new Error("Invalid assignee.");
  const subtask = await readTask(callTool, actor, mission_id, subtask_id);
  if (!subtask || subtask.assignee_context_id !== assignee_context_id)
    return { kind: "reconcile", subtask };
  return { kind: "observed", subtask };
}

/**
 * Assign at most once, then poll read-only receipts for a matching worker.
 * Never retries assignment after an idle, uncertain, or timed-out outcome.
 * @param {PortableDispatch.CallTool} callTool
 * @param {PortableDispatch.Assignment & { max_attempts?: number; interval_ms?: number }} options
 */
export async function coordinatorAssignAndWait(callTool, {
  actor, mission_id, subtask_id, assignee_context_id,
  max_attempts = 30, interval_ms = 2000,
}) {
  if (!Number.isSafeInteger(max_attempts) || max_attempts < 1 || max_attempts > 300 ||
      !Number.isSafeInteger(interval_ms) || interval_ms < 0 || interval_ms > 30_000) {
    throw new Error("Invalid poll options.");
  }
  const target = { actor, mission_id, subtask_id, assignee_context_id };
  const assignment = await coordinatorAssign(callTool, target);
  let last = null;
  for (let attempts = 1; attempts <= max_attempts; attempts++) {
    let receipt;
    try {
      receipt = await coordinatorReadReceipt(callTool, target);
    } catch {
      return {
        kind: "reconcile", assignment, attempts,
        subtask: last?.subtask ?? null, receipt: last,
      };
    }
    if (receipt.kind !== "observed") {
      return {
        kind: "reconcile", assignment, attempts,
        subtask: receipt.subtask, receipt,
      };
    }
    const { subtask } = receipt;
    const status = subtask.status;
    if (status === "completed" || status === "blocked" || status === "cancelled") {
      return { kind: status, assignment, attempts, subtask, receipt };
    }
    if (status !== "pending" && status !== "in_progress") {
      return { kind: "reconcile", assignment, attempts, subtask, receipt };
    }
    last = receipt;
    if (attempts < max_attempts && interval_ms > 0) {
      await new Promise(resolve => setTimeout(resolve, interval_ms));
    }
  }
  return {
    kind: "timeout", assignment, attempts: max_attempts,
    subtask: /** @type {NonNullable<typeof last>} */ (last).subtask, receipt: last,
  };
}
