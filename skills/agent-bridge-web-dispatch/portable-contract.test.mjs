import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  coordinatorAssign,
  coordinatorAssignAndWait,
  coordinatorReadReceipt,
  workerFinish,
  workerInvitations,
  workerJoin,
  workerPickup,
} from "./portable.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const DB_INIT_TIMEOUT_MS = 15_000;
const RPC_TIMEOUT_MS = 10_000;
const SHUTDOWN_TIMEOUT_MS = 5_000;
const KILL_WAIT_MS = 2_000;

function resolveBinary() {
  const configured = process.env.AGENT_BRIDGE_BIN;
  if (configured) {
    const resolved = path.isAbsolute(configured)
      ? configured
      : path.resolve(REPO_ROOT, configured);
    assert.equal(
      fs.existsSync(resolved),
      true,
      `AGENT_BRIDGE_BIN does not exist: ${resolved}`,
    );
    return resolved;
  }
  const exeName = process.platform === "win32" ? "agent-bridge.exe" : "agent-bridge";
  const candidate = path.join(REPO_ROOT, "target", "debug", exeName);
  assert.equal(
    fs.existsSync(candidate),
    true,
    `agent-bridge binary not found at ${candidate}; build it or set AGENT_BRIDGE_BIN`,
  );
  return candidate;
}

function parsePayload(result) {
  assert.ok(result && !result.isError, `unexpected MCP error result: ${JSON.stringify(result)}`);
  if (result.structuredContent !== undefined) return result.structuredContent;
  const text = result.content?.[0]?.text;
  assert.equal(typeof text, "string", `missing JSON text payload: ${JSON.stringify(result)}`);
  const data = JSON.parse(text);
  assert.ok(!data.error && data.ok !== false, `unexpected tool error payload: ${text}`);
  return data;
}

class StdioServer {
  #child;
  #stderrChunks = [];
  #buffer = "";
  #waiters = [];
  #nextId = 0;
  #exited = null;
  #settled = false;
  #rpcTimeoutMs;
  #shutdownTimeoutMs;
  #killWaitMs;

  constructor(command, args, {
    rpcTimeoutMs = RPC_TIMEOUT_MS,
    shutdownTimeoutMs = SHUTDOWN_TIMEOUT_MS,
    killWaitMs = KILL_WAIT_MS,
  } = {}) {
    this.#rpcTimeoutMs = rpcTimeoutMs;
    this.#shutdownTimeoutMs = shutdownTimeoutMs;
    this.#killWaitMs = killWaitMs;
    this.#child = spawn(command, args, {
      cwd: REPO_ROOT,
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.#child.stdin.on("error", () => {});
    this.#child.stderr.setEncoding("utf8");
    this.#child.stderr.on("data", (chunk) => {
      this.#stderrChunks.push(chunk);
    });
    this.#child.stdout.setEncoding("utf8");
    this.#child.stdout.on("data", (chunk) => {
      this.#buffer += chunk;
      let idx;
      while ((idx = this.#buffer.indexOf("\n")) !== -1) {
        const line = this.#buffer.slice(0, idx).replace(/\r$/, "");
        this.#buffer = this.#buffer.slice(idx + 1);
        if (!line) continue;
        const waiter = this.#waiters.shift();
        if (waiter) waiter.resolve(JSON.parse(line));
      }
    });
    this.#child.stdout.on("close", () => {
      while (this.#waiters.length > 0) {
        const waiter = this.#waiters.shift();
        waiter.reject(new Error(`stdio closed unexpectedly; stderr=${this.#stderrChunks.join("")}`));
      }
    });
    this.#exited = new Promise((resolve, reject) => {
      this.#child.once("error", (err) => {
        this.#settled = true;
        reject(err);
      });
      this.#child.once("exit", (code, signal) => {
        this.#settled = true;
        resolve({ code, signal });
      });
    });
  }

  get terminated() {
    return this.#settled || this.#child.exitCode !== null || this.#child.signalCode !== null;
  }

  async #waitExit(timeoutMs) {
    let timer;
    try {
      const outcome = await Promise.race([
        this.#exited.then((result) => ({ exited: true, result })),
        new Promise((resolve) => {
          timer = setTimeout(() => resolve({ exited: false }), timeoutMs);
          timer.unref?.();
        }),
      ]);
      return outcome;
    } finally {
      clearTimeout(timer);
    }
  }

  #terminateChild() {
    if (this.terminated) return;
    try {
      this.#child.kill("SIGKILL");
    } catch {
      // Ignore termination errors when the child already exited.
    }
  }

  #destroyStreams() {
    for (const stream of [this.#child.stdin, this.#child.stdout, this.#child.stderr]) {
      try {
        stream?.destroy();
      } catch {
        // Ignore stream destruction errors during cleanup.
      }
    }
  }

  async rpc(method, params, timeoutMs = this.#rpcTimeoutMs) {
    const id = ++this.#nextId;
    const payload = params === undefined
      ? { jsonrpc: "2.0", id, method }
      : { jsonrpc: "2.0", id, method, params };
    const linePromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const pos = this.#waiters.findIndex((entry) => entry.id === id);
        if (pos !== -1) this.#waiters.splice(pos, 1);
        reject(new Error(`timeout waiting for RPC ${method} (${id}); stderr=${this.#stderrChunks.join("")}`));
      }, timeoutMs);
      timer.unref?.();
      this.#waiters.push({
        id,
        resolve: (msg) => {
          clearTimeout(timer);
          resolve(msg);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
    });
    this.#child.stdin.write(`${JSON.stringify(payload)}\n`);
    const msg = await linePromise;
    assert.equal(msg.id, id, `mismatched JSON-RPC response id for ${method}`);
    assert.equal(msg.error, undefined, `JSON-RPC error for ${method}: ${JSON.stringify(msg.error)}`);
    return msg.result;
  }

  notify(method, params) {
    const payload = params === undefined
      ? { jsonrpc: "2.0", method }
      : { jsonrpc: "2.0", method, params };
    this.#child.stdin.write(`${JSON.stringify(payload)}\n`);
  }

  async initialize() {
    const init = await this.rpc("initialize", {
      protocolVersion: "2025-03-26",
      capabilities: {},
      clientInfo: { name: "portable-contract-test", version: "1.0" },
    });
    assert.ok(init?.protocolVersion, `missing protocolVersion in initialize: ${JSON.stringify(init)}`);
    this.notify("notifications/initialized");
  }

  callTool({ name, arguments: args }) {
    return this.rpc("tools/call", { name, arguments: args ?? {} });
  }

  async close({ force = false } = {}) {
    try {
      this.#child.stdin.end();
    } catch {
      // Ignore if stdin was already closed or destroyed.
    }
    if (force) {
      this.#terminateChild();
      await this.#waitExit(this.#killWaitMs).catch(() => {});
      this.#destroyStreams();
      return;
    }
    const outcome = await this.#waitExit(this.#shutdownTimeoutMs);
    if (!outcome.exited) {
      this.#terminateChild();
      await this.#waitExit(this.#killWaitMs).catch(() => {});
      this.#destroyStreams();
      throw new Error(`timeout waiting for stdio server exit; stderr=${this.#stderrChunks.join("")}`);
    }
    this.#destroyStreams();
    const { code, signal } = outcome.result;
    assert.equal(signal, null, `stdio terminated by signal ${signal}; stderr=${this.#stderrChunks.join("")}`);
    assert.equal(code, 0, `stdio exited with code ${code}; stderr=${this.#stderrChunks.join("")}`);
  }
}

async function withStdioServer(run) {
  const bin = resolveBinary();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ab-portable-contract-"));
  const dbPath = path.join(dir, "missions.sqlite");
  let server;
  try {
    execFileSync(bin, ["db", "init", dbPath], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      timeout: DB_INIT_TIMEOUT_MS,
    });
    server = new StdioServer(bin, ["stdio", dbPath]);
    await server.initialize();
    const callTool = (req) => server.callTool(req);
    await run(callTool);
    await server.close();
    server = null;
  } finally {
    if (server) {
      await server.close({ force: true });
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function createActor(callTool) {
  const res = await callTool({ name: "agent_bridge_context_create", arguments: {} });
  const actor = parsePayload(res);
  assert.match(actor.context_id, /^ctx_[0-9a-f]{32}$/);
  assert.match(actor.context_handle, /^ctx_[0-9a-f]{32}$/);
  return actor;
}

async function createMission(callTool, owner, goal, key) {
  const res = await callTool({
    name: "agent_bridge_mission_create",
    arguments: {
      actor_context_handle: owner.context_handle,
      goal,
      idempotency_key: key,
    },
  });
  return parsePayload(res);
}

async function grantMission(callTool, owner, missionId, ifRevision, targetContextId) {
  const res = await callTool({
    name: "agent_bridge_mission_grant",
    arguments: {
      actor_context_handle: owner.context_handle,
      mission_id: missionId,
      if_revision: ifRevision,
      target_context_id: targetContextId,
    },
  });
  return parsePayload(res);
}

async function createSubtask(callTool, owner, missionId, goal, key) {
  const res = await callTool({
    name: "agent_bridge_mission_subtask_create",
    arguments: {
      actor_context_handle: owner.context_handle,
      mission_id: missionId,
      goal,
      idempotency_key: key,
    },
  });
  return parsePayload(res);
}

test("portable module executes full invitation, join, assign, pickup, finish, and receipt cycle on real server", async () => {
  await withStdioServer(async (callTool) => {
    const owner = await createActor(callTool);
    const worker = await createActor(callTool);
    const mission = await createMission(callTool, owner, "Verify portable contract", "mission-full-1");
    await grantMission(callTool, owner, mission.mission_id, mission.revision, worker.context_id);
    const createdSubtask = await createSubtask(callTool, owner, mission.mission_id, "Run real check", "subtask-full-1");
    const subtaskId = createdSubtask.subtask.subtask_id;

    const invitesBefore = [];
    for await (const invite of workerInvitations(callTool, { actor: worker })) {
      invitesBefore.push(invite);
    }
    assert.equal(invitesBefore.length, 1);
    assert.equal(invitesBefore[0].mission_id, mission.mission_id);
    assert.equal(invitesBefore[0].owner_context_id, owner.context_id);
    assert.equal(invitesBefore[0].caller_state, "invited");

    const joined = await workerJoin(callTool, { actor: worker, mission_id: mission.mission_id });
    assert.equal(joined.kind, "joined");

    const invitesAfter = [];
    for await (const invite of workerInvitations(callTool, { actor: worker })) {
      invitesAfter.push(invite);
    }
    assert.equal(invitesAfter.length, 0);

    const assigned = await coordinatorAssign(callTool, {
      actor: owner,
      mission_id: mission.mission_id,
      subtask_id: subtaskId,
      assignee_context_id: worker.context_id,
    });
    assert.equal(assigned.kind, "assigned");
    assert.equal(assigned.receipt.replayed, false);
    assert.equal(assigned.receipt.subtask.revision, 2);
    assert.equal(assigned.receipt.subtask.assignee_context_id, worker.context_id);

    const pickup = await workerPickup(callTool, { actor: worker, mission_id: mission.mission_id });
    assert.equal(pickup.kind, "execute");
    assert.equal(pickup.receipt.replayed, false);
    assert.equal(pickup.receipt.subtask.status, "in_progress");
    assert.equal(pickup.receipt.subtask.revision, 3);

    const finished = await workerFinish(callTool, {
      actor: worker,
      mission_id: mission.mission_id,
      subtask: pickup.receipt.subtask,
      status: "completed",
      summary: "real-server-verified",
    });
    assert.equal(finished.kind, "reported");
    assert.equal(finished.receipt.replayed, false);
    assert.equal(finished.receipt.subtask.status, "completed");
    assert.equal(finished.receipt.subtask.revision, 4);

    const readback = await coordinatorReadReceipt(callTool, {
      actor: owner,
      mission_id: mission.mission_id,
      subtask_id: subtaskId,
      assignee_context_id: worker.context_id,
    });
    assert.equal(readback.kind, "observed");
    assert.equal(readback.subtask.status, "completed");
    assert.equal(readback.subtask.summary, "real-server-verified");
    assert.equal(readback.subtask.assignee_context_id, worker.context_id);
    assert.equal(readback.subtask.revision, 4);
  });
});

test("portable module reconciles lost replies after server commit and never replays in_progress", async () => {
  await withStdioServer(async (callTool) => {
    const owner = await createActor(callTool);
    const worker = await createActor(callTool);
    const mission = await createMission(callTool, owner, "Lost reply mission", "mission-lost-1");
    await grantMission(callTool, owner, mission.mission_id, mission.revision, worker.context_id);
    const createdSubtask = await createSubtask(callTool, owner, mission.mission_id, "Lost reply subtask", "subtask-lost-1");
    const subtaskId = createdSubtask.subtask.subtask_id;
    await workerJoin(callTool, { actor: worker, mission_id: mission.mission_id });

    let assignCalls = 0;
    const assignWrapped = async (req) => {
      const reply = await callTool(req);
      if (req.name === "agent_bridge_mission_subtask_assign") {
        assignCalls += 1;
        if (assignCalls === 1) throw new Error("simulated_lost_reply");
      }
      return reply;
    };

    const assignOutcome = await coordinatorAssign(assignWrapped, {
      actor: owner,
      mission_id: mission.mission_id,
      subtask_id: subtaskId,
      assignee_context_id: worker.context_id,
    });
    assert.equal(assignCalls, 1);
    assert.equal(assignOutcome.kind, "reconcile");
    assert.equal(assignOutcome.subtask.status, "pending");
    assert.equal(assignOutcome.subtask.assignee_context_id, worker.context_id);
    assert.equal(assignOutcome.subtask.revision, 2);

    let pickupUpdateCalls = 0;
    const pickupWrapped = async (req) => {
      const reply = await callTool(req);
      if (req.name === "agent_bridge_mission_subtask_update") {
        pickupUpdateCalls += 1;
        if (pickupUpdateCalls === 1) throw new Error("simulated_lost_reply");
      }
      return reply;
    };

    const firstPickup = await workerPickup(pickupWrapped, {
      actor: worker,
      mission_id: mission.mission_id,
    });
    assert.equal(pickupUpdateCalls, 1);
    assert.equal(firstPickup.kind, "reconcile");
    assert.equal(firstPickup.subtask.status, "in_progress");
    assert.equal(firstPickup.subtask.revision, 3);

    const secondPickup = await workerPickup(pickupWrapped, {
      actor: worker,
      mission_id: mission.mission_id,
    });
    assert.equal(pickupUpdateCalls, 1);
    assert.equal(secondPickup.kind, "reconcile");
    assert.equal(secondPickup.subtask.status, "in_progress");
    assert.equal(secondPickup.subtask.revision, 3);
  });
});

test("portable module detects CAS race, rival assignment, and suppresses duplicate assign", async () => {
  await withStdioServer(async (callTool) => {
    const owner = await createActor(callTool);
    const workerA = await createActor(callTool);
    const workerB = await createActor(callTool);

    const mission = await createMission(callTool, owner, "Rival race mission", "mission-race-1");
    const grantedA = await grantMission(callTool, owner, mission.mission_id, mission.revision, workerA.context_id);
    await grantMission(callTool, owner, mission.mission_id, grantedA.revision, workerB.context_id);
    await workerJoin(callTool, { actor: workerA, mission_id: mission.mission_id });
    await workerJoin(callTool, { actor: workerB, mission_id: mission.mission_id });

    const createdSubtask = await createSubtask(callTool, owner, mission.mission_id, "Race subtask", "subtask-race-1");
    const subtaskId = createdSubtask.subtask.subtask_id;

    let rivalInjected = false;
    let listCalls = 0;
    const raceWrapped = async (req) => {
      const reply = await callTool(req);
      if (req.name === "agent_bridge_mission_subtask_list") {
        listCalls += 1;
        if (listCalls === 1 && !rivalInjected) {
          rivalInjected = true;
          const rivalAssign = await callTool({
            name: "agent_bridge_mission_subtask_assign",
            arguments: {
              actor_context_handle: owner.context_handle,
              mission_id: mission.mission_id,
              subtask_id: subtaskId,
              if_revision: 1,
              idempotency_key: "rival-assign-1",
              assignee_context_id: workerB.context_id,
            },
          });
          assert.equal(parsePayload(rivalAssign).subtask.revision, 2);
        }
      }
      return reply;
    };

    const assignA = await coordinatorAssign(raceWrapped, {
      actor: owner,
      mission_id: mission.mission_id,
      subtask_id: subtaskId,
      assignee_context_id: workerA.context_id,
    });
    assert.equal(assignA.kind, "reconcile");
    assert.equal(assignA.subtask.assignee_context_id, workerB.context_id);
    assert.equal(assignA.subtask.revision, 2);

    const receiptForA = await coordinatorReadReceipt(callTool, {
      actor: owner,
      mission_id: mission.mission_id,
      subtask_id: subtaskId,
      assignee_context_id: workerA.context_id,
    });
    assert.equal(receiptForA.kind, "reconcile");
    assert.equal(receiptForA.subtask.assignee_context_id, workerB.context_id);

    let extraAssignCalls = 0;
    const countAssignWrapped = async (req) => {
      if (req.name === "agent_bridge_mission_subtask_assign") extraAssignCalls += 1;
      return callTool(req);
    };
    const assignBAgain = await coordinatorAssign(countAssignWrapped, {
      actor: owner,
      mission_id: mission.mission_id,
      subtask_id: subtaskId,
      assignee_context_id: workerB.context_id,
    });
    assert.equal(extraAssignCalls, 0);
    assert.equal(assignBAgain.kind, "reconcile");
    assert.equal(assignBAgain.subtask.revision, 2);
  });
});

test("coordinatorAssignAndWait converges on completion, enforces bounded timeout, and idles on completed work", async () => {
  await withStdioServer(async (callTool) => {
    const owner = await createActor(callTool);
    const worker = await createActor(callTool);
    const mission = await createMission(callTool, owner, "Wait and timeout mission", "mission-wait-1");
    await grantMission(callTool, owner, mission.mission_id, mission.revision, worker.context_id);
    await workerJoin(callTool, { actor: worker, mission_id: mission.mission_id });

    const sub1 = (await createSubtask(callTool, owner, mission.mission_id, "Converge task", "subtask-wait-1")).subtask.subtask_id;
    let pollListCount = 0;
    let workerExecuted = false;
    const convergeWrapped = async (req) => {
      const reply = await callTool(req);
      if (req.name === "agent_bridge_mission_subtask_list") {
        pollListCount += 1;
        if (pollListCount === 3 && !workerExecuted) {
          workerExecuted = true;
          const pickup = await workerPickup(callTool, { actor: worker, mission_id: mission.mission_id });
          assert.equal(pickup.kind, "execute");
          const done = await workerFinish(callTool, {
            actor: worker,
            mission_id: mission.mission_id,
            subtask: pickup.receipt.subtask,
            status: "completed",
            summary: "wait-converged",
          });
          assert.equal(done.kind, "reported");
        }
      }
      return reply;
    };

    const converged = await coordinatorAssignAndWait(convergeWrapped, {
      actor: owner,
      mission_id: mission.mission_id,
      subtask_id: sub1,
      assignee_context_id: worker.context_id,
      max_attempts: 4,
      interval_ms: 0,
    });
    assert.equal(converged.kind, "completed");
    assert.equal(converged.assignment.kind, "assigned");
    assert.equal(converged.subtask.revision, 4);
    assert.equal(converged.subtask.summary, "wait-converged");

    let idleAssignCalls = 0;
    const idleOutcome = await coordinatorAssign(async (req) => {
      if (req.name === "agent_bridge_mission_subtask_assign") idleAssignCalls += 1;
      return callTool(req);
    }, {
      actor: owner,
      mission_id: mission.mission_id,
      subtask_id: sub1,
      assignee_context_id: worker.context_id,
    });
    assert.equal(idleAssignCalls, 0);
    assert.equal(idleOutcome.kind, "idle");

    const sub2 = (await createSubtask(callTool, owner, mission.mission_id, "Timeout task", "subtask-wait-2")).subtask.subtask_id;
    let timeoutAssignCalls = 0;
    const timedOut = await coordinatorAssignAndWait(async (req) => {
      if (req.name === "agent_bridge_mission_subtask_assign") timeoutAssignCalls += 1;
      return callTool(req);
    }, {
      actor: owner,
      mission_id: mission.mission_id,
      subtask_id: sub2,
      assignee_context_id: worker.context_id,
      max_attempts: 2,
      interval_ms: 0,
    });
    assert.equal(timeoutAssignCalls, 1);
    assert.equal(timedOut.kind, "timeout");
    assert.equal(timedOut.attempts, 2);
    assert.equal(timedOut.subtask.status, "pending");
  });
});

test("stdio harness bounds hung RPC and terminates unresponsive child during cleanup", async () => {
  const server = new StdioServer(
    process.execPath,
    ["-e", "process.stdin.resume(); setInterval(() => {}, 60_000);"],
    { rpcTimeoutMs: 150, shutdownTimeoutMs: 150, killWaitMs: 2_000 },
  );
  try {
    await assert.rejects(() => server.initialize(), /timeout waiting for RPC initialize/);
    await assert.rejects(() => server.close(), /timeout waiting for stdio server exit/);
    assert.equal(server.terminated, true);
  } finally {
    await server.close({ force: true });
  }
});

test("portable module reconciles real server replayed=true receipts instead of returning assigned or execute", async () => {
  await withStdioServer(async (callTool) => {
    const owner = await createActor(callTool);
    const worker = await createActor(callTool);
    const mission = await createMission(callTool, owner, "Replayed receipt guard", "mission-replay-1");
    await grantMission(callTool, owner, mission.mission_id, mission.revision, worker.context_id);
    await workerJoin(callTool, { actor: worker, mission_id: mission.mission_id });
    const subtaskId = (await createSubtask(callTool, owner, mission.mission_id, "Replay subtask", "subtask-replay-1")).subtask.subtask_id;

    let assignInjected = false;
    let assignServerReply = null;
    const replayAssignWrapped = async (req) => {
      const reply = await callTool(req);
      if (req.name === "agent_bridge_mission_subtask_list" && !assignInjected) {
        assignInjected = true;
        const firstAssign = await callTool({
          name: "agent_bridge_mission_subtask_assign",
          arguments: {
            actor_context_handle: owner.context_handle,
            mission_id: mission.mission_id,
            subtask_id: subtaskId,
            if_revision: 1,
            assignee_context_id: worker.context_id,
            idempotency_key: `portable:assign:${subtaskId}:1:${worker.context_id}`,
          },
        });
        const firstPayload = parsePayload(firstAssign);
        assert.equal(firstPayload.replayed, false);
        assert.equal(firstPayload.subtask.revision, 2);
      } else if (req.name === "agent_bridge_mission_subtask_assign") {
        assignServerReply = parsePayload(reply);
      }
      return reply;
    };

    const assignOutcome = await coordinatorAssign(replayAssignWrapped, {
      actor: owner,
      mission_id: mission.mission_id,
      subtask_id: subtaskId,
      assignee_context_id: worker.context_id,
    });
    assert.equal(assignInjected, true);
    assert.equal(assignServerReply?.replayed, true);
    assert.equal(assignOutcome.kind, "reconcile");
    assert.equal(assignOutcome.receipt?.replayed, true);
    assert.equal(assignOutcome.subtask.status, "pending");
    assert.equal(assignOutcome.subtask.assignee_context_id, worker.context_id);
    assert.equal(assignOutcome.subtask.revision, 2);

    let pickupInjected = false;
    let pickupServerReply = null;
    const replayPickupWrapped = async (req) => {
      const reply = await callTool(req);
      if (req.name === "agent_bridge_mission_subtask_list" && !pickupInjected) {
        pickupInjected = true;
        const firstPickup = await callTool({
          name: "agent_bridge_mission_subtask_update",
          arguments: {
            actor_context_handle: worker.context_handle,
            mission_id: mission.mission_id,
            subtask_id: subtaskId,
            if_revision: 2,
            status: "in_progress",
            idempotency_key: `portable:start:${subtaskId}:2:${worker.context_id}`,
          },
        });
        const firstPayload = parsePayload(firstPickup);
        assert.equal(firstPayload.replayed, false);
        assert.equal(firstPayload.subtask.revision, 3);
      } else if (req.name === "agent_bridge_mission_subtask_update") {
        pickupServerReply = parsePayload(reply);
      }
      return reply;
    };

    const pickupOutcome = await workerPickup(replayPickupWrapped, {
      actor: worker,
      mission_id: mission.mission_id,
    });
    assert.equal(pickupInjected, true);
    assert.equal(pickupServerReply?.replayed, true);
    assert.equal(pickupOutcome.kind, "reconcile");
    assert.equal(pickupOutcome.receipt?.replayed, true);
    assert.equal(pickupOutcome.subtask.status, "in_progress");
    assert.equal(pickupOutcome.subtask.assignee_context_id, worker.context_id);
    assert.equal(pickupOutcome.subtask.revision, 3);
  });
});
