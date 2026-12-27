"use strict";

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");

const html = readFileSync(path.join(__dirname, "..", "ui", "index.html"), "utf8");
const script = readFileSync(path.join(__dirname, "..", "ui", "app.js"), "utf8");
const gitIdentity = "a".repeat(64) + "." + "b".repeat(64);
const gitReceipt = (raw) => raw.repeat(64) + "." + "f".repeat(64);
const profiles = ["read-only", "workspace-write", "full-control", "fully-unlocked"];

class Element {
  constructor(attributes = {}) {
    this.attributes = attributes;
    this.className = attributes.class || "";
    this.value = attributes.value || "";
    this.textContent = "";
    this.innerHTML = "";
    this.id = attributes.id || "";
    this.open = "open" in attributes;
    this.checked = "checked" in attributes;
    this.disabled = "disabled" in attributes;
    this.style = {};
    this.listeners = new Map();
    this.classList = {
      contains: (name) => this.className.split(/\s+/).includes(name),
      add: (...names) => names.forEach((name) => this.classList.toggle(name, true)),
      remove: (...names) => names.forEach((name) => this.classList.toggle(name, false)),
      toggle: (name, force) => {
        const classes = new Set(this.className.split(/\s+/).filter(Boolean));
        const enabled = force === undefined ? !classes.has(name) : force;
        if (enabled) classes.add(name);
        else classes.delete(name);
        this.className = [...classes].join(" ");
        return enabled;
      },
    };
  }
  showModal() { this.open = true; }
  close() { this.open = false; }
  focus() { this.focused = true; }
  getAttribute(name) { return this.attributes[name] ?? null; }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  removeAttribute(name) { delete this.attributes[name]; }
  addEventListener(name, handler) {
    const list = this.listeners.get(name) || [];
    list.push(handler);
    this.listeners.set(name, list);
  }
  set innerHTML(value) {
    this._innerHTML = value;
    this.children = parseElements(value);
  }
  get innerHTML() { return this._innerHTML; }
  querySelectorAll(selector) { return this.children.filter((el) => matches(el, selector)); }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  closest(selector) { return matches(this, selector) ? this : null; }
  async fire(name, target = this) {
    if (name === "click" && this.disabled) return;
    await Promise.all((this.listeners.get(name) || []).map((fn) => fn({ target, currentTarget: this })));
  }
}

function parseElements(source) {
  const result = [];
  for (const tag of source.matchAll(/<[a-z][\w-]*\b([^<>]*)>/gi)) {
    const attributes = {};
    for (const attribute of tag[1].matchAll(/([:\w-]+)(?:="([^"]*)")?/g)) {
      attributes[attribute[1]] = attribute[2] ?? "";
    }
    result.push(new Element(attributes));
  }
  return result;
}

function matches(el, selector) {
  if (selector.startsWith(".")) return el.classList.contains(selector.slice(1));
  const attribute = /^\[([-\w]+)(?:="([^"]*)")?\]$/.exec(selector);
  return Boolean(attribute && el.getAttribute(attribute[1]) !== null
    && (attribute[2] === undefined || el.getAttribute(attribute[1]) === attribute[2]));
}

function createUi({ events = true } = {}) {
  const elements = [];
  const byId = new Map();
  for (const tag of html.matchAll(/<[a-z][\w-]*\b([^<>]*)>/gi)) {
    const attributes = {};
    for (const attribute of tag[1].matchAll(/([:\w-]+)(?:="([^"]*)")?/g)) {
      attributes[attribute[1]] = attribute[2] ?? "";
    }
    const el = new Element(attributes);
    elements.push(el);
    if (attributes.id) byId.set(attributes.id, el);
  }
  const all = () => elements.flatMap((el) => [el, ...el.children]);
  const select = (selector) => all().filter((el) => matches(el, selector));
  const document = {
    documentElement: elements[0],
    activeElement: null,
    getElementById: (id) => byId.get(id) || all().find((el) => el.id === id) || null,
    querySelectorAll: select,
  };
  const calls = [];
  let poll;
  let clock = 1000000;
  let nextTimer = 0;
  const timers = new Map();
  const openedUrls = [];
  const openedPaths = [];
  const clipboard = [];
  const eventHandlers = new Map();
  let hiddenWindows = 0;
  const invoke = (command, args) => new Promise((resolve, reject) => {
    calls.push({ command, args, resolve, reject, settled: false });
  });
  vm.runInNewContext(script, {
    document,
    window: { __TAURI__: {
      core: { invoke }, window: { getCurrentWindow: () => ({ hide: async () => { hiddenWindows++; } }) },
      opener: { openUrl: async (url) => { openedUrls.push(url); }, openPath: async (path) => { openedPaths.push(path); } },
      event: events ? { listen: async (name, handler) => { eventHandlers.set(name, handler); return () => eventHandlers.delete(name); } } : undefined,
    } },
    navigator: { clipboard: { writeText: async (value) => { clipboard.push(value); } } },
    setInterval: (fn) => { poll = fn; return 1; },
    setTimeout: (fn, delay) => { const id = ++nextTimer; timers.set(id, { fn, delay }); return id; },
    clearTimeout: (id) => timers.delete(id),
    URL,
    Date: class extends Date { static now() { return clock; } },
    console,
  }, { filename: "app/ui/app.js" });
  return {
    calls,
    openedUrls,
    openedPaths,
    clipboard,
    hiddenWindows: () => hiddenWindows,
    emit: async (name, payload) => {
      assert.ok(eventHandlers.has(name), "Missing event listener " + name);
      await eventHandlers.get(name)({ payload });
    },
    select,
    advance: (ms) => { clock += ms; },
    timer: (delay) => [...timers.values()].find((timer) => timer.delay === delay),
    runTimer: async (delay) => {
      const found = [...timers].find(([, timer]) => timer.delay === delay);
      assert.ok(found, "Expected timer " + delay);
      timers.delete(found[0]);
      await found[1].fn();
    },
    el: (id) => {
      const el = byId.get(id);
      assert.ok(el, "Missing element " + id);
      return el;
    },
    buttons: () => select("[data-profile]"),
    button: (profile) => select("[data-profile]").find((el) => el.getAttribute("data-profile") === profile),
    active: () => select("[data-profile]").filter((el) => el.classList.contains("active")).map((el) => el.getAttribute("data-profile")),
    poll: () => poll(),
    pending: (command) => {
      const call = calls.find((item) => item.command === command && !item.settled);
      assert.ok(call, "Expected pending IPC " + command);
      return call;
    },
    settle: async (call, value, reject = false) => {
      call.settled = true;
      if (reject) call.reject(value);
      else call.resolve(call.command === "get_git_overview" && value?.ok === true
        ? { repository_identity: gitIdentity, profile_revision: "0", ...value } : value);
      await Promise.resolve();
      await Promise.resolve();
      await Promise.resolve();
    },
  };
}

function statusCardFixture(overrides = {}) {
  const current = {
    title: "Running", tone: "on", tooltip: "Local port 18856", detail: "Run by an independent Bridge.",
    showNotice: true, showActions: false, showStop: false, canPower: false, canStop: false,
    powerLabel: "Restart Bridge", powerSecondary: true, quitLabel: "Quit", ...overrides,
  };
  const pending = {};
  for (const [phase, label] of [["starting", "Starting"], ["stopping", "Stopping"], ["restarting", "Restarting"]]) {
    pending[phase] = { ...current, title: label + "…", tone: "busy",
      detail: "Bridge is " + phase + "…", powerLabel: label + " Bridge…",
      showActions: true, canPower: false, canStop: false, showStop: phase !== "starting", powerSecondary: true };
  }
  return { current, pending, readError: { ...current, title: "Unavailable", tone: "error",
    tooltip: "", detail: "The configured Bridge session is unavailable.", canPower: false, canStop: false } };
}

function panel(activeProfile = "read-only", overrides = {}) {
  return {
    version: "2.0.0-test",
    statusCard: statusCardFixture(),
    settings: {
      theme: "system",
      profile: "read-only",
      workspace: "C:/project",
      databasePath: "C:/state/tasks.sqlite",
      settingsDir: "C:/state/settings",
      gatewayPort: 18856,
      oauthStateDir: "C:/state/oauth",
      oauthOrigin: "https://example.test",
      oauthAudience: "workstation",
      recentWorkspaces: [],
      onboardingCompleted: true,
    },
    gateway: { live: true, port: 18856, ownedRunning: false, external: true },
    liveProfile: {
      configured: true,
      connected: true,
      activeProfile,
      profileRevision: "0",
      maxProfile: "fully-unlocked",
      availableProfiles: profiles,
      error: null,
    },
    database: { activeMissions: 0 },
    pendingApprovalsTotal: 0,
    oauth: { configured: true },
    extensions: { configured: false, exists: false, servers: [], requests: [], outboundOauth: {} },
    quickstart: { mcpLoopbackUrl: "http://127.0.0.1:18856/mcp", stdioReadOnly: "agent-bridge stdio", stdioWorkspaceWrite: "agent-bridge stdio --profile workspace-write" },
    ...overrides,
  };
}

async function ready(data = panel(), options) {
  const ui = createUi(options);
  await ui.settle(ui.pending("get_panel_state"), data);
  await ui.settle(ui.pending("get_sessions"), { available: true, totals: { live: 0 }, sessions: [], earlier: [] });
  return ui;
}

test("the status card displays the Rust presentation without deriving it from gateway liveness", async () => {
  const current = {
    title: "Starting…", tone: "busy", tooltip: "", detail: "Bridge is starting…",
    showNotice: true, showActions: true, showStop: false, canPower: false, canStop: false,
    powerLabel: "Starting Bridge…", powerSecondary: true, quitLabel: "Quit and stop Bridge",
  };
  const ui = await ready(panel("read-only", { statusCard: { current } }));
  assert.equal(ui.el("gwStatus").textContent, "Starting…");
  assert.equal(ui.el("statusCard").getAttribute("data-tone"), "busy");
  assert.equal(ui.el("externalGatewayNotice").textContent, "Bridge is starting…");
  assert.equal(ui.el("powerBtn").disabled, true);
  assert.equal(ui.el("stopBtn").classList.contains("hidden"), true);
});

test("attached panel renders the runtime profile instead of the saved startup preference", async () => {
  const ui = await ready(panel("fully-unlocked"));
  assert.deepEqual(ui.active(), ["fully-unlocked"]);
});

test("the live Sessions badge remains available while the panel is pending or unavailable", async () => {
  const ui = createUi();
  const panelRead = ui.pending("get_panel_state");
  const sessions = (live) => ({ available: true, totals: { live }, sessions: [], earlier: [] });
  await ui.settle(ui.pending("get_sessions"), sessions(2));
  const badge = ui.el("sessionsBadge");
  assert.equal(panelRead.settled, false);
  assert.equal(badge.getAttribute("aria-label"), "2 live sessions");
  assert.equal(badge.classList.contains("hidden"), false);
  await ui.settle(panelRead, Error("Panel unavailable"), true);
  assert.equal(badge.textContent, "2");

  for (const [snapshot, rejected] of [[sessions(0), false], [{ available: false }, false],
    [{ available: true, totals: {} }, false], [Error("Sessions unavailable"), true], [sessions(3), false]]) {
    const refresh = ui.poll();
    await ui.settle(ui.pending("get_sessions"), snapshot, rejected);
    await ui.settle(ui.pending("get_panel_state"), panel("read-only", { database: { activeMissions: 99 } }));
    await refresh;
    const visible = snapshot.totals?.live === 3;
    assert.equal(badge.classList.contains("hidden"), !visible);
    assert.equal(badge.getAttribute("aria-label"), visible ? "3 live sessions" : null);
  }
});

test("opening Sessions shares the pending read and an old generation cannot replace a newer badge", async () => {
  const ui = createUi();
  const old = ui.pending("get_sessions");
  await ui.settle(ui.pending("get_panel_state"), panel());
  await ui.el("missionsNavBtn").fire("click");
  assert.equal(ui.calls.filter(c => c.command === "get_sessions").length, 1);
  await ui.emit("workstation-state", panel());
  await ui.el("refreshMissionsBtn").fire("click");
  const current = ui.calls.filter(c => c.command === "get_sessions").at(-1);
  assert.notEqual(current, old);
  await ui.settle(current, { available: true, totals: { live: 4 }, sessions: [] });
  await ui.settle(old, { available: true, totals: { live: 97 }, sessions: [] });
  assert.equal(ui.el("sessionsBadge").getAttribute("aria-label"), "4 live sessions");
});

test("a service replacement clears the old Sessions list and detail before the next read settles", async () => {
  for (const detail of [false, true]) {
    const ui = await ready(nativePanel());
    const oldSnapshot = { available: true, totals: { live: 1 },
      sessions: [{ sessionId: "old", provider: "chatgpt", live: true, clientLabel: "Old client" }] };
    await ui.el("missionsNavBtn").fire("click");
    await ui.settle(ui.pending("get_sessions"), oldSnapshot);
    const list = ui.el("sessionsBody");
    if (detail) {
      const row = list.querySelector("[data-session]");
      list.listeners.get("click")[0]({ target: { closest: () => row } });
    } else {
      await ui.el("refreshMissionsBtn").fire("click");
    }
    const oldRead = ui.pending("get_sessions");
    const body = detail ? ui.el("sessionBody") : list;
    assert.match(body.innerHTML, /Old client/);
    await ui.emit("workstation-state", nativePanel("read-only", 2));
    await ui.settle(ui.pending("get_panel_state"), nativePanel("read-only", 2));
    assert.match(body.innerHTML, /Loading sessions/);
    assert.doesNotMatch(body.innerHTML, /Old client|Live now/);
    if (detail) assert.equal(ui.el("sessionTitle").textContent, "Session");
    await ui.settle(oldRead, oldSnapshot);
    assert.match(body.innerHTML, /Loading sessions/);
    await ui.settle(ui.pending("get_sessions"), { available: true, totals: { live: 0 }, sessions: [] });
    assert.match(body.innerHTML, detail ? /Session no longer listed/ : /No AI connected yet/);
  }
});

test("live elevation is one click and leaves the confirmed mode unchanged while pending", async () => {
  const ui = await ready();
  const click = ui.button("fully-unlocked").fire("click");
  const update = ui.pending("set_permission_profile");
  assert.equal(update.args.profile, "fully-unlocked");
  assert.deepEqual(ui.active(), ["read-only"]);
  assert.ok(ui.el("profileModal").classList.contains("hidden"));
  assert.ok(ui.buttons().every((button) => button.disabled));
  await ui.button("workspace-write").fire("click");
  assert.equal(ui.calls.filter((call) => call.command === "set_permission_profile").length, 1);
  await ui.settle(update, panel("fully-unlocked"));
  await click;
  assert.deepEqual(ui.active(), ["fully-unlocked"]);
  assert.equal(ui.button("workspace-write").disabled, false);
});

test("a poll started before a mode change cannot overwrite its confirmed response", async () => {
  const ui = await ready();
  const polling = ui.poll();
  const oldPoll = ui.pending("get_panel_state");
  const click = ui.button("workspace-write").fire("click");
  await ui.settle(ui.pending("set_permission_profile"), panel("workspace-write"));
  await click;
  await ui.settle(oldPoll, panel("read-only"));
  await polling;
  assert.deepEqual(ui.active(), ["workspace-write"]);
});

test("a rejected live change keeps the confirmed mode and permits a retry", async () => {
  const ui = await ready();
  const click = ui.button("workspace-write").fire("click");
  await ui.settle(ui.pending("set_permission_profile"), "Profile change failed", true);
  await ui.settle(ui.pending("get_panel_state"), panel("read-only"));
  await click;
  assert.deepEqual(ui.active(), ["read-only"]);
  assert.equal(ui.button("workspace-write").disabled, false);
  assert.match(ui.el("profileStatus").textContent, /Profile change failed/);
});

test("an attached disconnected session never falls back to the saved startup profile", async () => {
  const data = panel("workspace-write");
  data.liveProfile.connected = false;
  data.liveProfile.error = "Service unavailable";
  const ui = await ready(data);
  assert.deepEqual(ui.active(), []);
  assert.ok(ui.buttons().every((button) => button.disabled));
});

test("modes above the runtime ceiling remain unavailable", async () => {
  const data = panel("workspace-write");
  data.liveProfile.maxProfile = "workspace-write";
  data.liveProfile.availableProfiles = ["read-only", "workspace-write"];
  const ui = await ready(data);
  assert.equal(ui.button("read-only").disabled, false);
  assert.equal(ui.button("full-control").disabled, true);
  assert.equal(ui.button("fully-unlocked").disabled, true);
});

test("attachment disables local lifecycle and configuration without reopening onboarding", async () => {
  const data = panel();
  data.settings.onboardingCompleted = false;
  const ui = await ready(data);
  for (const id of ["powerBtn", "stopBtn", "initStateBtn", "quickWorkspaceBtn", "chooseWorkspaceBtn", "savePathsBtn", "saveOauthBtn"]) {
    assert.equal(ui.el(id).disabled, true, id + " must not control an external session");
  }
  assert.ok(ui.el("onboardingModal").classList.contains("hidden"));
});

test("background polling does not replace an unsaved settings field", async () => {
  const data = panel();
  data.gateway.external = false;
  data.liveProfile = null;
  const ui = await ready(data);
  const input = ui.el("inputDbPath");
  input.value = "C:/my-unsaved-path/tasks.sqlite";
  await input.fire("input");
  const polling = ui.poll();
  await ui.settle(ui.pending("get_panel_state"), data);
  await polling;
  assert.equal(input.value, "C:/my-unsaved-path/tasks.sqlite");
});

test("a failed state refresh marks attached controls unavailable instead of retaining Live", async () => {
  const ui = await ready(panel("fully-unlocked"));
  const polling = ui.poll();
  await ui.settle(ui.pending("get_panel_state"), "IPC disconnected", true);
  await polling;
  assert.ok(ui.buttons().every((button) => button.disabled));
  assert.equal(ui.el("gwStatus").textContent, "Unavailable");
});

test("an older poll cannot overwrite a newer state loaded by the approvals screen", async () => {
  const ui = await ready();
  const polling = ui.poll();
  const oldPoll = ui.pending("get_panel_state");
  await ui.el("approvalsNavBtn").fire("click");
  const newerRead = ui.calls.filter((call) => call.command === "get_panel_state" && !call.settled).at(-1);
  await ui.settle(ui.pending("get_oauth_pending"), { configured: false, origin: "", pending: [] });
  await ui.settle(newerRead, panel("full-control"));
  assert.deepEqual(ui.active(), ["full-control"]);
  await ui.settle(oldPoll, panel("read-only"));
  await polling;
  assert.deepEqual(ui.active(), ["full-control"]);
});

test("unattached mode changes are presented as saved preferences", async () => {
  const data = panel();
  data.gateway.external = false;
  data.liveProfile = null;
  const ui = await ready(data);
  assert.match(ui.el("profileTitle").textContent, /saved/i);
  assert.match(ui.el("profileStatus").textContent, /attach.*workstation/i);
  const click = ui.button("workspace-write").fire("click");
  const updated = { ...data, settings: { ...data.settings, profile: "workspace-write" } };
  await ui.settle(ui.pending("set_permission_profile"), updated);
  await click;
  assert.deepEqual(ui.active(), ["workspace-write"]);
  assert.match(ui.el("toast").textContent, /preference.*saved/i);
});

const extensionId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

function extensionPanel(operation = null, changes = {}) {
  return panel("fully-unlocked", {
    extensions: {
      configured: true, exists: true, canDecide: true,
      servers: [{ id: "fixture", enabled: true, endpoint: "https://mcp.example.invalid/api" }],
      requests: [{
        requestId: extensionId, action: "install", name: "<img src=x onerror=alert(1)>",
        status: "pending", reason: null, revision: 3,
        payload: {
          action: "install", url: "https://mcp.example.invalid/api?q=<script>",
          secret_env: { AUTH_TOKEN: "FIXTURE_ENV" },
        },
      }],
      outboundOauth: {}, oauthOperation: operation, ...changes,
    },
  });
}

async function showApprovals(ui, data, oauth = { configured: true, origin: "https://example.invalid", pending: [] }) {
  await ui.el("approvalsNavBtn").fire("click");
  await ui.settle(ui.pending("get_oauth_pending"), oauth);
  await ui.settle(ui.pending("get_panel_state"), data);
}

function action(ui, name) {
  const button = ui.select('[data-ext-decide="' + name + '"]')[0];
  assert.ok(button, "Missing extension " + name + " action");
  return button;
}

test("extension review escapes untrusted data and approval requires exact proposal review", async () => {
  const data = extensionPanel();
  const ui = await ready(data);
  await showApprovals(ui, data);
  const body = ui.el("approvalsBody").innerHTML;
  assert.match(body, /&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(body, /&lt;script&gt;/);
  assert.ok(!body.includes("<img src=x"));
  assert.ok(!body.includes("<script>"));
  assert.match(body, /FIXTURE_ENV/);
  const approve = action(ui, "approve");
  assert.equal(approve.disabled, true);
  await approve.fire("click");
  assert.equal(ui.calls.filter((call) => call.command === "decide_extension_request").length, 0);
  const review = ui.select("[data-ext-review]")[0];
  assert.ok(review, "Exact proposal review checkbox");
  review.checked = true;
  await review.fire("change");
  assert.equal(approve.disabled, false);
  const click = approve.fire("click");
  const decision = ui.pending("decide_extension_request");
  assert.equal(decision.args.requestId, extensionId);
  assert.equal(decision.args.approve, true);
  assert.equal(decision.args.reviewed, true);
  await approve.fire("click");
  await action(ui, "refuse").fire("click");
  assert.equal(ui.calls.filter((call) => call.command === "decide_extension_request").length, 1);
  await ui.settle(decision, { decision: "approved", effect_now: true });
  await ui.settle(ui.pending("get_oauth_pending"), { configured: true, pending: [] });
  await ui.settle(ui.pending("get_panel_state"), extensionPanel(null, { requests: [] }));
  await click;
  assert.match(ui.el("toast").textContent, /approved/i);
  assert.equal(ui.select("[data-ext-decide]").length, 0);
});

test("extension refusal needs no approval checkbox and displays a refused receipt", async () => {
  const data = extensionPanel();
  const ui = await ready(data);
  await showApprovals(ui, data);
  const click = action(ui, "refuse").fire("click");
  const decision = ui.pending("decide_extension_request");
  assert.equal(decision.args.requestId, extensionId);
  assert.equal(decision.args.approve, false);
  assert.equal(decision.args.reviewed, false);
  await ui.settle(decision, { decision: "refused", effect_now: false });
  await ui.settle(ui.pending("get_oauth_pending"), { configured: true, pending: [] });
  await ui.settle(ui.pending("get_panel_state"), extensionPanel(null, { requests: [] }));
  await click;
  assert.match(ui.el("toast").textContent, /refused/i);
  assert.ok(!/approved/i.test(ui.el("toast").textContent));
});

test("failed extension decisions refresh instead of claiming success or resubmitting", async () => {
  const data = extensionPanel();
  const ui = await ready(data);
  await showApprovals(ui, data);
  const click = action(ui, "refuse").fire("click");
  await ui.settle(ui.pending("decide_extension_request"), "Decision could not be confirmed", true);
  await ui.settle(ui.pending("get_oauth_pending"), { configured: true, pending: [] });
  await ui.settle(ui.pending("get_panel_state"), data);
  await click;
  assert.match(ui.el("toast").textContent, /could not be confirmed/i);
  assert.equal(ui.calls.filter((call) => call.command === "decide_extension_request").length, 1);
  assert.equal(action(ui, "refuse").disabled, false);
});

test("detached and disconnected panels do not expose actionable extension decisions", async () => {
  for (const mode of ["detached", "disconnected"]) {
    const data = extensionPanel();
    if (mode === "detached") {
      data.gateway.external = false;
      data.liveProfile = null;
      data.extensions.canDecide = false;
    } else {
      data.liveProfile.connected = false;
    }
    const ui = await ready(data);
    await showApprovals(ui, data);
    assert.equal(ui.select("[data-ext-decide]").filter((button) => !button.disabled).length, 0);
    assert.match(ui.el("approvalsBody").innerHTML, /attach|unavailable|connect/i);
  }
});

test("outbound OAuth stays pending, disables new decisions and opens only a clicked safe link", async () => {
  const url = "https://auth.example.invalid/authorize?state=fixture";
  const operation = {
    request_id: extensionId, status: "awaiting_authorization", auth_url: url,
    result: null, error: null, callback_timeout_seconds: 120,
  };
  const data = extensionPanel(operation);
  const ui = await ready(data);
  await showApprovals(ui, data);
  assert.deepEqual(ui.openedUrls, []);
  assert.match(ui.el("approvalsBody").innerHTML, /authorize|authorization/i);
  assert.ok(!/approved and recorded/i.test(ui.el("approvalsBody").innerHTML));
  assert.ok(ui.select("[data-ext-decide]").every((button) => button.disabled));
  const open = ui.select("[data-ext-auth-open]")[0];
  assert.ok(open, "Manual authorization link");
  await open.fire("click");
  assert.deepEqual(ui.openedUrls, [url]);
  assert.ok(ui.timer(1000), "Bounded status poll");
  ui.advance(240001);
  await ui.runTimer(1000);
  assert.equal(ui.calls.filter((call) => call.command === "decide_extension_request").length, 0);
  assert.equal(ui.calls.filter((call) => !call.settled).length, 0);
});

test("unsafe outbound authorization links never reach the OS opener", async () => {
  for (const url of [
    "javascript:alert(1)", "file:///C:/private.txt", "http://example.invalid/authorize",
    "https://user:password@example.invalid/authorize", "http://127.0.0.1.example.invalid/authorize",
    "http://2130706433/authorize",
  ]) {
    const data = extensionPanel({ request_id: extensionId, status: "awaiting_authorization", auth_url: url });
    const ui = await ready(data);
    await showApprovals(ui, data);
    assert.equal(ui.select("[data-ext-auth-open]").length, 0, "Unsafe URL " + url);
    assert.deepEqual(ui.openedUrls, []);
  }
});

test("an asynchronous decision receipt never claims durable approval or opens a browser", async () => {
  const data = extensionPanel();
  const ui = await ready(data);
  await showApprovals(ui, data);
  const review = ui.select("[data-ext-review]")[0];
  assert.ok(review);
  review.checked = true;
  await review.fire("change");
  const click = action(ui, "approve").fire("click");
  const operation = { request_id: extensionId, status: "starting", auth_url: null, result: null };
  await ui.settle(ui.pending("decide_extension_request"), { oauth_operation: operation });
  await ui.settle(ui.pending("get_oauth_pending"), { configured: true, pending: [] });
  await ui.settle(ui.pending("get_panel_state"), extensionPanel(operation));
  await click;
  assert.ok(/started|pending|authorization/i.test(ui.el("toast").textContent));
  assert.ok(!/approved/i.test(ui.el("toast").textContent));
  assert.deepEqual(ui.openedUrls, []);
});

test("a failed old approvals read cannot overwrite a newer confirmed screen", async () => {
  const data = extensionPanel();
  const ui = await ready(data);
  await showApprovals(ui, data);
  const oldRefresh = ui.el("refreshApprovalsBtn").fire("click");
  const oldOauth = ui.pending("get_oauth_pending");
  const oldPanel = ui.pending("get_panel_state");
  await ui.el("approvalsNavBtn").fire("click");
  const newerOauth = ui.calls.filter((call) => call.command === "get_oauth_pending" && !call.settled).at(-1);
  const newerPanel = ui.calls.filter((call) => call.command === "get_panel_state" && !call.settled).at(-1);
  await ui.settle(newerOauth, { configured: true, pending: [] });
  await ui.settle(newerPanel, extensionPanel(null, { requests: [] }));
  const confirmed = ui.el("approvalsBody").innerHTML;
  await ui.settle(oldOauth, "Stale request failed", true);
  await ui.settle(oldPanel, data);
  await oldRefresh;
  assert.equal(ui.el("approvalsBody").innerHTML, confirmed);
});

test("a provider link cannot silently switch to a different operation after a refresh", async () => {
  const original = {
    request_id: extensionId, status: "awaiting_authorization",
    auth_url: "https://auth.example.invalid/authorize?state=original",
  };
  const data = extensionPanel(original);
  const ui = await ready(data);
  await showApprovals(ui, data);
  const open = ui.select("[data-ext-auth-open]")[0];
  assert.ok(open);
  const polling = ui.poll();
  await ui.settle(ui.pending("get_panel_state"), extensionPanel({
    ...original, request_id: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    auth_url: "https://other.example.invalid/authorize?state=replacement",
  }));
  await polling;
  await open.fire("click");
  assert.deepEqual(ui.openedUrls, []);
});

test("literal loopback OAuth pages remain available through an explicit operator click", async () => {
  for (const url of ["http://127.0.0.1:12345/authorize?state=fixture", "http://[::1]:12345/authorize?state=fixture"]) {
    const data = extensionPanel({ request_id: extensionId, status: "awaiting_authorization", auth_url: url });
    const ui = await ready(data);
    await showApprovals(ui, data);
    assert.deepEqual(ui.openedUrls, []);
    const open = ui.select("[data-ext-auth-open]")[0];
    assert.ok(open);
    await open.fire("click");
    assert.deepEqual(ui.openedUrls, [url]);
  }
});

test("extension authorization polling preserves the current OAuth callback draft by request ID", async () => {
  const data = extensionPanel({
    request_id: extensionId, status: "awaiting_authorization",
    auth_url: "https://auth.example.invalid/authorize?state=fixture",
  });
  const oauth = {
    configured: true, origin: "https://example.invalid",
    pending: [{ id: "oauth-fixture", provider: "chatgpt", clientId: "client-fixture", redirectUri: "https://client.example.invalid/callback" }],
  };
  const ui = await ready(data);
  await showApprovals(ui, data, oauth);
  const input = ui.select('[data-oauth-cb="oauth-fixture"]')[0];
  input.value = "https://client.example.invalid/partial";
  const polling = ui.runTimer(1000);
  input.value = "https://client.example.invalid/callback?state=typed-during-poll";
  await ui.settle(ui.pending("get_oauth_pending"), oauth);
  await ui.settle(ui.pending("get_panel_state"), data);
  await polling;
  const restored = ui.select('[data-oauth-cb="oauth-fixture"]')[0];
  assert.equal(restored.value, input.value);
  const approval = ui.select('[data-oauth-approve="oauth-fixture"]')[0].fire("click");
  const call = ui.pending("approve_oauth_request");
  assert.equal(call.args.expectedCallback, input.value);
  await ui.settle(call, { approved: true });
  await ui.settle(ui.pending("get_oauth_pending"), { ...oauth, pending: [] });
  await ui.settle(ui.pending("get_panel_state"), data);
  await approval;
  await showApprovals(ui, data, oauth);
  assert.equal(ui.select('[data-oauth-cb="oauth-fixture"]')[0].value, "");
});

function supervisedPanel({ live = true, phase = null, canStart = !live, canStop = live, canRestart = live, reason = null } = {}) {
  const data = extensionPanel();
  data.gateway = {
    live, port: 18856, external: true, ownedRunning: false,
    controls: { canStart, canStop, canRestart, phase, reason },
  };
  data.liveProfile.connected = live;
  data.statusCard = statusCardFixture({
    title: live ? "Running" : "Unavailable", tone: live ? "on" : "error",
    powerLabel: live ? "Restart Bridge" : "Start Bridge", powerSecondary: live,
    canPower: live ? canRestart : canStart, canStop, showStop: canStop, showActions: canStart || canStop || canRestart,
    detail: reason || (live ? "Restart resets access to the startup profile." : "Bridge starts with its startup profile."),
  });
  if (phase) data.statusCard.current = data.statusCard.pending[phase];
  return data;
}

test("attached lifecycle follows explicit capabilities while configuration stays external", async () => {
  const data = supervisedPanel();
  const ui = await ready(data);
  assert.equal(ui.el("powerBtn").disabled, false);
  assert.equal(ui.el("stopBtn").disabled, false);
  assert.ok(!ui.el("gatewayActions").classList.contains("hidden"));
  for (const id of ["initStateBtn", "quickWorkspaceBtn", "chooseWorkspaceBtn", "savePathsBtn", "saveOauthBtn"]) {
    assert.equal(ui.el(id).disabled, true, id);
  }
  assert.match(ui.el("externalGatewayNotice").textContent, /restart.*startup.*profile/i);
  const restart = ui.el("powerBtn").fire("click");
  const call = ui.pending("start_or_restart_gateway");
  assert.equal(call.args?.intent, "restart");
  assert.equal(ui.el("powerBtn").textContent, "Restarting Bridge…");
  assert.match(ui.el("profileStatus").textContent, /restarting/);
  assert.ok(ui.buttons().every((button) => button.disabled));
  await ui.el("powerBtn").fire("click");
  assert.equal(ui.calls.filter((item) => item.command === "start_or_restart_gateway").length, 1);
  await ui.settle(call, supervisedPanel());
  await restart;
  assert.equal(ui.el("powerBtn").disabled, false);
  assert.equal(ui.el("powerBtn").textContent, "Restart Bridge");
  assert.equal(ui.hiddenWindows(), 0);
});

test("attached stop-only sessions stop without closing the desktop window", async () => {
  const data = supervisedPanel({
    canStart: false, canRestart: false, reason: "The external owner must start this service.",
  });
  const ui = await ready(data);
  assert.equal(ui.el("powerBtn").disabled, true);
  assert.equal(ui.el("stopBtn").disabled, false);
  assert.match(ui.el("externalGatewayNotice").textContent, /external owner/i);
  const stopping = ui.el("stopBtn").fire("click");
  const call = ui.pending("stop_gateway");
  assert.equal(ui.el("powerBtn").textContent, "Stopping Bridge…");
  assert.match(ui.el("externalGatewayNotice").textContent, /stopping/);
  assert.equal(ui.el("stopBtn").disabled, true);
  await ui.el("stopBtn").fire("click");
  assert.equal(ui.calls.filter((item) => item.command === "stop_gateway").length, 1);
  await ui.settle(call, supervisedPanel({
    live: false, canStart: false, canStop: false, canRestart: false,
    reason: "The external owner must start this service.",
  }));
  await stopping;
  assert.match(ui.el("toast").textContent, /stopped/i);
  assert.equal(ui.hiddenWindows(), 0);
  assert.equal(ui.calls.some((item) => item.command === "quit_app"), false);
  assert.equal(ui.el("powerBtn").disabled, true);
  assert.equal(ui.el("powerBtn").textContent, "Start Bridge");
});

test("a stopped supervised workstation can be started while its mode remains disconnected", async () => {
  const ui = await ready(supervisedPanel({ live: false }));
  assert.equal(ui.el("powerBtn").disabled, false);
  assert.match(ui.el("powerBtn").textContent, /start/i);
  assert.ok(ui.buttons().every((button) => button.disabled));
  const starting = ui.el("powerBtn").fire("click");
  assert.equal(ui.el("powerBtn").textContent, "Starting Bridge…");
  assert.equal(ui.pending("start_or_restart_gateway").args?.intent, "start");
  await ui.settle(ui.pending("start_or_restart_gateway"), supervisedPanel());
  await starting;
  assert.equal(ui.el("powerBtn").textContent, "Restart Bridge");
  assert.deepEqual(ui.active(), ["fully-unlocked"]);
});

test("a rejected attached lifecycle action clears the pending phase and permits a retry", async () => {
  const ui = await ready(supervisedPanel());
  const stopping = ui.el("stopBtn").fire("click");
  await ui.settle(ui.pending("stop_gateway"), "Cooperative shutdown failed", true);
  assert.equal(ui.el("stopBtn").disabled, true);
  await ui.settle(ui.pending("get_panel_state"), supervisedPanel());
  await stopping;
  assert.equal(ui.el("powerBtn").textContent, "Restart Bridge");
  assert.equal(ui.el("stopBtn").disabled, false);
  assert.match(ui.el("toast").textContent, /Cooperative shutdown failed/);

  const retry = ui.el("stopBtn").fire("click");
  assert.equal(ui.el("powerBtn").textContent, "Stopping Bridge…");
  await ui.settle(ui.pending("stop_gateway"), supervisedPanel({ live: false }));
  await retry;
  assert.equal(ui.el("powerBtn").textContent, "Start Bridge");
});

test("a tray error during Stop reconciles before restoring lifecycle controls", async () => {
  const ui = await ready(supervisedPanel());
  const stopping = ui.el("stopBtn").fire("click");
  await ui.emit("workstation-error", "The tray action could not complete.");
  await ui.settle(ui.pending("stop_gateway"), supervisedPanel({ live: false }));
  assert.equal(ui.el("stopBtn").disabled, true);
  assert.equal(ui.el("powerBtn").disabled, true);
  await ui.el("stopBtn").fire("click");
  assert.equal(ui.calls.filter((call) => call.command === "stop_gateway").length, 1);
  await ui.settle(ui.pending("get_panel_state"), supervisedPanel({ live: false }));
  await stopping;
  assert.equal(ui.el("powerBtn").textContent, "Start Bridge");
  assert.equal(ui.el("powerBtn").disabled, false);
  assert.equal(ui.el("stopBtn").disabled, true);
});

test("a partial Restart failure replaces running controls with a fresh stopped snapshot", async () => {
  const ui = await ready(supervisedPanel());
  const polling = ui.poll();
  const oldRead = ui.pending("get_panel_state");
  const restarting = ui.el("powerBtn").fire("click");
  await ui.settle(ui.pending("start_or_restart_gateway"), "The supervisor was unable to start.", true);
  assert.equal(ui.el("powerBtn").disabled, true);
  assert.equal(ui.el("stopBtn").disabled, true);
  const read = ui.calls.find((call) => call.command === "get_panel_state" && !call.settled && call !== oldRead);
  assert.ok(read, "Expected a reconciliation read even with an older poll outstanding");
  await ui.settle(read, supervisedPanel({ live: false }));
  await restarting;
  await ui.settle(oldRead, supervisedPanel());
  await polling;
  assert.equal(ui.el("powerBtn").textContent, "Start Bridge");
  assert.equal(ui.el("powerBtn").disabled, false);
  assert.equal(ui.el("stopBtn").disabled, true);
  assert.match(ui.el("toast").textContent, /unable to start/);
});

test("a failed lifecycle reconciliation leaves mutations unavailable until a fresh poll", async () => {
  const ui = await ready(supervisedPanel());
  const restarting = ui.el("powerBtn").fire("click");
  await ui.settle(ui.pending("start_or_restart_gateway"), "Restart failed", true);
  await ui.settle(ui.pending("get_panel_state"), "State unavailable", true);
  await restarting;
  assert.equal(ui.el("powerBtn").disabled, true);
  assert.equal(ui.el("stopBtn").disabled, true);
  assert.match(ui.el("profileStatus").textContent, /State unavailable/);

  const polling = ui.poll();
  await ui.settle(ui.pending("get_panel_state"), supervisedPanel({ live: false }));
  await polling;
  assert.equal(ui.el("powerBtn").textContent, "Start Bridge");
  assert.equal(ui.el("powerBtn").disabled, false);
});

test("a tray state update supersedes a pending lifecycle response", async () => {
  const ui = await ready(supervisedPanel());
  const stopping = ui.el("stopBtn").fire("click");
  const pending = ui.pending("stop_gateway");
  await ui.emit("workstation-state", supervisedPanel({ canRestart: false, reason: "Owner changed." }));
  assert.equal(ui.el("powerBtn").textContent, "Stopping Bridge…");
  await ui.settle(pending, supervisedPanel({ live: false }));
  await stopping;
  assert.equal(ui.el("powerBtn").textContent, "Restart Bridge");
  assert.equal(ui.el("powerBtn").disabled, true);
  assert.equal(ui.el("stopBtn").disabled, false);
  assert.match(ui.el("externalGatewayNotice").textContent, /Owner changed/);
  assert.doesNotMatch(ui.el("toast").textContent, /stopped/i);
});

test("a lifecycle phase blocks mode, OAuth and extension mutations", async () => {
  const ui = await ready(supervisedPanel());
  await showApprovals(ui, supervisedPanel(), {
    configured: true, origin: "https://example.invalid",
    pending: [{ id: "phase-oauth", provider: "gemini", clientId: "fixture", redirectUri: "https://client.example.invalid/callback" }],
  });
  const phase = supervisedPanel({ phase: "restarting", canStart: false, canStop: false, canRestart: false });
  const polling = ui.poll();
  await ui.settle(ui.pending("get_panel_state"), phase);
  await polling;
  assert.ok(ui.buttons().every((button) => button.disabled));
  assert.equal(ui.el("powerBtn").disabled, true);
  assert.equal(ui.el("stopBtn").disabled, true);
  assert.equal(action(ui, "refuse").disabled, true);
  assert.equal(ui.select('[data-oauth-approve="phase-oauth"]')[0].disabled, true);
  assert.equal(ui.select('[data-oauth-cb="phase-oauth"]')[0].disabled, true);
  const enroll = ui.select('[id="enrollBtn"]')[0];
  assert.equal(enroll.disabled, true);
  const before = ui.calls.length;
  await action(ui, "refuse").fire("click");
  await ui.button("read-only").fire("click");
  await enroll.fire("click");
  assert.equal(ui.calls.length, before);
  assert.match(ui.el("externalGatewayNotice").textContent, /restarting/i);
});

test("an old poll cannot overwrite a successful attached stop", async () => {
  const ui = await ready(supervisedPanel());
  const polling = ui.poll();
  const oldPoll = ui.pending("get_panel_state");
  const stopping = ui.el("stopBtn").fire("click");
  await ui.settle(ui.pending("stop_gateway"), supervisedPanel({ live: false }));
  await stopping;
  await ui.settle(oldPoll, supervisedPanel());
  await polling;
  assert.match(ui.el("powerBtn").textContent, /start/i);
  assert.equal(ui.el("stopBtn").disabled, true);
});

test("tray state events supersede in-flight polls and mode responses", async () => {
  const ui = await ready(supervisedPanel());
  const polling = ui.poll();
  const oldPoll = ui.pending("get_panel_state");
  await ui.emit("workstation-state", supervisedPanel({ live: false }));
  await ui.settle(oldPoll, supervisedPanel());
  await polling;
  assert.match(ui.el("powerBtn").textContent, /start/i);
  await ui.emit("workstation-state", supervisedPanel());
  const changing = ui.button("read-only").fire("click");
  const profileCall = ui.pending("set_permission_profile");
  await ui.emit("workstation-state", supervisedPanel({ live: false }));
  await ui.settle(profileCall, panel("read-only"));
  await ui.settle(ui.pending("get_panel_state"), supervisedPanel({ live: false }));
  await changing;
  assert.deepEqual(ui.active(), []);
  assert.match(ui.el("powerBtn").textContent, /start/i);
  assert.equal(ui.hiddenWindows(), 0);
});

test("tray errors are visible and event support remains optional", async () => {
  const ui = await ready(supervisedPanel());
  await ui.emit("workstation-error", "Supervisor readiness timed out.");
  assert.equal(ui.el("toast").textContent, "Supervisor readiness timed out.");
  assert.equal(ui.hiddenWindows(), 0);
  const legacy = await ready(panel(), { events: false });
  assert.deepEqual(legacy.active(), ["read-only"]);
});

test("failed extension authorization polling preserves typing completed while waiting", async () => {
  const data = extensionPanel({
    request_id: extensionId, status: "awaiting_authorization",
    auth_url: "https://auth.example.invalid/authorize?state=fixture",
  });
  const oauth = {
    configured: true, origin: "https://example.invalid",
    pending: [{ id: "oauth-error-fixture", provider: "gemini", clientId: "client-fixture", redirectUri: "https://client.example.invalid/callback" }],
  };
  const ui = await ready(data);
  await showApprovals(ui, data, oauth);
  const input = ui.select('[data-oauth-cb="oauth-error-fixture"]')[0];
  input.value = "https://client.example.invalid/partial";
  const polling = ui.runTimer(1000);
  input.value = "https://client.example.invalid/callback?state=latest-before-error";
  await ui.settle(ui.pending("get_panel_state"), data);
  await ui.settle(ui.pending("get_oauth_pending"), "Fixture refresh failed.", true);
  await polling;
  const refresh = ui.el("refreshApprovalsBtn").fire("click");
  await ui.settle(ui.pending("get_oauth_pending"), oauth);
  await ui.settle(ui.pending("get_panel_state"), data);
  await refresh;
  assert.equal(ui.select('[data-oauth-cb="oauth-error-fixture"]')[0].value, input.value);
});

test("extension token badges describe local token state without claiming a provider connection", async () => {
  for (const [status, label, enabled] of [
    [{ token_stored: true, token_expired: false }, "Token stored", true],
    [{ token_stored: true, token_expired: true }, "Token expired", false],
    [{ token_stored: false, token_expired: false }, "No token", true],
    [undefined, "Token status unavailable", false],
    [null, "Token status unavailable", false],
    [{}, "Token status unavailable", true],
    [false, "Token status unavailable", false],
    ["unavailable", "Token status unavailable", true],
    [[], "Token status unavailable", false],
    [{ token_stored: "false", token_expired: false }, "Token status unavailable", true],
    [{ token_stored: 0, token_expired: false }, "Token status unavailable", false],
    [{ token_stored: true, token_expired: null }, "Token status unavailable", true],
    [{ token_stored: true }, "Token status unavailable", false],
  ]) {
    const data = extensionPanel(null, {
      servers: [{ id: "fixture", enabled, endpoint: "https://mcp.example.invalid/api" }],
      requests: [],
      outboundOauth: { fixture: { tokenStatus: status } },
    });
    const ui = await ready(data);
    await showApprovals(ui, data);
    const content = ui.el("approvalsBody").innerHTML;
    assert.ok(content.includes(">" + label + "</span>"), label);
    assert.ok(content.includes(">" + (enabled ? "On" : "Off") + "</span>"));
    assert.doesNotMatch(content, />Connected<|>Disconnected</);
  }
});

test("lost live mode reply reconciles committed Unlock before allowing an immediate return to Read", async () => {
  const ui = await ready();
  const changing = ui.button("fully-unlocked").fire("click");
  await ui.settle(ui.pending("set_permission_profile"), "Reply interrupted", true);
  const read = ui.pending("get_panel_state");
  assert.ok(ui.buttons().every((button) => button.disabled));
  await ui.settle(read, panel("fully-unlocked"));
  await changing;
  assert.deepEqual(ui.active(), ["fully-unlocked"]);
  const restore = ui.button("read-only").fire("click");
  const call = ui.pending("set_permission_profile");
  assert.equal(call.args.profile, "read-only");
  await ui.settle(call, panel("read-only"));
  await restore;
  assert.deepEqual(ui.active(), ["read-only"]);
});

test("failed live mode reconciliation shows unknown until an authoritative refresh", async () => {
  const ui = await ready();
  const changing = ui.button("fully-unlocked").fire("click");
  await ui.settle(ui.pending("set_permission_profile"), "Reply interrupted", true);
  await ui.settle(ui.pending("get_panel_state"), "State unavailable", true);
  await changing;
  assert.deepEqual(ui.active(), []);
  assert.ok(ui.buttons().every((button) => button.disabled));
  const poll = ui.poll();
  await ui.settle(ui.pending("get_panel_state"), panel("fully-unlocked"));
  await poll;
  assert.deepEqual(ui.active(), ["fully-unlocked"]);
});

test("a newer tray snapshot supersedes mode error reconciliation", async () => {
  const ui = await ready();
  const changing = ui.button("fully-unlocked").fire("click");
  await ui.settle(ui.pending("set_permission_profile"), "Reply interrupted", true);
  const read = ui.pending("get_panel_state");
  await ui.emit("workstation-state", panel("workspace-write"));
  await ui.settle(read, panel("fully-unlocked"));
  await changing;
  assert.deepEqual(ui.active(), ["workspace-write"]);
});

test("a tray error preceding a lost mode reply cannot confirm pre-commit Read", async () => {
  const ui = await ready();
  const changing = ui.button("fully-unlocked").fire("click");
  const update = ui.pending("set_permission_profile");
  await ui.emit("workstation-error", "Tray operation failed");
  const earlyRead = ui.calls.find((call) => call.command === "get_panel_state" && !call.settled);
  if (earlyRead) await ui.settle(earlyRead, panel("read-only"));

  await ui.settle(update, "Reply interrupted", true);
  const reconciliation = ui.pending("get_panel_state");
  assert.deepEqual(ui.active(), []);
  assert.ok(ui.buttons().every((button) => button.disabled));
  assert.equal(earlyRead, undefined);
  await ui.settle(reconciliation, panel("fully-unlocked"));
  await changing;
  assert.deepEqual(ui.active(), ["fully-unlocked"]);

  const restoring = ui.button("read-only").fire("click");
  await ui.settle(ui.pending("set_permission_profile"), panel("read-only"));
  await restoring;
  assert.deepEqual(ui.active(), ["read-only"]);
});

test("a tray snapshot before a lost mode reply requires a post-commit read", async () => {
  const ui = await ready();
  const changing = ui.button("fully-unlocked").fire("click");
  await ui.emit("workstation-state", panel("read-only"));
  await ui.settle(ui.pending("set_permission_profile"), "Reply interrupted", true);
  const reconciliation = ui.pending("get_panel_state");
  assert.deepEqual(ui.active(), []);
  assert.ok(ui.buttons().every((button) => button.disabled));
  await ui.settle(reconciliation, "State unavailable", true);
  await changing;
  assert.deepEqual(ui.active(), []);
  assert.ok(ui.buttons().every((button) => button.disabled));
});

test("a tray error during mode reconciliation keeps the guard through a replacement read", async () => {
  const ui = await ready();
  const changing = ui.button("fully-unlocked").fire("click");
  await ui.settle(ui.pending("set_permission_profile"), "Reply interrupted", true);
  const old = ui.pending("get_panel_state");
  await ui.emit("workstation-error", "Tray operation failed");
  await ui.settle(old, panel("read-only"));
  const newer = ui.pending("get_panel_state");
  assert.ok(ui.buttons().every((button) => button.disabled));
  await ui.settle(newer, panel("fully-unlocked"));
  await changing;
  assert.deepEqual(ui.active(), ["fully-unlocked"]);
});

function nativePanel(activeProfile = "read-only", generation = 1, controls = {}) {
  const data = panel(activeProfile);
  data.gateway = {
    live: true, external: false, native: true, ownedRunning: true,
    port: 18856, generation, controls: {
      canStart: false, canStop: true, canRestart: true, phase: null, reason: null, ...controls,
    },
  };
  data.tunnel = { configured: true, childRunning: true, state: "running", remoteReady: null, error: null };
  data.statusCard = statusCardFixture({
    canPower: data.gateway.controls.canRestart, canStop: data.gateway.controls.canStop,
    showActions: true, showStop: data.gateway.controls.canStop, quitLabel: "Quit and stop Bridge",
    detail: "Web tunnel running (remote access not verified).",
  });
  return data;
}

test("native workstation configuration stays authoritative for runtime paths and initialization", async () => {
  const ui = await ready(nativePanel());
  for (const id of ["initStateBtn", "quickWorkspaceBtn", "savePathsBtn", "saveOauthBtn", "inputGatewayPort"]) {
    assert.equal(ui.el(id).disabled, true, id);
  }
  assert.equal(ui.button("workspace-write").disabled, false);
  assert.equal(ui.el("stopBtn").disabled, false);
});

test("an older native generation cannot replace the current profile or lifecycle controls", async () => {
  const ui = await ready(nativePanel("read-only", 2));
  await ui.emit("workstation-state", nativePanel("fully-unlocked", 1, { canStop: false, canRestart: false }));
  assert.deepEqual(ui.active(), ["read-only"]);
  assert.equal(ui.el("stopBtn").disabled, false);
});

test("native tunnel liveness is displayed without claiming remote connectivity", async () => {
  const ui = await ready(nativePanel());
  assert.equal(ui.el("externalGatewayNotice").classList.contains("hidden"), false);
  assert.match(ui.el("externalGatewayNotice").textContent, /tunnel.*running/i);
  assert.match(ui.el("externalGatewayNotice").textContent, /remote.*(unverified|not verified)/i);
});

test("Quit reports incomplete cleanup and keeps the panel usable for recovery", async () => {
  const ui = await ready(nativePanel());
  let rejection;
  const quitting = ui.el("quitAppBtn").fire("click").catch((error) => { rejection = error; });
  await ui.settle(ui.pending("quit_app"), "Owned cleanup is incomplete", true);
  const refresh = ui.calls.find((call) => call.command === "get_panel_state" && !call.settled);
  if (refresh) await ui.settle(refresh, nativePanel("read-only", 1, {
    canStart: false, canRestart: false, canStop: true, reason: "Owned cleanup is incomplete",
  }));
  await quitting;
  assert.equal(rejection, undefined, "Quit errors must be handled by the panel");
  assert.match(ui.el("toast").textContent, /cleanup is incomplete/i);
  assert.equal(ui.el("powerBtn").disabled, true);
});

test("an older same-generation tunnel notification cannot replace a confirmed native mode", async () => {
  const ui = await ready(nativePanel("read-only", 7));
  const changing = ui.button("workspace-write").fire("click");
  await ui.settle(ui.pending("set_permission_profile"), nativePanel("workspace-write", 7));
  await changing;
  await ui.emit("workstation-state", nativePanel("read-only", 7));
  assert.deepEqual(ui.active(), ["workspace-write"], "notifications must not install their cached profile");
  await ui.settle(ui.pending("get_panel_state"), nativePanel("workspace-write", 7));
  assert.deepEqual(ui.active(), ["workspace-write"]);
});

test("native invalidation during a mutation waits for a post-mutation authority read", async () => {
  const ui = await ready(nativePanel("read-only", 7));
  const changing = ui.button("workspace-write").fire("click");
  await ui.emit("workstation-state", nativePanel("fully-unlocked", 7));
  assert.deepEqual(ui.active(), ["read-only"], "an event payload cannot assert a mode during an in-flight mutation");
  assert.equal(ui.calls.some((call) => call.command === "get_panel_state" && !call.settled), false);
  await ui.settle(ui.pending("set_permission_profile"), nativePanel("workspace-write", 7));
  const confirmedRead = ui.pending("get_panel_state");
  assert.ok(ui.buttons().every((button) => button.disabled));
  await ui.settle(confirmedRead, nativePanel("workspace-write", 7));
  await changing;
  assert.deepEqual(ui.active(), ["workspace-write"]);
});

test("native invalidations discard an older in-flight read before refreshing again", async () => {
  const ui = await ready(nativePanel("workspace-write", 7));
  await ui.emit("workstation-state", nativePanel("read-only", 7));
  const obsolete = ui.pending("get_panel_state");
  await ui.emit("workstation-state", nativePanel("fully-unlocked", 8));
  await ui.settle(obsolete, nativePanel("read-only", 7));
  assert.deepEqual(ui.active(), ["workspace-write"], "a read predating the latest invalidation must be discarded");
  await ui.settle(ui.pending("get_panel_state"), nativePanel("fully-unlocked", 8));
  assert.deepEqual(ui.active(), ["fully-unlocked"]);
});

test("a confirmed native Stop is displayed as stopped without a connection error", async () => {
  const stopped = nativePanel("read-only", 7, { canStart: true, canStop: false, canRestart: false });
  stopped.gateway.live = false;
  stopped.gateway.ownedRunning = false;
  stopped.gateway.stopped = true;
  stopped.liveProfile = { configured: true, connected: false, activeProfile: null,
    maxProfile: null, availableProfiles: [], error: null };
  stopped.tunnel.childRunning = false;
  stopped.tunnel.state = "stopped";
  stopped.statusCard = statusCardFixture({ title: "Stopped", tone: "off", detail: "Start it to connect your AI.",
    showActions: true, canPower: true, powerLabel: "Start Bridge", powerSecondary: false });
  const ui = await ready(stopped);
  assert.equal(ui.el("statusCard").getAttribute("data-tone"), "off");
  assert.equal(ui.el("gwStatus").textContent, "Stopped");
  assert.equal(ui.el("profileStatus").classList.contains("error"), false);
  assert.match(ui.el("externalGatewayNotice").textContent, /Start it/);
  assert.doesNotMatch(ui.el("externalGatewayNotice").textContent, /unavailable/i);
  assert.equal(ui.el("powerBtn").disabled, false);
  assert.ok(ui.buttons().every((button) => button.disabled));
});

function nativeApprovalsPanel(operation = null, activeProfile = "fully-unlocked") {
  const data = extensionPanel(operation);
  const native = nativePanel(activeProfile, 7);
  data.gateway = native.gateway;
  data.tunnel = native.tunnel;
  data.liveProfile = native.liveProfile;
  return data;
}

test("native invalidation replaces both reads of the active Approvals page", async () => {
  const data = nativeApprovalsPanel(null, "workspace-write");
  const ui = await ready(data);
  await ui.el("approvalsNavBtn").fire("click");
  const oldOAuth = ui.pending("get_oauth_pending");
  const oldPanel = ui.pending("get_panel_state");
  await ui.emit("workstation-state", nativePanel("read-only", 7));
  await ui.settle(oldOAuth, { configured: true, pending: [] });
  await ui.settle(oldPanel, data);
  const replacementOAuth = ui.calls.find((call) => call.command === "get_oauth_pending" && !call.settled);
  assert.ok(replacementOAuth, "the invalidated OAuth read needs a replacement together with the panel");
  await ui.settle(replacementOAuth, { configured: true, origin: "https://example.invalid", pending: [] });
  await ui.settle(ui.pending("get_panel_state"), data);
  assert.doesNotMatch(ui.el("approvalsBody").innerHTML, /Checking requests/);
  assert.match(ui.el("approvalsBody").innerHTML, /No pending connection requests/);
  assert.deepEqual(ui.active(), ["workspace-write"]);
  assert.equal(action(ui, "approve").disabled, true, "a refresh cannot grant proposal review consent");
  assert.equal(ui.calls.filter((call) => call.command === "decide_extension_request").length, 0);
});

test("native invalidation renews OAuth polling and preserves typed callback drafts", async () => {
  const operation = { request_id: extensionId, status: "awaiting_authorization",
    auth_url: "https://auth.example.invalid/authorize?state=fixture" };
  const data = nativeApprovalsPanel(operation);
  const oauth = { configured: true, origin: "https://example.invalid",
    pending: [{ id: "oauth-native", provider: "chatgpt", clientId: "native-client",
      redirectUri: "https://client.example.invalid/callback" }] };
  const ui = await ready(data);
  await showApprovals(ui, data, oauth);
  const input = ui.select('[data-oauth-cb="oauth-native"]')[0];
  input.value = "https://client.example.invalid/partial";
  const polling = ui.runTimer(1000);
  const oldOAuth = ui.pending("get_oauth_pending");
  const oldPanel = ui.pending("get_panel_state");
  input.value = "https://client.example.invalid/callback?state=typed-during-poll";
  await ui.emit("workstation-state", nativePanel("read-only", 7));
  await ui.settle(oldOAuth, oauth);
  await ui.settle(oldPanel, data);
  await polling;
  const replacementOAuth = ui.calls.find((call) => call.command === "get_oauth_pending" && !call.settled);
  assert.ok(replacementOAuth, "the invalidated authorization poll must be replaced");
  await ui.settle(replacementOAuth, oauth);
  await ui.settle(ui.pending("get_panel_state"), data);
  assert.equal(ui.select('[data-oauth-cb="oauth-native"]')[0].value, input.value);
  assert.ok(ui.timer(1000), "the current operation must retain a next status poll");
  assert.deepEqual(ui.openedUrls, []);
  assert.equal(ui.calls.filter((call) => ["approve_oauth_request", "decide_extension_request"].includes(call.command)).length, 0);
});

test("native Approvals invalidation during a mode mutation is reconciled after confirmation", async () => {
  const data = nativeApprovalsPanel(null, "read-only");
  const updated = nativeApprovalsPanel(null, "workspace-write");
  const ui = await ready(data);
  await showApprovals(ui, data);
  const changing = ui.button("workspace-write").fire("click");
  await ui.emit("workstation-state", nativePanel("fully-unlocked", 7));
  assert.equal(ui.calls.some((call) => call.command === "get_oauth_pending" && !call.settled), false);
  await ui.settle(ui.pending("set_permission_profile"), updated);
  await ui.settle(ui.pending("get_panel_state"), updated);
  await changing;
  const replacementOAuth = ui.calls.find((call) => call.command === "get_oauth_pending" && !call.settled);
  assert.ok(replacementOAuth, "deferred active-page reconciliation must resume after the mutation");
  await ui.settle(replacementOAuth, { configured: true, pending: [] });
  await ui.settle(ui.pending("get_panel_state"), updated);
  assert.deepEqual(ui.active(), ["workspace-write"]);
  assert.equal(action(ui, "approve").disabled, true);
});


test("open Tasks page refreshes automatically and shows real task progress", async () => {
  const ui = await ready();
  const snapshot = (completed, active) => ({ configured: true, exists: true, missions: [], mission_counts: { active },
    task_rooms: [{ title: "Local work", status: "active", steps_completed: completed, steps_total: 4 }] });
  await ui.el("missionsNavBtn").fire("click");
  await ui.settle(ui.pending("get_missions_snapshot"), snapshot(1, 7));
  assert.equal(ui.el("tasksHeading").textContent, "Tasks (7 active)");
  assert.match(ui.el("missionsBody").innerHTML, /value="1"/);
  const refresh = ui.runTimer(3000);
  assert.match(ui.el("missionsBody").innerHTML, /value="1"/);
  await ui.settle(ui.pending("get_missions_snapshot"), snapshot(3, 0));
  await refresh;
  assert.equal(ui.el("tasksHeading").textContent, "Tasks (0 active)");
  assert.match(ui.el("missionsBody").innerHTML, /value="3"/);
  assert.ok(ui.timer(3000));
});

test("session audit uses both opaque ids and discards a reply after navigation", async () => {
  const ui = await ready(nativePanel());
  const boot = "a".repeat(32);
  const session = "b".repeat(32);
  const snapshot = { available:true, bootId:boot, totals:{live:1},
    sessions:[{sessionId:session,provider:"chatgpt",live:true}] };
  await ui.el("missionsNavBtn").fire("click");
  await ui.settle(ui.pending("get_sessions"), snapshot);
  const list = ui.el("sessionsBody");
  const open = () => list.listeners.get("click")[0]({target:{closest:()=>list.querySelector("[data-session]")}});
  open();
  const first = ui.pending("get_session_history");
  assert.deepEqual(JSON.parse(JSON.stringify(first.args)), {bootId:boot,sessionId:session});
  const record = {boot_id:boot,session_id:session,method:"tools/call",tool_name:"agent_bridge_status",
    outcome:"success",duration_ms:27,arguments:"sensitive-marker"};
  await ui.el("sessionBackBtn").fire("click");
  await ui.settle(first, {available:true,lost:0,records:[record]});
  assert.doesNotMatch(ui.el("sessionBody").innerHTML, /27 ms/);
  open();
  await ui.settle(ui.pending("get_session_history"), {available:true,lost:2,records:[
    record, {...record,boot_id:"c".repeat(32),tool_name:"desktop_read_file"},
    {...record,session_id:"d".repeat(32),tool_name:"desktop_write_file"}]});
  const html = ui.el("sessionBody").innerHTML;
  assert.match(html,/agent_bridge_status/);
  assert.match(html,/27 ms/);
  assert.match(html,/2 audit records lost/);
  assert.doesNotMatch(html,/sensitive-marker|desktop_read_file|desktop_write_file/);
});

test("Sessions list renders the Rust snapshot escaped and grouped by its live flag", async () => {
  const ui = await ready();
  await ui.el("missionsNavBtn").fire("click");
  await ui.settle(ui.pending("get_sessions"), { available: true, sessions: [
    { sessionId: "s1\"><img>", provider: "chatgpt", clientLabel: "<b>x</b>", lastSeen: "2025-01-01T00:00:00Z", live: true,
      contexts: [{ missions: [{ goal: "g" }] }], commands: [{ program: "p" }, { program: "q" }] },
    { sessionId: "s2", provider: "unknown<script>", lastSeen: "bad", live: "true", contexts: "nope", commands: null },
  ], earlier: [{ contextId: "c1", actorKind: "<i>agent</i>", missions: [] }] });
  const html = ui.el("sessionsBody").innerHTML;
  assert.match(html, /Live now<\/h3>.*ChatGPT · &lt;b&gt;x&lt;\/b&gt;.*1 mission · 2 commands.*Connected earlier<\/h3>.*AI client/s);
  assert.match(html, /data-session="s:s1&quot;&gt;&lt;img&gt;"/);
  assert.match(html, /&lt;i&gt;agent&lt;\/i&gt; context/);
  assert.doesNotMatch(html, /<b>|<img>|<script>|<i>/i);
  await ui.el("refreshMissionsBtn").fire("click");
  await ui.settle(ui.calls.filter((call) => call.command === "get_sessions" && !call.settled).at(-1),
    { available: false, reason: "Bridge is <stopped>." });
  assert.match(ui.el("sessionsBody").innerHTML, /Bridge is &lt;stopped&gt;\./);
});

test("late Tasks refresh cannot replace newer manual results", async () => {
  const ui = await ready();
  const snapshot = (goal) => ({ configured: true, exists: true, missions: [
    { mission_id: "fixture", status: "active", goal }], task_rooms: [] });
  await ui.el("missionsNavBtn").fire("click");
  await ui.settle(ui.pending("get_missions_snapshot"), snapshot("Initial"));
  const passive = ui.runTimer(3000);
  const old = ui.pending("get_missions_snapshot");
  const manual = ui.el("refreshMissionsBtn").fire("click");
  const newer = ui.calls.filter((call) => call.command === "get_missions_snapshot" && !call.settled).at(-1);
  await ui.settle(newer, snapshot("Newest"));
  await manual;
  await ui.settle(old, snapshot("Obsolete"));
  await passive;
  assert.match(ui.el("missionsBody").innerHTML, /Newest/);
  assert.doesNotMatch(ui.el("missionsBody").innerHTML, /Obsolete/);
});

test("Approvals refreshes automatically without granting consent or losing drafts", async () => {
  const data = extensionPanel();
  const oauth = { configured: true, origin: "https://example.invalid", pending: [
    { id: "request-live", provider: "gemini", clientId: "fixture", redirectUri: "https://client.example.invalid/callback" }] };
  const ui = await ready(data);
  await showApprovals(ui, data, oauth);
  const input = ui.select('[data-oauth-cb="request-live"]')[0];
  input.value = "https://client.example.invalid/callback?state=typed";
  const review = ui.select("[data-ext-review]")[0];
  review.checked = true;
  await review.fire("change");
  const unchanged = ui.runTimer(3000);
  await ui.settle(ui.pending("get_oauth_pending"), oauth);
  await ui.settle(ui.pending("get_panel_state"), data);
  await unchanged;
  assert.equal(ui.select("[data-ext-review]")[0], review);
  assert.equal(ui.select('[data-oauth-cb="request-live"]')[0].value, input.value);
  const changed = ui.runTimer(3000);
  const replacement = extensionPanel(null, { requests: [
    { ...data.extensions.requests[0], revision: 4, payload: { url: "https://other.example.invalid/mcp" } }] });
  await ui.settle(ui.pending("get_oauth_pending"), oauth);
  await ui.settle(ui.pending("get_panel_state"), replacement);
  await changed;
  assert.equal(action(ui, "approve").disabled, true);
  assert.equal(ui.select('[data-oauth-cb="request-live"]')[0].value, input.value);
  assert.match(ui.el("approvalsBody").innerHTML, /other.example.invalid/);
  assert.equal(ui.calls.filter((call) => /^(approve_oauth_request|decide_extension_request)$/.test(call.command)).length, 0);
});

test("Code Mode compares adjacent UTC periods, distinguishes unknown savings and counts only outer calls", async () => {
  const ui = await ready();
  await ui.el("settingsNavBtn").fire("click");
  const totals = { calls: 4, programs: 2, succeeded: 1, reads: 3, duration_ms: 116, read_us: 24000,
    wire_calls: 2, request_bytes: 201, response_bytes: 130, measured: 1, intermediate_bytes: 1912,
    content_bytes: 420, comparable: 1, reference_bytes: 2020, compared_bytes: 420 };
  const today = { day: 100, provider: "gemini", totals };
  const days = [today, { ...today, day: 99, totals: { ...totals, reference_bytes: 380 } },
    { ...today, day: 93, provider: "chatgpt", totals: { ...totals, comparable: 0, reference_bytes: 0, compared_bytes: 0 } }];
  const call = { outer: true, method: "tools/call", tool_name: "bridge_execute", outcome: "success",
    provider: "gemini", client_id_sha256: "a".repeat(64), session_id: "b".repeat(32) };
  const records = [call, { ...call, tool_name: "bridge_search" }, { ...call, outer: false, tool_name: "desktop_read_file" }];
  const report = { today: 100, days, live: [today], incomplete: false };
  await ui.settle(ui.pending("get_diagnostics"), { mcpRequestAudit: { records, code_mode: report },
    auditHistory: { available: true, records: [call] } });
  await ui.settle(ui.pending("get_skills_overview"), { skills: [] });
  const body = ui.el("codeUsage");
  const period = ui.el("codePeriod");
  const provider = ui.el("codeProvider");
  assert.equal((ui.el("skillsAndDiagBox").innerHTML.match(/>Code Mode</g) || []).length, 2);
  assert.equal(body.innerHTML, "");
  const panel = ui.el("codePanel");
  panel.open = true;
  await panel.fire("toggle");
  assert.match(body.innerHTML, /79\.2%/);
  for (const [span, saved, previous] of [["1", "400", "-10"], ["7", "390", "—"], ["30", "390", "—"]]) {
    period.value = span;
    await period.fire("change");
    assert.ok(body.innerHTML.includes("Est. tokens saved</th><td>" + saved + "</td><td>" + previous + "</td>"));
    assert.match(body.innerHTML, /92 ms/);
  }
  provider.value = "chatgpt";
  await provider.fire("change");
  assert.match(body.innerHTML, /Est. tokens saved<\/th><td>—/);
  provider.value = "gemini";
  period.value = "live";
  await period.fire("change");
  assert.match(body.innerHTML, /aaaaaaaa.*bbbbbbbb/s);
  assert.match(body.innerHTML, /1 \/ 2/);
  assert.doesNotMatch(body.innerHTML, /a{9}|b{9}|NaN|Infinity/);
  totals.wire_calls = 1;
  totals.reference_bytes = 419;
  await provider.fire("change");
  assert.match(body.innerHTML, /partial/i);
  assert.match(body.innerHTML, /-0\.25/);
  totals.succeeded = 5;
  await provider.fire("change");
  assert.match(body.textContent, /Cannot read usage totals/);
});

test("Settings diagnostics refresh while open and stop polling after leaving", async () => {
  const ui = await ready();
  await ui.el("settingsNavBtn").fire("click");
  await ui.settle(ui.pending("get_diagnostics"), { oauthKeystore: "Protected", mcpBrowserProfiles: [] });
  await ui.settle(ui.pending("get_skills_overview"), { skills: [] });
  const box = ui.el("skillsAndDiagBox");
  assert.match(box.innerHTML, /No requests recorded/);
  assert.match(box.innerHTML, /Audit history unavailable/);

  const audit = {
    boot_id: "abcdef0123456789abcdef0123456789",
    in_flight: 2,
    evicted_verified: 3,
    evicted_unverified: 4,
    records: [],
  };
  const refresh = ui.runTimer(3000);
  await ui.settle(ui.pending("get_diagnostics"), { oauthKeystore: "Protected", mcpRequestAudit: audit,
    auditHistory:{available:true,lost:0,records:[]} });
  await ui.settle(ui.pending("get_skills_overview"), { skills: [] });
  await refresh;
  assert.match(box.innerHTML, /<dt>Records kept<\/dt><dd>0<\/dd>/);
  assert.match(box.innerHTML, /No retained audit records/);
  assert.match(box.innerHTML, /No requests recorded/);

  const records = Array.from({ length: 21 }, (_, index) => ({
    timestamp_unix_ms: 1735689600000,
    sequence: index + 1,
    method: "tools/call",
    tool_name: `fixture-tool-${String(index + 1).padStart(2, "0")}`,
    outcome: "success",
    http_status: 200,
    error_code: null,
    duration_ms: 0,
    client_id_sha256: "1234abcd".repeat(8),
    provider: "gemini",
  }));
  const requestKey = audit.boot_id + "/19";
  const session = "b".repeat(32);
  const mission = "mis_" + "a".repeat(32);
  Object.assign(records.at(-3), { boot_id: audit.boot_id, session_id: session, mission_id: mission,
    client_id_sha256: "8765abcd".repeat(8) });
  Object.assign(records.at(-2), {
    outcome: "http_refusal", http_status: 429, error_code: "request_limit",
    client_id_sha256: null, provider: null,
  });
  Object.assign(records.at(-1), {
    tool_name: "fixture-tool-21<&>",
    outcome: "jsonrpc_error",
    error_code: -32602,
  });
  const nextRefresh = ui.runTimer(3000);
  await ui.settle(ui.pending("get_diagnostics"), {
    oauthKeystore: "Protected", mcpBrowserProfiles: [{}], mcpRequestAudit: { ...audit, records },
  });
  await ui.settle(ui.pending("get_skills_overview"), { skills: [{ name: "fixture-skill" }] });
  await nextRefresh;
  assert.match(box.innerHTML, /fixture-skill/);
  assert.match(box.innerHTML, /<dt>Boot ID<\/dt><dd>abcdef01<\/dd>/);
  assert.match(box.innerHTML, /<dt>Records kept<\/dt><dd>21<\/dd>/);
  assert.match(box.innerHTML, /<dt>In flight<\/dt><dd>2<\/dd>/);
  assert.match(box.innerHTML, /<dt>Evicted<\/dt><dd>3 verified, 4 unverified<\/dd>/);
  assert.deepEqual([...box.innerHTML.matchAll(/fixture-tool-(\d+)/g)].map((match) => Number(match[1])),
    Array.from({ length: 20 }, (_, index) => 21 - index));
  assert.match(box.innerHTML, /<strong>tools\/call<\/strong> <code>fixture-tool-21&lt;&amp;&gt;<\/code> <span class="pill warn">jsonrpc_error<\/span><\/div><div class="audit-meta">2025-01-01T00:00:00\.000Z · HTTP 200 · error -32602 · 0 ms · gemini · client 1234abcd<\/div>/);
  assert.match(box.innerHTML, /<code>fixture-tool-20<\/code> <span class="pill warn">http_refusal<\/span><\/div><div class="audit-meta">2025-01-01T00:00:00\.000Z · HTTP 429 · error request_limit · 0 ms · Unverified<\/div>/);
  assert.match(box.innerHTML, /<code>fixture-tool-19<\/code> <span class="pill ok">success<\/span>/);
  for (const ref of [requestKey, mission, session, "client 8765abcd"]) assert.ok(box.innerHTML.includes(ref), ref);
  assert.doesNotMatch(box.innerHTML, /No requests recorded|fixture-tool-21<|1234abcd1234abcd/);

  const malformedRefresh = ui.runTimer(3000);
  await ui.settle(ui.pending("get_diagnostics"), {
    oauthKeystore: "Protected",
    mcpBrowserProfiles: [{}],
    mcpRequestAudit: {
      boot_id: 7,
      records: [null, { timestamp_unix_ms: 9e20, method: "ping", client_id_sha256: 5, duration_ms: "x" }],
    },
  });
  await ui.settle(ui.pending("get_skills_overview"), { skills: [{ name: "fixture-skill" }] });
  await malformedRefresh;
  assert.match(box.innerHTML, /fixture-skill/);
  assert.match(box.innerHTML, /<dt>Boot ID<\/dt><dd>-<\/dd><dt>Records kept<\/dt><dd>1<\/dd>/);
  assert.match(box.innerHTML, /<strong>ping<\/strong> <span class="pill">-<\/span><\/div><div class="audit-meta">- · HTTP - · Unverified<\/div>/);
  await ui.select("[data-back]")[0].fire("click");
  assert.equal(ui.timer(3000), undefined);
});

test("Mission handoff button is gated by a backend member grant and copies only its authorized result", async () => {
  const ui = await ready();
  const mid = "mis_" + "a".repeat(32);
  const snapshot = (grant) => ({ configured: true, exists: true, missions: [
    { mission_id: mid, revision: 8, status: "active", goal: "Private goal", ...(grant === undefined ? {} : {copy_handoff: grant}) }
  ], task_rooms: [] });
  await ui.el("missionsNavBtn").fire("click");
  await ui.settle(ui.pending("get_sessions"), { available:true, totals:{live:0}, sessions:[], earlier:[] });
  await ui.settle(ui.pending("get_missions_snapshot"), snapshot(undefined));
  assert.equal(ui.select("[data-copy-handoff]").length, 0, "legacy snapshot grants nothing");
  await ui.el("refreshMissionsBtn").fire("click");
  await ui.settle(ui.pending("get_sessions"), {available:true, totals:{live:0}, sessions:[], earlier:[]});
  await ui.settle(ui.pending("get_missions_snapshot"), snapshot(true));
  const button=ui.el("missionsBody").querySelector("[data-copy-handoff]");
  assert.ok(button);
  const copy=button.fire("click");
  const call=ui.pending("get_mission_handoff");
  assert.deepEqual(JSON.parse(JSON.stringify(call.args)),{missionId:mid,revision:8});
  await ui.settle(call,{handoff:"Safe handoff only",truncated:false,max_bytes:4096});
  await copy;
  assert.deepEqual(ui.clipboard,["Safe handoff only"]);
  const revoked=button.fire("click");
  await ui.settle(ui.pending("get_mission_handoff"),new Error("HANDOFF_NOT_AUTHORIZED"),true);
  await revoked;
  assert.deepEqual(ui.clipboard,["Safe handoff only"]);
  await ui.el("refreshMissionsBtn").fire("click");
  await ui.settle(ui.pending("get_sessions"),{available:true,totals:{live:0},sessions:[],earlier:[]});
  await ui.settle(ui.pending("get_missions_snapshot"),snapshot(false));
  assert.equal(ui.select("[data-copy-handoff]").length,0);
  assert.match(ui.el("missionsBody").innerHTML, /disabled[^>]*>Copy handoff/);
  assert.match(ui.el("missionsBody").innerHTML, /handoff: desktop-copy/);
});

test("Session detail handoff uses only the backend permission and discards a reply after navigation", async () => {
  const ui=await ready();
  const mid="mis_"+"b".repeat(32);
  const snapshot=(grant)=>({available:true,totals:{live:1},sessions:[
    {sessionId:"s1",provider:"chatgpt",live:true,contexts:[
      {contextId:"ctx_"+"a".repeat(32),missions:[
        {missionId:mid,revision:9,goal:"Private",status:"active",copyHandoff:grant}
      ]}
    ],commands:[],toolCalls:[]}
  ],earlier:[]});
  await ui.el("missionsNavBtn").fire("click");
  await ui.settle(ui.pending("get_missions_snapshot"),{configured:true,exists:true,missions:[],task_rooms:[]});
  await ui.settle(ui.pending("get_sessions"),snapshot(false));
  const row=ui.el("sessionsBody").querySelector("[data-session]");
  await ui.el("sessionsBody").fire("click",row);
  assert.equal(ui.el("sessionBody").querySelectorAll("[data-copy-handoff]").length,0);
  await ui.settle(ui.pending("get_sessions"),snapshot(true));
  const button=ui.el("sessionBody").querySelector("[data-copy-handoff]");
  assert.ok(button);
  const copy=button.fire("click");
  const call=ui.pending("get_mission_handoff");
  assert.deepEqual(JSON.parse(JSON.stringify(call.args)),{missionId:mid,revision:9});
  await ui.el("sessionBackBtn").fire("click");
  await ui.settle(call,{handoff:"Obsolete",truncated:false,max_bytes:4096});
  await copy;
  assert.deepEqual(ui.clipboard,[]);
});

test("extension Test button probes enabled servers and stays disabled when off or detached", async () => {
  const data = extensionPanel(null, {
    servers: [
      { id: "enabled_srv", enabled: true, endpoint: "https://mcp.example.invalid/api" },
      { id: "disabled_srv", enabled: false, endpoint: "https://off.example.invalid/api" },
    ],
    requests: [],
  });
  const ui = await ready(data);
  await showApprovals(ui, data);
  const testEnabled = ui.select('[data-ext-test="enabled_srv"]')[0];
  const testDisabled = ui.select('[data-ext-test="disabled_srv"]')[0];
  assert.ok(testEnabled && testDisabled);
  assert.equal(testEnabled.disabled, false);
  assert.equal(testDisabled.disabled, true);

  await testDisabled.fire("click");
  assert.equal(ui.calls.filter((call) => call.command === "test_extension_connection").length, 0);

  const probe = testEnabled.fire("click");
  const pending = ui.pending("test_extension_connection");
  assert.equal(pending.args.server, "enabled_srv");
  await ui.settle(pending, {
    ok: true,
    status: "ok",
    latency_ms: 14,
    protocol_version: "2026-07-28",
  });
  await ui.settle(ui.pending("get_oauth_pending"), { configured: true, pending: [] });
  await ui.settle(ui.pending("get_panel_state"), data);
  await probe;
  assert.match(ui.el("toast").textContent, /enabled_srv connected \(14 ms\)/);
  assert.match(ui.el("approvalsBody").innerHTML, /Check OK · 14 ms · 2026-07-28/);
});

test("settings diagnostics renders extension server status states and escapes values", async () => {
  const ui = await ready();
  await ui.el("settingsNavBtn").fire("click");
  await ui.settle(ui.pending("get_diagnostics"), {
    oauthKeystore: "Protected",
    mcpBrowserProfiles: [],
    extensionStatus: {
      tracked_servers: 2,
      slow_threshold_ms: 2000,
      servers: [
        { server: "docs_srv", state: "ready", last_latency_ms: 19, pool_idle_sessions: 1 },
        { server: "bad<srv>", state: "error", last_error_class: "timeout<&>", last_latency_ms: 2500, pool_idle_sessions: 0 },
      ],
    },
  });
  await ui.settle(ui.pending("get_skills_overview"), { skills: [] });
  const html = ui.el("skillsAndDiagBox").innerHTML;
  assert.match(html, /Extension servers/);
  assert.match(html, /<code>docs_srv<\/code> <span class="pill pill-ok">ready<\/span>/);
  assert.match(html, /19 ms · pool 1 idle/);
  assert.match(html, /<code>bad&lt;srv&gt;<\/code> <span class="pill pill-warn">error<\/span>/);
  assert.match(html, /2500 ms · error timeout&lt;&amp;&gt; · pool 0 idle/);
  assert.doesNotMatch(html, /<srv>|timeout<&>/);
});

test("extension Reload button invokes reload_extensions and resets stale probes", async () => {
  const data = extensionPanel(null, {
    servers: [{ id: "enabled_srv", enabled: true, endpoint: "https://mcp.example.invalid/api" }],
    requests: [],
  });
  const ui = await ready(data);
  await showApprovals(ui, data);
  const reloadBtn = ui.select("[data-ext-reload]")[0];
  assert.ok(reloadBtn);
  assert.equal(reloadBtn.disabled, false);

  const reload = reloadBtn.fire("click");
  await ui.settle(ui.pending("reload_extensions"), {
    ok: true,
    generation: 2,
    server_count: 1,
  });
  await ui.settle(ui.pending("get_oauth_pending"), { configured: true, pending: [] });
  await ui.settle(ui.pending("get_panel_state"), data);
  await reload;
  assert.match(ui.el("toast").textContent, /Extensions reloaded \(1 server\(s\) · gen 2\)/);
});

test("extension Check OK clears when server becomes disabled or config changes, and diagnostics shows disabled", async () => {
  const shaOne = "11".repeat(32);
  const shaTwo = "22".repeat(32);
  const dataOne = extensionPanel(null, {
    generation: 1,
    servers: [
      { id: "srv_alpha", enabled: true, endpoint: "https://one.example.invalid/mcp", config_sha256: shaOne },
    ],
    requests: [],
  });
  const ui = await ready(dataOne);
  await showApprovals(ui, dataOne);

  const probe = ui.select('[data-ext-test="srv_alpha"]')[0].fire("click");
  await ui.settle(ui.pending("test_extension_connection"), {
    ok: true,
    status: "ok",
    latency_ms: 12,
    protocol_version: "2026-07-28",
    config_sha256: shaOne,
    generation: 1,
  });
  await ui.settle(ui.pending("get_oauth_pending"), { configured: true, pending: [] });
  await ui.settle(ui.pending("get_panel_state"), dataOne);
  await probe;
  assert.match(ui.el("approvalsBody").innerHTML, /Check OK · 12 ms/);

  // 1. Server disabled -> Check OK must disappear immediately on approvals refresh.
  const dataDisabled = extensionPanel(null, {
    generation: 2,
    servers: [
      { id: "srv_alpha", enabled: false, endpoint: "https://one.example.invalid/mcp", config_sha256: shaOne },
    ],
    requests: [],
  });
  const refreshDisabled = ui.el("refreshApprovalsBtn").fire("click");
  await ui.settle(ui.pending("get_oauth_pending"), { configured: true, pending: [] });
  await ui.settle(ui.pending("get_panel_state"), dataDisabled);
  await refreshDisabled;
  assert.doesNotMatch(ui.el("approvalsBody").innerHTML, /Check OK/);

  // 2. Re-enable with shaOne, probe OK, then replace config with shaTwo -> Check OK clears.
  const refreshOne = ui.el("refreshApprovalsBtn").fire("click");
  await ui.settle(ui.pending("get_oauth_pending"), { configured: true, pending: [] });
  await ui.settle(ui.pending("get_panel_state"), dataOne);
  await refreshOne;
  const probe2 = ui.select('[data-ext-test="srv_alpha"]')[0].fire("click");
  await ui.settle(ui.pending("test_extension_connection"), {
    ok: true,
    status: "ok",
    latency_ms: 15,
    config_sha256: shaOne,
    generation: 1,
  });
  await ui.settle(ui.pending("get_oauth_pending"), { configured: true, pending: [] });
  await ui.settle(ui.pending("get_panel_state"), dataOne);
  await probe2;
  assert.match(ui.el("approvalsBody").innerHTML, /Check OK · 15 ms/);

  const dataReplaced = extensionPanel(null, {
    generation: 3,
    servers: [
      { id: "srv_alpha", enabled: true, endpoint: "https://two.example.invalid/mcp", config_sha256: shaTwo },
    ],
    requests: [],
  });
  const refreshReplaced = ui.el("refreshApprovalsBtn").fire("click");
  await ui.settle(ui.pending("get_oauth_pending"), { configured: true, pending: [] });
  await ui.settle(ui.pending("get_panel_state"), dataReplaced);
  await refreshReplaced;
  assert.doesNotMatch(ui.el("approvalsBody").innerHTML, /Check OK/);

  // 3. Diagnostics renders disabled pill with zero stale latency/pool metrics.
  await ui.el("settingsNavBtn").fire("click");
  await ui.settle(ui.pending("get_diagnostics"), {
    oauthKeystore: "Protected",
    mcpBrowserProfiles: [],
    extensionStatus: {
      tracked_servers: 1,
      slow_threshold_ms: 2000,
      servers: [
        { server: "srv_alpha", enabled: false, state: "disabled", last_latency_ms: 99, pool_idle_sessions: 3 },
      ],
    },
  });
  await ui.settle(ui.pending("get_skills_overview"), { skills: [] });
  const diagHtml = ui.el("skillsAndDiagBox").innerHTML;
  assert.match(diagHtml, /<code>srv_alpha<\/code> <span class="pill">disabled<\/span>/);
  assert.doesNotMatch(diagHtml, /99 ms|pool 3 idle|pill-ok|pill-warn/);
});

test("late extension Test response from old generation or replaced config is discarded", async () => {
  const shaOne = "33".repeat(32);
  const shaTwo = "44".repeat(32);
  const dataOne = extensionPanel(null, {
    generation: 1,
    servers: [
      { id: "srv_late", enabled: true, endpoint: "https://one.example.invalid/mcp", config_sha256: shaOne },
    ],
    requests: [],
  });
  const ui = await ready(dataOne);
  await showApprovals(ui, dataOne);

  // 1. Start probe on generation 1 / shaOne, then transition authority to generation 2 / shaTwo while in flight.
  const lateProbe = ui.select('[data-ext-test="srv_late"]')[0].fire("click");
  const pendingTest = ui.pending("test_extension_connection");

  const dataTwo = extensionPanel(null, {
    generation: 2,
    servers: [
      { id: "srv_late", enabled: true, endpoint: "https://two.example.invalid/mcp", config_sha256: shaTwo },
    ],
    requests: [],
  });
  await ui.emit("workstation-state", dataTwo);

  // Now the late response for gen 1 / shaOne arrives: it must be ignored completely.
  await ui.settle(pendingTest, {
    ok: true,
    status: "ok",
    latency_ms: 7,
    protocol_version: "2026-07-28",
    config_sha256: shaOne,
    generation: 1,
  });
  await ui.settle(ui.pending("get_oauth_pending"), { configured: true, pending: [] });
  await ui.settle(ui.pending("get_panel_state"), dataTwo);
  await lateProbe;

  assert.doesNotMatch(ui.el("approvalsBody").innerHTML, /Check OK/);
  assert.doesNotMatch(ui.el("toast").textContent, /srv_late connected/);

  // 2. Start probe on generation 2 / shaTwo, then disable server while in flight -> late response discarded.
  const lateProbeDisabled = ui.select('[data-ext-test="srv_late"]')[0].fire("click");
  const pendingTestDisabled = ui.pending("test_extension_connection");

  const dataDisabled = extensionPanel(null, {
    generation: 3,
    servers: [
      { id: "srv_late", enabled: false, endpoint: "https://two.example.invalid/mcp", config_sha256: shaTwo },
    ],
    requests: [],
  });
  await ui.emit("workstation-state", dataDisabled);

  await ui.settle(pendingTestDisabled, {
    ok: true,
    status: "ok",
    latency_ms: 9,
    protocol_version: "2026-07-28",
    config_sha256: shaTwo,
    generation: 2,
  });
  await ui.settle(ui.pending("get_oauth_pending"), { configured: true, pending: [] });
  await ui.settle(ui.pending("get_panel_state"), dataDisabled);
  await lateProbeDisabled;

  assert.doesNotMatch(ui.el("approvalsBody").innerHTML, /Check OK/);
  assert.doesNotMatch(ui.el("toast").textContent, /srv_late connected/);
});

test("local reviews bind preparation and stop to the displayed native generation, revision and run", async () => {
  const ui = await ready(nativePanel("full-control", 8));
  const body = ui.el("automationBody");
  const button = () => body.querySelector("[data-local-review]");
  const snap = (row, generation = 8, launch_available = true) => ({
    available: true, emergency_stop: false, local_agents: { generation, launch_available,
      maintenance: { definitions: [{ name: "review", mission_id: "m", subtask_id: "t", ...row }] } },
  });
  await ui.el("missionsNavBtn").fire("click");
  await ui.settle(ui.pending("get_automation_snapshot"), snap({ prepare_revision: 5 }));
  const first = button();
  const run_id = "b".repeat(32);
  async function apply(payload, next) {
    assert.equal(button().disabled, false);
    const click = button().fire("click");
    const request = ui.pending("local_agent_action");
    assert.deepEqual(JSON.parse(JSON.stringify(request.args)), {
      generation: 8, payload: { definition: "review", ...payload },
    });
    assert.equal(button().disabled, true);
    await ui.settle(request, next);
    await click;
  }
  await apply({ action: "prepare", if_revision: 5 }, snap({ context_id: "ctx<1>", membership: "invited" }));
  assert.match(body.innerHTML, /ctx&lt;1&gt;/);
  await first.fire("click");
  await apply({ action: "attach" }, snap({ membership: "attached", can_start: true }));
  await apply({ action: "start" }, snap({ run: { run_id, state: "idle", activity_age_ms: 60000 } }, 8, false));
  assert.match(body.innerHTML, /idle/);
  await apply({ action: "stop", run_id }, snap({ prepare_revision: 6 }, 9));
  assert.equal(button(), null, "replacement generation cannot reuse a stale control");
  assert.equal(ui.calls.filter(c => c.command === "local_agent_action").length, 4);
});

test("native platform refusal is generation-bound and leaves emergency stop available", async () => {
  for (const generation of [8, 9]) {
    const ui = await ready(nativePanel("full-control", 8));
    await ui.el("missionsNavBtn").fire("click");
    await ui.settle(ui.pending("get_automation_snapshot"), {
      available: true, emergency_stop: false,
      local_agents: { generation, launch_available: false, launch_reason: "AGENT_PLATFORM_UNQUALIFIED" },
    });
    const body = ui.el("automationBody");
    assert.equal(body.innerHTML.includes("AGENT_PLATFORM_UNQUALIFIED"), generation === 8);
    assert.equal(body.querySelector("[data-local-review]"), null);
    assert.equal(body.querySelector("[data-automation-emergency]").disabled, false);
  }
});

test("Schedules panel renders escaped schedules, bounded loop events, and actions", async () => {
  const ui = await ready(panel("workspace-write"));
  const initialSnap = {
    available: true,
    configured: true,
    emergency_stop: false,
    max_concurrent: 2,
    active_count: 0,
    schedules: [
      {
        id: "repo-hygiene",
        label: "Hygiene <script>",
        enabled: true,
        definition: "maint",
        definition_approved: true,
        profile: "workspace-write",
        profile_allowed: true,
        rule_summary: "every 30m",
        running: false,
        last_result: { status: "stopped", reason: "approval_required", iterations: 1 },
        recent_events: [
          { iteration: 1, timestamp_utc: "2026-11-27T00:00:00Z", outcome: "approval_required", stop_reason: "approval_required", completed_delta: 0 },
        ],
      },
      {
        id: "blocked-sched",
        label: "Unapproved",
        enabled: false,
        definition: "unknown",
        definition_approved: false,
        profile: "workspace-write",
        profile_allowed: true,
        rule_summary: "daily 03:00 UTC",
        running: false,
        last_result: null,
        recent_events: [],
      },
    ],
    recent_loops: [],
  };

  initialSnap.schedules[0].label += " <ScRiPt> <SCRIPT>";
  await ui.el("missionsNavBtn").fire("click");
  await ui.settle(ui.pending("get_automation_snapshot"), initialSnap);
  const body = ui.el("automationBody");
  assert.ok(body.innerHTML.includes("Hygiene &lt;script&gt; &lt;ScRiPt&gt; &lt;SCRIPT&gt;"));
  assert.doesNotMatch(body.innerHTML, /<script\b/i);
  assert.match(body.innerHTML, /approval_required/);

  const toggleBtn = body.querySelectorAll("[data-schedule-toggle]").find((b) => b.getAttribute("data-schedule-id") === "repo-hygiene");
  const runApproved = body.querySelectorAll("[data-schedule-run]").find((b) => b.getAttribute("data-schedule-id") === "repo-hygiene");
  const runUnapproved = body.querySelectorAll("[data-schedule-run]").find((b) => b.getAttribute("data-schedule-id") === "blocked-sched");
  assert.equal(toggleBtn.disabled, false);
  assert.equal(runApproved.disabled, false);
  assert.equal(runUnapproved.disabled, true, "unapproved definitions cannot be manually run");

  // Disable schedule action sends exact IPC args and updates UI
  const toggleCall = toggleBtn.fire("click");
  const action1 = ui.pending("run_automation_action");
  assert.deepEqual(JSON.parse(JSON.stringify(action1.args)), { action: "disable", scheduleId: "repo-hygiene" });
  const disabledSnap = structuredClone(initialSnap);
  disabledSnap.schedules[0].enabled = false;
  await ui.settle(action1, disabledSnap);
  await toggleCall;
  assert.match(ui.el("automationBody").innerHTML, />Disabled</);

  // Manual run now
  const runBtn = ui.el("automationBody").querySelectorAll("[data-schedule-run]").find((b) => b.getAttribute("data-schedule-id") === "repo-hygiene");
  const runCall = runBtn.fire("click");
  const action2 = ui.pending("run_automation_action");
  assert.deepEqual(JSON.parse(JSON.stringify(action2.args)), { action: "run_now", scheduleId: "repo-hygiene" });
  await ui.settle(action2, initialSnap);
  await runCall;

  // Emergency stop disables Run now across all schedules
  const emBtn = ui.el("automationBody").querySelector("[data-automation-emergency]");
  const emCall = emBtn.fire("click");
  const action3 = ui.pending("run_automation_action");
  assert.deepEqual(JSON.parse(JSON.stringify(action3.args)), { action: "emergency_stop", scheduleId: null });
  const stoppedSnap = structuredClone(initialSnap);
  stoppedSnap.emergency_stop = true;
  await ui.settle(action3, stoppedSnap);
  await emCall;
  assert.match(ui.el("automationBody").innerHTML, /Emergency stop/);
  assert.ok(ui.el("automationBody").querySelectorAll("[data-schedule-run]").every((b) => b.disabled));

  // Session detail renders bounded loop history when present
  await ui.settle(ui.pending("get_sessions"), {
    available: true,
    sessions: [{ sessionId: "s1", provider: "chatgpt", lastSeen: "2026-11-27T00:00:00Z", live: true,
      contexts: [{ missions: [{ missionId: "mis_00000000000000000000000000000001" }] }], commands: [], toolCalls: [] }],
    earlier: [],
    automationLoops: [
      { missionId: "other-session-mission", stopReason: "completed", events: [] },
      {
        missionId: "mis_00000000000000000000000000000001",
        stopReason: "completed",
        events: [{ iteration: 1, timestamp_utc: "2026-11-27T00:00:00Z", outcome: "completed:step", stop_reason: "completed", completed_delta: 1 }],
      },
    ],
  });
  const sessionsList = ui.el("sessionsBody");
  const sessionRow = sessionsList.querySelector('[data-session="s:s1"]');
  sessionsList.listeners.get("click")[0]({ target: { closest: selector => matches(sessionRow, selector) ? sessionRow : null } });
  assert.match(ui.el("sessionBody").innerHTML, /Loop history/);
  assert.doesNotMatch(ui.el("sessionBody").innerHTML, /other-session-mission/);
  assert.match(ui.el("sessionBody").innerHTML, /mis_00000000000000000000000000000001/);
});

function emergencyFixture() {
  return {
    available: true, configured: true, emergency_stop: false,
    max_concurrent: 1, active_count: 0, recent_loops: [],
    schedules: [{ id: "fixture", enabled: true, definition: "maint", running: false,
      profile: "workspace-write", definition_approved: true, profile_allowed: true }],
  };
}

test("Emergency stop remains clickable during an unresolved run and rejects its stale reply", async () => {
  const ui = await ready(nativePanel("workspace-write"));
  const initial = emergencyFixture();
  await ui.el("missionsNavBtn").fire("click");
  await ui.settle(ui.pending("get_automation_snapshot"), initial);
  const body = ui.el("automationBody");
  const run = body.querySelector("[data-schedule-run]");
  const emergency = body.querySelector('[data-automation-emergency="emergency_stop"]');
  const running = run.fire("click");
  const pendingRun = ui.pending("run_automation_action");
  assert.equal(pendingRun.args.action, "run_now");
  assert.equal(run.disabled, true);
  assert.equal(body.querySelector("[data-schedule-toggle]").disabled, true);
  assert.equal(emergency.disabled, false, "Stop must remain a real clickable button");

  const stopping = emergency.fire("click");
  const pendingStop = ui.calls.find(call => call.command === "run_automation_action" && call !== pendingRun);
  assert.ok(pendingStop, "Stop must be sent before Run now resolves");
  assert.deepEqual(JSON.parse(JSON.stringify(pendingStop.args)), { action: "emergency_stop", scheduleId: null });
  assert.equal(pendingRun.settled, false);
  assert.equal(emergency.disabled, true);
  await emergency.fire("click");
  await ui.el("refreshMissionsBtn").fire("click");
  assert.equal(ui.calls.filter(call => call.command === "run_automation_action").length, 2);
  assert.equal(ui.calls.filter(call => call.command === "get_automation_snapshot").length, 1);

  const stopped = { ...initial, emergency_stop: true };
  await ui.settle(pendingStop, stopped);
  await stopping;
  const resume = body.querySelector('[data-automation-emergency="resume_schedules"]');
  assert.ok(resume);
  assert.equal(resume.disabled, true, "Do not resume while the earlier run is still pending");
  assert.equal(body.querySelector("[data-schedule-run]").disabled, true);
  await emergency.fire("click");
  await resume.fire("click");
  assert.equal(ui.calls.filter(call => call.command === "run_automation_action").length, 2);

  // An earlier response reporting Ready must not undo the confirmed stop.
  await ui.settle(pendingRun, initial);
  await running;
  assert.equal(body.querySelector("[data-schedule-run]").disabled, true);
  assert.equal(resume.disabled, false);
  await ui.settle(ui.pending("get_automation_snapshot"), stopped);
  assert.equal(body.querySelector("[data-schedule-run]").disabled, true);
  const resuming = body.querySelector('[data-automation-emergency="resume_schedules"]').fire("click");
  const pendingResume = ui.pending("run_automation_action");
  assert.equal(pendingResume.args.action, "resume_schedules");
  await ui.settle(pendingResume, initial);
  await resuming;
  assert.equal(body.querySelector("[data-schedule-run]").disabled, false);
});

test("A failed emergency request can be retried during a run after navigating away and back", async () => {
  const ui = await ready(panel("workspace-write"));
  const initial = emergencyFixture();
  await ui.el("missionsNavBtn").fire("click");
  await ui.settle(ui.pending("get_automation_snapshot"), initial);
  const body = ui.el("automationBody");
  const running = body.querySelector("[data-schedule-run]").fire("click");
  const pendingRun = ui.pending("run_automation_action");
  const emergency = body.querySelector('[data-automation-emergency="emergency_stop"]');
  const stopping = emergency.fire("click");
  const pendingStop = ui.calls.find(call => call.command === "run_automation_action" && call !== pendingRun);

  await ui.select("[data-back]")[0].fire("click");
  await ui.el("missionsNavBtn").fire("click");
  assert.equal(emergency.disabled, true);
  await ui.settle(pendingStop, "Stop reply unavailable", true);
  await stopping;
  assert.doesNotMatch(ui.el("toast").textContent, /Stop reply unavailable/);
  assert.equal(emergency.disabled, false);
  assert.equal(body.querySelector("[data-schedule-run]").disabled, true);
  const retry = emergency.fire("click");
  const pendingRetry = ui.calls.find(call => call.command === "run_automation_action"
    && call !== pendingRun && !call.settled);
  assert.equal(pendingRetry.args.action, "emergency_stop");
  const stopped = { ...initial, emergency_stop: true };
  await ui.settle(pendingRun, initial);
  await running;
  assert.equal(emergency.disabled, true, "The independent stop remains pending");
  await ui.settle(pendingRetry, stopped);
  await retry;
  assert.equal(body.querySelector("[data-schedule-run]").disabled, true);
  assert.equal(body.querySelector('[data-automation-emergency="resume_schedules"]').disabled, false);
});

test("A replaced native workstation discards old schedule callbacks and detached buttons", async () => {
  const ui = await ready(nativePanel("workspace-write", 1));
  const initial = emergencyFixture();
  await ui.el("missionsNavBtn").fire("click");
  await ui.settle(ui.pending("get_automation_snapshot"), initial);
  const body = ui.el("automationBody");
  const oldRun = body.querySelector("[data-schedule-run]").fire("click");
  const pendingOldRun = ui.pending("run_automation_action");
  const oldButton = body.querySelector('[data-automation-emergency="emergency_stop"]');
  const oldStop = oldButton.fire("click");
  const pendingOldStop = ui.calls.find(call => call.command === "run_automation_action" && call !== pendingOldRun);

  const replacement = nativePanel("workspace-write", 2);
  await ui.emit("workstation-state", replacement);
  assert.equal(body.querySelector("[data-automation-emergency]"), null);
  await ui.settle(ui.pending("get_panel_state"), replacement);
  await ui.settle(ui.pending("get_automation_snapshot"), initial);
  const currentButton = body.querySelector('[data-automation-emergency="emergency_stop"]');
  const currentRun = body.querySelector("[data-schedule-run]").fire("click");
  const pendingCurrentRun = ui.calls.filter(call => call.command === "run_automation_action").at(-1);
  const currentStop = currentButton.fire("click");
  const pendingCurrentStop = ui.calls.filter(call => call.command === "run_automation_action").at(-1);
  assert.notEqual(pendingCurrentStop, pendingCurrentRun);

  await ui.settle(pendingOldStop, { ...initial, emergency_stop: true });
  await oldStop;
  await ui.settle(pendingOldRun, initial);
  await oldRun;
  assert.equal(body.querySelector('[data-automation-emergency="resume_schedules"]'), null);
  assert.equal(currentButton.disabled, true);
  assert.equal(body.querySelector("[data-schedule-run]").disabled, true);
  await oldButton.fire("click");
  assert.equal(ui.calls.filter(call => call.command === "run_automation_action").length, 4);

  await ui.settle(pendingCurrentRun, initial);
  await currentRun;
  await ui.settle(pendingCurrentStop, { ...initial, emergency_stop: true });
  await currentStop;
  assert.equal(body.querySelector('[data-automation-emergency="resume_schedules"]').disabled, false);
  assert.equal(body.querySelector("[data-schedule-run]").disabled, true);
});

test("Changes page escapes untrusted Git metadata and disables write actions in read-only mode", async () => {
  const ui = await ready();
  await ui.el("changesNavBtn").fire("click");
  await ui.settle(ui.pending("get_git_overview"), {
    ok: true,
    can_write: false,
    branch: "feat/<img src=x>",
    head_short: "7a368fa",
    gh_available: false,
    changes: [
      {
        path: "src/<script>.js",
        index_status: " ",
        worktree_status: "M",
        staged: false,
        unstaged: true,
        untracked: false,
        sensitive: false,
        attribution: { provider: "gemini", tool_name: "desktop_write_file", mission_id: "mis_" + "a".repeat(32) },
      },
      {
        path: "src/app.js",
        index_status: " ",
        worktree_status: "M",
        staged: false,
        unstaged: true,
        untracked: false,
        sensitive: false,
      },
    ],
    checkpoints: [{ id: "100-abcd", kind: "pre-agent", label: "<b>Before</b>", created_at: "2026-11-27T00:00:00Z" }],
  });
  const html = ui.el("changesBody").innerHTML;
  assert.match(html, /&lt;img src=x&gt;/);
  assert.match(html, /&lt;script&gt;\.js/);
  assert.match(html, /data-git-diff="src\/&lt;script&gt;\.js"/);
  assert.match(html, /&lt;b&gt;Before&lt;\/b&gt;/);
  assert.ok(!html.includes("<script>"));
  assert.equal(ui.select('[id="gitCreateCpBtn"]')[0].disabled, true);
  assert.equal(ui.select('[id="gitCommitBtn"]')[0].disabled, true);
  assert.equal(ui.select('[id="gitPushBtn"]')[0].disabled, true);
  assert.equal(ui.select('[id="gitPrBtn"]')[0].disabled, true);
  assert.equal(ui.select("[data-git-stage]")[0].disabled, true);

  // Read-only diff view works and escapes HTML safely.
  const diffClick = ui.select('[data-git-diff="src/app.js"]')[0].fire("click");
  const diffCall = ui.pending("get_git_diff");
  assert.equal(diffCall.args.path, "src/app.js");
  await ui.settle(diffCall, { path: "src/app.js", staged: false, diff: "+<b>hi</b>", redacted: true, truncated: false, binary: false });
  await diffClick;
  assert.match(ui.el("changesBody").innerHTML, /\+&lt;b&gt;hi&lt;\/b&gt;/);
  assert.match(ui.el("changesBody").innerHTML, /Secret patterns redacted/);

  // Read-only restore preview inspects files but keeps restore confirmation disabled.
  const prevClick = ui.select('[data-git-restore="100-abcd"]')[0].fire("click");
  await ui.settle(ui.pending("preview_git_restore"), {
    ok: true,
    checkpoint: { id: "100-abcd", label: "Before" },
    files: [{ path: "src/<script>.js", action: "restore" }],
    exact_files: ["src/<script>.js"],
    preview_fingerprint: gitReceipt("a"),
  });
  await prevClick;
  assert.equal(ui.el("restoreModal").open, true);
  await ui.el("restoreModal").fire("cancel");
  assert.equal(ui.el("restoreModal").open, false);
  assert.equal(ui.calls.filter(c => c.command === "apply_git_restore").length, 0);
  assert.equal(ui.el("restoreConfirmCheck").disabled, true);
  assert.equal(ui.el("restoreConfirmBtn").disabled, true);
});

test("Changes page requires exact preview confirmation before applying restore and gates PR on gh", async () => {
  const ui = await ready(panel("workspace-write"));
  await ui.el("changesNavBtn").fire("click");
  await ui.settle(ui.pending("get_git_overview"), {
    ok: true,
    can_write: true,
    branch: "main",
    head_short: "7a368fa",
    gh_available: true,
    changes: [{ path: "app.txt", index_status: " ", worktree_status: "M", staged: false, unstaged: true, untracked: false, sensitive: false }],
    checkpoints: [{ id: "200-beef", kind: "manual", label: "Safe point", created_at: "2026-11-27T00:00:00Z" }],
  });
  assert.equal(ui.el("changesBadge").textContent, "1");
  assert.equal(ui.select('[id="gitCreateCpBtn"]')[0].disabled, false);
  assert.equal(ui.select('[id="gitPrBtn"]')[0].disabled, false);

  const prev = ui.select('[data-git-restore="200-beef"]')[0].fire("click");
  await ui.settle(ui.pending("preview_git_restore"), {
    ok: true,
    checkpoint: { id: "200-beef", label: "Safe point" },
    files: [{ path: "app.txt", action: "restore" }],
    exact_files: ["app.txt"],
    preview_fingerprint: gitReceipt("b"),
  });
  await prev;
  assert.equal(ui.el("restoreConfirmBtn").disabled, true);
  await ui.el("restoreConfirmBtn").fire("click");
  assert.equal(ui.calls.filter((c) => c.command === "apply_git_restore").length, 0);

  ui.el("restoreConfirmCheck").checked = true;
  await ui.el("restoreConfirmCheck").fire("change");
  assert.equal(ui.el("restoreConfirmBtn").disabled, false);

  const apply = ui.el("restoreConfirmBtn").fire("click");
  const applyCall = ui.pending("apply_git_restore");
  assert.equal(ui.el("restoreModal").open, false);
  assert.equal(ui.el("gitRestoreStatus").hidden, false);
  await ui.el("restoreCancelBtn").fire("click");
  assert.equal(ui.calls.filter(c => c.command === "apply_git_restore").length, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(applyCall.args)), {
    checkpointId: "200-beef",
    paths: null,
    confirmedFiles: ["app.txt"],
    confirm: "RESTORE",
    previewFingerprint: gitReceipt("b"),
    repositoryIdentity: gitIdentity,
  });
  await ui.settle(applyCall, { ok: true, backup_checkpoint: { id: "201-cafe" } });
  await ui.settle(ui.pending("get_git_overview"), {
    ok: true, can_write: true, branch: "main", head_short: "7a368fa", gh_available: true,
    changes: [], checkpoints: [{ id: "201-cafe", kind: "pre-restore", label: "Before restore", created_at: "2026-11-27T00:00:01Z" }],
  });
  await apply;
  assert.equal(ui.el("restoreModal").open, false);
  assert.equal(ui.el("gitRestoreStatus").hidden, true);
  assert.match(ui.el("toast").textContent, /201-cafe/);
});

test("Changes page refuses a restore preview blocked by the existing-file ownership platform", async () => {
  const ui = await ready(panel("workspace-write"));
  await ui.el("changesNavBtn").fire("click");
  await ui.settle(ui.pending("get_git_overview"), {
    ok: true, can_write: true, branch: "main", gh_available: true,
    changes: [], checkpoints: [{ id: "200-beef", kind: "manual", label: "Safe point" }],
  });
  const click = ui.select('[data-git-restore="200-beef"]')[0].fire("click");
  await ui.settle(ui.pending("preview_git_restore"), {
    ok: true, checkpoint: { id: "200-beef" },
    files: [{ path: "app.txt", action: "restore" }],
    exact_files: ["app.txt"], preview_fingerprint: gitReceipt("b"),
    restore_blocked_reason: "Exclusive existing-file restoration is unavailable.",
  });
  await click;
  assert.equal(ui.el("restoreConfirmCheck").disabled, true);
  assert.match(ui.el("restoreModalMeta").textContent, /Exclusive existing-file restoration is unavailable/);
  ui.el("restoreConfirmCheck").checked = true;
  await ui.el("restoreConfirmCheck").fire("change");
  assert.equal(ui.el("restoreConfirmBtn").disabled, true);
  await ui.el("restoreConfirmBtn").fire("click");
  assert.equal(ui.calls.filter(c => c.command === "apply_git_restore").length, 0);
});

test("Git publication prepares exact inputs and requires typed confirmation before dispatch", async () => {
  const ui = await ready(panel("workspace-write"));
  const head = "a".repeat(40);
  const overview = {
    ok: true, can_write: true, branch: "feature", head_oid: head, head_short: head.slice(0, 8),
    project: "C:/project", gh_available: true, changes: [], checkpoints: [],
  };
  await ui.el("changesNavBtn").fire("click");
  await ui.settle(ui.pending("get_git_overview"), overview);
  const remote = ui.select('[id="gitPushRemote"]')[0];
  remote.value = "origin";
  const open = ui.select('[id="gitPushBtn"]')[0].fire("click");
  const prepare = ui.pending("push_git_branch");
  assert.deepEqual(JSON.parse(JSON.stringify(prepare.args)), { remote: "origin", prepare: true, repositoryIdentity: gitIdentity });
  await ui.settle(prepare, {
    prepared: true, confirmation_id: gitReceipt("b"),
    plan: { action: "push", confirm_text: "PUSH", remote: "origin", destination: "https://github.com/example/project.git",
      branch: "feature", head_oid: head, target_ref: "refs/heads/feature" },
  });
  await open;
  assert.equal(ui.el("publicationModal").open, true);
  assert.match(ui.el("publicationDetails").textContent, /github\.com\/example\/project/);
  assert.match(ui.el("publicationDetails").textContent, new RegExp(head));
  assert.equal(ui.el("publicationConfirmBtn").disabled, true);
  await ui.el("publicationConfirmBtn").fire("click");
  assert.equal(ui.calls.filter(c => c.command === "push_git_branch").length, 1);
  ui.el("publicationConfirmText").value = "CREATE PR";
  await ui.el("publicationConfirmText").fire("input");
  assert.equal(ui.el("publicationConfirmBtn").disabled, true);
  ui.el("publicationConfirmText").value = "PUSH";
  await ui.el("publicationConfirmText").fire("input");
  assert.equal(ui.el("publicationConfirmBtn").disabled, false);
  const confirm = ui.el("publicationConfirmBtn").fire("click");
  const apply = ui.pending("push_git_branch");
  assert.deepEqual(JSON.parse(JSON.stringify(apply.args)), {
    remote: "origin", prepare: false, confirmation: { id: gitReceipt("b"), confirm: "PUSH" }, repositoryIdentity: gitIdentity,
  });
  assert.equal(ui.el("publicationModal").open, false);
  await ui.settle(apply, { ok: true, branch: "feature", remote: "origin" });
  await ui.settle(ui.pending("get_git_overview"), overview);
  await confirm;
  assert.equal(ui.calls.filter(c => c.command === "push_git_branch").length, 2);
});

test("Git publication cancels PR without dispatch and refuses mismatched prepared commit", async () => {
  const ui = await ready(panel("workspace-write"));
  const head = "a".repeat(40);
  const overview = { ok: true, can_write: true, branch: "feature", head_oid: head,
    project: "C:/project", gh_available: true, changes: [], checkpoints: [] };
  await ui.el("changesNavBtn").fire("click");
  await ui.settle(ui.pending("get_git_overview"), overview);
  ui.select('[id="gitPrTitle"]')[0].value = "Feature";
  ui.select('[id="gitPrBody"]')[0].value = "Exact body";
  ui.select('[id="gitPrBase"]')[0].value = "main";
  ui.select('[id="gitPrDraft"]')[0].checked = true;
  const plan = { action: "open_pr", confirm_text: "CREATE PR", destination: "https://github.com/example/project.git",
    repository: "github.com/example/project", branch: "feature", head_oid: head, base: "main",
    title: "Feature", body: "Exact body", draft: true, head_binding: "Remote branch is mutable." };
  let click = ui.select('[id="gitPrBtn"]')[0].fire("click");
  let prepare = ui.pending("open_git_pr");
  assert.deepEqual(JSON.parse(JSON.stringify(prepare.args)), {
    title: "Feature", body: "Exact body", base: "main", draft: true, prepare: true, repositoryIdentity: gitIdentity,
  });
  await ui.settle(prepare, { prepared: true, confirmation_id: gitReceipt("c"), plan });
  await click;
  assert.match(ui.el("publicationDetails").textContent, /Exact body/);
  await ui.el("publicationCancelBtn").fire("click");
  assert.equal(ui.calls.filter(c => c.command === "open_git_pr").length, 1);
  click = ui.select('[id="gitPrBtn"]')[0].fire("click");
  prepare = ui.pending("open_git_pr");
  await ui.settle(prepare, { prepared: true, confirmation_id: gitReceipt("d"), plan: { ...plan, head_oid: "e".repeat(40) } });
  await click;
  assert.equal(ui.el("publicationModal").open, false);
  assert.equal(ui.calls.filter(c => c.command === "open_git_pr").length, 2);
});


test("Git reload discards stale diff replies and detached mutation controls", async () => {
  const ui = await ready(panel("workspace-write"));
  const data = { ok: true, can_write: true, project: "C:/project", branch: "main",
    head_oid: "a".repeat(40), changes: [{ path: "app.txt", unstaged: true }], checkpoints: [] };
  await ui.el("changesNavBtn").fire("click");
  await ui.settle(ui.pending("get_git_overview"), data);
  const oldStage = ui.select("[data-git-stage]")[0];
  const oldDiff = ui.select("[data-git-diff]")[0].fire("click");
  const diff = ui.pending("get_git_diff");
  assert.equal(diff.args.repositoryIdentity, gitIdentity);
  const reload = ui.el("refreshChangesBtn").fire("click");
  await oldStage.fire("click");
  assert.equal(ui.calls.filter(c => c.command === "stage_git_files").length, 0);
  const replacement = "c".repeat(64) + "." + "d".repeat(64);
  await ui.settle(ui.pending("get_git_overview"), { ...data, repository_identity: replacement });
  await reload;
  await ui.settle(diff, { diff: "old view content" });
  await oldDiff;
  assert.doesNotMatch(ui.el("changesBody").innerHTML, /old view content/);
  const stage = ui.select("[data-git-stage]")[0].fire("click");
  const request = ui.pending("stage_git_files");
  assert.equal(request.args.repositoryIdentity, replacement);
  await ui.settle(request, { ok: true });
  await ui.settle(ui.pending("get_git_overview"), { ...data, repository_identity: replacement });
  await stage;
});


test("Git preserves edits made while a background refresh fails", async () => {
  const ui = await ready(nativePanel("workspace-write"));
  const data = { ok: true, can_write: true, project: "C:/project", branch: "main", changes: [], checkpoints: [] };
  await ui.el("changesNavBtn").fire("click");
  await ui.settle(ui.pending("get_git_overview"), data);
  const refresh = ui.runTimer(3000);
  ui.select('[id="gitCommitMsg"]')[0].value = "Typed while waiting";
  await ui.settle(ui.pending("get_git_overview"), { ok: false, error: "Unavailable" });
  await refresh;
  assert.match(ui.el("changesBody").innerHTML, /Repository unavailable/);
  const retry = ui.el("refreshChangesBtn").fire("click");
  await ui.settle(ui.pending("get_git_overview"), data);
  await retry;
  assert.equal(ui.select('[id="gitCommitMsg"]')[0].value, "Typed while waiting");
});

test("Git passive refresh discards completed and pending diffs even with identical status", async () => {
  const ui = await ready(nativePanel("workspace-write"));
  const data = { ok: true, can_write: true, project: "C:/project", branch: "main",
    head_oid: "a".repeat(40), changes: [{ path: "app.txt", unstaged: true }, { path: "other.txt", unstaged: true }], checkpoints: [] };
  await ui.el("changesNavBtn").fire("click");
  await ui.settle(ui.pending("get_git_overview"), data);
  const completed = ui.select('[data-git-diff="app.txt"]')[0].fire("click");
  await ui.settle(ui.pending("get_git_diff"), { diff: "old bytes" });
  await completed;
  assert.match(ui.el("changesBody").innerHTML, /old bytes/);
  const waiting = ui.select('[data-git-diff="other.txt"]')[0].fire("click");
  const late = ui.pending("get_git_diff");
  const body = ui.el("changesBody");
  body.querySelector(".adv-details").open = true;
  ui.select('[id="gitCommitMsg"]')[0].value = "Work in progress";
  const refresh = ui.runTimer(3000);
  assert.doesNotMatch(ui.el("changesBody").innerHTML, /old bytes|Loading diff/);
  await ui.settle(ui.pending("get_git_overview"), data);
  await refresh;
  assert.equal(body.querySelector(".adv-details").open, true);
  assert.equal(ui.select('[id="gitCommitMsg"]')[0].value, "Work in progress");
  await ui.settle(late, { diff: "late bytes" });
  await waiting;
  assert.doesNotMatch(ui.el("changesBody").innerHTML, /old bytes|late bytes/);
  const again = ui.select('[data-git-diff="app.txt"]')[0].fire("click");
  await ui.settle(ui.pending("get_git_diff"), { diff: "new bytes" });
  await again;
  assert.match(ui.el("changesBody").innerHTML, /new bytes/);
});

test("native Git pending restore and publication are invalidated by a same-profile ABA revision", async () => {
  for (const kind of ["restore", "push"]) {
    const original = nativePanel("workspace-write");
    const ui = await ready(original);
    const head = "a".repeat(40);
    const data = { ok: true, can_write: true, project: "C:/project", branch: "main", head_oid: head,
      changes: [{ path: "app.txt", unstaged: true }], checkpoints: [{ id: "200-beef", kind: "manual" }] };
    await ui.el("changesNavBtn").fire("click");
    await ui.settle(ui.pending("get_git_overview"), data);
    if (kind === "restore") {
      const click = ui.select('[data-git-restore="200-beef"]')[0].fire("click");
      await ui.settle(ui.pending("preview_git_restore"), { files: [{ path: "app.txt", action: "restore" }],
        exact_files: ["app.txt"], preview_fingerprint: gitReceipt("a") });
      await click;
      ui.el("restoreConfirmCheck").checked = true;
      await ui.el("restoreConfirmCheck").fire("change");
      assert.equal(ui.el("restoreConfirmBtn").disabled, false);
    } else {
      const click = ui.select('[id="gitPushBtn"]')[0].fire("click");
      await ui.settle(ui.pending("push_git_branch"), { prepared: true, confirmation_id: gitReceipt("b"),
        plan: { action: "push", confirm_text: "PUSH", remote: "origin", destination: "https://example.invalid/project.git",
          branch: "main", head_oid: head, target_ref: "refs/heads/main" } });
      await click;
      ui.el("publicationConfirmText").value = "PUSH";
      await ui.el("publicationConfirmText").fire("input");
      assert.equal(ui.el("publicationConfirmBtn").disabled, false);
    }
    const updated = nativePanel("workspace-write");
    updated.liveProfile.profileRevision = "2";
    const polling = ui.poll();
    await ui.settle(ui.pending("get_panel_state"), updated);
    await polling;
    assert.equal(ui.el("restoreModal").open, false);
    assert.equal(ui.el("publicationModal").open, false);
    assert.equal(ui.el("restoreConfirmBtn").disabled, true);
    assert.equal(ui.el("publicationConfirmBtn").disabled, true);
    await ui.el("restoreConfirmBtn").fire("click");
    await ui.el("publicationConfirmBtn").fire("click");
    assert.equal(ui.calls.filter(c => c.command === "apply_git_restore").length, 0);
    assert.equal(ui.calls.filter(c => c.command === "push_git_branch").length, kind === "push" ? 1 : 0);
    // A delayed overview from before the transition must not repopulate the view.
    await ui.settle(ui.pending("get_git_overview"), data);
    assert.match(ui.el("changesBody").innerHTML, /revision changed/);
    assert.equal(ui.select('[id="gitCreateCpBtn"]').length, 0);
    const refresh = ui.el("refreshChangesBtn").fire("click");
    const replacement = "a".repeat(64) + "." + "c".repeat(64);
    await ui.settle(ui.pending("get_git_overview"), { ...data, repository_identity: replacement, profile_revision: "2" });
    await refresh;
    assert.equal(ui.select('[id="gitCreateCpBtn"]')[0].disabled, false);
  }
});

test("Approvals distinguish simultaneous requests for the same CIMD client", async () => {
  const data = panel("read-only");
  const ui = await ready(data);
  const ids = ["request-alpha", "request-beta"];
  const pending = ids.map((id) => ({ id, provider: "client", clientId: "https://example.invalid/client",
    clientName: "<Example> review", redirectUri: "https://example.invalid/cb", resource: "https://service.example.invalid/mcp" }));
  await showApprovals(ui, data, { configured: true, origin: "https://service.example.invalid", pending });
  const cards = ui.el("approvalsBody").innerHTML.split('<div class="request-block">').slice(1);
  assert.equal(cards.length, ids.length);
  cards.forEach((card, i) => {
    assert.ok(card.includes('<code>' + ids[i] + '</code>') && !card.includes(ids[1 - i]));
    assert.match(card, /&lt;Example&gt; review/);
    assert.ok(card.includes('<code>' + pending[i].redirectUri + '</code>'));
  });
});

test("Approvals require a visible escaped access summary for unified CIMD only", async () => {
  const data = panel("read-only");
  const ui = await ready(data);
  const common = { provider: "client", clientId: "https://example.invalid/client",
    redirectUri: "https://example.invalid/cb", capability: { kind: "unified-v1", policy_version: 1 } };
  const pending = [
    { ...common, id: "verified", cimdAccess: "Read <workspace> & files" },
    { ...common, id: "missing" },
    { ...common, id: "blank", cimdAccess: "   " },
    { ...common, id: "dcr", clientId: "client_example" },
    { ...common, id: "legacy", capability: { kind: "legacy" }, cimdAccess: "Unexpected access" },
  ];
  await showApprovals(ui, data, { configured: true, pending });
  const cards = ui.el("approvalsBody").innerHTML.split('<div class="request-block">').slice(1);
  assert.match(cards[0], /Read &lt;workspace&gt; &amp; files/);
  for (const card of cards.slice(1, 3)) {
    assert.match(card, /access summary is unavailable/i);
    assert.match(card, /<button[^>]*disabled/);
    assert.doesNotMatch(card, /data-oauth-approve/);
  }
  assert.doesNotMatch(cards[4], /Unexpected access/);
  for (const id of ["verified", "dcr", "legacy"]) {
    assert.equal(ui.select('[data-oauth-approve="' + id + '"]')[0].disabled, false);
  }
});

test("Approvals names generic OAuth clients and marks declared names as not verified", async () => {
  const data = panel("read-only");
  const oauth = {
    configured: true,
    origin: "https://example.invalid",
    pending: [
      {
        id: "req-claude",
        provider: "client",
        clientId: "client_claude",
        clientName: "Claude Code (agent-bridge)",
        redirectUri: "http://localhost:5101/callback",
        resource: "https://example.invalid/mcp",
      },
      {
        id: "req-codex",
        provider: "client",
        clientId: "client_codex",
        clientName: "codex-mcp-client",
        redirectUri: "http://localhost:5102/callback",
        resource: "https://example.invalid/mcp",
      },
      {
        id: "req-antigravity",
        provider: "client",
        clientId: "client_antigravity",
        redirectUri: "https://antigravity.google/oauth-callback",
        resource: "https://example.invalid/mcp",
      },
      {
        id: "req-chatgpt",
        provider: "chatgpt",
        clientId: "chatgpt_client",
        redirectUri: "https://chatgpt.com/connector_platform_oauth_redirect",
        resource: "https://example.invalid/mcp",
      },
    ],
  };
  const ui = await ready(data);
  await showApprovals(ui, data, oauth);
  const blocks = ui.el("approvalsBody").innerHTML.split('<div class="request-block">').slice(1);
  assert.equal(blocks.length, 4);
  const expected = [
    { label: "Claude", notice: true },
    { label: "Codex", notice: true },
    { label: "Antigravity", notice: true },
    { label: "ChatGPT", notice: false },
  ];
  for (let i = 0; i < expected.length; i++) {
    assert.ok(
      blocks[i].includes('<div class="set-row request-head"><span class="set-title">' + expected[i].label + "</span>"),
      "Expected header " + expected[i].label,
    );
    assert.equal(
      blocks[i].includes('<div class="item-meta">Name declared by the client, not verified.</div>'),
      expected[i].notice,
      "Unexpected notice state for " + expected[i].label,
    );
    assert.ok(blocks[i].includes("<code>" + oauth.pending[i].id + "</code>"), "Missing request ID for " + expected[i].label);
  }
});


test("release update stages only the checked release and never installs or opens it automatically", async () => {
  const ui = await ready();
  const updates = () => ui.calls.filter(({ command }) => ["check_release_update", "download_release_update"].includes(command));
  assert.equal(updates().length, 0);
  const btn = ui.el("releaseUpdateBtn");
  const check = btn.fire("click");
  assert.equal(btn.disabled, true);
  await btn.fire("click");
  assert.equal(updates().length, 1);
  const offer = { version: "2.12.0", target: "x86_64-pc-windows-msvc", name: "agent-bridge-2.12.0-windows-x64-aaaaaaaaaaaa.zip",
    bytes: 123456, sha256: "c".repeat(64), source_commit: "a".repeat(40), source_tree: "b".repeat(40),
    core_schema_version: 8, metadata_sha256: "d".repeat(64) };
  await ui.settle(ui.pending("check_release_update"), offer);
  await check;
  assert.equal(btn.textContent, "Download update");
  assert.match(ui.el("releaseUpdateState").textContent, /2\.12\.0/);
  assert.equal(updates().length, 1);
  const download = btn.fire("click");
  const call = ui.pending("download_release_update");
  assert.equal(JSON.stringify(call.args.offer), JSON.stringify(offer));
  await ui.settle(call, { directory: "C:/private/update-fixture", instructions: "Quit Agent Bridge, then verify and install the downloaded package." });
  await download;
  assert.equal(btn.textContent, "Open update folder");
  assert.deepEqual(ui.openedPaths, []);
  assert.ok(!ui.calls.some(({ command }) => command === "quit_app"));
  assert.match(ui.el("releaseUpdateState").textContent, /Quit Agent Bridge/);
  await btn.fire("click");
  assert.deepEqual(ui.openedPaths, ["C:/private/update-fixture"]);
  assert.equal(updates().length, 2);
});
