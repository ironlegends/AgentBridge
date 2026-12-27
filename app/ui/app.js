(function () {
  "use strict";

  const invoke = window.__TAURI__.core.invoke;
  const currentWindow = window.__TAURI__.window.getCurrentWindow();

  const PROFILES = ["read-only", "workspace-write", "full-control", "fully-unlocked"];
  /** @type {Record<AgentBridgeUI.ProfileName, { label: string, cls: string, hint: string }>} */
  const PROFILE_META = {
    "read-only": {
      label: "Read",
      cls: "",
      hint: "AI can view files in the workspace.",
    },
    "workspace-write": {
      label: "Write",
      cls: "",
      hint: "AI can view and edit files in the workspace.",
    },
    "full-control": {
      label: "Full",
      cls: "warn",
      hint: "Adds approved commands and window control.",
    },
    "fully-unlocked": {
      label: "Unlock",
      cls: "danger",
      hint: "Your Windows account's access, and direct commands when enabled.",
    },
  };
  const THEMES = ["system", "light", "dark"];

  /**
   * @typedef {HTMLButtonElement | HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement} DisableableControl
   * @typedef {HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement} FieldElement
   * @typedef {{ snapshot: AgentBridgeUI.GitOverview | null, epoch: number, generation: number, read: number }} GitViewSnapshot
   * @typedef {{ authorityKey: string, report: AgentBridgeUI.ExtensionTestReport }} ExtensionProbeEntry
   * @typedef {{ epoch: number, authority: string | null, superseded: boolean }} AutomationMutationRequest
   * @typedef {{ checkpointId: string, paths: string[] | null, exactFiles: string[], previewFingerprint: string, blockedReason: string, project: string | undefined, epoch: number, generation: number, view: GitViewSnapshot }} PendingRestoreState
   * @typedef {{ command: "push_git_branch", input: { remote: string | null }, id: string, phrase: string, head: string, branch: string | undefined, project: string | undefined, epoch: number, generation: number, view: GitViewSnapshot } | { command: "open_git_pr", input: { title: string, body: string, base: string | null, draft: boolean }, id: string, phrase: string, head: string, branch: string | undefined, project: string | undefined, epoch: number, generation: number, view: GitViewSnapshot }} PendingPublicationState
   */

  /** @type {AgentBridgeUI.PanelState | null} */
  let state = null;
  let profileChanging = false;
  let panelBusy = false;
  let panelRefreshNeeded = false;
  let nativeApprovalsRefreshNeeded = false;
  /** @type {AgentBridgeUI.LifecyclePhase | null} */
  let pendingLifecyclePhase = null;
  let stateGeneration = 0;
  let nextStateRead = 0;
  let lastStateRead = 0;
  let refreshInFlight = false;
  let stateError = "";
  let profileError = "";
  /** @type {Set<string>} */
  const dirtyInputs = new Set();
  const settingInputs = [
    "inputDbPath", "inputSettingsDir", "inputGatewayPort",
    "inputOauthDir", "inputOauthOrigin", "inputOauthAudience",
  ];
  /** @type {AgentBridgeUI.ProfileName | null} */
  let pendingElevatedProfile = null;
  /** @type {string} */
  let onboardingProfile = "read-only";
  let activePage = "pageMain";
  let approvalsRead = 0;
  let approvalsInFlight = 0;
  /** @type {string | null} */
  let approvalsSnapshotKey = null;
  let missionsRead = 0;
  let missionsInFlight = 0;
  let automationRead = 0;
  let automationInFlight = 0;
  /** @type {AutomationMutationRequest | null} */
  let automationMutation = null;
  /** @type {AutomationMutationRequest | null} */
  let automationEmergency = null;
  let automationAuthorityPending = false;
  /** @type {AgentBridgeUI.AutomationSnapshot | null} */
  let automationSnapshot = null;
  // Sessions are shaped and classified (live, bounds, redaction) by the Rust get_sessions command; the page only renders them.
  /** @type {{ generation: number } | null} */
  let sessionsRequest = null;
  /** @type {AgentBridgeUI.SessionsSnapshot | null} */
  let sessionsSnapshot = null;
  /** @type {string | null} */
  let selectedSessionKey = null;
  /** @type {{ key: string, epoch: number, generation: number } | null} */
  let sessionHistoryRead = null;
  /** @type {{ key: string, epoch: number, generation: number, value: AgentBridgeUI.SessionHistoryResult } | null} */
  let sessionHistory = null;
  let diagnosticsRead = 0;
  let diagnosticsInFlight = 0;
  let diagnosticsMutation = false;
  let changesRead = 0;
  let changesInFlight = 0;
  let changesBusy = false;
  /** @type {AgentBridgeUI.GitOverview | null} */
  let changesSnapshot = null;
  let changesReadyRead = -1;
  let changesRender = 0;
  /** @type {number | null} */
  let changesAuthority = null;
  /** @type {PendingRestoreState | null} */
  let pendingRestore = null;
  /** @type {PendingPublicationState | null} */
  let pendingPublication = null;
  /** @type {Map<string, AgentBridgeUI.GitDiffResult>} */
  const diffCache = new Map();
  /** @type {Set<string>} */
  const selectedRestoreFiles = new Set();
  const gitDrafts = {
    checkpointLabel: "",
    commitMessage: "",
    pushRemote: "origin",
    prTitle: "",
    prBody: "",
    prBase: "",
    prDraft: false,
  };
  /** @type {ReturnType<typeof setTimeout> | null} */
  let pageRefreshTimer = null;
  let pageEpoch = 0;
  /** @type {string | null} */
  let recentFoldersKey = null;
  let extensionDecisionInFlight = false;
  let extensionTestInFlight = false;
  let extensionProbeEpoch = 0;
  /** @type {ReturnType<typeof setTimeout> | null} */
  let extensionPollTimer = null;
  /** @type {string | null} */
  let extensionPollRequest = null;
  let extensionPollDeadline = 0;
  /** @type {Map<string, ExtensionProbeEntry>} */
  const extensionTestResults = new Map();
  /** @type {Map<string, string>} */
  const oauthCallbackDrafts = new Map();
  /** @type {ReturnType<typeof setTimeout> | null} */
  let toastTimer = null;

  /** @param {string} id @returns {HTMLElement | null} */
  const $ = (id) => document.getElementById(id);
  /** @param {string} id @returns {HTMLElement} */
  const reqEl = (id) => /** @type {HTMLElement} */ (document.getElementById(id));
  /** @param {string} id @returns {HTMLButtonElement} */
  const reqBtn = (id) => /** @type {HTMLButtonElement} */ (document.getElementById(id));
  /** @param {string} id @returns {HTMLInputElement} */
  const reqInput = (id) => /** @type {HTMLInputElement} */ (document.getElementById(id));
  /** @param {string} id @returns {DisableableControl} */
  const reqControl = (id) => /** @type {DisableableControl} */ (document.getElementById(id));
  /** @param {string} id @returns {FieldElement | null} */
  const optField = (id) => /** @type {FieldElement | null} */ (document.getElementById(id));
  /** @param {string} id @returns {HTMLDialogElement} */
  const reqDialog = (id) => /** @type {HTMLDialogElement} */ (document.getElementById(id));
  /** @param {ParentNode} root @param {string} selector @returns {NodeListOf<HTMLButtonElement>} */
  const buttonsIn = (root, selector) => /** @type {NodeListOf<HTMLButtonElement>} */ (root.querySelectorAll(selector));
  /** @param {ParentNode} root @param {string} selector @returns {NodeListOf<HTMLInputElement>} */
  const inputsIn = (root, selector) => /** @type {NodeListOf<HTMLInputElement>} */ (root.querySelectorAll(selector));
  /** @param {string | null | undefined} value @returns {value is AgentBridgeUI.ProfileName} */
  const isKnownProfile = (value) => typeof value === "string" && PROFILES.includes(/** @type {AgentBridgeUI.ProfileName} */ (value));

  /** @param {unknown} val @returns {string} */
  function escapeHtml(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  /** @param {AgentBridgeUI.CapabilityIdentity | null | undefined} capability @returns {string} */
  function renderCapability(capability) {
    const marker = capability || { kind: "legacy" };
    const title = marker.kind === "unified-v1" ? "unified, policy " + marker.policy_version
      : marker.kind === "legacy" ? "legacy" : "unknown";
    return '<details class="extension-proposal"><summary>Tool contract: ' + escapeHtml(title) +
      '</summary><pre class="extension-payload">' +
      escapeHtml(JSON.stringify(marker, null, 2)) + '</pre></details>';
  }

  /**
   * @param {AgentBridgeUI.CapabilitySelection | null | undefined} selection
   * @param {AgentBridgeUI.CapabilityIdentity | null | undefined} [reviewedCapability]
   * @returns {string}
   */
  function renderCapabilitySelection(selection, reviewedCapability) {
    if (!selection || !selection.identity) return "";
    if (reviewedCapability) {
      /** @type {Array<"kind" | "manifest_sha256" | "catalogue_sha256" | "policy_version">} */
      const keys = ["kind", "manifest_sha256", "catalogue_sha256", "policy_version"];
      if (keys.some((key) => reviewedCapability[key] !== selection.identity?.[key])) return "";
    }
    const scope = selection.filesystem && selection.filesystem.kind;
    /** @type {Record<string, string>} */
    const scopeLabels = {
      workspace: "workspace only",
      "allowed-roots": "allowed folders",
      "os-user": "your Windows account (outside the workspace needs Unlock)",
    };
    const count = typeof selection.total_tools === "number" && Number.isInteger(selection.total_tools) ? selection.total_tools : null;
    let html = '<div class="item-meta">';
    if (count !== null) html += '<strong>' + count + ' tools</strong>';
    if (scope && scopeLabels[scope]) html += (count !== null ? ", " : "Files: ") + escapeHtml(scopeLabels[scope]);
    html += "</div>";
    if (typeof selection.allow_import === "boolean") {
      html += '<div class="item-meta">Old Task Room import: ' +
        (selection.allow_import ? "allowed on this computer" : "off") + "</div>";
    }
    return html + '<details class="extension-proposal"><summary>Permissions and resources</summary>' +
      '<pre class="extension-payload">' + escapeHtml(JSON.stringify(selection, null, 2)) + "</pre></details>";
  }

  /** @param {string} msg */
  function showToast(msg) {
    const el = reqEl("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    if (toastTimer !== null) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 3800);
  }

  /** @param {string} theme */
  function applyTheme(theme) {
    const mode = THEMES.includes(theme) ? theme : "system";
    document.documentElement.setAttribute("data-theme", mode);
    const idx = THEMES.indexOf(mode);
    reqEl("themeIndicator").style.transform = "translateX(" + (idx * 100) + "%)";
    document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-theme-choice") === mode);
    });
  }

  /** @param {AgentBridgeUI.PanelState | null | undefined} [data] @returns {boolean} */
  function isNative(data = state) {
    return Boolean(data && data.gateway && data.gateway.native);
  }

  /** @param {AgentBridgeUI.PanelState | null | undefined} [data] @returns {boolean} */
  function isNativeStopped(data = state) {
    return Boolean(data && isNative(data) && data.gateway.stopped === true
      && !data.gateway.live && !data.gateway.ownedRunning);
  }

  /** @param {AgentBridgeUI.PanelState | null | undefined} [data] @returns {boolean} */
  function usesLiveWorkstation(data = state) {
    return isNative(data) || Boolean(data && data.gateway && data.gateway.external);
  }

  /** @param {AgentBridgeUI.PanelState | null | undefined} data @returns {boolean} */
  function isStaleNativeSnapshot(data) {
    const incomingGen = data?.gateway?.generation;
    const currentGen = state?.gateway?.generation;
    return isNative(data) && isNative(state)
      && typeof incomingGen === "number" && Number.isSafeInteger(incomingGen)
      && typeof currentGen === "number" && Number.isSafeInteger(currentGen)
      && incomingGen < currentGen;
  }

  /**
   * @param {AgentBridgeUI.PanelState | null | undefined} [data]
   * @returns {{ canStart: boolean, canStop: boolean, canRestart: boolean, phase: AgentBridgeUI.LifecyclePhase | null, reason: string }}
   */
  function gatewayControls(data = state) {
    /** @type {AgentBridgeUI.GatewayState} */
    const gateway = (data && data.gateway) || {};
    const controls = gateway.controls;
    const phase = pendingLifecyclePhase || controls?.phase || null;
    if (controls) return {
      canStart: controls.canStart === true,
      canStop: controls.canStop === true,
      canRestart: controls.canRestart === true,
      phase,
      reason: controls.reason || "",
    };
    const managed = Boolean(data && !usesLiveWorkstation(data));
    return {
      canStart: managed && !gateway.live,
      canStop: managed && Boolean(gateway.ownedRunning),
      canRestart: managed && Boolean(gateway.live),
      phase,
      reason: usesLiveWorkstation(data) ? "The external owner controls this service." : "",
    };
  }

  /** @returns {boolean} */
  function mutationsBlocked() {
    return !state || panelBusy || profileChanging || extensionDecisionInFlight || extensionTestInFlight
      || Boolean(stateError) || Boolean(gatewayControls().phase);
  }

  /** @returns {boolean} */
  function operatorMutationsBlocked() {
    return mutationsBlocked() || (hasLiveProfile()
      && (!state?.liveProfile || !state.liveProfile.connected));
  }

  /** @param {AgentBridgeUI.PanelState | null | undefined} [data] @returns {boolean} */
  function hasLiveProfile(data = state) {
    return usesLiveWorkstation(data) || Boolean(data && data.liveProfile && data.liveProfile.configured);
  }

  /** @param {string | null | undefined} profile */
  function applyProfileVisual(profile) {
    const known = isKnownProfile(profile);
    const idx = known ? PROFILES.indexOf(profile) : -1;
    reqEl("profileIndicator").classList.toggle("hidden", !known);
    if (known) reqEl("profileIndicator").style.transform = "translateX(" + (idx * 100) + "%)";
    document.querySelectorAll("[data-profile]").forEach((btn) => {
      const active = known && btn.getAttribute("data-profile") === profile;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", String(active));
    });
    const meta = known ? PROFILE_META[profile] : null;
    reqEl("profileSelector").className = "seg-shell seg-4 " + (meta ? meta.cls : "");
    reqEl("profileHint").textContent = meta ? meta.hint : "Waiting for Bridge";
  }

  function renderProfileControl() {
    const configured = hasLiveProfile();
    const runtime = state && state.liveProfile;
    const connected = Boolean(configured && !stateError && runtime && runtime.connected
      && isKnownProfile(runtime.activeProfile) && isKnownProfile(runtime.maxProfile));
    const maxProfile = runtime && isKnownProfile(runtime.maxProfile) ? runtime.maxProfile : null;
    const active = configured
      ? (connected && runtime && isKnownProfile(runtime.activeProfile) ? runtime.activeProfile : null)
      : (state && !stateError ? state.settings.profile : null);
    applyProfileVisual(active);
    reqEl("profileTitle").textContent = configured ? "Access" : "Access (saved preference)";
    // The confirmed session ceiling is always shown, including Unlock, so a missing value is never read as "no limit".
    reqEl("profileCeiling").classList.toggle("hidden", !configured);
    reqEl("profileCeiling").textContent = !configured ? ""
      : connected && maxProfile ? "Up to " + PROFILE_META[maxProfile].label + " this session"
      : "Session limit unavailable";
    const error = stateError || profileError || (runtime && runtime.error);
    const phase = gatewayControls().phase;
    const status = phase
      ? "Access changes are paused while Bridge is " + phase + "."
      : profileChanging ? "Applying…"
      : (error || (configured
        ? (connected ? ""
          : isNativeStopped() ? "Start Bridge to change access." : "Waiting for Bridge.")
        : (state ? "Attach a workstation to apply it live." : "Connecting to Agent Bridge…")));
    reqEl("profileStatus").textContent = status;
    reqEl("profileStatus").classList.toggle("hidden", !status);
    reqEl("profileStatus").classList.toggle("error", Boolean(error && !profileChanging));
    reqEl("profileSelector").setAttribute("aria-busy", String(profileChanging));
    buttonsIn(document, "[data-profile]").forEach((btn) => {
      const profile = btn.getAttribute("data-profile");
      const allowed = connected && runtime && Array.isArray(runtime.availableProfiles)
        && isKnownProfile(profile) && maxProfile !== null
        && runtime.availableProfiles.includes(profile)
        && PROFILES.indexOf(profile) <= PROFILES.indexOf(maxProfile);
      btn.disabled = mutationsBlocked() || (configured && !allowed);
      btn.title = configured && !connected
        ? "Bridge is not connected"
        : (configured && !allowed
          ? "Above this session's limit"
          : (isKnownProfile(profile) ? PROFILE_META[profile].hint : ""));
    });
  }

  /** @param {boolean} busy */
  function renderStatus(busy) {
    const model = state?.statusCard;
    const card = (pendingLifecyclePhase ? model?.pending?.[pendingLifecyclePhase] : undefined)
      ?? (stateError ? model?.readError : model?.current);
    // Before the first usable IPC reply, keep lifecycle actions unavailable.
    const unavailable = Boolean(state || stateError);
    const tone = card?.tone ?? (unavailable ? "error" : "off");
    reqEl("gwStatus").textContent = card?.title ?? (unavailable ? "Unavailable" : "Checking…");
    reqEl("gwStatus").title = card?.tooltip ?? "";
    /** @type {Record<string, string>} */
    const dotTones = { on: "ok", busy: "warn", error: "danger" };
    reqEl("gwDot").className = "dot " + (dotTones[tone] ?? "");
    reqEl("statusCard").setAttribute("data-tone", tone);
    reqBtn("powerBtn").disabled = busy || card?.canPower !== true;
    reqBtn("powerBtn").textContent = card?.powerLabel ?? "Start Bridge";
    reqBtn("powerBtn").className = card?.powerSecondary ? "ghost-btn" : "action-btn";
    reqBtn("stopBtn").disabled = busy || card?.canStop !== true;
    reqBtn("stopBtn").classList.toggle("hidden", card?.showStop !== true);
    reqEl("gatewayActions").classList.toggle("hidden", card ? !card.showActions : unavailable);
    reqEl("externalGatewayNotice").classList.toggle("hidden", card?.showNotice !== true);
    reqEl("externalGatewayNotice").textContent = card?.detail ?? "";
    reqEl("quitAppBtn").textContent = card?.quitLabel ?? "Quit";
  }

  function renderControls() {
    const external = usesLiveWorkstation();
    const busy = mutationsBlocked();
    const localControls = [
      "initStateBtn", "quickWorkspaceBtn", "chooseWorkspaceBtn",
      "pickOauthDirBtn", "savePathsBtn", "saveOauthBtn",
      "obPickWorkspaceBtn", "obNext1Btn", "obNext2Btn", "obFinishBtn",
      ...settingInputs,
    ];
    localControls.forEach((id) => { reqControl(id).disabled = busy || external; });
    buttonsIn(document, "[data-theme-choice]").forEach((btn) => { btn.disabled = busy; });
    buttonsIn(document, "[data-recent]").forEach((btn) => { btn.disabled = busy || external; });
    buttonsIn(document, "[data-skill-rb]").forEach((btn) => { btn.disabled = operatorMutationsBlocked() || diagnosticsMutation; });
    renderStatus(busy);
    renderProfileControl();
    renderExtensionControls();
    renderAutomationControls();
  }

  /**
   * @param {string} id
   * @param {string} value
   */
  function setInputValue(id, value) {
    if (!dirtyInputs.has(id)) reqInput(id).value = value;
  }

  /** @type {AgentBridgeUI.RunPanelAction} */
  async function runPanelAction(...call) {
    const [command, args, { clearInputs = [], lifecyclePhase = null } = {}] = call;
    if (mutationsBlocked()) return null;
    panelBusy = true;
    pendingLifecyclePhase = lifecyclePhase;
    const generation = ++stateGeneration;
    approvalsRead++;
    renderControls();
    try {
      let result, nextState;
      switch (command) {
        case "initialize_local_state":
          result = await invoke(command, args);
          nextState = result.state;
          break;
        case "save_panel_settings": nextState = result = await invoke(command, args); break;
        case "start_or_restart_gateway": nextState = result = await invoke(command, args); break;
        case "stop_gateway": nextState = result = await invoke(command, args); break;
      }
      if (generation !== stateGeneration || isStaleNativeSnapshot(nextState)) return null;
      clearInputs.forEach((id) => dirtyInputs.delete(id));
      stateError = "";
      renderMain(nextState);
      return result;
    } catch (err) {
      if (generation === stateGeneration) {
        showToast(String(err));
        if (lifecyclePhase) panelRefreshNeeded = true;
      }
      return null;
    } finally {
      while (panelRefreshNeeded) {
        panelRefreshNeeded = false;
        await readPanelState();
      }
      stateGeneration++;
      panelBusy = false;
      pendingLifecyclePhase = null;
      renderControls();
      resumeNativeApprovalsRefresh();
    }
  }

  /** @param {AgentBridgeUI.ProfileName} target */
  async function changeProfile(target) {
    if (mutationsBlocked() || !state) return;
    const button = Array.from(buttonsIn(document, "[data-profile]"))
      .find((btn) => btn.getAttribute("data-profile") === target);
    if (!button || button.disabled) return;
    const runtime = state.liveProfile;
    const liveChange = hasLiveProfile();
    const active = liveChange ? runtime && runtime.activeProfile : state.settings.profile;
    if (active === target) return;
    profileChanging = true;
    profileError = "";
    const generation = ++stateGeneration;
    approvalsRead++;
    renderControls();
    try {
      const updated = await invoke("set_permission_profile", { profile: target, confirmed: true });
      if (generation !== stateGeneration || isStaleNativeSnapshot(updated)) {
        if (liveChange) panelRefreshNeeded = true;
        return;
      }
      stateError = "";
      renderMain(updated);
      const confirmed = hasLiveProfile(updated)
        ? updated.liveProfile && updated.liveProfile.connected && updated.liveProfile.activeProfile
        : updated.settings.profile;
      if (confirmed === target) {
        showToast(hasLiveProfile(updated)
          ? "Access set to " + PROFILE_META[target].label + "."
          : "Access preference saved.");
      } else {
        profileError = "Bridge has not confirmed this access level.";
      }
    } catch (err) {
      if (!liveChange && generation !== stateGeneration) return;
      profileError = String(err);
      showToast(profileError);
      if (liveChange) panelRefreshNeeded = true;
    } finally {
      // An event received before the profile request settled can predate its commit.
      while (panelRefreshNeeded) {
        panelRefreshNeeded = false;
        stateGeneration++;
        stateError = "Confirming the access level with Bridge.";
        renderMain(state);
        await readPanelState();
      }
      if (generation === stateGeneration) stateGeneration++;
      profileChanging = false;
      renderControls();
      resumeNativeApprovalsRefresh();
    }
  }

  function schedulePageRefresh() {
    if (pageRefreshTimer !== null) clearTimeout(pageRefreshTimer);
    pageRefreshTimer = null;
    if (activePage === "pageMain") return;
    const epoch = pageEpoch;
    pageRefreshTimer = setTimeout(async () => {
      pageRefreshTimer = null;
      if (epoch !== pageEpoch) return;
      try {
        if (!document.hidden && !panelBusy && !profileChanging && !extensionDecisionInFlight) {
          if (activePage === "pageMissions") {
            loadSessions(true);
            if (!missionsInFlight) loadMissionsDrawer(true);
            if (!automationInFlight && !automationMutation && !automationEmergency) loadAutomation(true);
          } else if (activePage === "pageSession") {
            loadSessions(true);
          } else if (activePage === "pageApprovals" && !approvalsInFlight
            && !refreshInFlight && !extensionPollTimer) {
            await loadApprovalsDrawer(true, true);
          } else if (activePage === "pageSettings" && !diagnosticsInFlight && !diagnosticsMutation) {
            await loadSettingsDiagnostics();
          } else if (activePage === "pageChanges" && !changesInFlight && !changesBusy && !pendingRestore && !pendingPublication) {
            await loadChangesPage(true);
          }
        }
      } finally {
        if (epoch === pageEpoch) schedulePageRefresh();
      }
    }, 3000);
  }

  /** @param {string} pageId */
  function showPage(pageId) {
    usageSnapshot = null;
    reqEl("codeUsage").textContent = "Loading…";
    activePage = pageId;
    pageEpoch++;
    missionsRead++;
    automationRead++;
    automationInFlight = 0;
    diagnosticsRead++;
    invalidateChanges();
    schedulePageRefresh();
    if (pageId !== "pageApprovals") {
      if (extensionPollTimer !== null) clearTimeout(extensionPollTimer);
      extensionPollTimer = null;
      approvalsRead++;
      nativeApprovalsRefreshNeeded = false;
    }
    document.querySelectorAll(".page").forEach((el) => {
      el.classList.toggle("active", el.id === pageId);
    });
  }

  /** @param {string} title @returns {Promise<string | null>} */
  async function pickFolder(title) {
    try {
      if (window.__TAURI__.dialog && window.__TAURI__.dialog.open) {
        const selected = await window.__TAURI__.dialog.open({
          directory: true,
          multiple: false,
          title: title || "Choose folder",
        });
        return typeof selected === "string" ? selected : null;
      }
    } catch (err) {
      showToast("Folder picker error: " + err);
    }
    return null;
  }

  async function chooseAndSaveWorkspace() {
    if (usesLiveWorkstation() || panelBusy || profileChanging) return;
    const dir = await pickFolder("Choose workspace folder");
    if (!dir || !state || usesLiveWorkstation()) return;
    const next = Object.assign({}, state.settings, { workspace: dir });
    if (await runPanelAction("save_panel_settings", { settings: next })) {
      showToast("Folder updated.");
    }
  }

  /** @param {AgentBridgeUI.PanelState} data */
  function renderMain(data) {
    if (isStaleNativeSnapshot(data)) return;
    const changedService = isNative(state) && isNative(data)
      && state?.gateway.generation !== data.gateway.generation;
    const changedGitAuthority = Boolean(state) && (changedService ||
      state?.settings?.workspace !== data.settings?.workspace ||
      state?.gateway?.generation !== data.gateway?.generation ||
      state?.liveProfile?.activeProfile !== data.liveProfile?.activeProfile ||
      state?.liveProfile?.profileRevision !== data.liveProfile?.profileRevision ||
      state?.liveProfile?.connected !== data.liveProfile?.connected ||
      state?.settings?.profile !== data.settings?.profile);
    const changedAutomation = automationAuthority(state) !== automationAuthority(data)
      || automationAuthorityPending;
    state = data;
    if (changedAutomation && !stateError) {
      automationAuthorityPending = false;
      invalidateAutomation();
      if (activePage === "pageMissions") loadAutomation();
    }
    if (changedGitAuthority || stateError || (changesSnapshot && changesAuthority !== stateGeneration)) {
      invalidateChanges();
      if (activePage === "pageChanges" && !stateError) loadChangesPage();
    }
    if (changedService) {
      extensionProbeEpoch++;
      extensionTestResults.clear();
      sessionsRequest = null;
      sessionsSnapshot = null;
      renderSessionsBadge();
      renderSessionsView();
      if (sessionsPageVisible()) loadSessions(true);
    }
    const s = data.settings;
    applyTheme(s.theme);

    const pendingTotal = data.pendingApprovalsTotal || 0;
    /**
     * @param {string} id
     * @param {number} count
     * @param {string} noun
     */
    const setBadge = (id, count, noun) => {
      const badgeEl = reqEl(id);
      badgeEl.textContent = String(count);
      badgeEl.classList.toggle("hidden", !(count > 0));
      badgeEl.setAttribute("aria-label", count + " " + noun + (count === 1 ? "" : "s"));
    };
    setBadge("approvalsBadge", pendingTotal, "pending approval");

    reqEl("scopePath").textContent = s.workspace || "No folder chosen";
    reqEl("scopePath").title = s.workspace || "";
    reqEl("versionMeta").textContent = "Agent Bridge " + (data.version || "");
    const oauthError = data.oauth && typeof data.oauth.error === "string" && data.oauth.error ? data.oauth.error : "";
    reqEl("webRelayState").textContent = oauthError
      ? "Web relay error: " + oauthError
      : data.oauth && data.oauth.configured
        ? "Web relay is set up. Approve new web clients in Approvals."
        : "Web relay not set up. Configure it under Storage and web relay.";
    reqEl("webRelayState").classList.toggle("notice-warn", Boolean(oauthError));

    // Settings fields
    reqEl("setWorkspacePath").textContent = s.workspace || "Not chosen";
    setInputValue("inputDbPath", s.databasePath || "");
    setInputValue("inputSettingsDir", s.settingsDir || "");
    setInputValue("inputGatewayPort", String(s.gatewayPort || 18855));
    setInputValue("inputOauthDir", s.oauthStateDir || "");
    setInputValue("inputOauthOrigin", s.oauthOrigin || "");
    setInputValue("inputOauthAudience", s.oauthAudience || "workstation");

    reqEl("snipMcpUrl").textContent = data.quickstart?.mcpLoopbackUrl || "";
    reqEl("snipStdio").textContent = (s.profile === "read-only"
      ? data.quickstart?.stdioReadOnly
      : data.quickstart?.stdioWorkspaceWrite) || "";

    // Recent folders
    const recents = (s.recentWorkspaces || []).filter((r) => r && r !== s.workspace);
    const wrap = reqEl("recentWorkspacesWrap");
    const list = reqEl("recentWorkspacesList");
    const recentsKey = JSON.stringify(recents);
    if (recents.length > 0) {
      wrap.classList.remove("hidden");
      if (recentsKey !== recentFoldersKey) {
        list.innerHTML = recents
          .map((r) => '<button class="mini-btn recent-item" data-recent="' + escapeHtml(r) + '" type="button">' + escapeHtml(r) + "</button>")
          .join("");
        buttonsIn(list, "[data-recent]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            if (!state || usesLiveWorkstation()) return;
            const next = Object.assign({}, state.settings, { workspace: btn.getAttribute("data-recent") || "" });
            if (await runPanelAction("save_panel_settings", { settings: next })) {
              showToast("Folder updated.");
            }
          });
        });
      }
    } else {
      wrap.classList.add("hidden");
      list.innerHTML = "";
    }
    recentFoldersKey = recentsKey;

    if (!s.onboardingCompleted && !usesLiveWorkstation(data)) {
      reqEl("obWorkspacePath").textContent = s.workspace || "No folder chosen";
      reqEl("onboardingModal").classList.remove("hidden");
    } else {
      reqEl("onboardingModal").classList.add("hidden");
    }
    renderControls();
  }

  async function readPanelState() {
    const generation = stateGeneration;
    const read = ++nextStateRead;
    try {
      const data = await invoke("get_panel_state");
      if (generation !== stateGeneration || read < lastStateRead || isStaleNativeSnapshot(data)) return;
      lastStateRead = read;
      stateError = "";
      renderMain(data);
    } catch (err) {
      if (generation !== stateGeneration || read < lastStateRead) return;
      lastStateRead = read;
      stateError = String(err);
      if (state) renderMain(state);
      else renderControls();
    }
  }

  function resumeNativeApprovalsRefresh() {
    if (!nativeApprovalsRefreshNeeded) return;
    panelRefreshNeeded = true;
    refreshState();
  }

  async function refreshState() {
    if (activePage === "pageMain" && !document.hidden && !profileChanging && !panelBusy && !extensionDecisionInFlight) {
      loadSessions(true);
    }
    if (refreshInFlight || profileChanging || panelBusy || extensionDecisionInFlight) return;
    refreshInFlight = true;
    try {
      do {
        panelRefreshNeeded = false;
        if (nativeApprovalsRefreshNeeded && activePage === "pageApprovals") {
          await loadApprovalsDrawer(true);
        } else {
          await readPanelState();
        }
      } while (panelRefreshNeeded && !profileChanging && !panelBusy && !extensionDecisionInFlight);
    } finally {
      refreshInFlight = false;
    }
  }

  async function loadMissionsDrawer(passive = false) {
    const body = reqEl("missionsBody");
    const read = ++missionsRead;
    const epoch = pageEpoch;
    const generation = stateGeneration;
    const current = () => read === missionsRead && epoch === pageEpoch
      && activePage === "pageMissions" && generation === stateGeneration;
    missionsInFlight++;
    if (!passive) body.innerHTML = '<div class="empty-note">Loading tasks…</div>';
    /**
     * @param {string} html
     * @param {number} [active]
     */
    const render = (html, active) => {
      if (body.innerHTML !== html) {
        body.innerHTML = html;
        bindHandoffButtons(body);
      }
      reqEl("tasksHeading").textContent = typeof active === "number" && Number.isSafeInteger(active) && active >= 0 ? "Tasks (" + active + " active)" : "Tasks";
    };
    const initHint = "Open Settings, then Storage and web relay, and select Initialize.";
    try {
      const data = await invoke("get_missions_snapshot");
      if (!current()) return;
      if (!data.configured || !data.exists) {
        render('<div class="empty-state"><div class="set-title">Storage not set up</div><div class="set-sub">' + initHint + "</div></div>");
        return;
      }
      if (data.needsMigration) {
        render('<div class="empty-state"><div class="set-title">Storage needs an update</div><div class="set-sub">' + initHint + "</div></div>");
        return;
      }
      const missions = data.missions || [];
      const rooms = data.task_rooms || [];
      let html = "";
      if (missions.length === 0 && rooms.length === 0) {
        html += '<div class="empty-state"><div class="set-title">No active tasks</div><div class="set-sub">Tasks your AI starts appear here.</div></div>';
      } else {
        html += missions.map((m) => {
          const pillCls = m.status === "active" || m.status === "completed" ? "ok" : "warn";
          const cps = (m.recent_checkpoints || [])
            .map((cp) => '<div class="cp-line"><strong>#' + escapeHtml(cp.revision) + "</strong> " + escapeHtml(cp.summary) + "</div>")
            .join("");
          return '<div class="set-card">' +
            '<div class="set-row"><span class="set-title">' + escapeHtml(m.mission_id) + '</span><span class="pill ' + pillCls + '">' + escapeHtml(m.status) + "</span></div>" +
            '<div class="item-meta">' + escapeHtml(m.goal) + "</div>" +
            cps + handoffButton(m.mission_id, m.revision, m.copy_handoff) +
          "</div>";
        }).join("");
      }

      if (rooms.length > 0) {
        html += '<h3 class="list-heading">Task Rooms</h3>';
        html += rooms.map((t) => {
          const pillCls = t.status === "completed" || t.status === "active" ? "ok" : "warn";
          const total = Number(t.steps_total);
          const completed = Number(t.steps_completed);
          const progress = Number.isFinite(total) && total > 0 && Number.isFinite(completed)
            ? '<progress class="task-progress" aria-label="Task progress" max="' + total
              + '" value="' + Math.max(0, Math.min(completed, total)) + '"></progress>' : "";
          return '<div class="set-card">' +
            '<div class="set-row"><span class="set-title">' + escapeHtml(t.title) + '</span><span class="pill ' + pillCls + '">' + escapeHtml(t.steps_completed) + "/" + escapeHtml(t.steps_total) + "</span></div>" +
            progress + '<div class="item-meta">' + escapeHtml(t.summary || t.goal) + "</div>" +
          "</div>";
        }).join("");
      }
      if (data.attempts_unavailable === true) {
        html += '<div class="item-meta notice-warn">Attempt ledger unavailable. Do not restart uncertain work.</div>';
      } else if (Array.isArray(data.attempts) && data.attempts.length) {
        html += '<h3 class="list-heading">Maintenance attempts</h3>' + data.attempts.map(row => {
          const a = row.attempt || {};
          const evidence = a.evidence;
          const status = row.reconciliation_required === true ? "Reconcile — do not repeat" :
            String(a.state || "unknown").replace(/_/g, " ");
          const lease = row.lease_current === true ? "Lease current (not a live session)" : "No current lease";
          return '<div class="set-card"><div class="set-row"><span class="set-title">Verify local Git HEAD</span>' +
            '<span class="pill ' + (a.state === "reviewed_pass" ? "ok" : "warn") + '">' + escapeHtml(status) + '</span></div>' +
            '<div class="item-meta">' + escapeHtml(a.attempt_id) + ' · ' + escapeHtml(lease) + '</div>' +
            '<div class="item-meta">Subtask ' + escapeHtml(a.plan?.subtask_id) +
            ' · Base ' + escapeHtml(a.plan?.base_commit) + '</div>' +
            (evidence ? '<div class="item-meta">Receipt ' + escapeHtml(evidence.receipt_id) +
              ' · ' + (evidence.verified === true ? "Base matched" : "Base mismatch") + '</div>' : "") +
            '</div>';
        }).join("");
      }
      render(html, data.mission_counts?.active);
    } catch (err) {
      if (current()) render('<div class="empty-state"><div class="set-title">Tasks could not load</div><div class="set-sub">' + escapeHtml(err) + "</div></div>");
    } finally {
      missionsInFlight--;
    }
  }

  /** @param {AgentBridgeUI.AutomationIterationEvent[] | null | undefined} events @returns {string} */
  function renderLoopEventsList(events) {
    const items = listOf(events);
    if (!items.length) return "";
    return '<ol class="audit-list">' + items.slice(-8).reverse().map((ev) => {
      const stopText = ev.stop_reason ? " · stop " + ev.stop_reason : "";
      const tone = ev.stop_reason === "completed" ? " ok" : (ev.stop_reason ? " warn" : "");
      return '<li class="audit-row"><div class="audit-main"><strong>#' + escapeHtml(ev.iteration) +
        "</strong> <code>" + escapeHtml(ev.outcome) + '</code> <span class="pill' + tone + '">' +
        escapeHtml(ev.stop_reason || ("+" + Number(ev.completed_delta || 0))) + "</span></div>" +
        '<div class="audit-meta">' + escapeHtml((ev.timestamp_utc || "-") + stopText) + "</div></li>";
    }).join("") + "</ol>";
  }

  // The native generation (or the attached HTTP workstation identity) owns
  // the scheduler snapshot and both request lifetimes, not the current page.
  /** @param {AgentBridgeUI.PanelState | null | undefined} [data] @returns {string | null} */
  function automationAuthority(data = state) {
    if (!data || !usesLiveWorkstation(data) || data.gateway.live !== true
        || data.liveProfile?.connected !== true) return null;
    return JSON.stringify([isNative(data), data.gateway.generation ?? null, data.gateway.port,
      data.settings.databasePath, data.settings.settingsDir]);
  }

  function invalidateAutomation() {
    automationRead++;
    automationInFlight = 0;
    automationMutation = null;
    automationEmergency = null;
    automationSnapshot = null;
    reqEl("automationBody").innerHTML = '<div class="empty-note">Loading schedules…</div>';
  }

  function automationActionsBlocked() {
    return operatorMutationsBlocked() || automationAuthorityPending || !automationAuthority()
      || automationSnapshot?.available !== true
      || typeof automationSnapshot.emergency_stop !== "boolean";
  }

  function nativeReviews() {
    const agents = automationSnapshot?.local_agents;
    return isNative() && agents && Number.isSafeInteger(agents.generation)
      && agents.generation === state?.gateway.generation ? agents : null;
  }

  /** @param {AgentBridgeUI.LocalReview} row @returns {AgentBridgeUI.ReviewAction | null} */
  function reviewAction(row) {
    const definition = row.name;
    if (row.run) return { action: "stop", definition, run_id: row.run.run_id };
    if (row.preparation_uncertain || row.receipt) return null;
    if (row.membership === "attached" && row.can_start === true) return { action: "start", definition };
    if (row.membership === "invited") return { action: "attach", definition };
    const revision = row.prepare_revision;
    return !row.context_id && revision && Number.isSafeInteger(revision) && revision > 0
      ? { action: "prepare", definition, if_revision: revision } : null;
  }

  function renderLocalReviews() {
    const agents = nativeReviews();
    if (agents?.launch_available === false && agents.launch_reason === "AGENT_PLATFORM_UNQUALIFIED") {
      return '<div class="set-card"><div class="set-title">Local Codex reviews require Windows</div>' +
        '<div class="item-meta">AGENT_PLATFORM_UNQUALIFIED</div></div>';
    }
    return listOf(agents?.maintenance?.definitions).map((row) => {
      const command = reviewAction(row);
      const tokens = row.receipt?.review?.provider_tokens;
      const status = row.run ? row.run.state + " · last activity " + Math.floor(row.run.activity_age_ms / 1000) + "s ago"
        : row.preparation_uncertain ? "Reconcile preparation" : row.receipt?.status || row.task_status
          || row.membership || (row.context_id ? "Awaiting owner invitation" : "Not prepared");
      const label = { prepare: "Prepare context", attach: "Accept invitation", start: "Start review", stop: "Stop review" };
      return '<div class="set-card"><div class="set-title">Local review · ' + escapeHtml(row.name) +
        '</div><div class="item-meta">' + escapeHtml(row.mission_id + " / " + row.subtask_id + " · " + status) +
        (row.context_id ? " · Context <code>" + escapeHtml(row.context_id) + "</code>" : "") +
        (row.receipt ? " · Provider tokens " + (Number.isSafeInteger(tokens) ? String(tokens) : "unavailable") +
          " · Cost unavailable" : "") + (agents?.cleanup_pending ? " · Cleanup pending" : "") + "</div>" +
        (command ? '<button class="mini-btn sm" type="button" data-local-review="' + escapeHtml(row.name) +
          '" data-review-key="' + escapeHtml(row.run?.run_id || row.prepare_revision || "") + '">' +
          label[command.action] + "</button>" : "") + "</div>";
    }).join("");
  }

  function renderAutomationControls() {
    const body = $("automationBody");
    if (!body) return;
    const unavailable = automationActionsBlocked();
    const blocked = unavailable || Boolean(automationMutation || automationEmergency);
    const snap = automationSnapshot || /** @type {Partial<AgentBridgeUI.AutomationSnapshot>} */ ({});
    const stopped = snap.emergency_stop === true;
    const schedules = listOf(snap.schedules);
    const agents = nativeReviews();
    buttonsIn(body, "[data-local-review]").forEach((btn) => {
      const row = agents?.maintenance?.definitions?.find(r => r.name === btn.getAttribute("data-local-review"));
      const profile = state?.liveProfile?.activeProfile;
      btn.disabled = blocked || !row || (!row.run && (stopped || agents?.launch_available !== true
        || (profile !== "full-control" && profile !== "fully-unlocked")));
    });
    buttonsIn(body, "[data-automation-emergency]").forEach((btn) => {
      const stop = btn.getAttribute("data-automation-emergency") === "emergency_stop";
      // Only the reduction bypasses the ordinary schedule mutation lock.
      btn.disabled = stop ? unavailable || Boolean(automationEmergency) || stopped : blocked || !stopped;
    });
    buttonsIn(body, "[data-schedule-toggle]").forEach((btn) => {
      btn.disabled = blocked;
    });
    buttonsIn(body, "[data-schedule-run]").forEach((btn) => {
      const id = btn.getAttribute("data-schedule-id");
      const entry = schedules.find((item) => item.id === id);
      const ineligible = !entry || stopped || entry.running === true
        || entry.definition_approved !== true || entry.profile_allowed !== true;
      btn.disabled = blocked || ineligible;
    });
  }

  /** @param {AgentBridgeUI.AutomationSnapshot | null} data */
  function renderAutomationSnapshot(data) {
    automationSnapshot = data && typeof data === "object" ? data : null;
    if (activePage !== "pageMissions") return;
    const body = $("automationBody");
    if (!body) return;
    const schedules = listOf(data && data.schedules);
    const emergency = data?.emergency_stop === true;
    let html = "";
    if (!data || data.available === false) {
      html = '<div class="empty-state"><div class="set-title">Schedules unavailable</div><div class="set-sub">' +
        escapeHtml((data && data.reason) || "Connect Bridge to inspect and run local maintenance schedules.") + "</div></div>";
    } else {
      html += '<div class="set-card">' +
        '<div class="set-row"><div class="set-col-grow"><span class="set-title">Maintenance scheduler</span>' +
        '<div class="set-sub">Active ' + escapeHtml(Number(data.active_count || 0)) + "/" +
        escapeHtml(Number(data.max_concurrent || 1)) + "</div></div>" +
        '<span class="pill ' + (emergency ? "warn" : "ok") + '">' +
        (emergency ? "Emergency stop" : "Ready") + "</span></div>" +
        '<div class="btn-row"><button class="mini-btn sm' + (emergency ? "" : " danger") +
        '" data-automation-emergency="' + (emergency ? "resume_schedules" : "emergency_stop") +
        '" type="button">' + (emergency ? "Resume schedules" : "Emergency stop") + "</button></div></div>";

      html += renderLocalReviews();
      if (!data.configured || schedules.length === 0) {
        html += '<div class="empty-state compact"><div class="set-title">No schedules configured</div>' +
          '<div class="set-sub">Add approved schedules in the private settings folder.</div></div>';
      } else {
        html += schedules.map((s) => {
          const last = s.last_result;
          const resultLine = last
            ? '<div class="item-meta">Last: <span class="pill ' + (last.status === "completed" ? "ok" : "warn") + '">' +
              escapeHtml(last.status) + "</span> " + escapeHtml(last.reason) + " (" + escapeHtml(last.iterations) + " iter)</div>"
            : '<div class="item-meta">No runs yet.</div>';
          return '<div class="set-card">' +
            '<div class="set-row"><span class="set-title">' + escapeHtml(s.label || s.id) + '</span>' +
            '<span class="pill ' + (s.enabled ? "ok" : "") + '">' + (s.enabled ? "Enabled" : "Disabled") + "</span></div>" +
            '<div class="item-meta"><code>' + escapeHtml(s.definition) + "</code> · " +
            escapeHtml(s.profile) + " · " + escapeHtml(s.rule_summary || "") + "</div>" +
            resultLine +
            renderLoopEventsList(s.recent_events) +
            '<div class="btn-row">' +
              '<button class="mini-btn sm" data-schedule-toggle="' + (s.enabled ? "disable" : "enable") +
              '" data-schedule-id="' + escapeHtml(s.id) + '" type="button">' + (s.enabled ? "Disable" : "Enable") + "</button>" +
              '<button class="mini-btn sm" data-schedule-run="run_now" data-schedule-id="' + escapeHtml(s.id) +
              '" type="button">' + (s.running ? "Running…" : "Run now") + "</button>" +
            "</div></div>";
        }).join("");
      }
    }
    if (body.innerHTML !== html) {
      body.innerHTML = html;
      for (const attribute of ["data-automation-emergency", "data-schedule-toggle", "data-schedule-run", "data-local-review"]) {
        const selector = "[" + attribute + "]";
        buttonsIn(body, selector).forEach((btn) => {
          btn.addEventListener("click", () => {
            if (activePage !== "pageMissions" || btn.disabled
                || !Array.from(buttonsIn(body, selector)).includes(btn)) return;
            if (attribute === "data-local-review") {
              const row = nativeReviews()?.maintenance?.definitions?.find(r => r.name === btn.getAttribute(attribute));
              const command = row && reviewAction(row);
              if (command) return invokeAutomationAction(command, null);
              return;
            }
            const action = /** @type {AgentBridgeUI.AutomationAction | null} */ (btn.getAttribute(attribute));
            if (action) return invokeAutomationAction(action, btn.getAttribute("data-schedule-id"));
          });
        });
      }
    }
    renderAutomationControls();
  }

  /**
   * @param {AgentBridgeUI.AutomationAction | AgentBridgeUI.ReviewAction} action
   * @param {string | null} scheduleId
   */
  async function invokeAutomationAction(action, scheduleId) {
    const stop = action === "emergency_stop";
    if (automationActionsBlocked() || automationEmergency || !automationSnapshot) return;
    const stopped = automationSnapshot.emergency_stop === true;
    if (stop ? stopped : automationMutation || (action === "resume_schedules" && !stopped)
        || (action === "run_now" && stopped)) return;

    const request = { epoch: pageEpoch, authority: automationAuthority(), superseded: false };
    const current = () => (stop ? automationEmergency : automationMutation) === request
      && !automationAuthorityPending && request.authority === automationAuthority();
    const visible = () => activePage === "pageMissions" && request.epoch === pageEpoch;
    if (stop) {
      automationEmergency = request;
      // A previously captured run reply can predate the stop even if it arrives later.
      if (automationMutation) automationMutation.superseded = true;
    } else {
      automationMutation = request;
    }
    automationRead++;
    automationInFlight = 0;
    renderAutomationControls();
    try {
      const updated = typeof action === "object"
        ? await invoke("local_agent_action", { generation: /** @type {number} */ (state?.gateway.generation), payload: action })
        : await invoke("run_automation_action", { action, scheduleId });
      if (!current() || request.superseded) return;
      renderAutomationSnapshot(updated);
      if (visible()) {
        showToast(stop && (updated?.available !== true || updated.emergency_stop !== true)
          ? "Emergency stop was not confirmed." : typeof action === "object"
            ? "Local review action applied." : "Schedule action applied.");
      }
    } catch (err) {
      if (current() && !request.superseded && visible()) showToast(String(err));
    } finally {
      // Old callbacks must not unlock a replacement workstation's requests.
      if (current()) {
        if (stop) automationEmergency = null;
        else automationMutation = null;
        renderAutomationControls();
        // Obtain the terminal run state after an overlapping stop, without
        // replacing the stop confirmation with the older mutation response.
        if (request.superseded && !automationEmergency && activePage === "pageMissions") {
          loadAutomation(true);
        }
      }
    }
  }

  async function loadAutomation(passive = false) {
    const body = $("automationBody");
    if (!body || automationAuthorityPending) return;
    if (automationSnapshot) renderAutomationSnapshot(automationSnapshot);
    // Keep the confirmed stop control visible during a long-running action.
    // No read started during either mutation may replace its receipt.
    if (automationMutation || automationEmergency) return;
    const read = ++automationRead;
    const epoch = pageEpoch;
    const generation = stateGeneration;
    const current = () => read === automationRead && epoch === pageEpoch
      && activePage === "pageMissions" && generation === stateGeneration;
    automationInFlight = read;
    if (!passive && !automationSnapshot) body.innerHTML = '<div class="empty-note">Loading schedules…</div>';
    try {
      const data = await invoke("get_automation_snapshot");
      if (!current()) return;
      renderAutomationSnapshot(data);
    } catch (err) {
      if (current()) {
        automationSnapshot = null;
        body.innerHTML = '<div class="empty-state"><div class="set-title">Schedules could not load</div><div class="set-sub">' + escapeHtml(err) + "</div></div>";
      }
    } finally {
      if (automationInFlight === read) automationInFlight = 0;
    }
  }

  /** @type {Record<string, string>} */
  const SESSION_PROVIDERS = { chatgpt: "ChatGPT", gemini: "Gemini", client: "AI client", local: "Local app" };
  /** @type {Record<string, string>} */
  const SESSION_TRANSPORTS = { http: "HTTP", stdio: "Terminal (stdio)" };
  const SESSIONS_LOADING = '<div class="item-meta">Loading sessions…</div>';

  /** @param {AgentBridgeUI.SessionRecord} session @returns {string} */
  function sessionName(session) {
    return (session.provider && SESSION_PROVIDERS[session.provider]) || "AI client";
  }

  /** @param {string | null | undefined} iso @returns {string} */
  function sinceText(iso) {
    if (!iso) return "-";
    const time = Date.parse(iso);
    if (!Number.isFinite(time)) return "-";
    const seconds = Math.max(0, Math.round((Date.now() - time) / 1000));
    if (seconds < 60) return "just now";
    if (seconds < 3600) return Math.round(seconds / 60) + " min ago";
    if (seconds < 86400) return Math.round(seconds / 3600) + " h ago";
    return Math.round(seconds / 86400) + " d ago";
  }

  /**
   * @template T
   * @param {T[] | null | undefined} value
   * @returns {T[]}
   */
  function listOf(value) {
    return Array.isArray(value) ? value : [];
  }

  /** @param {AgentBridgeUI.SessionContextEntry[] | null | undefined} contexts @returns {AgentBridgeUI.SessionMission[]} */
  function sessionMissions(contexts) {
    return listOf(contexts).reduce(
      /** @param {AgentBridgeUI.SessionMission[]} all @param {AgentBridgeUI.SessionContextEntry} ctx */
      (all, ctx) => all.concat(listOf(ctx.missions)),
      [],
    );
  }

  /**
   * @param {string} key
   * @param {string} title
   * @param {string} meta
   * @param {boolean} live
   * @returns {string}
   */
  function sessionRow(key, title, meta, live) {
    return '<button class="session-row" type="button" data-session="' + escapeHtml(key) + '">' +
      '<span class="dot' + (live ? " ok" : "") + '" aria-hidden="true"></span>' +
      '<span class="session-copy"><span class="item-name">' + escapeHtml(title) + "</span>" +
      '<span class="session-meta">' + escapeHtml(meta) + "</span></span>" +
      '<svg class="row-chevron" viewBox="0 0 16 16" width="12" height="12" fill="none" aria-hidden="true"><path d="M6 3.5L10.5 8 6 12.5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>' +
    "</button>";
  }

  /** @param {number} count @param {string} noun @returns {string} */
  function countText(count, noun) {
    return count + " " + noun + (count === 1 ? "" : "s");
  }

  /** @param {AgentBridgeUI.SessionsSnapshot | null} data @returns {string} */
  function renderSessionsList(data) {
    if (!data) return SESSIONS_LOADING;
    const sessions = listOf(data.sessions);
    const earlier = listOf(data.earlier);
    let html = "";
    if (data.available === false) {
      html += '<div class="item-meta">' + escapeHtml(data.reason || "Sessions appear while Bridge is running.") + "</div>";
    } else if (sessions.length === 0) {
      html += '<div class="empty-state compact"><div class="set-title">No AI connected yet</div>' +
        '<div class="set-sub">Sessions appear when an AI calls Bridge.</div></div>';
    }
    const live = sessions.filter((s) => s.live === true);
    const recent = sessions.filter((s) => s.live !== true);
    /** @param {string} heading @param {AgentBridgeUI.SessionRecord[]} list @returns {string} */
    const block = (heading, list) => list.length === 0 ? "" :
      '<h3 class="list-heading">' + heading + '</h3><div class="session-list">' + list.map((s) => {
        const parts = [s.live === true ? "Active " + sinceText(s.lastSeen) : "Seen " + sinceText(s.lastSeen),
          countText(sessionMissions(s.contexts).length, "mission"), countText(listOf(s.commands).length, "command")];
        return sessionRow("s:" + s.sessionId, sessionName(s) + (s.clientLabel ? " · " + s.clientLabel : ""), parts.join(" · "), s.live === true);
      }).join("") + "</div>";
    html += block("Live now", live) + block("Connected earlier", recent);
    if (earlier.length > 0) {
      html += '<h3 class="list-heading">Earlier mission contexts</h3><div class="session-list">' + earlier.map((ctx) =>
        sessionRow("c:" + ctx.contextId, ((ctx.actorKind && SESSION_PROVIDERS[ctx.actorKind]) || ctx.actorKind || "Agent") + " context",
          "Seen " + sinceText(ctx.lastSeen || ctx.attachedAt) + " · " + countText(listOf(ctx.missions).length, "mission"), false)
      ).join("") + "</div>";
    }
    return html;
  }

  /**
   * @param {string} missionId
   * @param {number} revision
   * @param {boolean | undefined} permitted
   * @returns {string}
   */
  function handoffButton(missionId, revision, permitted) {
    if (typeof permitted !== "boolean" || typeof missionId !== "string" || !/^mis_[0-9a-f]{32}$/.test(missionId)
        || !Number.isSafeInteger(revision) || revision < 1) return "";
    if (!permitted) {
      return '<button class="mini-btn sm" type="button" disabled>Copy handoff</button>' +
        '<p class="set-sub">To enable copying, an attached mission member must record the checkpoint ' +
        '<code>handoff: desktop-copy</code> for the current revision. The grant lasts five minutes.</p>';
    }
    return '<button class="mini-btn sm" type="button" data-copy-handoff="' + escapeHtml(missionId)
      + '" data-handoff-revision="' + revision + '">Copy handoff</button>';
  }

  /** @param {HTMLElement} body */
  function bindHandoffButtons(body) {
    for (const button of buttonsIn(body, "[data-copy-handoff]")) {
      button.addEventListener("click", async () => {
        const missionId = button.getAttribute("data-copy-handoff") || "";
        const revision = Number(button.getAttribute("data-handoff-revision"));
        const epoch = pageEpoch, generation = stateGeneration;
        const current = () => epoch === pageEpoch && generation === stateGeneration
          && Array.from(buttonsIn(body, "[data-copy-handoff]")).includes(button);
        if (!current()) return;
        button.disabled = true;
        try {
          const result = await invoke("get_mission_handoff", { missionId, revision });
          if (!current()) return;
          if (typeof result?.handoff !== "string" || result.max_bytes !== 4096
              || result.handoff.length > 4096) throw new Error("Invalid handoff");
          await navigator.clipboard.writeText(result.handoff);
          if (current()) showToast(result.truncated ? "Handoff copied (limited)." : "Handoff copied.");
        } catch (_) {
          if (current()) showToast("Copy unavailable. Ask an attached member to approve it again.");
        } finally {
          if (current()) button.disabled = false;
        }
      });
    }
  }

  /** @param {AgentBridgeUI.SessionMission} mission @returns {string} */
  function missionCard(mission) {
    const subtasks = listOf(mission.subtasks);
    const pillCls = mission.status === "blocked" ? "warn" : "ok";
    return '<div class="mission-block">' +
      '<div class="set-row"><span class="item-name">' + escapeHtml(mission.goal) + '</span><span class="pill ' + pillCls + '">' + escapeHtml(mission.status) + "</span></div>" +
      '<div class="session-meta">' + escapeHtml([mission.role ? "Role " + mission.role : "", "Revision " + mission.revision, "Updated " + sinceText(mission.updatedAt)].filter(Boolean).join(" · ")) + "</div>" +
      (subtasks.length === 0 ? "" : '<ul class="subtask-list">' + subtasks.map((t) =>
        '<li><span class="subtask-title">' + escapeHtml(t.title) + (t.assignedToContext === true ? ' <span class="pill accent">this session</span>' : "") +
        '</span><span class="pill' + (t.status === "completed" ? " ok" : t.status === "blocked" ? " warn" : "") + '">' + escapeHtml(String(t.status).replace(/_/g, " ")) + "</span></li>"
      ).join("") + "</ul>") +
      handoffButton(mission.missionId, mission.revision, mission.copyHandoff) +
    "</div>";
  }

  /** @returns {{ bootId: string, sessionId: string, key: string } | null} */
  function selectedAuditSession() {
    const session = selectedSessionKey?.startsWith("s:") ? selectedSessionKey.slice(2) : "";
    const boot = sessionsSnapshot?.bootId;
    if (activePage !== "pageSession" || sessionsSnapshot?.available !== true || !boot ||
        !/^[a-f0-9]{32}$/.test(boot) || !/^[a-f0-9]{32}$/.test(session) ||
        !listOf(sessionsSnapshot.sessions).some(row => row.sessionId === session)) return null;
    return {bootId: boot, sessionId: session, key: boot + "/" + session};
  }

  async function loadSessionHistory() {
    const selected = selectedAuditSession();
    if (!selected) return;
    const epoch = pageEpoch, generation = stateGeneration;
    if (sessionHistoryRead?.key === selected.key && sessionHistoryRead.epoch === epoch
        && sessionHistoryRead.generation === generation) return;
    const read = {key: selected.key, epoch, generation};
    sessionHistoryRead = read;
    /** @type {AgentBridgeUI.SessionHistoryResult} */
    let value;
    try {
      value = await invoke("get_session_history", {bootId: selected.bootId, sessionId: selected.sessionId});
    } catch (_) {
      value = {available: false};
    }
    if (sessionHistoryRead !== read) return;
    sessionHistoryRead = null;
    if (pageEpoch !== epoch || stateGeneration !== generation || selectedAuditSession()?.key !== selected.key) return;
    sessionHistory = {key: selected.key, epoch, generation, value};
    renderSessionsView();
  }

  /**
   * @param {AgentBridgeUI.AuditHistorySnapshot | AgentBridgeUI.SessionHistoryResult | null | undefined} history
   * @param {{ bootId: string, sessionId: string } | null} [selected]
   * @returns {string}
   */
  function renderAuditHistory(history, selected = null) {
    const title = '<h3 class="set-title">Audit history</h3>';
    const lostCount = typeof history?.lost === "number" && Number.isSafeInteger(history.lost) ? history.lost : 0;
    const lost = lostCount > 0
      ? '<p class="item-meta notice-warn">' + lostCount + ' audit record' + (lostCount === 1 ? '' : 's') + ' lost across the workstation.</p>' : '';
    if (history?.available !== true || !Array.isArray(history.records)) {
      return title + lost + '<p class="item-meta">Audit history unavailable.</p>';
    }
    const rows = history.records.filter(row => row && (!selected ||
      (row.boot_id === selected.bootId && row.session_id === selected.sessionId))).slice(0, 50);
    if (!rows.length) return title + lost + '<p class="item-meta">No retained audit records.</p>';
    /** @param {unknown} value @returns {string} */
    const label = value => typeof value === "string" && /^[a-z0-9_./-]{1,96}$/.test(value) ? value : "";
    return title + lost + '<ol class="audit-list">' + rows.map(row => {
      const when = typeof row.timestamp_unix_ms === "number" && Number.isSafeInteger(row.timestamp_unix_ms)
        ? new Date(row.timestamp_unix_ms).toJSON() : null;
      const duration = typeof row.duration_ms === "number" && Number.isSafeInteger(row.duration_ms) && row.duration_ms >= 0
        ? row.duration_ms + " ms" : "";
      const source = row.provider && ["local", "chatgpt", "gemini", "client"].includes(row.provider) ? row.provider : "";
      const meta = [when, source, duration, ...auditReferences(row)].filter(Boolean).join(" · ");
      return '<li class="audit-row"><div class="audit-main"><code>' + escapeHtml(label(row.tool_name) || label(row.method) || "other") +
        '</code>' + codeBadge(row.tool_name) + ' <span class="pill' + (row.outcome === "success" ? " ok" : " warn") + '">' +
        escapeHtml(label(row.outcome) || "unknown") + '</span></div><div class="audit-meta">' + escapeHtml(meta) + '</div></li>';
    }).join("") + '</ol>';
  }

  /** @param {string} key @returns {string} */
  function renderSessionDetail(key) {
    const data = sessionsSnapshot;
    const id = key.slice(2);
    const session = key.startsWith("s:") ? listOf(data && data.sessions).find((s) => s.sessionId === id) : null;
    const context = key.startsWith("c:") ? listOf(data && data.earlier).find((c) => c.contextId === id) : null;
    if (!session && !context) {
      reqEl("sessionTitle").textContent = "Session";
      if (!data) return SESSIONS_LOADING;
      if (data?.available === false) {
        return '<div class="item-meta notice-warn">' + escapeHtml(data.reason || "Sessions unavailable.") + "</div>";
      }
      return '<div class="empty-state"><div class="set-title">Session no longer listed</div><div class="set-sub">Go back to see current sessions.</div></div>';
    }
    if (context) {
      reqEl("sessionTitle").textContent = ((context.actorKind && SESSION_PROVIDERS[context.actorKind]) || "Agent") + " context";
      const missions = listOf(context.missions);
      return '<section class="set-card"><dl class="kv kv-compact"><dt>Context</dt><dd>' + escapeHtml(context.contextId) + "</dd>" +
        "<dt>Attached</dt><dd>" + escapeHtml(context.attachedAt || "-") + "</dd><dt>Last seen</dt><dd>" + escapeHtml(context.lastSeen || "-") + "</dd></dl></section>" +
        '<section class="set-card"><h3 class="set-title">Missions</h3>' +
        (missions.length ? missions.map(missionCard).join("") : '<div class="item-meta">No missions.</div>') + "</section>";
    }
    if (!session) return "";
    reqEl("sessionTitle").textContent = sessionName(session);
    const missions = sessionMissions(session.contexts);
    const commands = listOf(session.commands);
    const calls = listOf(session.toolCalls);
    const transportLabel = (session.transport && SESSION_TRANSPORTS[session.transport]) || session.transport || "-";
    let html = '<section class="set-card">' +
      '<div class="session-status"><span class="dot' + (session.live === true ? " ok" : "") + '" aria-hidden="true"></span>' +
      escapeHtml(session.live === true ? "Live, active " + sinceText(session.lastSeen) : "Not live, seen " + sinceText(session.lastSeen)) + "</div>" +
      '<dl class="kv"><dt>Connection</dt><dd>' + escapeHtml(sessionName(session) + " · " + transportLabel) + "</dd>" +
      (session.clientLabel ? "<dt>Client</dt><dd>" + escapeHtml(session.clientLabel) + "</dd>" : "") +
      "<dt>First seen</dt><dd>" + escapeHtml(session.firstSeen || "-") + "</dd>" +
      "<dt>Requests</dt><dd>" + escapeHtml(session.requestCount) + (Number(session.inFlight) > 0 ? ", " + escapeHtml(session.inFlight) + " in progress" : "") + "</dd></dl></section>";
    html += '<section class="set-card"><h3 class="set-title">Missions</h3>' +
      (missions.length ? missions.map(missionCard).join("") : '<div class="item-meta">No missions in this session.</div>') + "</section>";
    html += '<section class="set-card"><h3 class="set-title">Commands</h3>' +
      (commands.length ? '<ol class="audit-list">' + commands.map((c) =>
        '<li class="audit-row"><div class="audit-main"><code>' + escapeHtml(c.program) + '</code> <span class="pill' + (c.state === "running" ? " accent" : c.exitCode === 0 ? " ok" : " warn") + '">' +
        escapeHtml(c.state === "running" ? "running" : "exit " + (c.exitCode === null || c.exitCode === undefined ? "-" : c.exitCode)) + "</span></div>" +
        '<div class="audit-meta">' + escapeHtml("Started " + sinceText(c.startedAt) + (c.endedAt ? " · ended " + sinceText(c.endedAt) : "")) + "</div></li>"
      ).join("") + "</ol>" : '<div class="item-meta">No commands run.</div>') + "</section>";
    html += '<section class="set-card"><h3 class="set-title">Recent tool calls</h3>' +
      (calls.length ? '<ol class="audit-list">' + calls.map((t) =>
        '<li class="audit-row"><div class="audit-main"><code>' + escapeHtml(t.toolName) + '</code>' + codeBadge(t.toolName) + ' <span class="pill' + (t.outcome === "success" ? " ok" : " warn") + '">' + escapeHtml(t.outcome || "-") + "</span></div>" +
        '<div class="audit-meta">' + escapeHtml(t.time || "-") + "</div></li>"
      ).join("") + "</ol>" : '<div class="item-meta">No tool calls yet.</div>') + "</section>";
    const selected = selectedAuditSession();
    if (selected && sessionHistory) {
      const current = sessionHistory.key === selected.key && sessionHistory.epoch === pageEpoch
        && sessionHistory.generation === stateGeneration;
      html += '<section class="set-card">' + (current ? renderAuditHistory(sessionHistory.value, selected)
        : '<h3 class="set-title">Audit history</h3><p class="item-meta">Loading audit history…</p>') + '</section>';
    } else if (selected) {
      html += '<section class="set-card"><h3 class="set-title">Audit history</h3><p class="item-meta">Loading audit history…</p></section>';
    }
    const missionIds = new Set(missions.map(mission => mission.missionId).filter(Boolean));
    const loops = listOf((data && data.automationLoops) || (automationSnapshot && automationSnapshot.recent_loops))
      .filter(loop => {
        const mid = loop.missionId || loop.mission_id;
        return Boolean(mid && missionIds.has(mid));
      });
    if (loops.length > 0) {
      html += '<section class="set-card"><h3 class="set-title">Loop history</h3>' +
        loops.slice(0, 5).map((loopItem) => {
          const reason = loopItem.stopReason || loopItem.stop_reason || "-";
          const mid = loopItem.missionId || loopItem.mission_id || "";
          return '<div class="mission-block"><div class="set-row"><span class="item-name">' + escapeHtml(mid) +
            '</span><span class="pill ' + (reason === "completed" ? "ok" : "warn") + '">' + escapeHtml(reason) + "</span></div>" +
            renderLoopEventsList(loopItem.events) + "</div>";
        }).join("") + "</section>";
    }
    return html;
  }

  function sessionsPageVisible() {
    return activePage === "pageMain" || activePage === "pageMissions" || activePage === "pageSession";
  }

  function renderSessionsBadge() {
    const count = sessionsSnapshot?.available === true ? sessionsSnapshot.totals?.live : null;
    const visible = typeof count === "number" && Number.isSafeInteger(count) && count > 0;
    const badge = reqEl("sessionsBadge");
    badge.classList.toggle("hidden", !visible);
    badge.textContent = visible ? String(count) : "";
    if (visible) badge.setAttribute("aria-label", count + " live sessions");
    else badge.removeAttribute("aria-label");
  }

  function renderSessionsView() {
    if (activePage === "pageMissions") {
      const html = renderSessionsList(sessionsSnapshot);
      const body = reqEl("sessionsBody");
      if (body.innerHTML === html) return;
      const focused = document.activeElement?.getAttribute("data-session");
      body.innerHTML = html;
      if (focused) {
        const row = /** @type {HTMLElement | undefined} */ (Array.from(body.querySelectorAll("[data-session]")).find(el => el.getAttribute("data-session") === focused));
        (row ?? reqEl("refreshMissionsBtn")).focus({ preventScroll: true });
      }
    } else if (activePage === "pageSession" && selectedSessionKey) {
      const html = renderSessionDetail(selectedSessionKey);
      const body = reqEl("sessionBody");
      if (body.innerHTML !== html) {
        body.innerHTML = html;
        bindHandoffButtons(body);
      }
    }
  }

  async function loadSessions(passive = false) {
    if (!passive) renderSessionsView();
    if (sessionsRequest?.generation === stateGeneration) return;
    const request = { generation: stateGeneration };
    sessionsRequest = request;
    const current = () => sessionsRequest === request && request.generation === stateGeneration;
    try {
      const data = await invoke("get_sessions");
      if (!current()) return;
      sessionsSnapshot = data && typeof data === "object" ? data : { available: false, reason: "Sessions unavailable." };
    } catch (err) {
      if (!current()) return;
      sessionsSnapshot = { available: false, reason: "Sessions could not load: " + String(err) };
    } finally {
      if (sessionsRequest === request) sessionsRequest = null;
    }
    renderSessionsBadge();
    renderSessionsView();
    loadSessionHistory();
  }

  /** @param {AgentBridgeUI.ExtensionOperation | null | undefined} operation @returns {boolean} */
  function extensionOperationActive(operation) {
    return Boolean(operation && operation.status && ["starting", "awaiting_authorization"].includes(operation.status));
  }

  /** @param {unknown} value @returns {URL | null} */
  function safeExtensionAuthorizationUrl(value) {
    if (typeof value !== "string" || /[\u0000-\u0020\u007f\\]/.test(value)) return null;
    const authority = /^https?:\/\/([^/?#]+)(?:[/?#]|$)/i.exec(value);
    if (!authority) return null;
    try {
      const url = new URL(value);
      if (url.username || url.password) return null;
      if (url.protocol === "https:" || (url.protocol === "http:"
        && /^(127\.0\.0\.1|\[::1\])(?::[0-9]+)?$/.test(authority[1]))) return url;
    } catch (_) {}
    return null;
  }

  /** @param {AgentBridgeUI.PanelState | null | undefined} [panel] @returns {boolean} */
  function canDecideExtensions(panel = state) {
    return Boolean(panel && usesLiveWorkstation(panel) && !stateError && !gatewayControls(panel).phase
      && panel.liveProfile && panel.liveProfile.connected && panel.extensions && panel.extensions.canDecide);
  }

  function renderExtensionControls() {
    const body = reqEl("approvalsBody");
    const operation = state && state.extensions && state.extensions.oauthOperation;
    const disabled = !canDecideExtensions() || mutationsBlocked() || extensionOperationActive(operation);
    buttonsIn(body, "[data-ext-auth-open]").forEach((button) => {
      button.disabled = !canDecideExtensions() || mutationsBlocked();
    });
    for (const selector of ["[data-oauth-cb]", "[data-oauth-approve]"]) {
      /** @type {NodeListOf<HTMLInputElement | HTMLButtonElement>} */ (body.querySelectorAll(selector))
        .forEach((input) => { input.disabled = operatorMutationsBlocked(); });
    }
    const enroll = /** @type {HTMLButtonElement | null} */ ($("enrollBtn"));
    if (enroll) enroll.disabled = operatorMutationsBlocked();
    buttonsIn(body, "[data-ext-test]").forEach((button) => {
      button.disabled = !canDecideExtensions() || mutationsBlocked()
        || button.getAttribute("data-ext-enabled") !== "true";
    });
    buttonsIn(body, "[data-ext-reload]").forEach((button) => {
      button.disabled = !canDecideExtensions() || mutationsBlocked();
    });
    inputsIn(body, "[data-ext-review]").forEach((input) => { input.disabled = disabled; });
    buttonsIn(body, "[data-ext-decide]").forEach((button) => {
      const id = button.getAttribute("data-ext-request");
      const review = /** @type {HTMLInputElement | null} */ (body.querySelector('[data-ext-review="' + id + '"]'));
      button.disabled = disabled || (button.getAttribute("data-ext-decide") === "approve"
        && (!review || !review.checked));
    });
  }

  /** @param {AgentBridgeUI.ExtensionOperation | null | undefined} operation @returns {string} */
  function renderExtensionOperation(operation) {
    if (!operation) return "";
    const active = extensionOperationActive(operation);
    /** @type {NonNullable<AgentBridgeUI.ExtensionOperation["result"]>} */
    const result = operation.result || {};
    const approved = operation.status === "completed" && result.decision === "approved";
    let message = active ? "Authorization is pending. No approval has been recorded yet."
      : approved ? "OAuth authorization approved and recorded."
      : (operation.error || "Authorization result: " + (result.reason || result.decision || operation.status));
    let action = "";
    if (active && operation.auth_url) {
      const url = safeExtensionAuthorizationUrl(operation.auth_url);
      if (url) {
        message = "Open the provider page to authorize this request. Waiting for its callback.";
        action = '<div class="item-meta"><code>' + escapeHtml(url.origin + url.pathname) + "</code></div>" +
          '<button class="mini-btn full-w" data-ext-auth-open type="button">Open authorization page</button>';
      } else {
        message = "The authorization address is invalid. Review the extension configuration.";
      }
    }
    return '<div class="set-card"><div class="set-title">Extension authorization</div>' +
      '<div class="set-sub">' + escapeHtml(message) + "</div>" +
      '<div class="item-meta">Request: <code>' + escapeHtml(operation.request_id) + "</code></div>" +
      action + "</div>";
  }

  /** @param {AgentBridgeUI.ExtensionOperation | null | undefined} operation */
  function scheduleExtensionPoll(operation) {
    if (extensionPollTimer !== null) clearTimeout(extensionPollTimer);
    extensionPollTimer = null;
    if (!extensionOperationActive(operation)) {
      extensionPollRequest = null;
      return;
    }
    const reqId = operation?.request_id || null;
    if (extensionPollRequest !== reqId) {
      extensionPollRequest = reqId;
      extensionPollDeadline = Date.now() + 240000;
    }
    if (activePage !== "pageApprovals" || Date.now() >= extensionPollDeadline) return;
    extensionPollTimer = setTimeout(() => {
      extensionPollTimer = null;
      if (activePage !== "pageApprovals" || extensionDecisionInFlight
        || Date.now() >= extensionPollDeadline) return;
      return loadApprovalsDrawer(true);
    }, 1000);
  }

  /** @param {AgentBridgeUI.ExtensionDecisionReceipt} receipt @returns {string} */
  function extensionReceiptMessage(receipt) {
    const operation = receipt.oauth_operation;
    if (extensionOperationActive(operation)) return "Authorization started. Review its pending status.";
    const result = operation ? operation.result || {} : receipt;
    if (operation && operation.status === "failed") {
      return operation.error || "Authorization could not be confirmed. Refresh its status.";
    }
    if (result.decision === "approved") {
      return "Extension approved. Current effect: " + String(result.effect_now ?? "see status") + ".";
    }
    if (result.decision === "refused") return "Extension refused.";
    return "Decision recorded: " + String(result.reason || result.decision || "review its status") + ".";
  }

  /**
   * @param {AgentBridgeUI.PanelState | null | undefined} panel
   * @param {AgentBridgeUI.ExtensionServerSummary | null | undefined} srv
   * @returns {string | null}
   */
  function extensionServerAuthorityKey(panel, srv) {
    if (!srv || srv.enabled !== true) return null;
    const fp = (typeof srv.config_sha256 === "string" && srv.config_sha256) ? srv.config_sha256
      : (typeof srv.configSha256 === "string" && srv.configSha256) ? srv.configSha256
      : JSON.stringify([srv.transport || null, srv.endpoint || null, srv.executable || null, srv.executable_sha256 || null]);
    return JSON.stringify([
      Number(panel?.gateway?.generation ?? 0),
      panel?.extensions?.generation ?? null,
      srv.id,
      fp,
    ]);
  }

  /** @param {AgentBridgeUI.PanelState | null | undefined} panel @returns {boolean} */
  function pruneExtensionTestResults(panel) {
    /** @type {Map<string, AgentBridgeUI.ExtensionServerSummary>} */
    const servers = new Map(
      ((panel && panel.extensions && panel.extensions.servers) || [])
        .filter((srv) => Boolean(srv.id))
        .map((srv) => [/** @type {string} */ (srv.id), srv]),
    );
    let changed = false;
    for (const [id, entry] of extensionTestResults.entries()) {
      const currentKey = extensionServerAuthorityKey(panel, servers.get(id));
      if (!currentKey || !entry || entry.authorityKey !== currentKey) {
        extensionTestResults.delete(id);
        changed = true;
      }
    }
    return changed;
  }

  /** @param {HTMLButtonElement} button */
  async function testExtensionConnection(button) {
    if (mutationsBlocked() || !canDecideExtensions()
      || button.getAttribute("data-ext-enabled") !== "true") return;
    const server = button.getAttribute("data-ext-test");
    if (!server) return;
    const startSrv = (state?.extensions?.servers || []).find((srv) => srv.id === server);
    const startKey = extensionServerAuthorityKey(state, startSrv);
    if (!startKey) return;
    const startEpoch = extensionProbeEpoch;
    const startGatewayGen = Number(state?.gateway?.generation ?? 0);
    const startExtGen = state?.extensions?.generation ?? null;
    /** @param {AgentBridgeUI.ExtensionTestReport | null} report @returns {boolean} */
    const stillMatchesAuthority = (report) => {
      if (startEpoch !== extensionProbeEpoch) return false;
      if (Number(state?.gateway?.generation ?? 0) !== startGatewayGen) return false;
      if ((state?.extensions?.generation ?? null) !== startExtGen) return false;
      const currentSrv = (state?.extensions?.servers || []).find((srv) => srv.id === server);
      const currentKey = extensionServerAuthorityKey(state, currentSrv);
      if (!currentKey || currentKey !== startKey) return false;
      if (report && typeof report.config_sha256 === "string" && typeof currentSrv?.config_sha256 === "string"
        && report.config_sha256 !== currentSrv.config_sha256) {
        return false;
      }
      if (report && typeof report.generation === "number" && Number.isFinite(report.generation)
        && typeof state?.extensions?.generation === "number" && Number.isFinite(state.extensions.generation)
        && report.generation !== state.extensions.generation) {
        return false;
      }
      return true;
    };
    extensionTestInFlight = true;
    approvalsRead++;
    renderExtensionControls();
    try {
      const report = await invoke("test_extension_connection", { server });
      if (!stillMatchesAuthority(report)) return;
      extensionTestResults.set(server, { authorityKey: startKey, report });
      const latency = typeof report?.latency_ms === "number" && Number.isFinite(report.latency_ms)
        ? " (" + report.latency_ms + " ms)" : "";
      if (report?.ok === true) {
        showToast("Extension " + server + " connected" + latency + ".");
      } else {
        showToast("Extension " + server + " check failed: " + String(report?.error_class || report?.status || "error") + latency + ".");
      }
    } catch (err) {
      if (!stillMatchesAuthority(null)) return;
      extensionTestResults.set(server, { authorityKey: startKey, report: { ok: false, status: "error", error_class: String(err) } });
      showToast(String(err));
    } finally {
      extensionTestInFlight = false;
      approvalsSnapshotKey = null;
      if (activePage === "pageApprovals") await loadApprovalsDrawer();
      renderExtensionControls();
    }
  }

  async function reloadExtensions() {
    if (mutationsBlocked() || !canDecideExtensions()) return;
    extensionTestInFlight = true;
    extensionProbeEpoch++;
    extensionTestResults.clear();
    approvalsRead++;
    renderExtensionControls();
    try {
      const receipt = await invoke("reload_extensions");
      extensionProbeEpoch++;
      extensionTestResults.clear();
      const count = typeof receipt?.server_count === "number" && Number.isFinite(receipt.server_count) ? receipt.server_count : 0;
      const gen = typeof receipt?.generation === "number" && Number.isFinite(receipt.generation) ? " · gen " + receipt.generation : "";
      showToast("Extensions reloaded (" + count + " server(s)" + gen + ").");
    } catch (err) {
      showToast("Extension reload failed: " + String(err));
    } finally {
      extensionTestInFlight = false;
      approvalsSnapshotKey = null;
      if (activePage === "pageApprovals") await loadApprovalsDrawer();
      renderExtensionControls();
    }
  }

  /** @param {HTMLButtonElement} button */
  async function decideExtension(button) {
    if (mutationsBlocked() || !canDecideExtensions()
      || extensionOperationActive(state?.extensions?.oauthOperation)) return;
    const id = button.getAttribute("data-ext-request") || "";
    const approve = button.getAttribute("data-ext-decide") === "approve";
    const review = /** @type {HTMLInputElement | null} */ (reqEl("approvalsBody").querySelector('[data-ext-review="' + id + '"]'));
    const reviewed = Boolean(review && review.checked);
    if (approve && !reviewed) {
      showToast("Review the exact proposal before approving it.");
      return;
    }
    extensionDecisionInFlight = true;
    extensionProbeEpoch++;
    approvalsRead++;
    stateGeneration++;
    if (extensionPollTimer !== null) clearTimeout(extensionPollTimer);
    renderExtensionControls();
    try {
      const receipt = await invoke("decide_extension_request", { requestId: id, approve, reviewed });
      extensionProbeEpoch++;
      extensionTestResults.clear();
      showToast(extensionReceiptMessage(receipt));
    } catch (err) {
      showToast(String(err));
    } finally {
      extensionDecisionInFlight = false;
      stateGeneration++;
      if (activePage === "pageApprovals") await loadApprovalsDrawer();
      else await refreshState();
      renderExtensionControls();
    }
  }

  function rememberOAuthCallbacks() {
    inputsIn(reqEl("approvalsBody"), "[data-oauth-cb]").forEach((input) => {
      const id = input.getAttribute("data-oauth-cb") || "";
      if (input.value) oauthCallbackDrafts.set(id, input.value);
      else oauthCallbackDrafts.delete(id);
    });
  }

  async function loadApprovalsDrawer(polling = false, passive = false) {
    if (extensionDecisionInFlight) return;
    approvalsInFlight++;
    if (extensionPollTimer !== null) clearTimeout(extensionPollTimer);
    extensionPollTimer = null;
    const currentRead = ++approvalsRead;
    const body = reqEl("approvalsBody");
    rememberOAuthCallbacks();
    if (!polling) {
      approvalsSnapshotKey = null;
      body.innerHTML = '<div class="empty-note">Checking requests…</div>';
    }
    const generation = stateGeneration;
    const read = ++nextStateRead;
    try {
      const [oauth, panel] = await Promise.all([
        invoke("get_oauth_pending"),
        invoke("get_panel_state"),
      ]);
      if (currentRead !== approvalsRead || activePage !== "pageApprovals" || extensionDecisionInFlight
        || generation !== stateGeneration || read < lastStateRead || isStaleNativeSnapshot(panel)) return;
      if (generation === stateGeneration && read >= lastStateRead && !profileChanging && !panelBusy) {
        lastStateRead = read;
        stateError = "";
        renderMain(panel);
      }

      /** @param {AgentBridgeUI.OAuthPendingRequest} req @returns {string} */
      function requestClientLabel(req) {
        const provider = String((req && req.provider) || "").toLowerCase();
        if (provider === "chatgpt") return "ChatGPT";
        if (provider === "gemini") return "Gemini";
        if (String(req?.clientId).startsWith("https://")) return "Client";
        const name = String((req && req.clientName) || "").toLowerCase();
        if ((req && req.redirectUri) === "https://antigravity.google/oauth-callback" || name.includes("antigravity")) {
          return "Antigravity";
        }
        if (name.includes("codex")) return "Codex";
        if (name.includes("claude")) return "Claude";
        return "Client";
      }
      let html = "";
      if (!oauth.configured) {
        html += '<div class="set-card"><div class="set-title">Web connections</div>' +
          '<div class="set-sub">Set up the web relay in Settings to connect ChatGPT or Gemini web.</div></div>';
      } else {
        html += '<div class="set-card">' +
          '<div class="set-row">' +
            '<div class="set-col-grow"><div class="set-title">Web connections</div><div class="set-sub origin-full">' + escapeHtml(oauth.origin) + "</div></div>" +
            '<button class="mini-btn sm" id="enrollBtn" type="button" title="Let a new AI client ask for access during the next 10 minutes">Allow new (10 min)</button>' +
          "</div>";
        const pending = oauth.pending || [];
        if (pending.length === 0) {
          html += '<div class="item-meta">No pending connection requests.</div>';
        } else {
          html += pending.map((req) => {
            const provider = String((req && req.provider) || "").toLowerCase();
            const cimd = String(req.clientId).startsWith("https://");
            const unifiedCimd = cimd && req.capability?.kind === "unified-v1";
            const access = unifiedCimd && typeof req.cimdAccess === "string" ? req.cimdAccess.trim() : "";
            const declaredNotice = cimd
              ? '<div class="item-meta">Declared name (unverified) <code>' + escapeHtml(req.clientName) + '</code></div>'
              : provider === "chatgpt" || provider === "gemini" ? ""
                : '<div class="item-meta">Name declared by the client, not verified.</div>';
            return '<div class="request-block">' +
              '<div class="set-row request-head"><span class="set-title">' + escapeHtml(requestClientLabel(req)) +
                '</span><span class="pill accent" title="Client ID">' + escapeHtml(req.clientId) + "</span></div>" +
              declaredNotice +
              '<div class="item-meta">Match this request ID with the authorization page before approving<br><code>' + escapeHtml(req.id) + '</code></div>' +
              '<dl class="kv"><dt>Callback</dt><dd><code>' + escapeHtml(req.redirectUri) + "</code></dd>" +
              "<dt>Resource</dt><dd><code>" + escapeHtml(req.resource) + "</code></dd></dl>" +
              renderCapabilitySelection(oauth.capabilitySelection, req.capability || { kind: "legacy" }) +
              renderCapability(req.capability) +
              (unifiedCimd && !access
                ? '<div class="set-title">The access summary is unavailable. Refresh before approving.</div>' +
                  '<button class="action-btn full-w" type="button" disabled>Approve connection</button>'
                : (access ? '<div class="set-title">' + escapeHtml(access) + '</div>' : "") +
                  '<label class="field"><span class="field-label">To approve, paste the callback link shown by the client</span>' +
                  '<input class="text-input" data-oauth-cb="' + escapeHtml(req.id) + '" type="text" placeholder="https://…"></label>' +
                  '<button class="action-btn full-w" data-oauth-approve="' + escapeHtml(req.id) + '" type="button">Approve connection</button>') +
            "</div>";
          }).join("");
        }
        html += "</div>";
      }

      /** @type {AgentBridgeUI.ExtensionsSummary} */
      const ext = panel.extensions || {};
      if (pruneExtensionTestResults(panel)) {
        approvalsSnapshotKey = null;
      }
      const probeKey = Array.from(extensionTestResults.entries()).map(([id, entry]) => [
        id, entry.authorityKey, entry.report?.ok, entry.report?.status, entry.report?.latency_ms, entry.report?.error_class,
      ]);
      const snapshotKey = JSON.stringify([oauth, ext, canDecideExtensions(panel), probeKey]);
      if (passive && !nativeApprovalsRefreshNeeded && snapshotKey === approvalsSnapshotKey) {
        scheduleExtensionPoll(ext.oauthOperation);
        return;
      }
      if (ext.configured && ext.exists) {
        const servers = ext.servers || [];
        const requests = ext.requests || [];
        html += '<div class="set-card"><div class="set-row"><span class="set-title">Extensions</span>' +
          '<button class="mini-btn xs" data-ext-reload type="button">Reload</button></div>';
        if (servers.length === 0) {
          html += '<div class="set-sub">No extensions added.</div>';
        } else {
          html += servers.map((srv) => {
            const oauthMeta = srv.id && ext.outboundOauth ? ext.outboundOauth[srv.id] : undefined;
            const tokenStatus = oauthMeta && oauthMeta.tokenStatus;
            const tokenStatusKnown = tokenStatus && typeof tokenStatus === "object"
              && !Array.isArray(tokenStatus) && typeof tokenStatus.token_stored === "boolean"
              && typeof tokenStatus.token_expired === "boolean";
            const tokenStored = tokenStatusKnown && tokenStatus.token_stored === true;
            const tokenExpired = tokenStored && tokenStatus.token_expired === true;
            const tokenLabel = !tokenStatusKnown ? "Token status unavailable"
              : tokenExpired ? "Token expired" : (tokenStored ? "Token stored" : "No token");
            const tokenClass = tokenExpired ? "warn" : (tokenStored ? "ok" : "");
            const badge = '<span class="pill-group"><span class="pill" title="Extension enabled">' + (srv.enabled ? "On" : "Off") +
              '</span><span class="pill ' + tokenClass + '" title="Local OAuth token status">' +
              tokenLabel + '</span><button class="mini-btn xs" data-ext-test="' + escapeHtml(srv.id) +
              '" data-ext-enabled="' + (srv.enabled ? "true" : "false") + '" type="button">Test</button></span>';
            const currentKey = extensionServerAuthorityKey(panel, srv);
            const probeEntry = srv.id ? extensionTestResults.get(srv.id) : undefined;
            const probe = currentKey && probeEntry && probeEntry.authorityKey === currentKey ? probeEntry.report : null;
            const probeLine = probe
              ? '<div class="item-meta">' + escapeHtml(
                (probe.ok === true ? "Check OK" : "Check failed: " + (probe.error_class || probe.status || "error"))
                + (typeof probe.latency_ms === "number" && Number.isFinite(probe.latency_ms) ? " · " + probe.latency_ms + " ms" : "")
                + (probe.protocol_version ? " · " + probe.protocol_version : "")
              ) + "</div>"
              : "";
            return '<div class="set-row list-row"><span class="item-name">' + escapeHtml(srv.id) + "</span>" + badge + "</div>" + probeLine;
          }).join("");
        }
        if (!canDecideExtensions(panel)) {
          html += '<div class="set-sub">Connect Bridge to review requests.</div>';
        }
        if (requests.length > 0) {
          html += '<h3 class="list-heading">Requests</h3>';
          html += requests.map((r) => {
            const pending = r.status === "pending" && /^[0-9a-fA-F]{64}$/.test(r.requestId);
            const server = servers.find((candidate) => candidate.id === r.name);
            const endpoint = (r.payload && r.payload.url) || (server && server.endpoint) || "Not configured";
            const actions = pending && canDecideExtensions(panel)
              ? '<label class="extension-review-label"><input type="checkbox" data-ext-review="' + escapeHtml(r.requestId) +
                '"> I reviewed this exact endpoint and proposal.</label>' +
                '<div class="extension-actions"><button class="mini-btn" data-ext-decide="approve" data-ext-request="' +
                escapeHtml(r.requestId) + '" type="button" disabled>Approve</button>' +
                '<button class="mini-btn danger" data-ext-decide="refuse" data-ext-request="' + escapeHtml(r.requestId) +
                '" type="button">Refuse</button></div>'
              : '<div class="item-meta">' + escapeHtml(r.reason || r.status) + "</div>";
            return '<details class="extension-proposal"' + (pending ? " open" : "") + "><summary>" + escapeHtml(r.action) +
              " <code>" + escapeHtml(r.name) + '</code> <span class="pill' + (pending ? " warn" : "") + '">' +
              escapeHtml(r.status) + "</span></summary>" +
              '<dl class="kv"><dt>Endpoint</dt><dd><code>' + escapeHtml(endpoint) + "</code></dd>" +
              "<dt>Request</dt><dd><code>" + escapeHtml(r.requestId) + "</code></dd></dl>" +
              '<pre class="extension-payload">' + escapeHtml(JSON.stringify(r.payload || {}, null, 2)) + "</pre>" +
              '<div class="set-sub">Secrets appear as references only.</div>' +
              actions + "</details>";
          }).join("");
        }
        html += renderExtensionOperation(ext.oauthOperation);
        html += "</div>";
      }

      rememberOAuthCallbacks();
      const pendingOAuthIds = new Set((oauth.pending || []).map((request) => request.id));
      for (const id of oauthCallbackDrafts.keys()) {
        if (!pendingOAuthIds.has(id)) oauthCallbackDrafts.delete(id);
      }
      nativeApprovalsRefreshNeeded = false;
      approvalsSnapshotKey = snapshotKey;
      const focused = /** @type {HTMLInputElement | null} */ (document.activeElement);
      const focusedId = focused && focused.getAttribute("data-oauth-cb");
      const selectionStart = focused && focusedId ? focused.selectionStart : null;
      const selectionEnd = focused && focusedId ? focused.selectionEnd : null;
      body.innerHTML = html;
      inputsIn(body, "[data-oauth-cb]").forEach((input) => {
        const draftKey = input.getAttribute("data-oauth-cb") || "";
        input.value = oauthCallbackDrafts.get(draftKey) || "";
        if (focusedId && draftKey === focusedId) {
          input.focus?.();
          if (selectionStart != null && selectionEnd != null) input.setSelectionRange?.(selectionStart, selectionEnd);
        }
      });
      renderExtensionControls();
      scheduleExtensionPoll(ext.oauthOperation);
      inputsIn(body, "[data-ext-review]").forEach((input) => {
        input.addEventListener("change", renderExtensionControls);
      });
      buttonsIn(body, "[data-ext-decide]").forEach((button) => {
        button.addEventListener("click", () => decideExtension(button));
      });
      buttonsIn(body, "[data-ext-test]").forEach((button) => {
        button.addEventListener("click", () => testExtensionConnection(button));
      });
      buttonsIn(body, "[data-ext-reload]").forEach((button) => {
        button.addEventListener("click", reloadExtensions);
      });
      const displayedOperation = ext.oauthOperation;
      const displayedUrl = displayedOperation && safeExtensionAuthorizationUrl(displayedOperation.auth_url);
      buttonsIn(body, "[data-ext-auth-open]").forEach((button) => {
        button.addEventListener("click", async () => {
          const operation = state && state.extensions && state.extensions.oauthOperation;
          const url = extensionOperationActive(operation) && safeExtensionAuthorizationUrl(operation?.auth_url);
          if (!operation || !displayedOperation || !url || !displayedUrl || mutationsBlocked() || !canDecideExtensions()
            || operation.request_id !== displayedOperation.request_id || url.href !== displayedUrl.href) {
            showToast("Authorization changed. Refresh the request before opening its page.");
            return;
          }
          try {
            await window.__TAURI__.opener.openUrl(url.href);
          } catch (_) {
            showToast("The authorization page could not be opened. Check the provider and try again.");
          }
        });
      });

      const enrollBtn = $("enrollBtn");
      if (enrollBtn) {
        enrollBtn.addEventListener("click", async () => {
          if (operatorMutationsBlocked()) return;
          try {
            await invoke("enable_oauth_enrollment");
            showToast("New connections allowed for 10 minutes.");
          } catch (err) {
            showToast(String(err));
          }
        });
      }

      buttonsIn(body, "[data-oauth-approve]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          if (operatorMutationsBlocked()) return;
          const id = btn.getAttribute("data-oauth-approve") || "";
          const input = /** @type {HTMLInputElement | null} */ (body.querySelector('[data-oauth-cb="' + id + '"]'));
          const expectedCallback = input ? input.value.trim() : "";
          if (!expectedCallback) {
            showToast("Paste the exact callback link first.");
            return;
          }
          try {
            const reviewed = (oauth.pending || []).find((request) => request.id === id);
            if (!reviewed) throw new Error("Request changed. Refresh before approving.");
            await invoke("approve_oauth_request", { requestId: id, expectedCallback,
              expectedCapability: reviewed.capability || { kind: "legacy" } });
            oauthCallbackDrafts.delete(id);
            if (input) input.value = "";
            showToast("Connection approved.");
            await loadApprovalsDrawer();
          } catch (err) {
            showToast(String(err));
          }
        });
      });
    } catch (err) {
      if (currentRead !== approvalsRead || activePage !== "pageApprovals" || extensionDecisionInFlight
        || generation !== stateGeneration || read < lastStateRead) return;
      rememberOAuthCallbacks();
      approvalsSnapshotKey = null;
      body.innerHTML = '<div class="empty-state"><div class="set-title">Requests could not load</div><div class="set-sub">' + escapeHtml(err) + "</div></div>";
    } finally {
      approvalsInFlight--;
    }
  }

  /** @param {AgentBridgeUI.SessionHistoryRecord} row */
  function auditReferences(row) {
    return [
      /^[0-9a-f]{64}$/.test(row.client_id_sha256 || "") ? "client " + row.client_id_sha256?.slice(0, 8) : null,
      /^[0-9a-f]{32}$/.test(row.boot_id || "") && Number.isSafeInteger(row.sequence)
        ? "request " + row.boot_id + "/" + row.sequence : null,
      /^[0-9a-f]{32}$/.test(row.session_id || "") ? "session " + row.session_id : null,
      /^ctx_[0-9a-f]{32}$/.test(row.context_id || "") ? row.context_id : null,
      /^mis_[0-9a-f]{32}$/.test(row.mission_id || "") ? row.mission_id : null,
    ];
  }

  /** @param {string | undefined} name */
  const codeBadge = (name) => name === "bridge_execute" ? ' <span class="pill accent">Code Mode</span>' : "";

  /** @param {number} programs @param {number} calls */
  const usageRate = (programs, calls) => calls ? (100 * programs / calls).toFixed(1) + "%" : "—";
  const usageCount = new Intl.NumberFormat("en").format;

  /** @param {AgentBridgeUI.CodeUsageRow[]} rows */
  function usageMetrics(rows) {
    /** @param {keyof AgentBridgeUI.CodeUsageRow["totals"]} key */
    const sum = key => {
      const value = rows.reduce((total, row) => total + row.totals[key], 0);
      if (!Number.isSafeInteger(value) || value < 0) throw new Error("Invalid usage totals");
      return value;
    };
    const calls = sum("calls"), programs = sum("programs"), succeeded = sum("succeeded");
    const measured = sum("measured"), comparable = sum("comparable"), wire = sum("wire_calls");
    const duration = sum("duration_ms");
    const baseline = sum("reference_bytes"), saved = baseline - sum("compared_bytes");
    if (programs > calls || succeeded > programs || measured > succeeded || wire > programs ||
        comparable > measured || (comparable && !baseline)) throw new Error("Inconsistent usage totals");
    /** @param {number} value */
    const bytes = value => value < 1024 ? value + " B" : value < 1048576
      ? (value / 1024).toFixed(1) + " KiB" : (value / 1048576).toFixed(1) + " MiB";
    return { partial: wire < programs || measured < succeeded, values: [
      ["Usage", usageRate(programs, calls)],
      ["Programs / calls", calls ? usageCount(programs) + " / " + usageCount(calls) : "—"],
      ["Succeeded", calls ? usageCount(succeeded) : "—"],
      ["Failed or refused", calls ? usageCount(programs - succeeded) : "—"],
      ["Est. tokens used", measured ? usageCount(Math.ceil(sum("content_bytes") / 4)) : "—"],
      ["Est. tokens saved", comparable ? usageCount(Math.abs(saved) < 4 ? saved / 4 : Math.round(saved / 4)) : "—"],
      ["Est. reduction", comparable ? usageRate(saved, baseline) : "—"],
      ["Comparable", succeeded ? usageCount(comparable) + " / " + usageCount(succeeded) : "—"],
      ["Reads / run", measured ? (sum("reads") / measured).toFixed(1) : "—"],
      ["Sent to Bridge", wire ? bytes(sum("request_bytes")) : "—"],
      ["Returned to AI", wire ? bytes(sum("response_bytes")) : "—"],
      ["Read internally", measured ? bytes(sum("intermediate_bytes")) : "—"],
      ["Avg. duration", measured ? Math.round(duration / measured) + " ms" : "—"],
      ["Outside reads", measured ? Math.round(Math.max(0, duration - sum("read_us") / 1000) / measured) + " ms" : "—"],
    ] };
  }

  /** @param {AgentBridgeUI.McpRequestAuditRecord[]} records @param {string} provider */
  function usageSessions(records, provider) {
    /** @type {Map<string, { label: string, calls: number, programs: number }>} */
    const rates = new Map();
    for (const row of records) {
      if (row?.outer !== true || !row.provider || (provider && provider !== row.provider)) continue;
      const client = row.client_id_sha256 || "";
      const name = SESSION_PROVIDERS[row.provider] || "Other";
      const label = name + (/^[a-f0-9]{64}$/.test(client) ? " " + client.slice(0, 8) : "");
      const key = row.provider + ":" + client;
      const session = row.session_id || "";
      const groups = [[key, label]];
      if (/^[a-f0-9]{32}$/.test(session)) groups.push([key + ":" + session, "Session " + session.slice(0, 8)]);
      for (const [id, title] of groups) {
        const rate = rates.get(id) || { label: title, calls: 0, programs: 0 };
        rate.calls++;
        if (row.tool_name === "bridge_execute") rate.programs++;
        rates.set(id, rate);
      }
    }
    if (!rates.size) return "";
    return '<table class="usage-table"><thead><tr><th>Client / session</th><th>Programs</th><th>Usage</th></tr></thead><tbody>' +
      [...rates].sort(([a], [b]) => a.localeCompare(b)).map(([, row]) =>
        '<tr><th scope="row">' + escapeHtml(row.label) + "</th><td>" + row.programs + " / " + row.calls +
        "</td><td>" + usageRate(row.programs, row.calls) + "</td></tr>").join("") + "</tbody></table>";
  }

  /** @type {AgentBridgeUI.DiagnosticsSnapshot["mcpRequestAudit"]} */
  let usageSnapshot;
  const codePanel = /** @type {HTMLDetailsElement} */ (reqEl("codePanel"));
  function renderCodeUsage() {
    if (!codePanel.open) return;
    const box = reqEl("codeUsage");
    const report = usageSnapshot?.code_mode;
    if (!report) {
      box.textContent = "Usage unavailable. Connect a Bridge with Code Mode diagnostics.";
      return;
    }
    const provider = reqControl("codeProvider").value;
    const span = Number(reqControl("codePeriod").value);
    const live = ![1, 7, 30].includes(span);
    try {
      const rows = live ? report.live : report.days;
      if (!rows) {
        box.textContent = "Daily history unavailable. Choose Live sessions for recent calls.";
        return;
      }
      /** @param {number} offset */
      const period = offset => rows.filter(row => (!provider || row.provider === provider) &&
        (live || (report.today - row.day >= offset && report.today - row.day < offset + span)));
      const current = period(0), previous = live ? [] : period(span);
      const labels = live ? "<th>Recent</th>" : "<th>Current</th><th>Previous</th>";
      let html = '<p class="item-meta">' + (live ? "Since restart, up to 24 hours of retained calls." :
        "UTC through today vs the preceding " + (span === 1 ? "day." : span + " days.")) + "</p>";
      if (!live && report.incomplete) html += '<p class="item-meta notice-warn">Daily totals may be incomplete.</p>';
      if (!current.length && !previous.length) {
        html += '<p class="set-sub">No verified tool calls for this selection.</p>';
      } else {
        const now = usageMetrics(current), before = usageMetrics(previous);
        if (now.partial || before.partial) html += '<p class="item-meta notice-warn">Some measurements are partial.</p>';
        html += '<table class="usage-table"><thead><tr><th>Code Mode</th>' + labels + "</tr></thead><tbody>" +
          now.values.map(([name, value], i) => '<tr><th scope="row">' + name + "</th><td>" + value +
            (live ? "" : "</td><td>" + before.values[i][1]) + "</td></tr>").join("") + "</tbody></table>";
        if (live) html += usageSessions(usageSnapshot?.records || [], provider);
      }
      if (box.innerHTML !== html) box.innerHTML = html;
    } catch (_) {
      box.textContent = "Cannot read usage totals.";
    }
  }

  codePanel.addEventListener("toggle", renderCodeUsage);
  reqControl("codePeriod").addEventListener("change", renderCodeUsage);
  reqControl("codeProvider").addEventListener("change", renderCodeUsage);

  /** @param {AgentBridgeUI.DiagnosticsSnapshot["mcpRequestAudit"]} audit @returns {string} */
  function renderRequestAudit(audit) {
    const heading = '<h3 class="list-heading">MCP request log</h3>';
    const empty = heading + '<div class="item-meta">No requests recorded</div>';
    if (!audit || typeof audit !== "object") return empty;
    /** @param {unknown} value @returns {string} */
    const text = (value) => (typeof value === "string" && value ? value : "-");
    /** @param {unknown} value @returns {string} */
    const count = (value) => (typeof value === "number" && Number.isFinite(value) ? String(value) : "-");
    try {
      const records = Array.isArray(audit.records)
        ? audit.records.filter((record) => record && typeof record === "object")
        : [];
      const summary = heading + '<dl class="kv kv-compact">' +
        "<dt>Boot ID</dt><dd>" + escapeHtml(text(audit.boot_id).slice(0, 8)) + "</dd>" +
        "<dt>Records kept</dt><dd>" + escapeHtml(records.length) + "</dd>" +
        "<dt>In flight</dt><dd>" + escapeHtml(count(audit.in_flight)) + "</dd>" +
        "<dt>Evicted</dt><dd>" + escapeHtml(count(audit.evicted_verified)) + " verified, " +
          escapeHtml(count(audit.evicted_unverified)) + " unverified</dd></dl>";
      if (!records.length) return summary + '<div class="item-meta">No requests recorded</div>';

      // Snapshots list records in ascending completion sequence.
      return summary + '<ol class="audit-list">' + records.slice(-20).reverse().map((record) => {
        const date = new Date(Number(record.timestamp_unix_ms));
        const time = Number.isFinite(date.getTime()) ? date.toISOString() : "-";
        const provider = typeof record.provider === "string" && record.provider ? record.provider : "Unverified";
        const outcome = text(record.outcome);
        const tone = outcome === "success" ? " ok" : (outcome === "-" ? "" : " warn");
        const error = typeof record.error_code === "number" && Number.isFinite(record.error_code) ? String(record.error_code)
          : (typeof record.error_code === "string" && record.error_code ? record.error_code : null);
        const details = [
          time,
          "HTTP " + count(record.http_status),
          error === null ? null : "error " + error,
          typeof record.duration_ms === "number" && Number.isFinite(record.duration_ms) ? record.duration_ms + " ms" : null,
          provider,
          ...auditReferences(record),
        ].filter((part) => part !== null);
        return '<li class="audit-row"><div class="audit-main"><strong>' + escapeHtml(text(record.method)) + "</strong>" +
          (typeof record.tool_name === "string" && record.tool_name ? " <code>" + escapeHtml(record.tool_name) + "</code>" : "") +
          codeBadge(record.tool_name) + ' <span class="pill' + tone + '">' + escapeHtml(outcome) + "</span></div>" +
          '<div class="audit-meta">' + escapeHtml(details.join(" · ")) + "</div></li>";
      }).join("") + "</ol>";
    } catch (_) {
      return heading + '<div class="item-meta">The request log snapshot is unreadable.</div>';
    }
  }
  /** @param {AgentBridgeUI.DiagnosticsSnapshot["extensionStatus"]} ext @returns {string} */
  function renderExtensionStatus(ext) {
    if (!ext || typeof ext !== "object") return "";
    const servers = Array.isArray(ext.servers) ? ext.servers : [];
    const heading = '<h3 class="list-heading">Extension servers</h3>';
    if (!servers.length) {
      return heading + '<div class="item-meta">No extension servers configured.</div>';
    }
    const items = servers.map((srv) => {
      const state = srv.enabled === false || srv.state === "disabled" ? "disabled"
        : (typeof srv.state === "string" ? srv.state : "idle");
      const tone = state === "ready" ? " pill-ok"
        : state === "error" ? " pill-warn"
        : state === "slow" ? " pill-warn"
        : "";
      /** @type {string[]} */
      const parts = [];
      if (state !== "disabled") {
        if (typeof srv.last_latency_ms === "number" && Number.isFinite(srv.last_latency_ms)) parts.push(srv.last_latency_ms + " ms");
        if (typeof srv.last_error_class === "string" && srv.last_error_class) parts.push("error " + srv.last_error_class);
        if (typeof srv.pool_idle_sessions === "number" && Number.isFinite(srv.pool_idle_sessions)) parts.push("pool " + srv.pool_idle_sessions + " idle");
      }
      return '<li class="audit-row"><div class="audit-main"><code>' + escapeHtml(String(srv.server || "")) + "</code> " +
        '<span class="pill' + tone + '">' + escapeHtml(state) + "</span></div>" +
        (parts.length ? '<div class="audit-meta">' + escapeHtml(parts.join(" · ")) + "</div>" : "") + "</li>";
    }).join("");
    return heading + '<ol class="audit-list">' + items + "</ol>";
  }
  async function loadSettingsDiagnostics() {
    const box = reqEl("skillsAndDiagBox");
    const read = ++diagnosticsRead;
    const epoch = pageEpoch;
    const generation = stateGeneration;
    const gatewayGen = Number(state?.gateway?.generation ?? 0);
    const current = () => read === diagnosticsRead && epoch === pageEpoch
      && activePage === "pageSettings" && generation === stateGeneration
      && Number(state?.gateway?.generation ?? 0) === gatewayGen;
    diagnosticsInFlight++;
    try {
      const [diag, skills] = await Promise.all([
        invoke("get_diagnostics"),
        invoke("get_skills_overview"),
      ]);
      if (!current()) return;
      usageSnapshot = diag.mcpRequestAudit;
      renderCodeUsage();
      const skillList = (skills && skills.skills) || [];
      const profiles = diag && Array.isArray(diag.mcpBrowserProfiles) ? diag.mcpBrowserProfiles : [];
      let html = '<dl class="kv kv-compact"><dt>Token storage</dt><dd>' + escapeHtml(diag.oauthKeystore) + "</dd>" +
        "<dt>Browser profiles</dt><dd>" + String(profiles.length) + "</dd></dl>";
      if (diag.capabilitySelection) {
        html += renderCapabilitySelection(diag.capabilitySelection);
        html += renderCapability(diag.capabilitySelection.identity);
      }
      if (diag.providerCleanup && (diag.providerCleanup.pending ?? 0) > 0) {
        html += '<div class="item-meta notice-warn">' + escapeHtml(diag.providerCleanup.pending) +
          " cleanup step(s) await confirmation. A new runtime waits until cleanup is confirmed.</div>";
      }
      html += '<h3 class="list-heading">Skills</h3>';
      html += skillList.length > 0
        ? skillList.map((sk) =>
          '<div class="set-row list-row"><code>' + escapeHtml(sk.name || sk.id) +
          '</code><button class="mini-btn xs" data-skill-rb="' + escapeHtml(sk.name || sk.id) + '" type="button" title="Roll back this skill">Roll back</button></div>'
        ).join("")
        : '<div class="item-meta">No skills installed.</div>';
      html += renderExtensionStatus(diag.extensionStatus);
      html += renderRequestAudit(diag.mcpRequestAudit);
      html += '<section>' + renderAuditHistory(diag.auditHistory) + '</section>';
      if (box.innerHTML === html) return;
      box.innerHTML = html;
      renderControls();
      buttonsIn(box, "[data-skill-rb]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          if (operatorMutationsBlocked() || diagnosticsMutation) return;
          diagnosticsMutation = true;
          diagnosticsRead++;
          btn.disabled = true;
          try {
            await invoke("run_skill_action", { action: "rollback", name: btn.getAttribute("data-skill-rb") || "", version: null });
            showToast("Skill rolled back.");
            if (activePage === "pageSettings") await loadSettingsDiagnostics();
          } catch (err) {
            showToast(String(err));
          } finally {
            diagnosticsMutation = false;
            renderControls();
          }
        });
      });
    } catch (err) {
      if (current()) {
        usageSnapshot = null;
        renderCodeUsage();
        box.textContent = String(err);
      }
    } finally {
      diagnosticsInFlight--;
    }
  }

  function invalidateChanges() {
    changesRead++;
    changesReadyRead = -1;
    changesAuthority = null;
    changesSnapshot = null;
    diffCache.clear();
    selectedRestoreFiles.clear();
    closeRestoreModal();
    closePublicationModal();
    renderChangesBadge();
    if (activePage === "pageChanges") renderChangesPage();
  }

  /** @param {AgentBridgeUI.GitOverview | null | undefined} snapshot @returns {boolean} */
  function gitProfileMatches(snapshot) {
    if (!hasLiveProfile()) return true; // Detached actions have a separate selection epoch.
    const revision = state?.liveProfile?.profileRevision;
    return state?.liveProfile?.connected === true && typeof revision === "string" &&
      /^(0|[1-9][0-9]{0,19})$/.test(revision) && snapshot?.profile_revision === revision;
  }

  /** @param {GitViewSnapshot | null | undefined} view @returns {boolean} */
  function gitViewCurrent(view) {
    return Boolean(view && activePage === "pageChanges" && view.epoch === pageEpoch &&
      view.generation === stateGeneration && view.read === changesRead &&
      changesReadyRead === changesRead && view.snapshot === changesSnapshot &&
      changesAuthority === view.generation && gitProfileMatches(view.snapshot) &&
      /^[a-f0-9]{64}\.[a-f0-9]{64}$/.test(view.snapshot?.repository_identity || "") &&
      !stateError);
  }

  /** @returns {GitViewSnapshot} */
  function captureGitView() {
    return { snapshot: changesSnapshot, epoch: pageEpoch, generation: stateGeneration, read: changesRead };
  }

  /**
   * @template {"get_git_diff" | "stage_git_files" | "create_git_checkpoint" | "commit_git_changes" | "preview_git_restore" | "apply_git_restore" | "push_git_branch" | "open_git_pr"} K
   * @param {GitViewSnapshot} view
   * @param {K} command
   * @param {Omit<AgentBridgeUI.TauriCommandMap[K]["args"], "repositoryIdentity">} input
   * @returns {Promise<AgentBridgeUI.TauriCommandMap[K]["result"]>}
   */
  function invokeGit(view, command, input) {
    if (!gitViewCurrent(view) || !view.snapshot?.repository_identity) {
      throw new Error("Repository view changed. Refresh Changes.");
    }
    const invokeDynamic = /** @type {(cmd: string, payload: unknown) => Promise<AgentBridgeUI.TauriCommandMap[K]["result"]>} */ (/** @type {unknown} */ (invoke));
    return invokeDynamic(command, { ...input, repositoryIdentity: view.snapshot.repository_identity });
  }

  function renderChangesBadge() {
    const count = changesSnapshot && changesSnapshot.ok && Array.isArray(changesSnapshot.changes)
      ? changesSnapshot.changes.length : 0;
    const badge = reqEl("changesBadge");
    badge.classList.toggle("hidden", !(count > 0));
    badge.textContent = count > 0 ? String(count) : "0";
    if (count > 0) badge.setAttribute("aria-label", count + " changed file" + (count === 1 ? "" : "s"));
    else badge.removeAttribute("aria-label");
  }

  /** @param {HTMLDialogElement} dialog */
  function showGitConfirmation(dialog) {
    // Preview requests replace the invoking row. Keep a live return target on the Changes page.
    reqEl("refreshChangesBtn").focus({ preventScroll: true });
    dialog.showModal();
  }

  function closeRestoreModal() {
    pendingRestore = null;
    reqInput("restoreConfirmCheck").checked = false;
    reqBtn("restoreConfirmBtn").disabled = true;
    if (reqDialog("restoreModal").open) reqDialog("restoreModal").close();
  }

  function captureGitDrafts() {
    const cp = optField("gitCpLabel");
    if (cp) gitDrafts.checkpointLabel = cp.value;
    const msg = optField("gitCommitMsg");
    if (msg) gitDrafts.commitMessage = msg.value;
    const remote = optField("gitPushRemote");
    if (remote) gitDrafts.pushRemote = remote.value;
    const title = optField("gitPrTitle");
    if (title) gitDrafts.prTitle = title.value;
    const body = optField("gitPrBody");
    if (body) gitDrafts.prBody = body.value;
    const base = optField("gitPrBase");
    if (base) gitDrafts.prBase = base.value;
    const draft = /** @type {HTMLInputElement | null} */ ($("gitPrDraft"));
    if (draft) gitDrafts.prDraft = Boolean(draft.checked);
    return [cp, msg, remote, title, body, base, draft].find((field) => field === document.activeElement);
  }

  /**
   * @param {string} path
   * @param {boolean} staged
   * @returns {string}
   */
  function renderGitDiffBlock(path, staged) {
    const key = (staged ? "S:" : "W:") + path;
    const entry = diffCache.get(key);
    if (!entry) return "";
    if (entry.loading) return '<div class="item-meta">Loading diff…</div>';
    if (entry.error) return '<div class="item-meta notice-warn">' + escapeHtml(entry.error) + "</div>";
    if (entry.diff_redacted_reason === "sensitive_file") {
      return '<div class="item-meta notice-warn">Diff hidden for sensitive file.</div>';
    }
    if (entry.binary) return '<div class="item-meta">Binary file changed.</div>';
    /** @type {string[]} */
    const notes = [];
    if (entry.redacted) notes.push("Secret patterns redacted");
    if (entry.truncated) notes.push("Truncated to 64 KiB");
    const header = notes.length ? '<div class="item-meta notice-warn">' + escapeHtml(notes.join(" · ")) + "</div>" : "";
    const text = entry.diff ? escapeHtml(entry.diff) : "(No diff output)";
    return header + '<pre class="git-diff-view">' + text + "</pre>";
  }

  function renderChangesPage(refreshing = false) {
    const body = reqEl("changesBody");
    const snap = changesSnapshot;
    changesRender++;
    if (!snap) {
      body.innerHTML = '<div class="empty-note">Loading repository changes…</div>';
      return;
    }
    const editor = captureGitDrafts();
    if (snap.ok === false || snap.error) {
      body.innerHTML = '<div class="empty-state"><div class="set-title">Repository unavailable</div>' +
        '<div class="set-sub">' + escapeHtml(snap.error || "Select a Git project workspace.") + "</div></div>";
      return;
    }
    const actions = /** @type {HTMLDetailsElement | null} */ (body.querySelector(".adv-details"));
    const canWrite = snap.can_write === true;
    const disabledWrite = !canWrite || operatorMutationsBlocked() || !gitViewCurrent(captureGitView()) || changesBusy || Boolean(pendingPublication) || Boolean(pendingRestore);
    const changes = listOf(snap.changes);
    const checkpoints = listOf(snap.checkpoints);
    const branchText = snap.branch ? snap.branch : (snap.unborn ? "Unborn branch" : "Detached HEAD");
    const headText = snap.head_short ? " · " + snap.head_short : "";

    let html = '<section class="set-card">' +
      '<div class="set-row"><span class="set-title">' + escapeHtml(branchText + headText) + "</span>" +
      '<span class="pill ' + (canWrite ? "ok" : "warn") + '">' + (canWrite ? "Write enabled" : "Read-only") + "</span></div>" +
      '<div class="item-meta">' + escapeHtml(snap.project || "") + '</div>' +
      '<div class="set-sub">' + (canWrite
        ? "Hooks disabled, fast-forward push only, backups before restore."
        : "Read-only review. Switch Access to Write or higher to create checkpoints, commit, push, or restore.") +
      "</div></section>";

    html += '<section class="set-card"><div class="set-row"><h3 class="set-title">Changed files (' +
      changes.length + (snap.changes_truncated ? "+" : "") + ')</h3>' +
      (selectedRestoreFiles.size > 0
        ? '<button id="clearRestoreSelBtn" class="mini-btn xs" type="button">Clear (' + selectedRestoreFiles.size + ")</button>"
        : "") +
      "</div>";
    if (changes.length === 0) {
      html += '<div class="item-meta">Working tree clean.</div>';
    } else {
      html += changes.map((c) => {
        const checked = selectedRestoreFiles.has(c.path) ? " checked" : "";
        /** @type {string[]} */
        const pills = [];
        if (c.staged) pills.push('<span class="pill ok">staged</span>');
        if (c.unstaged) pills.push('<span class="pill warn">modified</span>');
        if (c.untracked) pills.push('<span class="pill accent">untracked</span>');
        if (c.sensitive) pills.push('<span class="pill warn">sensitive</span>');
        const attr = c.attribution
          ? '<div class="item-meta">' + escapeHtml((SESSION_PROVIDERS[c.attribution.provider] || c.attribution.provider) +
              " · " + c.attribution.tool_name +
              (c.attribution.mission_id ? " · " + c.attribution.mission_id : "")) + "</div>"
          : "";
        return '<div class="git-file-row">' +
          '<div class="git-file-head">' +
            '<label class="git-file-select"><input type="checkbox" data-git-select="' + escapeHtml(c.path) + '"' + checked + ">" +
            '<span class="git-file-path">' + escapeHtml(c.path) + "</span></label>" +
            '<span class="pill-group">' + pills.join("") + "</span>" +
          "</div>" + attr +
          '<div class="git-file-actions">' +
            '<button class="mini-btn xs" type="button" data-git-diff="' + escapeHtml(c.path) + '" data-git-staged="0">Diff</button>' +
            (c.staged ? '<button class="mini-btn xs" type="button" data-git-diff="' + escapeHtml(c.path) + '" data-git-staged="1">Staged diff</button>' : "") +
            (!c.staged || c.unstaged || c.untracked
              ? '<button class="mini-btn xs" type="button" data-git-stage="1" data-git-path="' + escapeHtml(c.path) + '"' + (disabledWrite ? " disabled" : "") + ">Stage</button>"
              : "") +
            (c.staged
              ? '<button class="mini-btn xs" type="button" data-git-stage="0" data-git-path="' + escapeHtml(c.path) + '"' + (disabledWrite ? " disabled" : "") + ">Unstage</button>"
              : "") +
          "</div>" +
          renderGitDiffBlock(c.path, false) +
          renderGitDiffBlock(c.path, true) +
        "</div>";
      }).join("");
    }
    html += "</section>";

    html += '<section class="set-card"><h3 class="set-title">Checkpoints</h3>' +
      '<div class="git-inline-form">' +
        '<input id="gitCpLabel" class="text-input" type="text" placeholder="Checkpoint label (optional)"' + (disabledWrite ? " disabled" : "") + ">" +
        '<button id="gitCreateCpBtn" class="mini-btn sm" type="button"' + (disabledWrite ? " disabled" : "") + ">Save</button>" +
      "</div>";
    if (checkpoints.length === 0) {
      html += '<div class="item-meta">No checkpoints saved under private refs yet.</div>';
    } else {
      html += checkpoints.map((cp) =>
        '<div class="git-cp-row">' +
          '<div class="set-row"><span class="item-name">' + escapeHtml(cp.label || cp.id) + "</span>" +
          '<span class="pill ' + (cp.kind === "pre-restore" ? "warn" : "accent") + '">' + escapeHtml(cp.kind) + "</span></div>" +
          '<div class="item-meta"><code>' + escapeHtml(cp.id) + "</code> · " + escapeHtml(sinceText(cp.created_at)) + "</div>" +
          '<div class="git-file-actions">' +
            '<button class="mini-btn xs" type="button" data-git-restore="' + escapeHtml(cp.id) + '"' + (changesBusy ? " disabled" : "") + ">Preview restore</button>" +
            (selectedRestoreFiles.size > 0
              ? '<button class="mini-btn xs" type="button" data-git-restore-selected="' + escapeHtml(cp.id) + '"' + (changesBusy ? " disabled" : "") + ">Restore selected (" + selectedRestoreFiles.size + ")</button>"
              : "") +
          "</div>" +
        "</div>"
      ).join("");
    }
    html += "</section>";

    const branchBlocked = disabledWrite || snap.detached === true || snap.unborn === true;
    const prDisabled = branchBlocked || snap.gh_available !== true;
    html += '<details class="adv-details"' + (actions?.open ? " open" : "") + '><summary class="adv-summary"><span>Commit, push, and pull request</span>' +
      '<svg class="chevron" viewBox="0 0 16 16" width="12" height="12" fill="none" aria-hidden="true"><path d="M6 3.5L10.5 8 6 12.5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>' +
      "</summary><div class=\"adv-body\">" +
      '<div class="adv-group"><h4 class="group-title">Commit staged changes</h4>' +
        '<div class="git-action-stack">' +
          '<textarea id="gitCommitMsg" class="text-input git-textarea" placeholder="Commit message"' + (disabledWrite ? " disabled" : "") + "></textarea>" +
          '<button id="gitCommitBtn" class="mini-btn sm" type="button"' + (disabledWrite ? " disabled" : "") + ">Commit staged</button>" +
        "</div></div>" +
      '<div class="adv-group"><h4 class="group-title">Push branch (fast-forward only)</h4>' +
        '<div class="git-inline-form">' +
          '<input id="gitPushRemote" class="text-input" type="text" placeholder="origin"' + (branchBlocked ? " disabled" : "") + ">" +
          '<button id="gitPushBtn" class="mini-btn sm" type="button"' + (branchBlocked ? " disabled" : "") + ">Push</button>" +
        "</div></div>" +
      '<div class="adv-group"><h4 class="group-title">Open pull request</h4>' +
        (snap.gh_available ? "" : '<div class="item-meta notice-warn">GitHub CLI (gh) not found on PATH.</div>') +
        '<div class="git-action-stack">' +
          '<input id="gitPrTitle" class="text-input" type="text" placeholder="PR title"' + (prDisabled ? " disabled" : "") + ">" +
          '<textarea id="gitPrBody" class="text-input git-textarea" placeholder="PR description"' + (prDisabled ? " disabled" : "") + "></textarea>" +
          '<input id="gitPrBase" class="text-input" type="text" placeholder="Base branch (optional)"' + (prDisabled ? " disabled" : "") + ">" +
          '<label class="extension-review-label"><input id="gitPrDraft" type="checkbox"' + (prDisabled ? " disabled" : "") + "><span>Draft PR</span></label>" +
          '<button id="gitPrBtn" class="action-btn" type="button"' + (prDisabled ? " disabled" : "") + ">Create pull request</button>" +
        "</div></div>" +
      "</div></details>";

    body.innerHTML = html;
    const cpEl = optField("gitCpLabel");
    if (cpEl) cpEl.value = gitDrafts.checkpointLabel;
    const msgEl = optField("gitCommitMsg");
    if (msgEl) msgEl.value = gitDrafts.commitMessage;
    const remoteEl = optField("gitPushRemote");
    if (remoteEl) remoteEl.value = gitDrafts.pushRemote || "origin";
    const prTitleEl = optField("gitPrTitle");
    if (prTitleEl) prTitleEl.value = gitDrafts.prTitle;
    const prBodyEl = optField("gitPrBody");
    if (prBodyEl) prBodyEl.value = gitDrafts.prBody;
    const prBaseEl = optField("gitPrBase");
    if (prBaseEl) prBaseEl.value = gitDrafts.prBase;
    const prDraftEl = /** @type {HTMLInputElement | null} */ ($("gitPrDraft"));
    if (prDraftEl) prDraftEl.checked = gitDrafts.prDraft;
    // Keep the focused field and its selection, never buttons bound to an older view.
    if (editor && !editor.disabled) {
      const next = optField(editor.id);
      if (next && (refreshing || !next.disabled)) {
        next.replaceWith(editor);
        editor.focus({ preventScroll: true });
      }
    }
    bindChangesHandlers(body);
  }

  /** @param {HTMLElement} body */
  function bindChangesHandlers(body) {
    const view = captureGitView();
    const render = changesRender;
    const current = () => render === changesRender && gitViewCurrent(view);
    const clearBtn = $("clearRestoreSelBtn");
    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        if (!current()) return;
        selectedRestoreFiles.clear();
        renderChangesPage();
      });
    }
    inputsIn(body, "[data-git-select]").forEach((box) => {
      box.addEventListener("change", () => {
        if (!current()) return;
        const path = box.getAttribute("data-git-select") || "";
        if (box.checked) selectedRestoreFiles.add(path);
        else selectedRestoreFiles.delete(path);
        renderChangesPage();
      });
    });
    buttonsIn(body, "[data-git-diff]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (!current() || changesBusy) return;
        const path = btn.getAttribute("data-git-diff") || "";
        const staged = btn.getAttribute("data-git-staged") === "1";
        const key = (staged ? "S:" : "W:") + path;
        const cached = diffCache.get(key);
        if (cached && !cached.loading) {
          diffCache.delete(key);
          renderChangesPage();
          return;
        }
        /** @type {AgentBridgeUI.GitDiffResult} */
        const pending = { loading: true };
        diffCache.set(key, pending);
        renderChangesPage();
        const stillCurrent = () => gitViewCurrent(view) && diffCache.get(key) === pending;
        try {
          const result = await invokeGit(view, "get_git_diff", { path, staged });
          if (!stillCurrent()) return;
          diffCache.set(key, result);
        } catch (err) {
          if (!stillCurrent()) return;
          diffCache.set(key, { error: String(err) });
        }
        if (gitViewCurrent(view)) renderChangesPage();
      });
    });
    buttonsIn(body, "[data-git-stage]").forEach((btn) => {
      btn.addEventListener("click", () => current() && runGitMutation(view, async () => {
        const path = btn.getAttribute("data-git-path") || "";
        const staged = btn.getAttribute("data-git-stage") === "1";
        await invokeGit(view, "stage_git_files", { paths: [path], staged });
        if (!gitViewCurrent(view)) return false;
        diffCache.delete("S:" + path);
        diffCache.delete("W:" + path);
        showToast(staged ? "Staged " + path : "Unstaged " + path);
      }));
    });
    const createCpBtn = $("gitCreateCpBtn");
    if (createCpBtn) {
      createCpBtn.addEventListener("click", () => current() && runGitMutation(view, async () => {
        const label = (optField("gitCpLabel")?.value || "").trim() || null;
        await invokeGit(view, "create_git_checkpoint", { label });
        if (!gitViewCurrent(view)) return false;
        gitDrafts.checkpointLabel = "";
        showToast("Checkpoint saved.");
      }));
    }
    buttonsIn(body, "[data-git-restore]").forEach((btn) => {
      btn.addEventListener("click", () => current() && openRestorePreview(view, btn.getAttribute("data-git-restore") || "", null));
    });
    buttonsIn(body, "[data-git-restore-selected]").forEach((btn) => {
      btn.addEventListener("click", () => current() && openRestorePreview(
        view, btn.getAttribute("data-git-restore-selected") || "",
        Array.from(selectedRestoreFiles),
      ));
    });
    const commitBtn = $("gitCommitBtn");
    if (commitBtn) {
      commitBtn.addEventListener("click", () => current() && runGitMutation(view, async () => {
        const message = (optField("gitCommitMsg")?.value || "").trim();
        if (!message) {
          showToast("Enter a commit message first.");
          return false;
        }
        await invokeGit(view, "commit_git_changes", { message });
        if (!gitViewCurrent(view)) return false;
        gitDrafts.commitMessage = "";
        diffCache.clear();
        showToast("Committed staged changes.");
      }));
    }
    const pushBtn = $("gitPushBtn");
    if (pushBtn) {
      pushBtn.addEventListener("click", () => {
        if (!current()) return;
        const remote = (optField("gitPushRemote")?.value || "").trim() || null;
        return beginPublication(view, "push_git_branch", { remote });
      });
    }
    const prBtn = $("gitPrBtn");
    if (prBtn) {
      prBtn.addEventListener("click", () => {
        if (!current()) return;
        const title = (optField("gitPrTitle")?.value || "").trim();
        const bodyText = optField("gitPrBody")?.value || "";
        const base = (optField("gitPrBase")?.value || "").trim() || null;
        const draftEl = /** @type {HTMLInputElement | null} */ ($("gitPrDraft"));
        const draft = Boolean(draftEl?.checked);
        if (!title) {
          showToast("Enter a pull request title first.");
          return;
        }
        return beginPublication(view, "open_git_pr", { title, body: bodyText, base, draft });
      });
    }
  }

  function closePublicationModal() {
    pendingPublication = null;
    reqInput("publicationConfirmText").value = "";
    reqBtn("publicationConfirmBtn").disabled = true;
    if (reqDialog("publicationModal").open) reqDialog("publicationModal").close();
  }

  /** @param {PendingPublicationState | null} pending @returns {boolean} */
  function publicationMatchesCurrent(pending) {
    return Boolean(pending && gitViewCurrent(pending.view) && !operatorMutationsBlocked() &&
      pending.epoch === pageEpoch && pending.generation === stateGeneration &&
      changesSnapshot?.can_write === true &&
      changesSnapshot.project === pending.project &&
      changesSnapshot.head_oid === pending.head &&
      changesSnapshot.branch === pending.branch);
  }

  /**
   * @overload
   * @param {GitViewSnapshot} view
   * @param {"push_git_branch"} command
   * @param {{ remote: string | null }} input
   * @returns {Promise<void>}
   */
  /**
   * @overload
   * @param {GitViewSnapshot} view
   * @param {"open_git_pr"} command
   * @param {{ title: string, body: string, base: string | null, draft: boolean }} input
   * @returns {Promise<void>}
   */
  /**
   * @param {GitViewSnapshot} view
   * @param {"push_git_branch" | "open_git_pr"} command
   * @param {{ remote: string | null } | { title: string, body: string, base: string | null, draft: boolean }} input
   */
  async function beginPublication(view, command, input) {
    if (!gitViewCurrent(view) || operatorMutationsBlocked() || changesBusy || pendingRestore || pendingPublication ||
        changesSnapshot?.can_write !== true || !changesSnapshot.head_oid) return;
    const snapshot = changesSnapshot;
    const headOid = changesSnapshot.head_oid;
    const epoch = pageEpoch;
    const generation = stateGeneration;
    const expected = command === "push_git_branch" ? "push" : "open_pr";
    const phrase = expected === "push" ? "PUSH" : "CREATE PR";
    captureGitDrafts();
    changesBusy = true;
    renderChangesPage();
    try {
      const prepared = command === "push_git_branch"
        ? await invokeGit(view, "push_git_branch", { .../** @type {{ remote: string | null }} */ (input), prepare: true })
        : await invokeGit(view, "open_git_pr", { .../** @type {{ title: string, body: string, base: string | null, draft: boolean }} */ (input), prepare: true });
      const plan = prepared?.plan;
      if (!gitViewCurrent(view) || epoch !== pageEpoch || generation !== stateGeneration ||
          activePage !== "pageChanges" || changesSnapshot !== snapshot) return;
      const pushInput = command === "push_git_branch" ? /** @type {{ remote: string | null }} */ (input) : null;
      const prInput = command === "open_git_pr" ? /** @type {{ title: string, body: string, base: string | null, draft: boolean }} */ (input) : null;
      if (!prepared?.prepared || !prepared.confirmation_id ||
          !/^[a-f0-9]{64}\.[a-f0-9]{64}$/.test(prepared.confirmation_id) ||
          plan?.action !== expected || plan.confirm_text !== phrase ||
          plan.head_oid !== snapshot.head_oid || plan.branch !== snapshot.branch ||
          typeof plan.destination !== "string" || !plan.destination ||
          (pushInput && (plan.remote !== (pushInput.remote || "origin") ||
            plan.target_ref !== "refs/heads/" + snapshot.branch)) ||
          (prInput && (plan.title !== prInput.title || plan.body !== prInput.body ||
            plan.draft !== prInput.draft || (prInput.base && plan.base !== prInput.base) ||
            typeof plan.base !== "string" || !plan.base || typeof plan.repository !== "string" ||
            typeof plan.head_binding !== "string" || !plan.head_binding))) {
        showToast("Publication changed or preparation failed. Refresh and prepare again.");
        return;
      }
      pendingPublication = command === "push_git_branch"
        ? {
          command: "push_git_branch",
          input: Object.freeze({ .../** @type {{ remote: string | null }} */ (input) }),
          id: prepared.confirmation_id,
          phrase,
          head: headOid,
          branch: plan.branch,
          project: snapshot.project,
          epoch,
          generation,
          view,
        }
        : {
          command: "open_git_pr",
          input: Object.freeze({ .../** @type {{ title: string, body: string, base: string | null, draft: boolean }} */ (input) }),
          id: prepared.confirmation_id,
          phrase,
          head: headOid,
          branch: plan.branch,
          project: snapshot.project,
          epoch,
          generation,
          view,
        };
      reqEl("publicationModalTitle").textContent = expected === "push" ? "Push exact commit?" : "Create PR from mutable remote branch?";
      // Render only the server-resolved plan, as text, never as HTML.
      reqEl("publicationDetails").textContent = JSON.stringify(plan, null, 2);
      reqEl("publicationConfirmLabel").textContent = expected === "push"
        ? "Enter " + phrase + " to confirm this exact publication."
        : "Enter " + phrase + " to authorize the displayed remote branch, including changes after the observed commit.";
      reqInput("publicationConfirmText").value = "";
      reqBtn("publicationConfirmBtn").disabled = true;
      showGitConfirmation(reqDialog("publicationModal"));
    } catch (err) {
      if (!gitViewCurrent(view)) return;
      showToast(String(err));
    } finally {
      changesBusy = false;
      if (activePage === "pageChanges") renderChangesPage();
    }
  }

  async function executeConfirmedPublication() {
    const pending = pendingPublication;
    if (!pending || changesBusy || !publicationMatchesCurrent(pending) ||
        reqInput("publicationConfirmText").value !== pending.phrase) return;
    // One UI use only. A failure or a changed backend plan needs fresh review.
    closePublicationModal();
    changesBusy = true;
    renderChangesPage();
    try {
      const confirmation = { id: pending.id, confirm: pending.phrase };
      const res = pending.command === "push_git_branch"
        ? await invokeGit(pending.view, "push_git_branch", { ...pending.input, prepare: false, confirmation })
        : await invokeGit(pending.view, "open_git_pr", { ...pending.input, prepare: false, confirmation });
      if (!gitViewCurrent(pending.view)) return;
      if (pending.command === "open_git_pr") {
        gitDrafts.prTitle = "";
        gitDrafts.prBody = "";
        gitDrafts.prBase = "";
        gitDrafts.prDraft = false;
        showToast(res.url ? "PR created: " + res.url : "Pull request created.");
      } else {
        showToast("Pushed " + (res.branch || "branch") + " to " + (res.remote || "origin") + ".");
      }
      await loadChangesPage();
    } catch (err) {
      if (!gitViewCurrent(pending.view)) return;
      showToast(String(err));
      await loadChangesPage();
    } finally {
      changesBusy = false;
      if (activePage === "pageChanges") renderChangesPage();
    }
  }

  /**
   * @param {GitViewSnapshot} view
   * @param {() => Promise<boolean | void>} action
   */
  async function runGitMutation(view, action) {
    if (!gitViewCurrent(view) || operatorMutationsBlocked() || view.snapshot?.can_write !== true || changesBusy || pendingPublication || pendingRestore) return;
    captureGitDrafts();
    changesBusy = true;
    renderChangesPage();
    try {
      const outcome = await action();
      if (outcome !== false && gitViewCurrent(view)) await loadChangesPage();
    } catch (err) {
      if (!gitViewCurrent(view)) return;
      showToast(String(err));
    } finally {
      changesBusy = false;
      if (activePage === "pageChanges") renderChangesPage();
    }
  }

  /**
   * @param {GitViewSnapshot} view
   * @param {string} checkpointId
   * @param {string[] | null} paths
   */
  async function openRestorePreview(view, checkpointId, paths) {
    if (!gitViewCurrent(view) || changesBusy || pendingPublication || pendingRestore) return;
    const snapshot = changesSnapshot;
    const epoch = pageEpoch;
    const generation = stateGeneration;
    changesBusy = true;
    renderChangesPage();
    try {
      const preview = await invokeGit(view, "preview_git_restore", { checkpointId, paths });
      if (!gitViewCurrent(view) || epoch !== pageEpoch || generation !== stateGeneration ||
          activePage !== "pageChanges" || changesSnapshot !== snapshot) return;
      const files = listOf(preview.files);
      if (files.length === 0) {
        showToast("Working tree already matches this checkpoint.");
        return;
      }
      if (!/^[a-f0-9]{64}\.[a-f0-9]{64}$/.test(preview.preview_fingerprint || "")) {
        showToast("Restore preview is missing its state fingerprint.");
        return;
      }
      pendingRestore = {
        checkpointId,
        paths,
        exactFiles: listOf(preview.exact_files),
        previewFingerprint: preview.preview_fingerprint,
        blockedReason: typeof preview.restore_blocked_reason === "string" ? preview.restore_blocked_reason : "",
        project: snapshot?.project, epoch, generation, view,
      };
      const cpLabel = preview.checkpoint?.label || checkpointId;
      reqEl("restoreModalMeta").textContent = "Checkpoint: " + cpLabel + " (" + checkpointId + ")" +
        (pendingRestore.blockedReason ? " — " + pendingRestore.blockedReason : "");
      reqEl("restoreModalFiles").innerHTML = files.map((item) =>
        '<li><code>' + escapeHtml(item.path) + '</code><span class="pill ' +
        (item.action === "delete" ? "warn" : item.action === "create" ? "ok" : "accent") +
        '">' + escapeHtml(item.action) + "</span></li>"
      ).join("");
      reqInput("restoreConfirmCheck").checked = false;
      const canWrite = Boolean(changesSnapshot && changesSnapshot.can_write === true);
      reqInput("restoreConfirmCheck").disabled = !canWrite || Boolean(pendingRestore.blockedReason);
      reqBtn("restoreConfirmBtn").disabled = true;
      showGitConfirmation(reqDialog("restoreModal"));
    } catch (err) {
      if (!gitViewCurrent(view)) return;
      showToast(String(err));
    } finally {
      changesBusy = false;
      if (activePage === "pageChanges") renderChangesPage();
    }
  }

  async function executeConfirmedRestore() {
    if (!pendingRestore || operatorMutationsBlocked() || pendingRestore.blockedReason || changesBusy || !reqInput("restoreConfirmCheck").checked) return;
    if (!(changesSnapshot && changesSnapshot.can_write === true)) return;
    if (!gitViewCurrent(pendingRestore.view) || pendingRestore.project !== changesSnapshot.project ||
        pendingRestore.epoch !== pageEpoch || pendingRestore.generation !== stateGeneration) {
      closeRestoreModal();
      showToast("Restore preview is no longer current. Preview again.");
      return;
    }
    const { checkpointId, paths, exactFiles, previewFingerprint, view } = pendingRestore;
    changesBusy = true;
    closeRestoreModal();
    reqEl("gitRestoreStatus").hidden = false;
    try {
      const receipt = await invokeGit(view, "apply_git_restore", {
        checkpointId,
        paths,
        confirmedFiles: exactFiles,
        confirm: "RESTORE",
        previewFingerprint,
      });
      if (!gitViewCurrent(view)) return;
      diffCache.clear();
      selectedRestoreFiles.clear();
      const backupId = receipt.backup_checkpoint?.id || "backup";
      showToast("Restored " + exactFiles.length + " file(s). Backup: " + backupId);
      await loadChangesPage();
    } catch (err) {
      if (!gitViewCurrent(view)) return;
      showToast(String(err));
      await loadChangesPage();
    } finally {
      reqEl("gitRestoreStatus").hidden = true;
      changesBusy = false;
      if (activePage === "pageChanges") renderChangesPage();
    }
  }

  async function loadChangesPage(passive = false) {
    if (activePage !== "pageChanges") return;
    captureGitDrafts();
    const prior = changesSnapshot;
    const read = ++changesRead;
    const epoch = pageEpoch;
    const generation = stateGeneration;
    changesReadyRead = -1;
    closeRestoreModal();
    closePublicationModal();
    // Porcelain status can remain identical while file bytes change. Every
    // refresh drops both completed and in-flight diffs before rendering.
    diffCache.clear();
    if (!passive) {
      changesSnapshot = null;
      selectedRestoreFiles.clear();
    }
    const current = () => read === changesRead && epoch === pageEpoch
      && activePage === "pageChanges" && generation === stateGeneration;
    changesInFlight++;
    renderChangesPage(passive);
    try {
      const data = await invoke("get_git_overview");
      if (!current()) return;
      if (!passive || JSON.stringify(prior) !== JSON.stringify(data)) {
        selectedRestoreFiles.clear();
        diffCache.clear();
      }
      if (data?.ok === true && (!/^[a-f0-9]{64}\.[a-f0-9]{64}$/.test(data.repository_identity || "") ||
          !gitProfileMatches(data))) {
        throw new Error("Repository view or live access revision changed. Refresh Changes.");
      }
      changesSnapshot = data;
      changesReadyRead = read;
      changesAuthority = generation;
      renderChangesBadge();
      renderChangesPage();
    } catch (err) {
      if (!current()) return;
      changesSnapshot = { ok: false, error: String(err) };
      selectedRestoreFiles.clear();
      diffCache.clear();
      renderChangesBadge();
      renderChangesPage();
    } finally {
      changesInFlight--;
    }
  }

  // WINDOW CONTROLS (minimize & close both hide directly to the system tray)
  reqEl("minBtn").addEventListener("click", () => currentWindow.hide());
  reqEl("hideBtn").addEventListener("click", () => currentWindow.hide());

  // ACCESS LEVEL SWITCHING
  buttonsIn(document, "[data-profile]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!state || btn.disabled) return;
      const target = btn.getAttribute("data-profile");
      if (!isKnownProfile(target)) return;
      const active = hasLiveProfile()
        ? state.liveProfile && state.liveProfile.activeProfile
        : state.settings.profile;
      if (active === target) return;
      if (!hasLiveProfile() && (target === "full-control" || target === "fully-unlocked")) {
        pendingElevatedProfile = target;
        reqEl("modalProfileTitle").textContent = "Save " + PROFILE_META[target].label + " as your preference?";
        reqEl("modalDangerLabel").textContent = PROFILE_META[target].hint;
        reqEl("modalProfileBody").textContent = "Nothing changes until a running Bridge applies it.";
        reqEl("modalConfirmBtn").textContent = "Save";
        reqEl("profileModal").classList.remove("hidden");
        return;
      }
      await changeProfile(target);
    });
  });

  reqEl("modalCancelBtn").addEventListener("click", () => {
    pendingElevatedProfile = null;
    reqEl("profileModal").classList.add("hidden");
  });

  reqEl("modalConfirmBtn").addEventListener("click", async () => {
    if (!pendingElevatedProfile) return;
    const target = pendingElevatedProfile;
    pendingElevatedProfile = null;
    reqEl("profileModal").classList.add("hidden");
    await changeProfile(target);
  });

  // START / RESTART / STOP BRIDGE
  reqBtn("powerBtn").addEventListener("click", async () => {
    if (mutationsBlocked() || reqBtn("powerBtn").disabled || !state) return;
    const controls = gatewayControls();
    const live = state.gateway.live;
    if (!(live ? controls.canRestart : controls.canStart)) return;
    const updated = await runPanelAction("start_or_restart_gateway", { intent: live ? "restart" : "start" }, {
      lifecyclePhase: live ? "restarting" : "starting",
    });
    if (updated) showToast("Bridge is running on port " + updated.gateway.port + ".");
  });

  reqBtn("stopBtn").addEventListener("click", async () => {
    if (mutationsBlocked() || !gatewayControls().canStop) return;
    if (await runPanelAction("stop_gateway", undefined, { lifecyclePhase: "stopping" })) {
      showToast("Bridge stopped.");
    }
  });

  // QUICK FOLDER PICKER ON MAIN PAGE
  reqEl("quickWorkspaceBtn").addEventListener("click", chooseAndSaveWorkspace);

  // NAVIGATION
  reqEl("missionsNavBtn").addEventListener("click", () => {
    showPage("pageMissions");
    loadSessions();
    loadMissionsDrawer();
    loadAutomation();
  });
  reqEl("sessionsBody").addEventListener("click", (event) => {
    const target = /** @type {Element | null} */ (event.target);
    const row = target && target.closest ? target.closest("[data-session]") : null;
    if (!row) return;
    selectedSessionKey = row.getAttribute("data-session");
    showPage("pageSession");
    renderSessionsView();
    loadSessionHistory();
    loadSessions(true);
  });
  reqEl("sessionBackBtn").addEventListener("click", () => {
    selectedSessionKey = null;
    showPage("pageMissions");
    renderSessionsView();
    loadSessions(true);
    loadMissionsDrawer(true);
    loadAutomation(true);
  });
  reqEl("approvalsNavBtn").addEventListener("click", () => {
    showPage("pageApprovals");
    loadApprovalsDrawer();
  });
  reqEl("settingsNavBtn").addEventListener("click", () => {
    showPage("pageSettings");
    loadSettingsDiagnostics();
  });
  reqEl("changesNavBtn").addEventListener("click", () => {
    showPage("pageChanges");
    loadChangesPage();
  });
  reqEl("refreshChangesBtn").addEventListener("click", () => loadChangesPage());
  reqEl("restoreCancelBtn").addEventListener("click", closeRestoreModal);
  reqDialog("restoreModal").addEventListener("cancel", closeRestoreModal);
  reqInput("restoreConfirmCheck").addEventListener("change", () => {
    const canWrite = Boolean(gitViewCurrent(pendingRestore?.view) && changesSnapshot?.can_write === true);
    reqBtn("restoreConfirmBtn").disabled = changesBusy || !pendingRestore || Boolean(pendingRestore.blockedReason) || !canWrite || !reqInput("restoreConfirmCheck").checked;
  });
  reqBtn("restoreConfirmBtn").addEventListener("click", executeConfirmedRestore);
  function cancelPublication() {
    closePublicationModal();
    if (activePage === "pageChanges") renderChangesPage();
  }
  reqEl("publicationCancelBtn").addEventListener("click", cancelPublication);
  reqDialog("publicationModal").addEventListener("cancel", cancelPublication);
  reqInput("publicationConfirmText").addEventListener("input", () => {
    reqBtn("publicationConfirmBtn").disabled = changesBusy ||
      !publicationMatchesCurrent(pendingPublication) ||
      reqInput("publicationConfirmText").value !== pendingPublication?.phrase;
  });
  reqBtn("publicationConfirmBtn").addEventListener("click", executeConfirmedPublication);
  document.querySelectorAll("[data-back]").forEach((btn) => {
    btn.addEventListener("click", () => {
      showPage("pageMain");
      refreshState();
    });
  });
  reqEl("refreshMissionsBtn").addEventListener("click", () => {
    loadSessions();
    loadMissionsDrawer();
    loadAutomation();
  });
  reqEl("refreshApprovalsBtn").addEventListener("click", () => loadApprovalsDrawer());
  reqEl("quitAppBtn").addEventListener("click", async () => {
    if (panelBusy || profileChanging || extensionDecisionInFlight) return;
    panelBusy = true;
    pendingLifecyclePhase = "stopping";
    stateGeneration++;
    approvalsRead++;
    renderControls();
    try {
      await invoke("quit_app");
    } catch (error) {
      showToast(String(error));
      await readPanelState();
    } finally {
      panelBusy = false;
      pendingLifecyclePhase = null;
      renderControls();
      resumeNativeApprovalsRefresh();
    }
  });

  // SETTINGS ACTIONS
  /** @type {AgentBridgeUI.ReleaseUpdateOffer | null} */
  let releaseOffer = null;
  /** @type {AgentBridgeUI.ReleaseUpdateDownload | null} */
  let releaseDownload = null;
  const releaseUpdateBtn = reqBtn("releaseUpdateBtn");
  releaseUpdateBtn.addEventListener("click", async () => {
    if (releaseUpdateBtn.disabled) return;
    releaseUpdateBtn.disabled = true;
    const message = reqEl("releaseUpdateState");
    try {
      if (releaseDownload) {
        await window.__TAURI__.opener.openPath(releaseDownload.directory);
      } else if (releaseOffer) {
        message.textContent = "Downloading and verifying…";
        releaseDownload = await invoke("download_release_update", { offer: releaseOffer });
        releaseOffer = null;
        message.textContent = releaseDownload.instructions;
        releaseUpdateBtn.textContent = "Open update folder";
      } else {
        message.textContent = "Checking signed releases…";
        releaseOffer = await invoke("check_release_update");
        message.textContent = releaseOffer
          ? `Version ${releaseOffer.version} available (${Math.ceil(releaseOffer.bytes / 1024**2)} MiB).`
          : "No newer signed release available.";
        releaseUpdateBtn.textContent = releaseOffer ? "Download update" : "Check for updates";
      }
    } catch (error) {
      releaseOffer = null;
      message.textContent = String(error);
      releaseUpdateBtn.textContent = releaseDownload ? "Open update folder" : "Check for updates";
    } finally {
      releaseUpdateBtn.disabled = false;
    }
  });

  document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!state) return;
      const theme = btn.getAttribute("data-theme-choice") || "system";
      const next = Object.assign({}, state.settings, { theme });
      await runPanelAction("save_panel_settings", { settings: next });
    });
  });

  settingInputs.forEach((id) => {
    reqEl(id).addEventListener("input", () => dirtyInputs.add(id));
    reqEl(id).addEventListener("change", () => dirtyInputs.add(id));
  });

  reqEl("chooseWorkspaceBtn").addEventListener("click", chooseAndSaveWorkspace);

  reqEl("pickOauthDirBtn").addEventListener("click", async () => {
    if (usesLiveWorkstation()) return;
    const dir = await pickFolder("Choose OAuth folder");
    if (dir) {
      reqInput("inputOauthDir").value = dir;
      dirtyInputs.add("inputOauthDir");
    }
  });

  reqEl("savePathsBtn").addEventListener("click", async () => {
    if (!state || usesLiveWorkstation()) return;
    const port = parseInt(reqInput("inputGatewayPort").value, 10) || 18855;
    const next = Object.assign({}, state.settings, {
      databasePath: reqInput("inputDbPath").value.trim(),
      settingsDir: reqInput("inputSettingsDir").value.trim(),
      gatewayPort: port,
    });
    if (await runPanelAction("save_panel_settings", { settings: next }, { clearInputs: ["inputDbPath", "inputSettingsDir", "inputGatewayPort"] })) {
      showToast("Settings saved.");
    }
  });

  reqEl("saveOauthBtn").addEventListener("click", async () => {
    if (!state || usesLiveWorkstation()) return;
    const next = Object.assign({}, state.settings, {
      oauthStateDir: reqInput("inputOauthDir").value.trim(),
      oauthOrigin: reqInput("inputOauthOrigin").value.trim(),
      oauthAudience: reqControl("inputOauthAudience").value,
    });
    if (await runPanelAction("save_panel_settings", { settings: next }, { clearInputs: ["inputOauthDir", "inputOauthOrigin", "inputOauthAudience"] })) {
      showToast("Web relay saved.");
    }
  });

  reqEl("initStateBtn").addEventListener("click", async () => {
    if (usesLiveWorkstation()) return;
    if (await runPanelAction("initialize_local_state")) {
      showToast("Storage initialized.");
      await loadSettingsDiagnostics();
    }
  });

  /**
   * @param {string} id
   * @param {string} message
   */
  async function copySnippet(id, message) {
    try {
      await navigator.clipboard.writeText(reqEl(id).textContent || "");
      showToast(message);
    } catch (err) {
      showToast(String(err));
    }
  }
  reqEl("copyMcpBtn").addEventListener("click", () => copySnippet("snipMcpUrl", "MCP link copied."));
  reqEl("copyStdioBtn").addEventListener("click", () => copySnippet("snipStdio", "Terminal command copied."));

  reqEl("openWorkspaceBtn").addEventListener("click", async () => {
    if (!state || !state.settings.workspace) {
      showToast("Choose a folder first.");
      return;
    }
    try {
      await window.__TAURI__.opener.openPath(state.settings.workspace);
    } catch (err) {
      showToast(String(err));
    }
  });

  reqEl("openSettingsDirBtn").addEventListener("click", async () => {
    if (!state || !state.settings.settingsDir) return;
    try {
      await window.__TAURI__.opener.openPath(state.settings.settingsDir);
    } catch (err) {
      showToast(String(err));
    }
  });

  // WELCOME SETUP
  /** @param {number} step */
  function setObStep(step) {
    reqEl("obStepLabel").textContent = step + " of 3";
    reqEl("obStep1").classList.toggle("hidden", step !== 1);
    reqEl("obStep2").classList.toggle("hidden", step !== 2);
    reqEl("obStep3").classList.toggle("hidden", step !== 3);
    reqEl("obTitle").textContent = step === 1
      ? "Choose a workspace"
      : (step === 2 ? "Choose starting access" : "You're ready");
  }

  reqEl("obPickWorkspaceBtn").addEventListener("click", async () => {
    if (usesLiveWorkstation()) return;
    const dir = await pickFolder("Choose workspace folder");
    if (!dir || !state) return;
    const next = Object.assign({}, state.settings, { workspace: dir });
    if (await runPanelAction("save_panel_settings", { settings: next })) {
      reqEl("obWorkspacePath").textContent = dir;
    }
  });

  reqEl("obNext1Btn").addEventListener("click", async () => {
    if (usesLiveWorkstation()) return;
    if (await runPanelAction("initialize_local_state")) setObStep(2);
  });

  document.querySelectorAll("[data-ob-profile]").forEach((btn) => {
    btn.addEventListener("click", () => {
      onboardingProfile = btn.getAttribute("data-ob-profile") || "read-only";
      document.querySelectorAll("[data-ob-profile]").forEach((b) => {
        b.classList.toggle("active", b === btn);
      });
    });
  });

  reqEl("obBack2Btn").addEventListener("click", () => setObStep(1));
  reqEl("obNext2Btn").addEventListener("click", async () => {
    if (!state || usesLiveWorkstation()) return;
    const next = Object.assign({}, state.settings, { profile: onboardingProfile });
    if (await runPanelAction("save_panel_settings", { settings: next })) setObStep(3);
  });

  reqEl("obFinishBtn").addEventListener("click", async () => {
    if (!state || usesLiveWorkstation()) return;
    const next = Object.assign({}, state.settings, { onboardingCompleted: true });
    if (await runPanelAction("save_panel_settings", { settings: next })) {
      reqEl("onboardingModal").classList.add("hidden");
      showToast("You're all set.");
    }
  });

  const events = window.__TAURI__.event;
  if (events && typeof events.listen === "function") {
    const listenFn = events.listen;
    /**
     * @template {"workstation-state" | "workstation-error"} T
     * @param {T} name
     * @param {(event: { payload: T extends "workstation-state" ? AgentBridgeUI.PanelState : string }) => void} handler
     */
    const listen = (name, handler) => {
      Promise.resolve(listenFn(name, handler)).catch(() => {
        showToast("Service notifications are unavailable. The panel will continue refreshing.");
      });
    };
    listen("workstation-state", ({ payload }) => {
      if (!payload || !payload.gateway || !payload.settings || isStaleNativeSnapshot(payload)) return;
      extensionProbeEpoch++;
      stateGeneration++;
      approvalsRead++;
      if (activePage === "pageChanges") invalidateChanges();
      if (isNative(payload)) {
        // A replacement notification is not an authoritative panel snapshot,
        // but immediately retires the old scheduler controls and callbacks.
        if (automationAuthority(payload) !== automationAuthority(state)) {
          automationAuthorityPending = true;
          invalidateAutomation();
        }
        if (activePage === "pageApprovals") nativeApprovalsRefreshNeeded = true;
        panelRefreshNeeded = true;
        refreshState();
        return;
      }
      stateError = "";
      profileError = "";
      panelRefreshNeeded = false;
      renderMain(payload);
      if (activePage === "pageApprovals" && !mutationsBlocked()) loadApprovalsDrawer(true);
      if (activePage === "pageChanges" && !changesBusy && !pendingRestore && !pendingPublication) loadChangesPage(true);
    });
    listen("workstation-error", ({ payload }) => {
      stateGeneration++;
      approvalsRead++;
      invalidateChanges();
      showToast(String(payload));
      if (panelBusy || profileChanging) {
        panelRefreshNeeded = true;
      } else {
        stateError = String(payload);
        if (state) renderMain(state);
        else renderControls();
        readPanelState();
      }
    });
  }

  renderControls();
  refreshState();
  setInterval(refreshState, 5000);
})();
