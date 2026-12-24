// Dev-only static type contracts for Tauri WebView IPC and events consumed by app/ui/app.js.
// Never shipped into runtime or release archives; behavioral parity remains verified by app/tests/live-profile.test.cjs.

declare namespace AgentBridgeUI {
  type ProfileName = "read-only" | "workspace-write" | "full-control" | "fully-unlocked";
  type ThemeName = "system" | "light" | "dark";
  type OAuthAudience = "missions" | "workstation";
  type AutomationAction = "enable" | "disable" | "run_now" | "emergency_stop" | "resume_schedules";
  type SkillAction = "get" | "activate" | "rollback";
  type GatewayIntent = "start" | "restart";
  type LifecyclePhase = "starting" | "stopping" | "restarting";

  interface PanelSettings {
    theme: ThemeName | string;
    profile: ProfileName | string;
    workspace: string;
    recentWorkspaces: string[];
    databasePath: string;
    settingsDir: string;
    lifecycleDir: string;
    oauthStateDir: string;
    oauthOrigin: string;
    oauthAudience: OAuthAudience | string;
    gatewayPort: number;
    onboardingCompleted: boolean;
  }

  interface LiveProfileSnapshot {
    configured?: boolean;
    connected?: boolean;
    available?: boolean;
    maxProfile?: ProfileName;
    availableProfiles?: ProfileName[];
    profileRevision?: string | null;
    ceilingProfile?: ProfileName;
    activeProfile?: ProfileName;
    canChange?: boolean;
    attached?: boolean;
    mode?: ProfileName;
    ceiling?: ProfileName;
    error?: string | null;
  }

  interface GatewayControls {
    phase?: LifecyclePhase | null;
    canStart?: boolean;
    canStop?: boolean;
    canRestart?: boolean;
    lifecyclePending?: boolean;
    pendingAction?: LifecyclePhase | null;
    reason?: string | null;
  }

  interface TunnelStatus {
    configured?: boolean;
    enabled?: boolean;
    running?: boolean;
    connected?: boolean;
    healthy?: boolean;
    error?: string | null;
    publicUrl?: string | null;
    hostname?: string | null;
    binary?: string | null;
  }

  interface GatewayState {
    live?: boolean;
    external?: boolean;
    native?: boolean;
    ownedRunning?: boolean;
    reachable?: boolean;
    stopped?: boolean;
    generation?: number;
    port?: number;
    mcpUrl?: string;
    lastError?: string | null;
    controls?: GatewayControls | null;
    health?: {
      service?: string;
      version?: string;
    } | null;
  }

  interface DatabaseSummary {
    configured?: boolean;
    exists?: boolean;
    path?: string | null;
    schemaVersion?: number | null;
    pendingMigrations?: number | null;
    activeMissions?: number;
    totalMissions?: number;
    totalTaskRooms?: number;
    error?: string | null;
  }

  interface OAuthSummary {
    configured?: boolean;
    origin?: string | null;
    audience?: string | null;
    pendingCount?: number;
    error?: string | null;
  }

  interface ExtensionRequestRecord {
    requestId: string;
    action: string;
    name: string;
    status: string;
    reason?: string | null;
    revision?: number;
    payload?: Record<string, unknown> | null;
    endpoint?: string | null;
    url?: string | null;
  }

  interface ExtensionServerSummary {
    id?: string;
    name?: string;
    server?: string;
    state?: string;
    config_sha256?: string;
    configSha256?: string;
    transport?: string;
    endpoint?: string;
    url?: string;
    executable?: string;
    executable_sha256?: string;
    command?: string;
    enabled?: boolean;
    approved?: boolean;
    last_latency_ms?: number | null;
    last_error_class?: string | null;
    pool_idle_sessions?: number | null;
  }

  interface ExtensionOperation {
    status?: string;
    state?: string;
    active?: boolean;
    pending?: boolean;
    server?: string;
    name?: string;
    request_id?: string;
    requestId?: string;
    auth_url?: string;
    authorizationUrl?: string;
    authorizeUrl?: string;
    error?: string | null;
    message?: string | null;
    result?: {
      decision?: string;
      reason?: string;
      effect_now?: string;
    } | null;
  }

  interface OutboundOAuthMeta {
    enabled?: boolean;
    scope?: string | null;
    clientId?: string | null;
    tokenStatus?:
      | string
      | {
          token_stored?: boolean;
          token_expired?: boolean;
        }
      | null;
  }

  interface ExtensionsSummary {
    configured?: boolean;
    exists?: boolean;
    settingsDir?: string;
    canDecide?: boolean;
    oauthOperation?: ExtensionOperation | null;
    generation?: number | null;
    journalRevision?: number | null;
    pendingCount?: number;
    serverCount?: number;
    servers?: ExtensionServerSummary[];
    approvedTools?: string[];
    outboundOauth?: Record<string, OutboundOAuthMeta>;
    requests?: ExtensionRequestRecord[];
  }

  interface QuickstartInfo {
    mcpLoopbackUrl?: string;
    stdioReadOnly?: string;
    stdioWorkspaceWrite?: string;
  }

  interface StatusCardModel {
    tone?: string;
    title?: string;
    tooltip?: string;
    canPower?: boolean;
    powerLabel?: string;
    powerSecondary?: boolean;
    canStop?: boolean;
    showStop?: boolean;
    showActions?: boolean;
    showNotice?: boolean;
    detail?: string;
    quitLabel?: string;
  }

  interface StatusCard {
    surface?: string;
    summary?: string;
    state?: string;
    details?: string[];
    current?: StatusCardModel | null;
    readError?: StatusCardModel | null;
    pending?: Record<string, StatusCardModel> | null;
  }

  interface PanelState {
    version?: string;
    os?: string;
    arch?: string;
    settings: PanelSettings;
    liveProfile?: LiveProfileSnapshot | null;
    gateway: GatewayState;
    database?: DatabaseSummary | null;
    oauth?: OAuthSummary | null;
    extensions?: ExtensionsSummary | null;
    skillsCount?: number;
    pendingApprovalsTotal?: number;
    operatorError?: string | null;
    tunnel?: TunnelStatus | null;
    quickstart?: QuickstartInfo | null;
    statusCard?: StatusCard | null;
  }

  interface InitializeLocalStateResult {
    ok: boolean;
    actions: string[];
    state: PanelState;
  }

  interface MissionSummary {
    mission_id: string;
    goal?: string;
    status?: string;
    revision: number;
    updated_at?: string;
    owner_context_id?: string | null;
    subtask_count?: number;
    open_subtask_count?: number;
    handoff_allowed?: boolean;
    copy_handoff?: boolean;
    recent_checkpoints?: Array<{
      revision: number;
      summary: string;
    }>;
  }

  interface TaskRoomSummary {
    task_id: string;
    title?: string;
    status?: string;
    project?: string | null;
    updated_at?: string;
    steps_total?: number;
    steps_completed?: number;
    summary?: string;
    goal?: string;
  }

  interface MissionAttemptSummary {
    reconciliation_required?: boolean;
    lease_current?: boolean;
    attempt?: {
      attempt_id?: string;
      state?: string;
      plan?: {
        subtask_id?: string;
        base_commit?: string;
      };
      evidence?: {
        receipt_id?: string;
        verified?: boolean;
      };
    };
  }

  interface MissionsSnapshot {
    configured?: boolean;
    exists?: boolean;
    needsMigration?: boolean;
    schemaVersion?: number;
    pendingMigrations?: number;
    path?: string;
    mission_counts?: {
      active?: number;
      total?: number;
      blocked?: number;
      completed?: number;
      cancelled?: number;
    };
    total_task_rooms?: number;
    missions?: MissionSummary[];
    recent_missions?: MissionSummary[];
    task_rooms?: TaskRoomSummary[];
    recent_task_rooms?: TaskRoomSummary[];
    attempts_unavailable?: boolean;
    attempts?: MissionAttemptSummary[];
  }

  interface MissionHandoffResult {
    handoff: string;
    truncated: boolean;
    max_bytes: number;
  }

  interface CapabilityIdentity {
    kind: string;
    manifest_sha256?: string;
    catalogue_sha256?: string;
    policy_version?: number;
  }

  interface CapabilitySelection {
    identity?: CapabilityIdentity;
    total_tools?: number;
    filesystem?: {
      kind?: string;
      roots?: string[];
    };
    mission_handoff?: boolean;
    attempt_maintenance?: boolean;
    read_batches?: boolean;
    allow_import?: boolean;
  }

  interface OAuthPendingRequest {
    id: string;
    clientId: string;
    clientName?: string | null;
    provider?: string | null;
    redirectUri?: string | null;
    resource?: string | null;
    scope?: string | null;
    expiresEpochMs?: number | null;
    audience?: string | null;
    capability?: CapabilityIdentity | null;
    cimdAccess?: string | null;
  }

  interface OAuthPendingResult {
    configured?: boolean;
    origin?: string | null;
    audience?: string | null;
    count?: number;
    pending: OAuthPendingRequest[];
    capabilitySelection?: CapabilitySelection | null;
  }

  interface EnableOAuthEnrollmentResult {
    enabled: boolean;
    expiresEpochMs?: number | null;
    durationMaxSeconds?: number | null;
  }

  interface ApproveOAuthResult {
    approved: boolean;
    id: string;
  }

  interface ExtensionTestReport {
    ok?: boolean;
    status?: string;
    reachable?: boolean;
    server?: string;
    latency_ms?: number;
    error_class?: string | null;
    config_sha256?: string | null;
    generation?: number | null;
    protocol_version?: string | null;
    tool_count?: number;
    error?: string | null;
    message?: string | null;
  }

  interface ExtensionReloadReceipt {
    ok?: boolean;
    server_count?: number;
    generation?: number | null;
    approved_tool_count?: number;
    message?: string | null;
  }

  interface ExtensionDecisionReceipt {
    ok?: boolean;
    status?: string;
    request_id?: string;
    decision?: string;
    reason?: string;
    effect_now?: string;
    oauth_operation?: ExtensionOperation | null;
    message?: string | null;
  }

  interface SkillEntry {
    id?: string;
    name: string;
    version?: string | null;
    active?: boolean;
    status?: string;
    source?: string | null;
    description?: string | null;
    rollback_version?: string | null;
    rollback_available?: boolean;
  }

  interface SkillsOverview {
    configured?: boolean;
    exists?: boolean;
    skills: SkillEntry[];
  }

  interface SessionMission {
    missionId: string;
    goal?: string;
    status?: string;
    role?: string;
    revision: number;
    updatedAt?: string;
    copyHandoff?: boolean;
    subtasks?: Array<{
      title?: string;
      status?: string;
      assignedToContext?: boolean;
    }>;
  }

  interface SessionContextEntry {
    contextId: string;
    actorId?: string;
    actorKind?: string;
    clientName?: string | null;
    provider?: string | null;
    status?: string | null;
    attachedAt?: string | null;
    lastSeen?: string | null;
    lastSeenAt?: string | null;
    createdAt?: string | null;
    missions?: SessionMission[];
    missionIds?: string[];
  }

  interface SessionAuditEntry {
    timestamp?: string;
    method?: string;
    tool?: string;
    outcome?: string;
    status?: string;
    detail?: string;
    latencyMs?: number;
  }

  interface SessionHistoryRecord {
    boot_id?: string;
    sequence?: number;
    client_id_sha256?: string;
    session_id?: string;
    timestamp_unix_ms?: number;
    duration_ms?: number;
    provider?: string;
    context_id?: string;
    mission_id?: string;
    tool_name?: string;
    method?: string;
    outcome?: string;
  }

  interface SessionHistoryResult {
    available: boolean;
    bootId?: string;
    sessionId?: string;
    lost?: number;
    records?: SessionHistoryRecord[];
    entries?: SessionAuditEntry[];
    events?: SessionAuditEntry[];
    truncated?: boolean;
    reason?: string | null;
  }

  interface SessionRecord {
    bootId?: string;
    sessionId: string;
    clientName?: string | null;
    clientLabel?: string | null;
    provider?: string | null;
    transport?: string | null;
    live?: boolean;
    active?: boolean;
    startedAt?: string | null;
    firstSeen?: string | null;
    lastActivityAt?: string | null;
    lastSeenAt?: string | null;
    lastSeen?: string | null;
    requestCount?: number;
    inFlight?: number;
    contexts?: SessionContextEntry[];
    commands?: Array<{
      program?: string;
      state?: string;
      exitCode?: number | null;
      startedAt?: string | null;
      endedAt?: string | null;
    }>;
    toolCalls?: Array<{
      toolName?: string;
      outcome?: string;
      time?: string | null;
    }>;
  }

  interface SessionsSnapshot {
    available: boolean;
    reason?: string | null;
    bootId?: string;
    totals?: {
      live?: number;
    };
    active?: SessionRecord[];
    sessions?: SessionRecord[];
    earlier?: SessionContextEntry[];
    contexts?: SessionContextEntry[];
    automationLoops?: AutomationLoopRecord[];
  }

  interface AutomationIterationEvent {
    iteration?: number;
    outcome?: string;
    stop_reason?: string;
    completed_delta?: number;
    timestamp_utc?: string;
    timestamp?: string;
    schedule_id?: string;
    status?: string;
    summary?: string;
    detail?: string;
  }

  interface AutomationLoopRecord {
    missionId?: string;
    mission_id?: string;
    stopReason?: string;
    stop_reason?: string;
    events?: AutomationIterationEvent[];
  }

  interface AutomationSchedule {
    id: string;
    name?: string;
    label?: string;
    enabled?: boolean;
    running?: boolean;
    definition?: string;
    profile?: string;
    rule_summary?: string;
    definition_approved?: boolean;
    profile_allowed?: boolean;
    last_result?: {
      status?: string;
      reason?: string;
      iterations?: number;
    } | null;
    recent_events?: AutomationIterationEvent[];
    cadence?: string;
    next_run_at?: string | null;
    last_run_at?: string | null;
    last_status?: string | null;
    mission_id?: string | null;
    paused?: boolean;
  }

  type ReviewAction = { definition: string } & (
    { action: "prepare"; if_revision: number } | { action: "attach" | "start" } | { action: "stop"; run_id: string }
  );
  interface LocalReview {
    name: string;
    mission_id: string;
    subtask_id: string;
    prepare_revision?: number | null;
    preparation_uncertain?: boolean;
    context_id?: string | null;
    membership?: string | null;
    task_status?: string | null;
    can_start?: boolean;
    run?: { run_id: string; state: string; activity_age_ms: number };
    receipt?: { status: string; review?: { provider_tokens?: number | null } } | null;
  }
  interface AutomationSnapshot {
    local_agents?: {
      generation: number;
      launch_available: boolean;
      launch_reason?: string | null;
      cleanup_pending?: boolean;
      maintenance?: { definitions?: LocalReview[] };
    };
    available: boolean;
    configured?: boolean;
    emergency_stop?: boolean;
    max_concurrent?: number;
    active_count?: number;
    schedules?: AutomationSchedule[];
    recent_loops?: AutomationLoopRecord[];
    reason?: string | null;
  }

  interface DiagnosticsCapabilities {
    missionsAndTaskRooms?: boolean | null;
    workspaceFilesAndArtifacts?: boolean | null;
    documentarySkills?: boolean | null;
    inboundOAuth21?: boolean | null;
    nativeChromeCdpPipe?: boolean | null;
    nativeWindowInspection?: boolean | null;
    confinedProcesses?: boolean | null;
  }

  interface McpRequestAuditRecord extends SessionHistoryRecord {
    outer?: boolean;
    error_code?: string | number;
    http_status?: number;
  }

  interface CodeUsageRow {
    day: number;
    provider: string;
    totals: Record<"calls" | "programs" | "succeeded" | "reads" | "duration_ms" | "read_us" |
      "wire_calls" | "request_bytes" | "response_bytes" | "measured" | "intermediate_bytes" |
      "content_bytes" | "comparable" | "reference_bytes" | "compared_bytes", number>;
  }

  interface AuditHistorySnapshot {
    available?: boolean;
    path?: string | null;
    boot_id?: string;
    lost?: number;
    size_bytes?: number;
    retained_bytes?: number;
    retention_days?: number;
    max_bytes?: number;
    error?: string | null;
    records?: SessionHistoryRecord[];
  }

  interface DiagnosticsSnapshot {
    os?: string;
    arch?: string;
    version?: string;
    oauthKeystore?: string | null;
    mcpBrowserProfiles?: string[];
    workspaceAccess?: {
      ok?: boolean;
      access?: Record<string, unknown>;
      error?: string;
    } | null;
    capabilitySelection?: CapabilitySelection | null;
    providerCleanup?: {
      pending?: number;
    } | null;
    mcpRequestAudit?: {
      boot_id?: string;
      in_flight?: number;
      evicted_verified?: number;
      evicted_unverified?: number;
      code_mode?: { today: number; incomplete: boolean; days: CodeUsageRow[] | null; live: CodeUsageRow[] };
      records?: McpRequestAuditRecord[];
    } | null;
    extensionStatus?: {
      servers?: ExtensionServerSummary[];
    } | null;
    extensionReloadAudit?: Array<{
      generation?: number;
      timestamp_unix_ms?: number;
      server_count?: number;
      outcome?: string;
      reason?: string | null;
    }> | null;
    auditHistory?: AuditHistorySnapshot | null;
    capabilities?: DiagnosticsCapabilities;
  }

  interface GitChangedFile {
    path: string;
    status?: string;
    staged?: boolean;
    unstaged?: boolean;
    untracked?: boolean;
    sensitive?: boolean;
    attribution?: {
      provider: string;
      tool_name: string;
      mission_id?: string;
    } | null;
  }

  interface GitCheckpointEntry {
    id: string;
    label?: string | null;
    created_at?: string;
    kind?: string;
    ref_name?: string;
    summary?: string;
  }

  interface GitOverview {
    ok?: boolean;
    available?: boolean;
    can_write?: boolean;
    repository_identity?: string;
    profile_revision?: string;
    project?: string;
    branch?: string;
    unborn?: boolean;
    detached?: boolean;
    head_sha?: string;
    head_oid?: string;
    head_short?: string;
    changes_truncated?: boolean;
    gh_available?: boolean;
    ahead?: number;
    behind?: number;
    files?: GitChangedFile[];
    changes?: GitChangedFile[];
    checkpoints?: GitCheckpointEntry[];
    reason?: string | null;
    error?: string | null;
  }

  interface GitDiffResult {
    path?: string;
    staged?: boolean;
    diff?: string;
    truncated?: boolean;
    binary?: boolean;
    redacted?: boolean;
    diff_redacted_reason?: string;
    loading?: boolean;
    error?: string | null;
  }

  interface GitCheckpointCreateResult {
    ok: boolean;
    checkpoint?: GitCheckpointEntry;
  }

  interface GitRestorePreviewFile {
    path: string;
    action: string;
  }

  interface GitRestorePreviewResult {
    checkpoint_id?: string;
    preview_fingerprint: string;
    files: GitRestorePreviewFile[];
    exact_files?: string[];
    restore_blocked_reason?: string;
    checkpoint?: {
      label?: string | null;
    } | null;
    conflicts?: string[];
    summary?: string;
  }

  interface GitRestoreApplyResult {
    ok?: boolean;
    backup_checkpoint?: {
      id?: string;
    } | null;
    restored?: string[];
    summary?: string;
  }

  interface PublicationConfirmation {
    id: string;
    confirm: string;
  }

  interface GitPublicationPlan {
    action?: string;
    confirm_text?: string;
    head_oid?: string;
    branch?: string;
    destination?: string;
    remote?: string;
    target_ref?: string;
    title?: string;
    body?: string;
    draft?: boolean;
    base?: string;
    repository?: string;
    head_binding?: string;
  }

  interface GitPublicationResult {
    ok?: boolean;
    prepared?: boolean;
    confirmation_id?: string;
    plan?: GitPublicationPlan | null;
    remote?: string;
    branch?: string;
    url?: string;
    summary?: string;
  }

  interface ReleaseUpdateOffer {
    version: string;
    target: string;
    name: string;
    bytes: number;
    sha256: string;
    source_commit: string;
    source_tree: string;
    core_schema_version: number;
    metadata_sha256: string;
  }

  interface ReleaseUpdateDownload {
    directory: string;
    instructions: string;
  }

  interface TauriCommandMap {
    check_release_update: { args: undefined; result: ReleaseUpdateOffer | null };
    download_release_update: { args: { offer: ReleaseUpdateOffer }; result: ReleaseUpdateDownload };
    get_panel_state: {
      args: undefined;
      result: PanelState;
    };
    save_panel_settings: {
      args: { settings: PanelSettings };
      result: PanelState;
    };
    set_permission_profile: {
      args: { profile: ProfileName; confirmed: boolean };
      result: PanelState;
    };
    initialize_local_state: {
      args: undefined;
      result: InitializeLocalStateResult;
    };
    start_or_restart_gateway: {
      // The native Option defaults to Start, not Restart, when omitted or null.
      args: { intent?: GatewayIntent | null } | undefined;
      result: PanelState;
    };
    stop_gateway: {
      args: undefined;
      result: PanelState;
    };
    get_missions_snapshot: {
      args: undefined;
      result: MissionsSnapshot;
    };
    get_mission_handoff: {
      args: { missionId: string; revision: number };
      result: MissionHandoffResult;
    };
    get_oauth_pending: {
      args: undefined;
      result: OAuthPendingResult;
    };
    enable_oauth_enrollment: {
      args: undefined;
      result: EnableOAuthEnrollmentResult;
    };
    approve_oauth_request: {
      args: {
        requestId: string;
        expectedCallback: string;
        expectedCapability: CapabilityIdentity | null;
      };
      result: ApproveOAuthResult;
    };
    decide_extension_request: {
      args: { requestId: string; approve: boolean; reviewed: boolean };
      result: ExtensionDecisionReceipt;
    };
    test_extension_connection: {
      args: { server: string };
      result: ExtensionTestReport;
    };
    reload_extensions: {
      args: undefined;
      result: ExtensionReloadReceipt;
    };
    get_skills_overview: {
      args: undefined;
      result: SkillsOverview;
    };
    run_skill_action: {
      args: { action: SkillAction; name: string; version: string | null };
      result: SkillsOverview | Record<string, unknown>;
    };
    get_session_history: {
      args: { bootId: string; sessionId: string };
      result: SessionHistoryResult;
    };
    get_sessions: {
      args: undefined;
      result: SessionsSnapshot;
    };
    get_automation_snapshot: {
      args: undefined;
      result: AutomationSnapshot;
    };
    run_automation_action: {
      args: { action: AutomationAction; scheduleId: string | null };
      result: AutomationSnapshot;
    };
    local_agent_action: {
      args: { generation: number; payload: ReviewAction };
      result: AutomationSnapshot;
    };
    get_diagnostics: {
      args: undefined;
      result: DiagnosticsSnapshot;
    };
    get_git_overview: {
      args: undefined;
      result: GitOverview;
    };
    get_git_diff: {
      args: { repositoryIdentity: string; path: string; staged: boolean };
      result: GitDiffResult;
    };
    create_git_checkpoint: {
      args: { repositoryIdentity: string; label: string | null };
      result: GitCheckpointCreateResult;
    };
    preview_git_restore: {
      args: { repositoryIdentity: string; checkpointId: string; paths: string[] | null };
      result: GitRestorePreviewResult;
    };
    apply_git_restore: {
      args: {
        repositoryIdentity: string;
        checkpointId: string;
        paths: string[] | null;
        confirmedFiles: string[];
        confirm: string;
        previewFingerprint: string;
      };
      result: GitRestoreApplyResult;
    };
    stage_git_files: {
      args: { repositoryIdentity: string; paths: string[]; staged: boolean };
      result: { ok?: boolean };
    };
    commit_git_changes: {
      args: { repositoryIdentity: string; message: string };
      result: { ok?: boolean };
    };
    push_git_branch: {
      args: {
        repositoryIdentity: string;
        remote: string | null;
        prepare?: boolean;
        confirmation?: PublicationConfirmation | null;
      };
      result: GitPublicationResult;
    };
    open_git_pr: {
      args: {
        repositoryIdentity: string;
        title: string;
        body: string;
        base: string | null;
        draft: boolean;
        prepare?: boolean;
        confirmation?: PublicationConfirmation | null;
      };
      result: GitPublicationResult;
    };
    quit_app: {
      args: undefined;
      result: void;
    };
  }

  type CommandName = keyof TauriCommandMap;
  type InvokeCall<K extends CommandName = CommandName> = {
    [C in K]: undefined extends TauriCommandMap[C]["args"]
      ? [command: C, args?: TauriCommandMap[C]["args"]]
      : [command: C, args: TauriCommandMap[C]["args"]]
  }[K];
  type PanelActionCall = [
    ...InvokeCall<"save_panel_settings" | "start_or_restart_gateway" | "stop_gateway" | "initialize_local_state">,
    options?: { clearInputs?: string[]; lifecyclePhase?: LifecyclePhase | null }
  ];
  type RunPanelAction = <C extends PanelActionCall>(...call: C) =>
    Promise<TauriCommandMap[C[0]]["result"] | null>;
}

interface Window {
  __TAURI__: {
    core: {
      invoke: <C extends AgentBridgeUI.InvokeCall>(...call: C) =>
        Promise<AgentBridgeUI.TauriCommandMap[C[0]]["result"]>;
    };
    window: {
      getCurrentWindow: () => {
        hide: () => Promise<void>;
      };
    };
    dialog?: {
      open?: (options: {
        directory?: boolean;
        multiple?: boolean;
        title?: string;
      }) => Promise<string | string[] | null>;
    };
    opener: {
      openUrl: (url: string) => Promise<void>;
      openPath: (path: string) => Promise<void>;
    };
    event?: {
      listen?: <T extends "workstation-state" | "workstation-error">(
        event: T,
        handler: (event: {
          payload: T extends "workstation-state" ? AgentBridgeUI.PanelState : string;
        }) => void
      ) => Promise<() => void>;
    };
  };
}
