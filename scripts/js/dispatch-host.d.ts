declare namespace WebDispatch {
  type Provider = "chatgpt" | "gemini";
  type FailureClass = "inactivity" | "sign_in" | "challenge" | "consent" | "operator_state" | "provider_error" | "quota";
  type Mode = "single" | "two_stage";
  type JsonObject = Record<string, unknown>;
  type Input = JsonObject;
  type Result = JsonObject & { failureClass: FailureClass | null };
  type ReplyExtra = JsonObject & { failureClass?: FailureClass | null };
  type Tool = (args: JsonObject) => Promise<unknown>;
  type Tools = {
    mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_list?: Tool;
    mcp__codex_apps__agent_bridge_agent_bridge_mission_subtask_assign?: Tool;
    mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoints?: Tool;
    mcp__codex_apps__agent_bridge_agent_bridge_mission_checkpoint?: Tool;
    mcp__codex_apps__agent_bridge_agent_bridge_mission_observe?: Tool;
    mcp__codex_app__send_message_to_thread?: Tool;
    mcp__node_repl__js?: Tool;
  };
  type ChatgptConfig = { threadId: string; connectorId: string };
  type GeminiConfig = {
    tabId: string;
    threadUrl: string;
    modulePath: string;
    browserId: "iab" | "chrome";
    browserClientPath: string | null;
    responseIdleTimeoutMs: number | undefined;
    requestedModel: "neon_high" | "hydrogen_high";
    restoreNeonHigh: boolean;
  };
  type UiEvidence = DispatchGemini.ModelEvidence;
  type DeliveryStatus = "submitted" | "not_sent" | "uncertain";
  type ReceiptState =
    | "missing" | "pending_unacknowledged" | "server_in_progress" | "server_completed"
    | "server_blocked_assigned" | "server_blocked_unassigned" | "server_cancelled" | "server_changed";
  type WaitState =
    | "in_progress" | "completed" | "blocked" | "timeout" | "receipt_poll_failed"
    | "subtask_missing" | "stopped_cancelled" | "stopped_rival_change"
    | "stopped_assignee_changed" | "stopped_owner_released";
  type InProgressSubtask = JsonObject & { revision: number };
  type WaitResult =
    | { state: "in_progress"; subtask: InProgressSubtask; error?: undefined }
    | { state: Exclude<WaitState, "in_progress">; subtask: JsonObject | null; error?: string };
  type DeliveryResult = {
    transport: unknown;
    sendErr: unknown | null;
    deliveryStatus: DeliveryStatus;
    failureError: string | null;
    errorTransport: JsonObject | null;
  };
  type Stage = {
    marker: string;
    operationKey: string;
    sent: boolean;
    deliveryStatus: DeliveryStatus;
    transport: unknown;
    checkpointError: string | null;
    recovered?: boolean;
    uiModelEvidence?: UiEvidence | null;
  };
  type FinishOptions = {
    checkpointError?: string | null;
    deliveryStatus?: DeliveryStatus | null;
    stage: "start" | "work";
    sent: boolean;
    marker: string;
    terminal?: boolean;
    timedOut?: boolean;
    subtask: JsonObject | null;
    transport?: unknown;
    startStage: Stage;
    workStage?: Stage | null;
    error?: string | null;
    classifyTransport?: unknown;
  };
  type Dispatch = (input: Input | null | undefined, tools: Tools | undefined) => Promise<Result>;
}
