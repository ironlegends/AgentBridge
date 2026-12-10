// Compile-only calls to the same callable type bound to the private UI helper.
/** @param {AgentBridgeUI.RunPanelAction} runPanelAction
 * @param {AgentBridgeUI.PanelSettings} settings
 * @param {"save_panel_settings" | "stop_gateway"} uncertainCommand
 */
async function checkPanelActions(runPanelAction, settings, uncertainCommand) {
  const saved = await runPanelAction("save_panel_settings", { settings }, { clearInputs: ["inputDbPath"] });
  saved?.gateway;
  // @ts-expect-error The save result is already the panel.
  saved?.state;
  // @ts-expect-error Save requires its payload.
  runPanelAction("save_panel_settings");
  // @ts-expect-error Options cannot stand in for settings.
  runPanelAction("save_panel_settings", undefined, { clearInputs: [] });
  // @ts-expect-error The required payload contains settings.
  runPanelAction("save_panel_settings", {});
  // @ts-expect-error A union that might save is not a no-payload command.
  runPanelAction(uncertainCommand);

  runPanelAction("start_or_restart_gateway");
  runPanelAction("start_or_restart_gateway", {});
  runPanelAction("start_or_restart_gateway", { intent: null });
  runPanelAction("start_or_restart_gateway", { intent: "start" });
  runPanelAction("start_or_restart_gateway", { intent: "restart" }, { lifecyclePhase: "restarting" });
  // @ts-expect-error Rust has no stop intent.
  runPanelAction("start_or_restart_gateway", { intent: "stop" });
  runPanelAction("stop_gateway", undefined, { lifecyclePhase: "stopping" });
  // @ts-expect-error Stop has no payload.
  runPanelAction("stop_gateway", { settings });

  const initialized = await runPanelAction("initialize_local_state");
  initialized?.state.gateway;
  // @ts-expect-error Initialization wraps the panel in state.
  initialized?.gateway;
  // @ts-expect-error Initialization has no payload.
  runPanelAction("initialize_local_state", { intent: "start" });
}
