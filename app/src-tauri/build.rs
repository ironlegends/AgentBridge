const COMMANDS: &[&str] = &[
    "check_release_update", "download_release_update",
    "get_panel_state", "save_panel_settings", "set_permission_profile",
    "initialize_local_state", "start_or_restart_gateway", "stop_gateway",
    "get_missions_snapshot", "get_mission_handoff", "get_oauth_pending", "enable_oauth_enrollment",
    "approve_oauth_request", "decide_extension_request", "test_extension_connection", "reload_extensions", "get_skills_overview",
    "run_skill_action", "get_diagnostics", "get_sessions", "get_session_history",
    "get_automation_snapshot", "run_automation_action", "local_agent_action",
    "get_git_overview", "get_git_diff", "create_git_checkpoint",
    "preview_git_restore", "apply_git_restore", "stage_git_files",
    "commit_git_changes", "push_git_branch", "open_git_pr",
    "quit_app",
];

fn main() {
    // Release packaging scans the frontend named by tauri.conf.json. A merged
    // TAURI_CONFIG, also one set through Cargo's [env], could embed another.
    println!("cargo:rerun-if-env-changed=TAURI_CONFIG");
    println!("cargo:rerun-if-env-changed=AGENT_BRIDGE_RELEASE_CHANNEL");
    if std::env::var_os("AGENT_BRIDGE_RELEASE_CHANNEL").is_some() && std::env::var_os("TAURI_CONFIG").is_some() {
        panic!("TAURI_CONFIG is not admitted for release packaging");
    }
    tauri_build::try_build(tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)))
        .expect("desktop command permission manifest");
}
