//! Owned in-process workstation runtime. This module creates only the OAuth/MCP
//! listener; native operator operations never enter that HTTP router.
use crate::{browser_docs, gemini, runtime, ui, window_inspection, USAGE};
use agent_bridge_desktop::DesktopProfile;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{watch, RwLock};
use tokio::task::JoinHandle;

pub type BackendError = Box<dyn std::error::Error + Send + Sync>;

pub const APP_CONFIG_FILE: &str = "workstation-app.json";
pub const MAX_APP_CONFIG_BYTES: u64 = 64 * 1024;

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppConfig {
    pub version: u32,
    pub arguments: Vec<String>,
    #[serde(default)]
    pub tunnel: Option<TunnelConfig>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TunnelConfig {
    pub program: PathBuf,
    pub sha256: String,
    pub profile: String,
    pub profile_dir: PathBuf,
    pub state_dir: PathBuf,
    pub dpapi_key_path: PathBuf,
    pub expected_mcp_url: String,
    pub expected_origin: String,
}

fn local_absolute_path(path: &Path) -> bool {
    if !path.is_absolute()
        || path.components().any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    {
        return false;
    }
    #[cfg(windows)]
    {
        let value = path.to_string_lossy();
        if value.starts_with(r"\\") || value.starts_with("//") {
            return false;
        }
    }
    true
}

impl TunnelConfig {
    pub fn validate(&self) -> Result<(), String> {
        for path in [&self.program, &self.profile_dir, &self.state_dir, &self.dpapi_key_path] {
            if !local_absolute_path(path) {
                return Err("Tunnel paths must be absolute local paths without traversal.".into());
            }
        }
        if self.program.extension().and_then(|v| v.to_str()).is_none_or(|v| !v.eq_ignore_ascii_case("exe"))
            || self.sha256.len() != 64 || !self.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("The tunnel requires an explicit executable and its SHA-256.".into());
        }
        if self.profile.is_empty() || self.profile.len() > 80 || matches!(self.profile.as_str(), "." | "..")
            || !self.profile.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err("The tunnel profile name is invalid.".into());
        }
        let origin = url::Url::parse(&self.expected_origin).map_err(|_| "The tunnel HTTPS origin is invalid.")?;
        if origin.scheme() != "https" || origin.host_str().is_none()
            || !origin.username().is_empty() || origin.password().is_some()
            || origin.query().is_some() || origin.fragment().is_some()
            || origin.path() != "/" || origin.origin().ascii_serialization() != self.expected_origin
            || self.expected_mcp_url != format!("{}/mcp", self.expected_origin)
        {
            return Err("The tunnel target must preserve its exact HTTPS origin and MCP path.".into());
        }
        Ok(())
    }
}

/// Parse and validate `workstation-app.json` bytes using the shared CLI
/// argument parser and tunnel origin constraints.
pub fn parse_app_config(bytes: &[u8]) -> Result<(AppConfig, WorkstationConfig), String> {
    if bytes.len() as u64 > MAX_APP_CONFIG_BYTES {
        return Err("The native workstation configuration exceeds its size limit.".into());
    }
    let config: AppConfig = serde_json::from_slice(bytes)
        .map_err(|_| "The native workstation configuration is invalid.")?;
    if config.version != 1 || config.arguments.is_empty() || config.arguments.len() > 256
        || config.arguments.iter().any(|arg| arg.contains('\0'))
    {
        return Err("The native workstation configuration version or arguments are invalid.".into());
    }
    let workstation = WorkstationConfig::from_cli_args(&config.arguments)
        .map_err(|_| "The native configuration requires valid Workstation arguments.")?;
    if let Some(tunnel) = &config.tunnel {
        tunnel.validate()?;
        // Mirror the shared parser's textual DNS identity, without URL IP-alias normalization.
        let supplied = config.arguments.get(4).ok_or("The native HTTPS origin is missing.")?;
        let authority = supplied.strip_suffix('/').unwrap_or(supplied)
            .strip_prefix("https://").ok_or("The native HTTPS origin is invalid.")?;
        let (hostname, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, port.parse::<u16>().map_err(|_| "The native HTTPS port is invalid.")?),
            None => (authority, 443),
        };
        let resource = if port == 443 {
            format!("https://{}/mcp", hostname.to_ascii_lowercase())
        } else {
            format!("https://{}:{port}/mcp", hostname.to_ascii_lowercase())
        };
        if resource != tunnel.expected_mcp_url {
            return Err("The native backend and tunnel must preserve the same HTTPS MCP resource.".into());
        }
    }
    Ok((config, workstation))
}

/// A detached native panel can validate, but it owns no live registry.
pub fn validate_extension_reload(settings: &Path) -> Result<Value, BackendError> {
    crate::extensions::reload_from_operator_ui(settings, None)
}

/// Local launch configuration. It is neither deserializable nor obtainable
/// from MCP; the native host supplies the same validated arguments as the CLI.
pub struct WorkstationConfig {
    database_boundary: PathBuf,
    workstation_state: PathBuf,
    workstation_origin: String,
    port: u16,
    project: PathBuf,
    missions_state: PathBuf,
    missions_origin: String,
    settings_dir: PathBuf,
    lifecycle_dir: PathBuf,
    permitted: runtime::WebWorkstationCapabilities,
    local_window: Option<window_inspection::DedicatedWindow>,
    local_doc_pages: Vec<String>,
    local_learn_url: Option<String>,
    local_chrome_pages: Vec<String>,
    local_chrome_origins: Vec<String>,
    ui_port: Option<u16>,
    ui_open: bool,
    unified_v1: bool,
}
impl WorkstationConfig {
    pub fn from_cli_args(args: &[String]) -> Result<Self, BackendError> {
        parse_cli(&args.iter().map(OsString::from).collect::<Vec<_>>())
    }

    fn database_boundary(&self) -> &Path {
        &self.database_boundary
    }

    fn validate_options(&self) -> Result<(), BackendError> {
        runtime::check_port(self.port)?;
        for path in [&self.database_boundary, &self.workstation_state, &self.project,
            &self.missions_state, &self.settings_dir, &self.lifecycle_dir] {
            if !path.is_absolute() { return Err("Workstation configuration requires absolute paths".into()); }
        }
        if gemini::canonical_web_origin(&self.workstation_origin)?
            == gemini::canonical_web_origin(&self.missions_origin)? {
            return Err("Missions and Workstation require separate HTTPS OAuth resources".into());
        }
        if self.permitted.profile == DesktopProfile::ReadOnly
            && (self.permitted.task_rooms || self.permitted.settings_tools || self.permitted.processes) {
            return Err("Read-only Web cannot grant settings, Task Rooms or process execution".into());
        }
        if self.permitted.processes && !self.permitted.profile.permits_processes() {
            return Err("Web process tools require explicit local full-control or fully-unlocked".into());
        }
        if !self.local_chrome_origins.is_empty() && self.local_chrome_pages.is_empty() {
            return Err("Native Chrome origins require locally selected pages".into());
        }
        Ok(())
    }

    pub(crate) fn take_start(&mut self) -> gemini::WorkstationStart<'_> {
        gemini::WorkstationStart {
            database_boundary: &self.database_boundary,
            workstation_state: &self.workstation_state,
            workstation_origin: &self.workstation_origin,
            port: self.port,
            project: &self.project,
            missions_state: &self.missions_state,
            missions_origin: &self.missions_origin,
            settings_dir: &self.settings_dir,
            lifecycle_dir: &self.lifecycle_dir,
            permitted: self.permitted,
            local_window: self.local_window.take(),
            local_doc_pages: std::mem::take(&mut self.local_doc_pages),
            local_learn_url: self.local_learn_url.take(),
            local_chrome_pages: std::mem::take(&mut self.local_chrome_pages),
            local_chrome_origins: std::mem::take(&mut self.local_chrome_origins),
            ui_port: self.ui_port,
            ui_open: self.ui_open,
            unified_v1: self.unified_v1,
        }
    }
}

#[derive(Clone, Serialize)]
pub struct BackendDescriptor {
    pub generation: u64,
    pub pid: u32,
    pub listen_addr: String,
    pub public_mcp_url: String,
    pub startup_profile: String,
}
#[derive(Clone, Serialize)]
pub struct ShutdownReport { pub clean: bool }
#[derive(Serialize)]
pub struct OperatorReply { pub status: u16, pub body: Value }
#[derive(Clone, Copy)]
pub enum OperatorRead {
    Overview, Profile, Missions, OAuth, Extensions, Skills, Diagnostics, Sessions, Automation, Telegram,
    SessionHistory { boot: u128, session: u128 },
    GitOverview,
}

impl OperatorRead {
    pub fn session_history(boot: &str, session: &str) -> Option<Self> {
        fn parse(id: &str) -> Option<u128> {
            if !crate::audit_history::is_opaque_hex_id(id, 32) { return None; }
            u128::from_str_radix(id, 16).ok()
        }
        Some(Self::SessionHistory { boot: parse(boot)?, session: parse(session)? })
    }
}
#[derive(Clone, Copy)]
pub enum OperatorWrite {
    SetProfile, OAuthEnroll, OAuthApprove, ExtensionsDecide, ExtensionsTest, ExtensionsReload, SkillsAction, CopyHandoff,
    GitDiff, GitCheckpointCreate, GitRestorePreview, GitRestoreApply,
    GitStage, GitCommit, GitPush, GitOpenPr,
    AutomationAction, LocalAgents, Telegram,
}

// Only the generation's attached LocalAgentManager implements this in
// production. Keep the reduction adapter narrower than native agent IPC.
trait OwnedAgentReduction: Send + Sync {
    fn reduction_targets(&self) -> Vec<(String, String)>;
    fn stop_selected_run(&self, id: &str) -> crate::local_agents::RunReduction;
}

impl OwnedAgentReduction for crate::local_agents::LocalAgentManager {
    fn reduction_targets(&self) -> Vec<(String, String)> {
        crate::local_agents::LocalAgentManager::reduction_targets(self)
    }

    fn stop_selected_run(&self, id: &str) -> crate::local_agents::RunReduction {
        crate::local_agents::LocalAgentManager::stop_selected_run(self, id)
    }
}

struct OperatorShared {
    accepting: AtomicBool,
    effects: crate::operation_admission::OperationAdmission,
    oauth_owner: crate::extensions::UiOAuthOwner,
    automation: Option<std::sync::Weak<crate::automation::RuntimeAutomation>>,
    agents: Option<std::sync::Weak<dyn OwnedAgentReduction>>,
    state: Arc<RwLock<Option<ui::NativeOperator>>>,
}
impl OperatorShared {
    fn active(&self) -> bool {
        self.accepting.load(Ordering::Acquire) && self.effects.is_open()
    }

    fn local_agent_reduction_targets(&self) -> Vec<(String, String)> {
        if !self.active() {
            return Vec::new();
        }
        let targets = self.agents.as_ref().and_then(std::sync::Weak::upgrade)
            .map(|manager| manager.reduction_targets())
            .unwrap_or_default();
        if self.active() { targets } else { Vec::new() }
    }

    fn stop_local_agent_run(&self, run_id: &str) -> crate::local_agents::RunReduction {
        use crate::local_agents::RunReduction;
        if !self.active() {
            return RunReduction::Refused;
        }
        // Retain admission until the real reduction returns, even if the
        // initiating caller disappears. Never look up a replacement manager.
        let Ok(_permit) = self.effects.begin() else { return RunReduction::Refused; };
        if !self.active() {
            return RunReduction::Refused;
        }
        self.agents.as_ref().and_then(std::sync::Weak::upgrade)
            .map_or(RunReduction::Refused, |manager| manager.stop_selected_run(run_id))
    }

    fn stop_scheduler(&self) {
        if let Some(automation) = self.automation.as_ref().and_then(std::sync::Weak::upgrade) {
            automation.signal_shutdown();
        }
    }
}

/// Opaque, generation-bound local capability. No token or HTTP address is
/// exported. Old clones retain only an empty, closed admission container.
#[derive(Clone)]
pub struct OperatorControl {
    shared: Arc<OperatorShared>,
    telegram: Option<Arc<crate::telegram::Controller>>,
}
impl OperatorControl {
    pub async fn get(&self, operation: OperatorRead) -> Result<OperatorReply, BackendError> {
        let shared = Arc::clone(&self.shared);
        let telegram = self.telegram.clone();
        // The async guard protects the adapter. Each real blocking worker
        // additionally owns an effect permit that outlives executor loss.
        tokio::spawn(async move {
            let guard = shared.state.read().await;
            if !shared.accepting.load(Ordering::Acquire) {
                return Err("Workstation operator generation is stopping or stopped".into());
            }
            let operator = guard.as_ref().ok_or("Workstation operator is unavailable")?;
            if matches!(operation, OperatorRead::Telegram) {
                return Ok(OperatorReply {
                    status: 200,
                    body: telegram_view(telegram).await?,
                });
            }
            operator.get(operation).await
        }).await.map_err(|_| -> BackendError { "Native operator task failed".into() })?
    }

    pub async fn post(&self, operation: OperatorWrite, body: Value) -> Result<OperatorReply, BackendError> {
        let shared = Arc::clone(&self.shared);
        let telegram = self.telegram.clone();
        tokio::spawn(async move {
            let guard = shared.state.read().await;
            if !shared.accepting.load(Ordering::Acquire) {
                return Err("Workstation operator generation is stopping or stopped".into());
            }
            let operator = guard.as_ref().ok_or("Workstation operator is unavailable")?;
            // Only the existing native operator IPC can select a Telegram
            // action. No HTTP, OAuth, mission or MCP router receives it.
            if matches!(operation, OperatorWrite::Telegram) {
                let error = |code| OperatorReply { status: 400, body: serde_json::json!({ "error": code }) };
                if !body.as_object().is_some_and(|fields| fields.len() <= 5 && fields.iter().all(|(key, value)|
                    key.len() <= 32 && (value.is_boolean() || value.as_str().is_some_and(|s| s.len() <= 512))))
                {
                    return Ok(error("TELEGRAM_ACTION_INVALID"));
                }
                let action: crate::telegram::Action = match serde_json::from_value(body) {
                    Ok(value) => value,
                    Err(_) => return Ok(error("TELEGRAM_ACTION_INVALID")),
                };
                let Some(controller) = telegram else {
                    return Ok(OperatorReply { status: 503, body: crate::telegram::Controller::unavailable() });
                };
                let outcome = tokio::task::spawn_blocking(move || controller.action(action)).await
                    .map_err(|_| "TELEGRAM_WORKER_FAILED")?;
                return Ok(match outcome {
                    Ok(view) => OperatorReply { status: 200, body: view },
                    Err(code) => error(code),
                });
            }
            operator.post(operation, body).await
        }).await.map_err(|_| -> BackendError { "Native operator task failed".into() })?
    }

    #[allow(dead_code)]
    pub(crate) fn local_agent_reduction_targets(&self) -> Vec<(String, String)> {
        self.shared.local_agent_reduction_targets()
    }

    #[allow(dead_code)]
    pub(crate) fn stop_local_agent_run(&self, run_id: &str) -> crate::local_agents::RunReduction {
        self.shared.stop_local_agent_run(run_id)
    }
}

async fn telegram_view(controller: Option<Arc<crate::telegram::Controller>>) -> Result<Value, BackendError> {
    match controller {
        Some(controller) => Ok(tokio::task::spawn_blocking(move || controller.status()).await
            .map_err(|_| "TELEGRAM_STATUS_UNAVAILABLE")?.map_err(|_| "TELEGRAM_STATUS_UNAVAILABLE")?),
        None => Ok(crate::telegram::Controller::unavailable()),
    }
}

/// Shared by native operator shutdown, server exit and the consented
/// reduction-only mobile channel. Never admits new work or releases ownership
/// before the existing drain/join path confirms cleanup.
fn request_generation_shutdown(shared: &OperatorShared, shutdown: &watch::Sender<bool>) {
    shared.accepting.store(false, Ordering::Release);
    shared.stop_scheduler();
    shared.effects.close();
    shared.oauth_owner.close_admission();
    shutdown.send_replace(true);
}

struct TelegramReduction {
    shared: std::sync::Weak<OperatorShared>,
    shutdown: watch::Sender<bool>,
}
impl crate::telegram::Reduction for TelegramReduction {
    fn active(&self) -> bool {
        self.shared.upgrade().is_some_and(|shared| shared.active())
    }
    fn emergency_stop(&self) -> bool {
        let Some(shared) = self.shared.upgrade().filter(|s| s.active()) else { return false; };
        // Keep the exact generation alive until its emergency intent has
        // been handed to the existing owned cleanup path. No new dispatcher.
        let Ok(_permit) = shared.effects.begin() else { return false; };
        if !shared.active() { return false; }
        let automation = shared.automation.as_ref().and_then(std::sync::Weak::upgrade);
        if let Some(automation) = &automation { automation.request_emergency_shutdown(); }
        request_generation_shutdown(&shared, &self.shutdown);
        // Shutdown has already been signalled; a busy Core is left to the
        // retained owner instead of delaying the shutdown request.
        if let Some(automation) = &automation { automation.try_persist_emergency_shutdown(); }
        true // shutdown requested, not durable stop or Job cleanup confirmed
    }
    fn targets(&self) -> Vec<(agent_bridge_extensions::telegram::Target, String)> {
        use agent_bridge_extensions::telegram::Target;
        let Some(shared) = self.shared.upgrade().filter(|s| s.active())
            else { return Vec::new(); };
        // Present currently owned runs first so a long schedule catalogue
        // cannot crowd them out of the existing bounded native choices.
        let mut targets: Vec<_> = shared.local_agent_reduction_targets().into_iter()
            .map(|(id, label)| (Target::Agent(id), label)).collect();
        if let Some(automation) = shared.automation.as_ref().and_then(std::sync::Weak::upgrade) {
            targets.extend(automation.reduction_targets());
        }
        targets.truncate(64);
        if shared.active() { targets } else { Vec::new() }
    }
    fn reduce(&self, target: &agent_bridge_extensions::telegram::Target) -> crate::telegram::Reduced {
        use agent_bridge_extensions::telegram::Target;
        use crate::telegram::Reduced;
        use crate::local_agents::RunReduction;
        let Some(shared) = self.shared.upgrade().filter(|s| s.active())
            else { return Reduced::Refused; };
        match target {
            Target::Agent(id) => match shared.stop_local_agent_run(id) {
                RunReduction::StopRequested => Reduced::StopRequested,
                RunReduction::Refused => Reduced::Refused,
                RunReduction::Unconfirmed => Reduced::Unconfirmed,
            },
            Target::Schedule(id) => shared.automation.as_ref().and_then(std::sync::Weak::upgrade)
                .map_or(Reduced::Refused, |automation| automation.pause_selected_schedule(id)),
            Target::Loop(id) => shared.automation.as_ref().and_then(std::sync::Weak::upgrade)
                .map_or(Reduced::Refused, |automation| automation.stop_selected_loop(id)),
        }
    }
}

#[cfg(test)]
#[test]
fn telegram_emergency_uses_owned_generation_shutdown_and_retains_admitted_work() {
    use crate::telegram::Reduction;
    let effects = crate::operation_admission::OperationAdmission::default();
    let admitted = effects.begin().unwrap();
    let shared = Arc::new(OperatorShared {
        accepting: AtomicBool::new(true),
        effects: effects.clone(),
        oauth_owner: crate::extensions::UiOAuthOwner::default(),
        automation: None,
        agents: None,
        state: Arc::new(RwLock::new(None)),
    });
    let (shutdown, received) = watch::channel(false);
    let reduction = TelegramReduction { shared: Arc::downgrade(&shared), shutdown };
    assert!(reduction.active());
    assert!(reduction.targets().is_empty());
    assert_eq!(
        reduction.reduce(&agent_bridge_extensions::telegram::Target::Schedule("absent".into())),
        crate::telegram::Reduced::Refused
    );
    assert_eq!(
        reduction.reduce(&agent_bridge_extensions::telegram::Target::Agent("a".repeat(32))),
        crate::telegram::Reduced::Refused
    );
    assert!(reduction.emergency_stop());
    assert!(!reduction.active());
    assert!(reduction.targets().is_empty());
    assert_eq!(
        reduction.reduce(&agent_bridge_extensions::telegram::Target::Agent("a".repeat(32))),
        crate::telegram::Reduced::Refused
    );
    assert!(*received.borrow());
    assert!(effects.begin().is_err());
    assert!(!effects.is_drained(), "shutdown request must not claim existing work is finished");
    drop(admitted);
    assert!(effects.is_drained());
    drop(shared);
    assert!(!reduction.emergency_stop(), "a stale generation cannot target a replacement");
}

#[cfg(test)]
#[test]
fn telegram_agent_targets_and_stop_are_bound_to_the_owned_generation() {
    use agent_bridge_extensions::telegram::Target;
    use crate::local_agents::RunReduction;
    use crate::telegram::{Reduced, Reduction};

    // Exercise the actual native Telegram adapter without starting a child
    // or a bot. The fixture models exact currently owned run IDs, not names.
    struct Runs(std::sync::Mutex<Vec<(String, bool)>>);
    impl OwnedAgentReduction for Runs {
        fn reduction_targets(&self) -> Vec<(String, String)> {
            self.0.lock().unwrap().iter()
                .map(|(id, _)| (id.clone(), "Owned agent fixture".into())).collect()
        }

        fn stop_selected_run(&self, id: &str) -> RunReduction {
            let mut runs = self.0.lock().unwrap();
            let Some(index) = runs.iter().position(|(owned, _)| owned == id)
                else { return RunReduction::Refused; };
            let (_, confirmed_request) = runs.remove(index);
            if confirmed_request { RunReduction::StopRequested } else { RunReduction::Unconfirmed }
        }
    }

    let first = "a".repeat(32);
    let second = "b".repeat(32);
    let third = "c".repeat(32);
    let runs: Arc<dyn OwnedAgentReduction> = Arc::new(Runs(std::sync::Mutex::new(vec![
        (first.clone(), true), (second.clone(), false), (third.clone(), true),
    ])));
    let effects = crate::operation_admission::OperationAdmission::default();
    let shared = Arc::new(OperatorShared {
        accepting: AtomicBool::new(true),
        effects: effects.clone(),
        oauth_owner: crate::extensions::UiOAuthOwner::default(),
        automation: None,
        agents: Some(Arc::downgrade(&runs)),
        state: Arc::new(RwLock::new(None)),
    });
    let (shutdown, _) = watch::channel(false);
    let reduction = TelegramReduction { shared: Arc::downgrade(&shared), shutdown };
    let selected = |id: &str| Target::Agent(id.to_owned());
    let choices = |ids: &[&str]| ids.iter()
        .map(|id| (selected(id), "Owned agent fixture".to_owned())).collect::<Vec<_>>();

    assert!(reduction.targets() == choices(&[&first, &second, &third]));
    assert_eq!(reduction.reduce(&selected("unknown")), Reduced::Refused);
    assert_eq!(reduction.reduce(&selected(&first)), Reduced::StopRequested);
    assert_eq!(reduction.reduce(&selected(&first)), Reduced::Refused);
    assert!(reduction.targets() == choices(&[&second, &third]));
    assert_eq!(reduction.reduce(&selected(&second)), Reduced::Unconfirmed);
    assert!(reduction.targets() == choices(&[&third]));

    // Closing admission fences even a still-live manager. Dropping the
    // generation cannot cause the old reduction to find any other owner.
    effects.close();
    assert!(reduction.targets().is_empty());
    assert_eq!(reduction.reduce(&selected(&third)), Reduced::Refused);
    assert_eq!(runs.reduction_targets(), vec![(third.clone(), "Owned agent fixture".into())]);
    drop(shared);
    assert!(!reduction.active());
    assert_eq!(reduction.reduce(&selected(&third)), Reduced::Refused);
}

#[cfg(test)]
#[tokio::test]
async fn native_agent_status_and_sessions_share_the_attached_manager() {
    use crate::session_profile::ProfileControl;
    use crate::telegram::Reduction;
    use serde_json::json;

    let root = crate::test_state_base().join(format!("agent-reduction-{}",
        agent_bridge_missions::operator::random_token_hex(16)));
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _cleanup = Cleanup(root.clone());
    std::fs::create_dir(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let settings = root.join("settings");
    let workspace = root.join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    agent_bridge_lifecycle::initialize_operator_settings(&settings).unwrap();
    agent_bridge_lifecycle::initialize_agent_settings(&settings).unwrap();
    let manager = crate::local_agents::LocalAgentManager::load(&settings, &workspace)
        .unwrap().unwrap();
    let profile = ProfileControl::new(DesktopProfile::FullControl);
    let _owner = profile.attach_local_agents(manager).unwrap();
    let effects = crate::operation_admission::OperationAdmission::default();
    let native = ui::NativeOperator::with_admission(ui::UiConfig {
        port: 0, database: None, settings_dir: Some(settings), oauth_state: None,
        oauth_origin: None, oauth_audience: None, project: Some(workspace),
        open_browser: false, capability_selection: None,
        request_audit: Some(Arc::new(crate::request_audit::RequestAudit::new().unwrap())),
        extension_status: None,
    }, profile.clone(), None, None, effects.clone());
    let shared = Arc::new(OperatorShared {
        accepting: AtomicBool::new(true),
        effects,
        oauth_owner: native.oauth_owner(),
        automation: None,
        agents: profile.local_agent_reduction_owner()
            .map(|manager| -> std::sync::Weak<dyn OwnedAgentReduction> { manager }),
        state: Arc::new(RwLock::new(Some(native))),
    });
    let operator = OperatorControl { shared: shared.clone(), telegram: None };
    let (shutdown, _) = watch::channel(false);
    let reduction = TelegramReduction { shared: Arc::downgrade(&shared), shutdown };
    let status = operator.post(OperatorWrite::LocalAgents, json!({"action":"status"})).await.unwrap();
    assert_eq!(status.status, 200);
    assert_eq!(status.body["available"], true);
    let sessions = operator.get(OperatorRead::Sessions).await.unwrap();
    assert_eq!(sessions.status, 200);
    assert_eq!(sessions.body["local_agents"], status.body);
    assert!(reduction.targets().is_empty(), "a configured manager is not an owned run");
    assert_eq!(reduction.reduce(&agent_bridge_extensions::telegram::Target::Agent("a".repeat(32))),
        crate::telegram::Reduced::Refused);
    let denied = operator.post(OperatorWrite::Telegram, json!({"action":"status"})).await.unwrap();
    assert_eq!(denied.status, 400, "Telegram configuration is not native agent dispatch");
    assert_eq!(denied.body["error"], "TELEGRAM_ACTION_INVALID");
}

struct StopOnServerExit {
    shared: Arc<OperatorShared>,
    shutdown: watch::Sender<bool>,
}
impl Drop for StopOnServerExit {
    fn drop(&mut self) {
        request_generation_shutdown(&self.shared, &self.shutdown);
    }
}

/// Generation-bound local tunnel observations. No arbitrary strings or
/// process details can be submitted to the request audit.
#[derive(Clone, Copy)]
pub enum TunnelAuditEvent {
    Started,
    StartFailed,
    Exited,
    CleanupFailed,
    Stopped,
}

pub struct RunningWorkstation {
    descriptor: BackendDescriptor,
    operator: OperatorControl,
    shutdown: watch::Sender<bool>,
    server: Option<JoinHandle<Result<(), BackendError>>>,
    owner: Option<gemini::PreparedWorkstation>,
    server_error: Option<String>,
}
impl RunningWorkstation {
    pub fn record_tunnel_event(&self, event: TunnelAuditEvent, started: std::time::Instant) {
        use crate::request_audit::LifecycleEvent;
        let Some(audit) = self.owner.as_ref().and_then(|owner| owner.ui_config.request_audit.as_ref())
        else { return; };
        audit.record_lifecycle(match event {
            TunnelAuditEvent::Started => LifecycleEvent::TunnelStarted,
            TunnelAuditEvent::StartFailed => LifecycleEvent::TunnelStartFailed,
            TunnelAuditEvent::Exited => LifecycleEvent::TunnelExited,
            TunnelAuditEvent::CleanupFailed => LifecycleEvent::TunnelCleanupFailed,
            TunnelAuditEvent::Stopped => LifecycleEvent::TunnelStopped,
        }, started);
    }

    pub fn descriptor(&self) -> &BackendDescriptor { &self.descriptor }
    pub fn operator(&self) -> OperatorControl { self.operator.clone() }

    /// True means the serving task ended, not that cleanup or ownership
    /// release succeeded. Only a successful join/shutdown proves the latter.
    pub fn is_finished(&self) -> bool {
        self.server.as_ref().map(JoinHandle::is_finished).unwrap_or(true)
    }

    pub fn request_shutdown(&self) -> Result<(), BackendError> {
        request_generation_shutdown(&self.operator.shared, &self.shutdown);
        Ok(())
    }

    pub async fn shutdown(&mut self) -> Result<ShutdownReport, BackendError> {
        self.request_shutdown()?;
        self.join().await
    }

    /// Cancellation-safe: a pending join handle and all resource owners stay
    /// in self across every await. A failed cleanup can be retried.
    pub async fn join(&mut self) -> Result<ShutdownReport, BackendError> {
        if let Some(server) = self.server.as_mut() {
            let result = server.await;
            self.server = None;
            self.server_error = match result {
                Ok(Ok(())) => None,
                Ok(Err(error)) => Some(error.to_string()),
                Err(_) => Some("Workstation HTTP task failed".to_owned()),
            };
        }
        self.request_shutdown()?;
        if let Some(owner) = self.owner.as_ref() { owner.drain_requests().await?; }
        let mut operator = self.operator.shared.state.write().await;
        self.operator.shared.oauth_owner.drain().await?;
        if let Some(owner) = self.owner.as_mut() {
            owner.cleanup()?;
        }
        // No admitted IPC operation or HTTP request remains. Release every
        // live database/router/profile clone before the exclusive OAuth owner.
        operator.take();
        self.owner.take();
        if let Some(error) = self.server_error.take() { return Err(error.into()); }
        Ok(ShutdownReport { clean: true })
    }
}

struct DeferredResources {
    owner: gemini::PreparedWorkstation,
    server: Option<JoinHandle<Result<(), BackendError>>>,
    shared: Arc<OperatorShared>,
}
fn defer_resources(resources:DeferredResources)
    -> Arc<std::sync::Mutex<Option<DeferredResources>>>
{
        let retained=Arc::new(std::sync::Mutex::new(Some(resources)));
        let cleanup_slot=Arc::clone(&retained);
        let cleanup:crate::provider_owner::Cleanup=Arc::new(move || {
            let mut slot=cleanup_slot.lock().unwrap_or_else(|poisoned|poisoned.into_inner());
            let Some(resources)=slot.as_mut() else {return Ok(());};
            if resources.server.as_ref().is_some_and(|server|!server.is_finished()) {
                return Err("WORKSTATION_SERVER_DRAIN_PENDING".into());
            }
            if resources.owner.requests.available_permits()!=32 {
                return Err("WORKSTATION_HTTP_DRAIN_PENDING".into());
            }
            if !resources.shared.effects.is_drained() {
                return Err("WORKSTATION_EFFECT_DRAIN_PENDING".into());
            }
            let shared=Arc::clone(&resources.shared);
            let mut operator=shared.state.try_write().map_err(|_|"WORKSTATION_IPC_DRAIN_PENDING")?;
            if !shared.oauth_owner.try_drain()? {
                return Err("WORKSTATION_OPERATOR_OAUTH_DRAIN_PENDING".into());
            }
            resources.owner.cleanup()?;
            operator.take();
            drop(operator);
            slot.take();
            Ok(())
        });
        crate::provider_owner::ProviderOwner::new(Arc::new(||Ok(())),cleanup).defer();
        retained
}
impl Drop for RunningWorkstation {
    fn drop(&mut self) {
        let _=self.request_shutdown();
        let Some(owner)=self.owner.take() else {return;};
        // Publish before scheduling anything: a live executor is not an
        // alternative owner registry and must not admit a new generation.
        let retained=defer_resources(DeferredResources {
            owner,server:self.server.take(),shared:Arc::clone(&self.operator.shared),
        });
        if let Ok(runtime)=tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                loop {
                    let gates={
                        let slot=retained.lock().unwrap_or_else(|error|error.into_inner());
                        let Some(resources)=slot.as_ref() else {return;};
                        if resources.server.as_ref().is_some_and(|server|!server.is_finished()) {
                            None
                        } else {
                            Some((Arc::clone(&resources.owner.requests),resources.shared.effects.clone()))
                        }
                    };
                    if let Some((requests,effects))=gates {
                        match requests.acquire_many(32).await {
                            Ok(permit)=>drop(permit),Err(_)=>return,
                        }
                        effects.drain().await;
                        // The registry remains authoritative if this task,
                        // executor or cleanup attempt is cancelled or fails.
                        let _=tokio::task::spawn_blocking(
                            crate::provider_owner::ProviderOwner::reconcile_rollbacks).await;
                        return;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            });
        }
    }
}

static GENERATION: AtomicU64 = AtomicU64::new(1);

pub async fn start_backend(config: WorkstationConfig) -> Result<RunningWorkstation, BackendError> {
    start_owned_workstation(config, None).await
}

/// Managed Windows startup. `pin` is the already-open configured database
/// from native startup. A different physical file fails before OAuth.
/// A different SQLite VFS file fails before the workstation scope is written
/// or the MCP endpoint is published. Portable startup stays `start_backend`.
#[cfg(windows)]
pub async fn start_backend_with_core_pin(
    config: WorkstationConfig,
    pin: &std::fs::File,
) -> Result<RunningWorkstation, BackendError> {
    start_owned_workstation(config, Some(pin)).await
}

async fn start_owned_workstation(
    mut config: WorkstationConfig,
    core_pin: Option<&std::fs::File>,
) -> Result<RunningWorkstation, BackendError> {
    // Compatibility arguments remain parseable, but native control has no
    // HTTP console, bootstrap URL or browser-opening side effect.
    config.ui_port = None;
    config.ui_open = false;
    let port = config.port;
    let startup_profile = serde_json::to_value(config.permitted.profile)?.as_str()
        .ok_or("Invalid serialized startup profile")?.to_owned();
    let mut owner = gemini::prepare_workstation(config.take_start(), core_pin).await?;
    let listener = owner.listener.take().ok_or("Workstation listener unavailable")?;
    let public_mcp_url = format!("{}/mcp", owner.ui_config.oauth_origin.as_ref()
        .ok_or("Workstation origin unavailable")?);
    let descriptor = BackendDescriptor {
        generation: GENERATION.fetch_add(1, Ordering::Relaxed),
        pid: std::process::id(), listen_addr: format!("127.0.0.1:{port}"),
        public_mcp_url, startup_profile,
    };
    let native = ui::NativeOperator::with_admission(
        owner.ui_config.clone(), owner.profile.clone(), owner.database.clone(), owner.automation.clone(), owner.effects.clone(),
    );
    let shared = Arc::new(OperatorShared {
        accepting: AtomicBool::new(true),
        effects: owner.effects.clone(),
        oauth_owner: native.oauth_owner(),
        automation: owner.automation.as_ref().map(Arc::downgrade),
        agents: owner.profile.local_agent_reduction_owner()
            .map(|manager| -> std::sync::Weak<dyn OwnedAgentReduction> { manager }),
        state: Arc::new(RwLock::new(Some(native))),
    });
    let (shutdown, received) = watch::channel(false);
    let reduction = Arc::new(TelegramReduction {
        shared: Arc::downgrade(&shared),
        shutdown: shutdown.clone(),
    });
    let telegram = owner.ui_config.settings_dir.as_deref().and_then(|settings| {
        crate::telegram::Controller::open(settings, owner.effects.clone(), reduction)
    });
    let operator = OperatorControl { shared: Arc::clone(&shared), telegram };
    let on_exit = StopOnServerExit { shared, shutdown: shutdown.clone() };
    let service = owner.service.clone();
    // No await after spawning: cancellation cannot detach a ready runtime
    // before its RunningWorkstation owner is returned to the host.
    let server = tokio::spawn(async move {
        let _on_exit = on_exit;
        axum::serve(listener, service)
            .with_graceful_shutdown(ui::wait_for_shutdown(received)).await?;
        Ok(())
    });
    Ok(RunningWorkstation { descriptor, operator, shutdown,
        server: Some(server), owner: Some(owner), server_error: None })
}

const MANAGED_ROLLBACK_INSPECT_REFUSED: &str = "MANAGED_ROLLBACK_INSPECT_REFUSED";

/// Private Windows proof for one installer-pinned rollback copy.
/// `__managed-rollback-inspect-v1` never falls through. The source path is
/// not opened. Non-Windows targets refuse.
#[cfg(windows)]
mod managed_rollback {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::path::Path;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    use super::{
        parse_app_config, BackendError, MANAGED_ROLLBACK_INSPECT_REFUSED, MAX_APP_CONFIG_BYTES,
    };

    fn refuse() -> BackendError { MANAGED_ROLLBACK_INSPECT_REFUSED.into() }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn GetFileType(file: *mut c_void) -> u32;
        fn DuplicateHandle(
            source_process: *mut c_void, source: *mut c_void, target_process: *mut c_void,
            target: *mut *mut c_void, access: u32, inherit: i32, options: u32,
        ) -> i32;
        fn SetFilePointerEx(file: *mut c_void, distance: i64, new_position: *mut i64, method: u32) -> i32;
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationFile(
            file: *mut c_void, io: *mut IoStatus, info: *mut c_void, length: u32, class: i32,
        ) -> i32;
    }
    #[repr(C)]
    struct IoStatus { status: isize, information: usize }
    #[repr(C)]
    struct Access { flags: u32 }

    pub(super) fn inspect(args: &[std::ffi::OsString]) -> Result<(), BackendError> {
        let [_, source, snapshot, schema, handle] = args else { return Err(refuse()); };
        let source = exact_local_file(Path::new(source))?;
        let snapshot = exact_local_file(Path::new(snapshot))?;
        // Same text would open the source. Case-folded equality is enough;
        // the source path is never resolved or opened.
        if same_local_path(&source, &snapshot)? { return Err(refuse()); }
        let schema = schema.to_str().ok_or_else(refuse)?;
        if schema != agent_bridge_core::CURRENT_SCHEMA_VERSION.to_string() {
            return Err(refuse());
        }
        let bytes = read_inherited_config(inherited_handle(handle.to_str().ok_or_else(refuse)?)?)?;
        let (_config, workstation) = parse_app_config(&bytes).map_err(|_| refuse())?;
        let boundary = exact_local_file(workstation.database_boundary())?;
        if !same_local_path(&source, &boundary)? { return Err(refuse()); }
        let mut opened = agent_bridge_core::CoreDatabase::open_existing_read_only(&snapshot)
            .map_err(|_| refuse())?;
        if opened.schema_version() != agent_bridge_core::CURRENT_SCHEMA_VERSION {
            return Err(refuse());
        }
        let pin = open_regular_readonly_nofollow(Path::new(&snapshot))?;
        opened.bind_authority_file(&pin).map_err(|_| refuse())?;
        Ok(())
    }

    fn inherited_handle(text: &str) -> Result<isize, BackendError> {
        let mut bytes = text.bytes();
        match bytes.next() {
            Some(byte) if (b'1'..=b'9').contains(&byte) => {
                if !bytes.all(|byte| byte.is_ascii_digit()) { return Err(refuse()); }
            }
            _ => return Err(refuse()),
        }
        let value = text.parse::<i64>().map_err(|_| refuse())?;
        if value <= 0 || value > isize::MAX as i64 { return Err(refuse()); }
        Ok(value as isize)
    }

    fn read_inherited_config(raw: isize) -> Result<Vec<u8>, BackendError> {
        let file = duplicate_readonly_disk(raw)?;
        let mut bytes = Vec::new();
        file.take(MAX_APP_CONFIG_BYTES + 1).read_to_end(&mut bytes).map_err(|_| refuse())?;
        Ok(bytes)
    }

    fn duplicate_readonly_disk(raw: isize) -> Result<File, BackendError> {
        let source = raw as *mut c_void;
        if source.is_null() || source as isize == -1 { return Err(refuse()); }
        // FILE_TYPE_DISK is 1. Remote files OR in FILE_TYPE_REMOTE (0x8000).
        if unsafe { GetFileType(source) } != 1 { return Err(refuse()); }
        if !readonly_disk(source)? { return Err(refuse()); }
        let mut duplicated = std::ptr::null_mut();
        // DUPLICATE_SAME_ACCESS = 2. Inherit is false. The inherited handle
        // stays open; only this duplicate is owned and later closed.
        let copied = unsafe {
            DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(),
                &mut duplicated, 0, 0, 2)
        };
        if copied == 0 || duplicated.is_null() || duplicated as isize == -1 {
            return Err(refuse());
        }
        // SAFETY: DuplicateHandle returned a new handle owned by this process.
        let file = unsafe { File::from_raw_handle(duplicated) };
        let mut position = 0i64;
        if unsafe { SetFilePointerEx(file.as_raw_handle(), 0, &mut position, 0) } == 0
            || position != 0
        {
            return Err(refuse());
        }
        Ok(file)
    }

    fn readonly_disk(handle: *mut c_void) -> Result<bool, BackendError> {
        let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
        if unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) } == 0 {
            return Err(refuse());
        }
        // SAFETY: GetFileInformationByHandle wrote the struct.
        let info = unsafe { info.assume_init() };
        // Directory, device, or reparse. A link count of zero is not a file.
        if info.nNumberOfLinks == 0 || info.dwFileAttributes & (0x10 | 0x40 | 0x400) != 0 {
            return Ok(false);
        }
        let mut io = IoStatus { status: 0, information: 0 };
        let mut access = Access { flags: 0 };
        // FileAccessInformation = 8.
        let status = unsafe {
            NtQueryInformationFile(handle, &mut io, (&mut access as *mut Access).cast(),
                std::mem::size_of::<Access>() as u32, 8)
        };
        if status != 0 { return Err(refuse()); }
        const WRITE_MASK: u32 = 0x0002 | 0x0004 | 0x0010 | 0x0040 | 0x0100
            | 0x0001_0000 | 0x0004_0000 | 0x0008_0000 | 0x1000_0000 | 0x4000_0000;
        const READ_MASK: u32 = 0x0001 | 0x8000_0000;
        Ok((access.flags & WRITE_MASK) == 0 && (access.flags & READ_MASK) != 0)
    }

    fn open_regular_readonly_nofollow(path: &Path) -> Result<File, BackendError> {
        let mut options = std::fs::OpenOptions::new();
        // FILE_SHARE_READ and FILE_FLAG_OPEN_REPARSE_POINT. Read only.
        options.read(true).share_mode(1).custom_flags(0x0020_0000);
        let file = options.open(path).map_err(|_| refuse())?;
        let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
            return Err(refuse());
        }
        let info = unsafe { info.assume_init() };
        if info.nNumberOfLinks != 1 || info.dwFileAttributes & (0x10 | 0x40 | 0x400) != 0 {
            return Err(refuse());
        }
        Ok(file)
    }

    fn exact_local_file(path: &Path) -> Result<String, BackendError> {
        let text = path.to_str().ok_or_else(refuse)?;
        if text.len() < 4 || text.encode_utf16().count() > 32767 { return Err(refuse()); }
        let bytes = text.as_bytes();
        if !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\'
            || text.ends_with('\\') || text.contains('/') || text[2..].contains(':')
            || text.chars().any(char::is_control)
        {
            return Err(refuse());
        }
        if !text[3..].split('\\').all(normal_component) { return Err(refuse()); }
        Ok(text.to_owned())
    }

    fn normal_component(name: &str) -> bool {
        if name.is_empty() || name.encode_utf16().count() > 255 || matches!(name, "." | "..")
            || name.ends_with([' ', '.'])
            || name.chars().any(|ch| ch.is_control() || matches!(ch, '/' | '\\' | ':' | '~' | '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return false;
        }
        let upper = name.split('.').next().unwrap_or("").to_uppercase();
        if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
            return false;
        }
        !(upper.chars().count() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && matches!(upper.chars().nth(3), Some('1'..='9' | '¹' | '²' | '³')))
    }

    fn same_local_path(left: &str, right: &str) -> Result<bool, BackendError> {
        #[link(name = "kernel32")]
        extern "system" {
            fn CompareStringOrdinal(
                left: *const u16, left_len: i32, right: *const u16, right_len: i32, ignore_case: i32,
            ) -> i32;
        }
        let left: Vec<u16> = left.encode_utf16().collect();
        let right: Vec<u16> = right.encode_utf16().collect();
        if left.len() > i32::MAX as usize || right.len() > i32::MAX as usize {
            return Err(refuse());
        }
        // CompareStringOrdinal ignore-case. 2 is equal. 0 is unavailable
        // and refuses the proof; it is not treated as a match.
        let result = unsafe {
            CompareStringOrdinal(left.as_ptr(), left.len() as i32, right.as_ptr(), right.len() as i32, 1)
        };
        if result == 0 { return Err(refuse()); }
        Ok(result == 2)
    }
}

#[cfg(not(windows))]
fn managed_rollback_inspect(_args: &[OsString]) -> Result<(), BackendError> {
    Err(MANAGED_ROLLBACK_INSPECT_REFUSED.into())
}
#[cfg(windows)]
fn managed_rollback_inspect(args: &[OsString]) -> Result<(), BackendError> {
    managed_rollback::inspect(args)
}

/// Runs only the existing private helper protocols. A recognized but
/// malformed helper never falls through into GUI or single-instance startup.
pub fn dispatch_private_child(args: &[OsString]) -> Result<Option<i32>, BackendError> {
    // Reserved elevation roles must never fall through to the ordinary app
    // while the real consent-bound broker remains unqualified.
    if args.first().is_some_and(|mode| mode == "__terminal-elevation-broker-v1"
        || mode == "__terminal-elevated-command-v1") {
        return Err("ELEVATION_PROVIDER_UNAVAILABLE".into());
    }
    if args.first().is_some_and(|mode| mode == "__managed-rollback-inspect-v1") {
        managed_rollback_inspect(args)?;
        return Ok(Some(0));
    }
    if args.first().is_some_and(|mode| mode == "__workspace-file-info-child-v1") {
        let [_, workspace, binding] = args else { return Err("Malformed metadata child invocation".into()); };
        crate::terminal::serve_metadata_child(Path::new(workspace),
            binding.to_str().ok_or("Invalid metadata binding")?)?;
        return Ok(Some(0));
    }
    if let Some(invocation) = agent_bridge_lifecycle::parse_host_invocation(args)? {
        agent_bridge_lifecycle::serve_host(invocation, crate::lifecycle::MissionHost::default())?;
        return Ok(Some(0));
    }
    Ok(None)
}

pub(crate) fn parse_cli(args: &[OsString]) -> Result<WorkstationConfig, BackendError> {
    let config = match args {
        // Only the local operator can select this Web workstation profile.
        // The OAuth resource/state are separate from the historical four-tool
        // project-read gateway. An MCP request cannot change these flags.
        [cmd, action, db, state, origin, port,
         project_flag, project, profile_flag, profile_raw,
         missions_state_flag, missions_state, missions_origin_flag, missions_origin,
         settings_flag, settings_dir, lifecycle_flag, lifecycle_dir, extras @ ..]
          if cmd == "gemini" && action == "workstation"
             && project_flag == "--project" && profile_flag == "--profile"
             && missions_state_flag == "--missions-state"
             && missions_origin_flag == "--missions-origin"
             && settings_flag == "--settings-dir" && lifecycle_flag == "--lifecycle-dir" =>
        {
            let profile: agent_bridge_desktop::DesktopProfile =
                profile_raw.to_str().ok_or(USAGE)?.parse()?;
            let mut task_rooms=false;
            let mut settings_tools=false;
            let mut processes=false;
            let mut ui_port=None;
            let mut ui_open=false;
            let mut unified_v1=false;
            let mut local_window=None;
            let mut local_doc_pages:Vec<String>=Vec::new();
            let mut local_learn_url:Option<String>=None;
            let mut local_chrome_pages:Vec<String>=Vec::new();
            let mut local_chrome_origins:Vec<String>=Vec::new();
            let mut rest=extras.iter();
            while let Some(flag)=rest.next() {
                match flag.to_str() {
                    Some("--enable-task-rooms") if !task_rooms=>task_rooms=true,
                    Some("--enable-settings-tools") if !settings_tools=>settings_tools=true,
                    Some("--enable-processes") if !processes=>processes=true,
                    Some("--unified-v1") if !unified_v1=>unified_v1=true,
                    Some("--ui-port") if ui_port.is_none()=>{
                        ui_port=Some(rest.next().and_then(|value|value.to_str())
                            .ok_or(USAGE)?.parse::<u16>()?);
                    }
                    Some("--ui-open") if !ui_open=>ui_open=true,
                    Some("--local-doc-page") if local_learn_url.is_none()
                        && local_chrome_pages.is_empty() => {
                        let page=rest.next().and_then(|value|value.to_str()).ok_or(USAGE)?;
                        if local_doc_pages.len()>=browser_docs::MAX_APPROVED_PAGES {
                            return Err("Too many locally selected Chrome documentation pages".into());
                        }
                        local_doc_pages.push(page.to_owned());
                    }
                    Some("--local-learn-url") if local_learn_url.is_none()
                        && local_doc_pages.is_empty() && local_chrome_pages.is_empty()=>{
                        crate::warn_deprecated("--local-learn-url");
                        local_learn_url=Some(rest.next().and_then(|v|v.to_str())
                            .ok_or(USAGE)?.to_owned());
                    }
                    Some("--local-chrome-page") if local_doc_pages.is_empty()
                        && local_learn_url.is_none() && local_chrome_pages.len()<8=>{
                        local_chrome_pages.push(rest.next().and_then(|v|v.to_str())
                            .ok_or(USAGE)?.to_owned());
                    }
                    Some("--local-chrome-origin") if local_chrome_origins.len()<4=>{
                        crate::warn_deprecated("--local-chrome-origin");
                        local_chrome_origins.push(rest.next().and_then(|v|v.to_str())
                            .ok_or(USAGE)?.to_owned());
                    }
                    Some("--local-window-read") if local_window.is_none()=>{
                        let desktop=rest.next().and_then(|s|s.to_str()).ok_or(USAGE)?;
                        let executable=rest.next().ok_or(USAGE)?;
                        let class=rest.next().and_then(|s|s.to_str()).ok_or(USAGE)?;
                        let title=rest.next().and_then(|s|s.to_str()).ok_or(USAGE)?;
                        local_window=Some(window_inspection::DedicatedWindow{
                            desktop_name:desktop.to_owned(),
                            executable:Path::new(executable).to_path_buf(),
                            class_name:class.to_owned(),
                            title:title.to_owned(),
                        });
                    }
                    _=>return Err(USAGE.into()),
                }
            }
            if ui_open && ui_port.is_none() {
                return Err("--ui-open requires --ui-port".into());
            }
            Ok::<_, BackendError>(WorkstationConfig{
                database_boundary:Path::new(db).to_owned(),
                workstation_state:Path::new(state).to_owned(),
                workstation_origin:origin.to_str().ok_or(USAGE)?.to_owned(),
                port:port.to_str().ok_or(USAGE)?.parse()?,
                project:Path::new(project).to_owned(),
                missions_state:Path::new(missions_state).to_owned(),
                missions_origin:missions_origin.to_str().ok_or(USAGE)?.to_owned(),
                settings_dir:Path::new(settings_dir).to_owned(),
                lifecycle_dir:Path::new(lifecycle_dir).to_owned(),
                permitted:runtime::WebWorkstationCapabilities {
                    profile,task_rooms,settings_tools,processes,
                },
                local_window,
                local_doc_pages,
                local_learn_url,
                local_chrome_pages,
                local_chrome_origins,
                ui_port,
                ui_open,
                unified_v1,
            })
        }
        _ => Err(USAGE.into()),
    }?;
    config.validate_options()?;
    Ok(config)
}

#[cfg(test)]
#[path = "backend_tests.rs"]
mod tests;
