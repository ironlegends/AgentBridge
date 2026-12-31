//! Immutable local selection for the complete native capability.
use crate::runtime::RuntimeError;
use crate::catalogue_selection::{CatalogueSelection, family_counts};
use agent_bridge_gateway::ToolDefinition;
use agent_bridge_oauth_server::CapabilityIdentity;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BundleSelection {
    pub bundle_root: PathBuf,
    pub manifest_sha256: String,
    pub state_root: PathBuf,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesktopBinding {
    pub desktop_id: String,
    pub desktop_number: u32,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesktopSelection {
    pub bundle_root: PathBuf,
    pub manifest_sha256: String,
    pub state_root: PathBuf,
    pub desktops: Vec<DesktopBinding>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag="kind", rename_all="kebab-case", deny_unknown_fields)]
pub(crate) enum FileScopeSelection {
    Workspace {},
    AllowedRoots { roots: Vec<PathBuf> },
    OsUser {},
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UnifiedSelection {
    pub version: u32,
    pub policy_version: u32,
    pub catalogue_sha256: String,
    #[serde(default, skip_serializing_if = "CatalogueSelection::is_unified")]
    pub catalogue: CatalogueSelection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focused_mission_id: Option<String>,
    pub private_root: PathBuf,
    pub file_scope: FileScopeSelection,
    pub allow_import: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub mission_handoff: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_maintenance: Option<AttemptSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_attempts: Option<RemoteAttemptSelection>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub read_batches: bool,
    /// Presentation only. The sealed catalogue remains complete and callable.
    #[serde(default, skip_serializing_if = "is_false")]
    pub on_demand: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub code_mode: bool,
    /// Local opt-in: the unified terminal may ask Windows UAC to run one
    /// command elevated. Each command still needs operator consent.
    #[serde(default, skip_serializing_if = "is_false")]
    pub terminal_admin: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser: Option<BundleSelection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows: Option<BundleSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cua_interactive_app: Option<PathBuf>,
    #[serde(default,skip_serializing_if="is_false")]
    pub cua_interactive_foreground: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_desktop: Option<DesktopSelection>,
}

#[derive(Clone, Copy)]
pub(crate) struct NativeBundles<'a> {
    pub browser: &'a BundleSelection,
    pub windows: &'a BundleSelection,
    pub cua_interactive_app: Option<&'a Path>,
    pub cua_interactive_foreground: bool,
    pub agent_desktop: &'a DesktopSelection,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AttemptSelection {
    pub mission_id: String,
    pub subtask_id: String,
    pub base_commit: String,
}

impl AttemptSelection {
    pub(crate) fn valid_target(&self) -> bool {
        agent_bridge_missions::valid_id("mis", &self.mission_id)
            && agent_bridge_missions::valid_id("sub", &self.subtask_id)
            && matches!(self.base_commit.len(), 40 | 64)
            && self.base_commit.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
}

pub(crate) type RemoteAttemptSelection = agent_bridge_missions::attempts::remote::RemoteScope;

pub(crate) const WEB_CODE_CATALOGUE_SHA256: &str = "6ad2e8436abbabc56cd4c6558e4f42920f0332cd0aea60abd93c7907bab7d7fe";
pub(crate) const CODE_MODE_CATALOGUE_SHA256: &str = "f7cb010733c8dd582bc33371318ba95be4e5fce00cb200a6637686fdcb16d391";
pub(crate) const RESTRICTED_CODE_MODE_CATALOGUE_SHA256: &str = "9aa555e59f539d83031447b4559e728e71ee6fd77d3af9d35829625b17f60c79";
pub(crate) const PORTABLE_CODE_SHA256: &str = "f3bac25a813f779404d48637f4ad588bc3da14406cb3146a5ece0eeac5fc639a";
pub(crate) const PORTABLE_RESTRICTED_SHA256: &str = "baeabe0d3f5a8a94f47fd90529b0e45a6aad94b2fc6a8e05b76145992a7f1be3";
pub(crate) const ORIGINAL_CATALOGUE_SHA256: &str = "b4199b102aec12f613a341e527db321e4f432996ebaa0d97fea3a7dc4a2ba379";
pub(crate) const DOCUMENTED_CATALOGUE_SHA256: &str = "c86f311d95ea2f99eb1f1cf265cbbbae7b3c26ff49c85f84c6d38c72703002a0";
pub(crate) const INVITATIONS_CATALOGUE_SHA256: &str = "8e9b03956d9eb0475bf51761413e7ee9ce88cdb24c32dc5aade4fcfba085ac94";

pub(crate) const RESTRICTED_ORIGINAL_CATALOGUE_SHA256: &str = "8038479bda745b21962c0fbc348969b45a31aab1d646a9b6541f9f7ec8bce815";
pub(crate) const RESTRICTED_DOCUMENTED_CATALOGUE_SHA256: &str = "5c6a5eb3da3d428e39875a428d34eb1d834c99d6199c542ee9012411c43728d9";
pub(crate) const RESTRICTED_INVITATIONS_CATALOGUE_SHA256: &str = "c78929b05e64f82531edb7af9710764c43a8fc079d0a2d12d605866aa325cd1b";

impl UnifiedSelection {
    pub(crate) fn native_bundles(&self) -> Result<Option<NativeBundles<'_>>, RuntimeError> {
        match (self.catalogue.is_portable(), &self.browser, &self.windows, &self.agent_desktop) {
            (true, None, None, None) => Ok(None),
            (false, Some(browser), Some(windows), Some(agent_desktop)) =>
                Ok(Some(NativeBundles { browser, windows, agent_desktop,
                    cua_interactive_app: self.cua_interactive_app.as_deref(),cua_interactive_foreground:self.cua_interactive_foreground })),
            _ => Err("A portable selection excludes native bundles. All other selections require all three bundles.".into()),
        }
    }

    pub(crate) fn portable_edition(&self) -> Option<&'static str> {
        if !self.read_batches || !self.code_mode || self.allow_import || self.mission_handoff || self.cua_interactive_app.is_some()||self.cua_interactive_foreground
            || self.attempt_maintenance.is_some() || self.remote_attempts.is_some() || self.focused_mission_id.is_some() {
            return None;
        }
        match (self.catalogue, self.catalogue_sha256.as_str()) {
            (CatalogueSelection::Portable, PORTABLE_RESTRICTED_SHA256)
                if !matches!(self.file_scope, FileScopeSelection::OsUser {}) => Some("restricted-code-mode"),
            (CatalogueSelection::Portable, PORTABLE_CODE_SHA256) => Some("code-mode"),
            (CatalogueSelection::PortableWebCode, WEB_CODE_CATALOGUE_SHA256)
                if matches!(self.file_scope, FileScopeSelection::Workspace {}) => Some("web-code"),
            _ => None,
        }
    }

    pub(crate) fn is_unified_edition(&self, code: bool) -> bool {
        self.catalogue.is_unified()
            && self.focused_mission_id.is_none()
            && !self.mission_handoff
            && !self.cua_interactive_foreground
            && self.attempt_maintenance.is_none()
            && self.remote_attempts.is_none()
            && self.read_batches == code && self.code_mode == code
    }
}

fn is_false(value: &bool) -> bool { !*value }

pub(crate) fn strict_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
pub(crate) fn decode_selection(bytes: &[u8]) -> Result<UnifiedSelection, RuntimeError> {
    if bytes.len() > 128 * 1024 { return Err("Unified selection exceeds its private setting limit".into()); }
    let selected: UnifiedSelection = serde_json::from_slice(bytes)?;
    if selected.version != 1 { return Err("Unsupported unified version: expected 1".into()); }
    if selected.policy_version != 1 { return Err("Unsupported unified policy_version: expected 1".into()); }
    if !strict_hash(&selected.catalogue_sha256) {
        return Err("Malformed catalogue_sha256: expected 64 lowercase hex characters".into());
    }
    if selected.cua_interactive_foreground && (!cfg!(windows)||selected.cua_interactive_app.is_none()
        ||!selected.catalogue.allows("desktop_ui_action")){
        return Err("CUA_FOREGROUND_APP_APPROVAL_REQUIRED".into());
    }
    if let Some(path) = &selected.cua_interactive_app {
        if !cfg!(windows) || !path.is_absolute() || path.extension().and_then(|ext| ext.to_str()).is_none_or(|ext| !ext.eq_ignore_ascii_case("exe"))
            || path.components().any(|part| matches!(part, std::path::Component::ParentDir | std::path::Component::CurDir)) {
            return Err("CUA_INTERACTIVE_APP_PATH_INVALID".into());
        }
    }
    if let Some(bundles) = selected.native_bundles()? {
        if matches!(selected.catalogue_sha256.as_str(), PORTABLE_CODE_SHA256 | PORTABLE_RESTRICTED_SHA256) {
            return Err("A portable catalogue seal requires the portable selection".into());
        }
        for (name, digest) in [("browser", &bundles.browser.manifest_sha256),
            ("windows", &bundles.windows.manifest_sha256), ("agent_desktop", &bundles.agent_desktop.manifest_sha256)] {
            if !strict_hash(digest) {
                return Err(format!("Malformed {name}.manifest_sha256: expected 64 lowercase hex characters").into());
            }
        }
        crate::agent_desktop::bindings_valid(&bundles.agent_desktop.desktops)?;
    } else if selected.portable_edition().is_none() {
        return Err("Portable catalogue, file scope or tool selection does not match its seal".into());
    }
    match (selected.catalogue, selected.focused_mission_id.as_deref()) {
        (CatalogueSelection::MissionFocus, Some(id))
            if cfg!(windows) && agent_bridge_missions::valid_id("mis", id)
                && matches!(selected.file_scope, FileScopeSelection::Workspace {}) => {}
        (CatalogueSelection::MissionFocus, _) | (_, Some(_)) => {
            return Err("Mission focus requires Windows, one explicit mission and workspace-only files.".into());
        }
        _ => {}
    }
    if selected.read_batches && !selected.catalogue.allows(crate::read_batches::TOOL_NAME) {
        return Err("Read batches require the unified, code or web-code catalogue".into());
    }
    if selected.on_demand && !matches!(selected.catalogue, CatalogueSelection::Unified | CatalogueSelection::Portable) {
        return Err("On-demand discovery requires the unified or portable catalogue".into());
    }
    if selected.code_mode && !selected.catalogue.allows(crate::code_mode::EXECUTE) {
        return Err("Code Mode requires the unified, code or web-code catalogue".into());
    }
    if selected.terminal_admin && !(cfg!(windows) && selected.catalogue.allows("desktop_start_process")) {
        return Err("Terminal admin elevation requires Windows and a catalogue with desktop_start_process".into());
    }
    if selected.catalogue.is_web_code() &&
        !(selected.code_mode && selected.read_batches && !selected.allow_import && !selected.mission_handoff
            && matches!(selected.file_scope, FileScopeSelection::Workspace {})) {
        return Err("Web Code requires workspace files, code_mode, read_batches and no mission options.".into());
    }
    if selected.attempt_maintenance.is_some() && selected.remote_attempts.is_some() {
        return Err("Attempt maintenance and remote attempts are mutually exclusive.".into());
    }
    if let Some(attempt) = &selected.attempt_maintenance {
        if !selected.mission_handoff || !attempt.valid_target() {
            return Err("Attempt maintenance requires explicit handoff and exact mission, subtask and base.".into());
        }
    }
    if let Some(remote) = &selected.remote_attempts {
        if !selected.mission_handoff || remote.validate().is_err() {
            return Err("Remote attempts require explicit mission handoff and 1..8 valid conversation bindings.".into());
        }
    }
    if let FileScopeSelection::AllowedRoots { roots } = &selected.file_scope {
        if roots.is_empty() || roots.len() > 32 {
            return Err("Unified allowed-roots must select 1..32 physical directories".into());
        }
    }
    Ok(selected)
}
fn canonical_value(value: &Value) -> Value {
    match value {
        Value::Object(fields) => {
            let sorted: std::collections::BTreeMap<_, _> = fields.iter()
                .map(|(key, value)| (key.clone(), canonical_value(value))).collect();
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(values) => Value::Array(values.iter().map(canonical_value).collect()),
        other => other.clone(),
    }
}
pub(crate) fn canonical_digest(value: &Value) -> Result<String, RuntimeError> {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(&canonical_value(value))?;
    Ok(Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect())
}
pub(crate) fn catalogue_digest(catalogue: &[ToolDefinition]) -> Result<String, RuntimeError> {
    if catalogue.is_empty() || catalogue.len() > 96 {
        return Err("Empty or unbounded executable unified catalogue".into());
    }
    let mut sorted: Vec<_> = catalogue.iter().collect();
    sorted.sort_by(|left, right| left.name.cmp(&right.name));
    let mut last: Option<&str> = None;
    for definition in &sorted {
        if definition.name.is_empty() || definition.name.len() > 193
            || last == Some(definition.name.as_str()) || !definition.input_schema.is_object()
        { return Err("Invalid or duplicate executable unified tool definition".into()); }
        last = Some(&definition.name);
    }
    canonical_digest(&serde_json::to_value(sorted)?)
}

#[derive(Clone)]
pub(crate) struct ManifestContext {
    pub workspace: PathBuf,
    pub protected_roots: Vec<PathBuf>,
    pub legacy_authority: Value,
}
#[derive(Clone)]
pub(crate) struct QualifiedManifest {
    pub selection: UnifiedSelection,
    pub context: ManifestContext,
    settings: PathBuf,
    authority: Value,
    commands: std::sync::Arc<crate::command_catalogue::CommandCatalogueSnapshot>,
    database: std::sync::Arc<crate::database_binding::DatabaseBinding>,
}
impl QualifiedManifest {
    pub(crate) fn load(settings: &Path, context: ManifestContext) -> Result<Self, RuntimeError> {
        Self::load_with_database(settings,context,None)
    }
    fn load_with_database(settings:&Path,context:ManifestContext,
        existing:Option<std::sync::Arc<crate::database_binding::DatabaseBinding>>)->Result<Self,RuntimeError> {
        let bytes=agent_bridge_lifecycle::read_operator_setting(settings,"unified-v1.json")?;
        let selection=decode_selection(&bytes)?;
        let commands=std::sync::Arc::new(crate::command_catalogue::CommandCatalogueSnapshot::load(settings)?);
        let database=match existing {
            Some(database)=>{database.verify()?;database}
            None=>std::sync::Arc::new(crate::database_binding::DatabaseBinding::open(
                &context.legacy_authority["database_boundary"])?),
        };
        let authority=physical_authority(&context,&selection,&commands,&database)?;
        Ok(Self {selection,context,settings:settings.to_owned(),authority,commands,database})
    }
    pub(crate) fn verify(&self) -> Result<(), RuntimeError> {
        let current=Self::load_with_database(&self.settings,self.context.clone(),Some(self.database.clone()))?;
        if current.authority!=self.authority {
            return Err("UNIFIED_AUTHORITY_CHANGED: new local qualification and OAuth authorization required".into());
        }
        Ok(())
    }
    pub(crate) fn commands(&self)->std::sync::Arc<crate::command_catalogue::CommandCatalogueSnapshot> {
        std::sync::Arc::clone(&self.commands)
    }
    pub(crate) fn acquire_database(&self,path:&Path,owner:Option<crate::runtime::SharedCoreDatabase>)
        ->Result<crate::runtime::SharedCoreDatabase,RuntimeError>
    { self.database.acquire(path,owner) }
    pub(crate) fn verify_catalogue(&self, catalogue:&[ToolDefinition])->Result<(),RuntimeError> {
        let actual=catalogue_digest(catalogue)?;
        let names:std::collections::BTreeSet<_>=catalogue.iter().map(|tool|tool.name.as_str()).collect();
        let expected:std::collections::BTreeSet<_>=self.expected_tool_names().collect();
        if catalogue.len()!=expected.len() || names!=expected {
            return Err("UNIFIED_CATALOGUE_INCOMPLETE: all expected real unique handlers are required".into());
        }
        if actual!=self.selection.catalogue_sha256 {
            return Err(format!("UNIFIED_CATALOGUE_CHANGED: expected {}, actual {actual}",
                self.selection.catalogue_sha256).into());
        }
        Ok(())
    }
    pub(crate) fn preflight_providers(&self)->Result<(),RuntimeError> {
        self.verify()?;
        verify_resource_seals(&self.selection)
    }
    pub(crate) fn file_config(&self)->agent_bridge_desktop::unified::UnifiedFileConfig {
        use agent_bridge_desktop::unified::{FileScope,UnifiedFileConfig};
        let mut protected=self.context.protected_roots.clone();
        for bundle in self.selection.browser.iter().map(|b| &b.bundle_root)
            .chain(self.selection.windows.iter().map(|b| &b.bundle_root))
            .chain(self.selection.agent_desktop.iter().map(|b| &b.bundle_root)) {
            if !protected.contains(bundle) { protected.push(bundle.clone()); }
        }
        UnifiedFileConfig {
            workspace:self.context.workspace.clone(),
            scope:match &self.selection.file_scope {
                FileScopeSelection::Workspace{}=>FileScope::Workspace,
                FileScopeSelection::AllowedRoots{roots}=>FileScope::AllowedRoots(roots.clone()),
                FileScopeSelection::OsUser{}=>FileScope::OsUser,
            },
            protected_roots:protected,private_root:self.selection.private_root.clone(),
        }
    }
    pub(crate) fn expected_tool_names(&self)->impl Iterator<Item=&'static str> {
        let selected=self.selection.catalogue;
        let has_attempt = self.selection.attempt_maintenance.is_some() || self.selection.remote_attempts.is_some();
        selected_tool_names(self.selection.mission_handoff)
            .chain(has_attempt.then_some(crate::attempt_maintenance::TOOL_NAME))
            .chain(self.selection.read_batches.then_some(crate::read_batches::TOOL_NAME))
            .chain(self.selection.code_mode.then_some(crate::code_mode::TOOLS).into_iter().flatten())
            .chain((selected == CatalogueSelection::MissionFocus).then_some(crate::mission_focus::SEARCH))
            .chain((selected == CatalogueSelection::MissionFocus).then_some(crate::mission_focus::CALL))
            .filter(move |name| selected.allows(name))
    }
    pub(crate) fn summary(&self)->Result<Value,RuntimeError> {
        let has_attempt = self.selection.attempt_maintenance.is_some() || self.selection.remote_attempts.is_some();
        let mut summary=serde_json::json!({
            "identity":self.identity()?,"total_tools":self.expected_tool_names().count(),
            "families":{"desktop":27 + u32::from(self.selection.read_batches),"missions_including_status":
                16 + u32::from(self.selection.mission_handoff) + u32::from(has_attempt),
                "project_commands":1,"historical_utilities":2},
            "filesystem":self.selection.file_scope,"allow_import":self.selection.allow_import,
            "resources":self.selection.native_bundles()?.map(|bundles|serde_json::json!({
                "browser_manifest_sha256":bundles.browser.manifest_sha256,
                "windows_manifest_sha256":bundles.windows.manifest_sha256,
                "desktop_manifest_sha256":bundles.agent_desktop.manifest_sha256,
            })),
            "components":{
                "files":{"implementation":"attached","qualification":"passed","availability":"checked-per-call"},
                "browser":{"implementation":"attached","qualification":"passed","availability":"checked-per-call"},
                "windows_ui":{"implementation":"attached","qualification":"passed","availability":"checked-per-call"},
                "agent_desktop":{"implementation":"attached","qualification":"passed","availability":"checked-per-call"},
                "missions":{"implementation":"attached","database":"shared-qualified-owner"},
                "terminal":{"implementation":"attached","availability":"live-profile-and-local-policy"},
                "extensions":{"implementation":"attached","availability":"exact-local-approval"},
                "skills":{"implementation":"attached","availability":"live-profile-and-local-policy"},
            }
        });
        if self.selection.attempt_maintenance.is_some() {
            summary["components"]["attempt_maintenance"]=serde_json::json!({
                "implementation":"attached","qualification":"pending-local-qualification",
                "availability":"fixed-native-head-verification"
            });
        }
        if self.selection.remote_attempts.is_some() {
            summary["components"]["remote_attempts"]=serde_json::json!({
                "implementation":"attached","qualification":"pending-local-qualification",
                "availability":"worker-conversation-v1"
            });
        }
        if self.selection.code_mode {
            summary["components"]["code_mode"] = serde_json::json!({
                "implementation":"quickjs-wasm", "availability":"authenticated-bounded-project-reads"
            });
        }
        if self.selection.terminal_admin {
            summary["components"]["terminal_admin"] = serde_json::json!({
                "implementation": "attached",
                "qualification": "pending-local-qualification",
                "availability": "windows-uac-consent-per-command"
            });
        }
        if self.selection.read_batches {
            summary["components"]["read_batches"] = serde_json::json!({
                "implementation": "attached",
                "qualification": "pending-local-qualification",
                "availability": "authenticated-bounded-project-reads"
            });
        }
        if self.selection.on_demand { summary["on_demand"] = serde_json::json!(true); }
        let selected=self.selection.catalogue;
        if !selected.is_unified() || self.selection.code_mode {
            summary["families"] = family_counts(self.expected_tool_names());
        }
        if !selected.is_unified() {
            summary["catalogue"] = serde_json::json!(selected.name());
            // Keep operator diagnostics honest: attached providers may be
            // present behind the narrow view but their tools are excluded.
            for (component, witness) in [
                ("files", "desktop_read_file"),
                ("browser", "desktop_browser_session"),
                ("windows_ui", "desktop_ui_windows"),
                ("agent_desktop", "desktop_agent_desktop"),
                ("missions", "agent_bridge_mission_observe"),
                ("terminal", "desktop_start_process"),
                ("extensions", "desktop_mcp_tool_call"),
                ("skills", "desktop_skill_manage"),
                ("attempt_maintenance", crate::attempt_maintenance::TOOL_NAME),
                ("remote_attempts", crate::attempt_maintenance::TOOL_NAME),
            ] {
                if summary["components"].get(component).is_some() && !selected.allows(witness) {
                    summary["components"][component] = serde_json::json!({"implementation":"excluded","availability":"catalogue"});
                }
            }
        }
        Ok(summary)
    }
    pub(crate) fn identity(&self) -> Result<CapabilityIdentity, RuntimeError> {
        Ok(CapabilityIdentity::UnifiedV1 {
            manifest_sha256: canonical_digest(&self.authority)?,
            catalogue_sha256: self.selection.catalogue_sha256.clone(), policy_version: 1,
        })
    }
    pub(crate) fn authority_bytes(&self) -> Result<Vec<u8>, RuntimeError> {
        Ok(serde_json::to_vec(&canonical_value(&self.authority))?)
    }
}

pub(crate) const COMPLETE_TOOL_NAMES: &[&str] = &[
    "agent_bridge_context_create",
    "agent_bridge_mission_attach",
    "agent_bridge_mission_checkpoint",
    "agent_bridge_mission_checkpoints",
    "agent_bridge_mission_complete",
    "agent_bridge_mission_create",
    "agent_bridge_mission_get",
    "agent_bridge_mission_grant",
    "agent_bridge_mission_handoff",
    "agent_bridge_mission_list",
    "agent_bridge_mission_observe",
    "agent_bridge_mission_subtask_assign",
    "agent_bridge_mission_subtask_create",
    "agent_bridge_mission_subtask_list",
    "agent_bridge_mission_subtask_update",
    "agent_bridge_mission_transfer",
    "agent_bridge_project_command",
    "agent_bridge_status",
    "agent_bridge_task_import",
    "desktop_agent_desktop",
    "desktop_artifact_manage",
    "desktop_browser_act",
    "desktop_browser_session",
    "desktop_browser_snapshot",
    "desktop_create_directory",
    "desktop_edit_file",
    "desktop_get_file_info",
    "desktop_interact_process",
    "desktop_list_allowed_commands",
    "desktop_list_directory",
    "desktop_mcp_manage",
    "desktop_mcp_tool_call",
    "desktop_mcp_tool_inspect",
    "desktop_mcp_tool_search",
    "desktop_move_file",
    "desktop_policy_status",
    "desktop_read_file",
    "desktop_read_process",
    "desktop_search",
    "desktop_skill_manage",
    "desktop_start_process",
    "desktop_task_manage",
    "desktop_terminate_process",
    "desktop_ui_action",
    "desktop_ui_snapshot",
    "desktop_ui_windows",
    "desktop_write_file",
];

/// The audit may identify an opt-in tool without adding it to any connector's catalogue.
pub(crate) fn audit_tool_name(name: Option<&str>) -> &'static str {
    COMPLETE_TOOL_NAMES.iter().copied().chain([
        crate::attempt_maintenance::TOOL_NAME,
        crate::read_batches::TOOL_NAME,
        crate::mission_focus::SEARCH,
        crate::mission_focus::CALL,
        agent_bridge_gateway::on_demand::SEARCH,
        agent_bridge_gateway::on_demand::CALL,
    ]).chain(crate::code_mode::TOOLS)
        .find(|known| Some(*known) == name).unwrap_or("other")
}

pub(crate) fn selected_tool_names(handoff: bool) -> impl Iterator<Item = &'static str> {
    COMPLETE_TOOL_NAMES.iter().copied().filter(move |name| handoff || *name != "agent_bridge_mission_handoff")
}

impl NativeBundles<'_> {
    pub(crate) fn browser_config(self) -> crate::browser_owned::BrowserConfig {
        crate::browser_owned::BrowserConfig {
            bundle_root: self.browser.bundle_root.clone(),
            manifest_sha256: self.browser.manifest_sha256.clone(),
            #[cfg(windows)]
            state_root: self.browser.state_root.clone(),
        }
    }

    pub(crate) fn windows_config(self) -> crate::windows_tools::WindowsToolsConfig {
        crate::windows_tools::WindowsToolsConfig {
            bundle_root: self.windows.bundle_root.clone(),
            manifest_sha256: self.windows.manifest_sha256.clone(),
            state_root: self.windows.state_root.clone(),
            interactive_app: self.cua_interactive_app.map(Path::to_path_buf),
            interactive_foreground:self.cua_interactive_foreground,
        }
    }
}

pub(crate) fn collect_resource_seal_errors(selection: &UnifiedSelection) -> Vec<String> {
    let bundles = match selection.native_bundles() {
        Ok(Some(bundles)) => bundles,
        Ok(None) => return Vec::new(),
        Err(error) => return vec![error.to_string()],
    };
    let mut errors = Vec::new();
    if let Err(error) = crate::browser_owned::validate_bundle(&bundles.browser_config()) {
        errors.push(format!("browser bundle: {error}"));
    }
    if let Err(error) = crate::windows_tools::validate_bundle(&bundles.windows_config()) {
        errors.push(format!("windows bundle: {error}"));
    }
    if let Err(error) = crate::agent_desktop::validate_bundle(bundles.agent_desktop) {
        errors.push(format!("agent_desktop bundle: {error}"));
    }
    errors
}
pub(crate) fn verify_resource_seals(selection: &UnifiedSelection) -> Result<(), RuntimeError> {
    if let Some(bundles) = selection.native_bundles()? {
        crate::browser_owned::validate_bundle(&bundles.browser_config())?;
        crate::windows_tools::validate_bundle(&bundles.windows_config())?;
        crate::agent_desktop::validate_bundle(bundles.agent_desktop)?;
    }
    Ok(())
}

pub(crate) struct PhysicalSelectionIds {
    pub workspace: Option<Value>,
    pub protected_roots: Vec<Value>,
    pub private_root: Value,
    pub bundles: Vec<Value>,
    pub provider_states: Vec<Value>,
    pub allowed_roots: Vec<Value>,
}

fn path_key(path:&Path)->String {
    let value=path.to_string_lossy().trim_end_matches(['\\','/']).to_owned();
    if cfg!(windows) {value.replace('/',"\\").to_ascii_lowercase()} else {value}
}
fn within(path:&Path,root:&Path)->bool {
    let path=path_key(path); let root=path_key(root);
    path==root || path.starts_with(&(root+if cfg!(windows){"\\"}else{"/"}))
}
fn physical_directory(path:&Path)->Result<(PathBuf,Value),RuntimeError> {
    let identity=crate::gemini::scope_directory(path)?;
    Ok((std::fs::canonicalize(path)?,identity))
}
pub(crate) fn check_physical_selection(
    workspace: Option<&Path>,
    protected_roots: &[PathBuf],
    selection: &UnifiedSelection,
) -> Result<PhysicalSelectionIds, RuntimeError> {
    let (workspace_path, workspace_id) = match workspace {
        Some(ws) => {
            let (path, id) = physical_directory(ws).map_err(|e| format!("workspace: {e}"))?;
            (Some(path), Some(id))
        }
        None => (None, None),
    };
    let mut protected = Vec::new();
    let mut protected_ids = Vec::new();
    for root in protected_roots {
        let (path, identity) = physical_directory(root).map_err(|e| format!("protected root: {e}"))?;
        protected.push(path);
        protected_ids.push(identity);
    }
    let (private, private_id) = physical_directory(&selection.private_root)
        .map_err(|e| format!("private_root: {e}"))?;
    if workspace_path.as_ref().is_some_and(|ws| within(&private, ws) || within(ws, &private)) {
        return Err("private_root overlaps workspace".into());
    }
    if protected.iter().any(|root| within(&private, root) || within(root, &private)) {
        return Err("private_root overlaps a protected root".into());
    }
    let mut bundle_paths = Vec::new();
    let mut bundle_ids = Vec::new();
    let mut state_ids = Vec::new();
    let mut state_paths: Vec<PathBuf> = Vec::new();
    let native = selection.native_bundles()?;
    if native.is_none() {
        agent_bridge_lifecycle::private_store::verify_private_dir(&selection.private_root)?;
    }
    let providers = native.map(|b| [
        ("browser", &b.browser.bundle_root, &b.browser.state_root),
        ("windows", &b.windows.bundle_root, &b.windows.state_root),
        ("agent_desktop", &b.agent_desktop.bundle_root, &b.agent_desktop.state_root),
    ]);
    for &(name, bundle, _) in providers.as_slice().iter().flatten() {
        let (path, identity) = physical_directory(bundle)
            .map_err(|e| format!("{name}.bundle_root: {e}"))?;
        if workspace_path.as_ref().is_some_and(|ws| within(&path, ws) || within(ws, &path)) {
            return Err(format!("{name}.bundle_root overlaps workspace").into());
        }
        if protected.iter().any(|root| within(&path, root) || within(root, &path)) {
            return Err(format!("{name}.bundle_root overlaps a protected root").into());
        }
        bundle_paths.push(path);
        bundle_ids.push(identity);
    }
    for &(name, _, state) in providers.as_slice().iter().flatten() {
        let (path, identity) = physical_directory(state)
            .map_err(|e| format!("{name}.state_root: {e}"))?;
        if !within(&path, &private) || path_key(&path) == path_key(&private) {
            return Err(format!("{name}.state_root must be a strict physical child of private_root").into());
        }
        if bundle_paths.iter().any(|bundle| within(&path, bundle) || within(bundle, &path)) {
            return Err(format!("{name}.state_root overlaps a bundle_root").into());
        }
        if state_paths.iter().any(|other| within(&path, other) || within(other, &path)) {
            return Err(format!("{name}.state_root overlaps another provider state_root").into());
        }
        state_paths.push(path);
        state_ids.push(identity);
    }
    let mut root_ids = Vec::new();
    if let FileScopeSelection::AllowedRoots { roots } = &selection.file_scope {
        let mut seen = std::collections::BTreeSet::new();
        for (index, root) in roots.iter().enumerate() {
            let (path, identity) = physical_directory(root)
                .map_err(|e| format!("file_scope.roots[{index}]: {e}"))?;
            if within(&path, &private) {
                return Err(format!("file_scope.roots[{index}] is inside private_root").into());
            }
            if protected.iter().any(|excluded| within(&path, excluded)) {
                return Err(format!("file_scope.roots[{index}] is inside a protected root").into());
            }
            if bundle_paths.iter().any(|bundle| within(&path, bundle)) {
                return Err(format!("file_scope.roots[{index}] is inside a bundle_root").into());
            }
            if !seen.insert(path_key(&path)) {
                return Err(format!("file_scope.roots[{index}] duplicates another allowed root").into());
            }
            root_ids.push(identity);
        }
    }
    Ok(PhysicalSelectionIds {
        workspace: workspace_id,
        protected_roots: protected_ids,
        private_root: private_id,
        bundles: bundle_ids,
        provider_states: state_ids,
        allowed_roots: root_ids,
    })
}
fn physical_authority(context:&ManifestContext,selection:&UnifiedSelection,
    commands:&crate::command_catalogue::CommandCatalogueSnapshot,
    database:&crate::database_binding::DatabaseBinding)
    ->Result<Value,RuntimeError>
{
    let physical = check_physical_selection(Some(&context.workspace), &context.protected_roots, selection)?;
    let workspace_id = physical.workspace.ok_or("Missing physical workspace identity")?;
    let origins=std::env::var("AGENT_BRIDGE_SKILL_ALLOWED_HTTPS_ORIGINS").unwrap_or_default()
        .split(',').map(str::trim).filter(|part|!part.is_empty()).map(str::to_owned).collect::<Vec<_>>();
    let mut authority=serde_json::json!({
        "purpose":"agent-bridge.unified-v1.exact-authority","policy_version":1,
        "catalogue_sha256":selection.catalogue_sha256,
        "selection":selection,"legacy_physical_authority":context.legacy_authority,
        "physical_workspace":workspace_id,"physical_protected_roots":physical.protected_roots,
        "physical_private_root":physical.private_root,"physical_bundles":physical.bundles,
        "physical_provider_states":physical.provider_states,"physical_allowed_roots":physical.allowed_roots,
        "physical_database":database.authority(),
        "fixed_commands_sha256":commands.digest(),"skill_allowed_https_origins":origins,
    });
    if selection.on_demand {
        // The catalogue seal covers the tools. This seal covers how they are presented.
        authority["on_demand_sha256"]=serde_json::json!(canonical_digest(&serde_json::json!([
            crate::catalogue_selection::ON_DEMAND,agent_bridge_gateway::on_demand::definitions(&[])]))?);
    }
    Ok(authority)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn selection() -> Value {
        let common = json!({"bundle_root":"C:/qualified/bundle","manifest_sha256":"b".repeat(64),
            "state_root":"C:/qualified/private/browser"});
        json!({"version":1,"policy_version":1,"catalogue_sha256":"a".repeat(64),
            "private_root":"C:/qualified/private","file_scope":{"kind":"workspace"},
            "allow_import":true,"browser":common,"windows":common,
            "agent_desktop":{"bundle_root":"C:/qualified/bundle","manifest_sha256":"c".repeat(64),
                "state_root":"C:/qualified/private/desktops","desktops":[
                    {"desktop_id":"00000000-0000-0000-0000-000000000002","desktop_number":2}]}})
    }
    #[test]
    fn capability_manifest_selection_is_explicit_strict_and_versioned() {
        let valid = selection();
        let parsed = decode_selection(&serde_json::to_vec(&valid).unwrap())
            .expect("an explicit complete local selection must be accepted");
        assert!(parsed.allow_import);
        for (path, value) in [
            ("version",json!(2)),("policy_version",json!(2)),
            ("catalogue_sha256",json!("A".repeat(64))),("catalogue_sha256",json!("a".repeat(63))),
            ("remote_scope",json!("unified-v1")),
        ] {
            let mut bad = valid.clone(); bad[path] = value;
            assert!(decode_selection(&serde_json::to_vec(&bad).unwrap()).is_err(), "{path}");
        }
        let mut missing = valid.clone(); missing.as_object_mut().unwrap().remove("allow_import");
        assert!(decode_selection(&serde_json::to_vec(&missing).unwrap()).is_err());
        let mut broad = valid.clone(); broad["file_scope"] = json!({"kind":"workspace","roots":["C:/"]});
        assert!(decode_selection(&serde_json::to_vec(&broad).unwrap()).is_err());
        let mut chosen = valid.clone();
        let id = valid["agent_desktop"]["desktops"][0]["desktop_id"].as_str().unwrap();
        for (count, number, guid) in [(1, 1, id), (1, 129, id), (1, 2, "00000000-0000-0000-0000-000000000000"),
            (2, 2, id), (17, 2, id)] {
            let entry = json!({"desktop_id":guid,"desktop_number":number});
            chosen["agent_desktop"]["desktops"] = Value::Array(vec![entry; count]);
            let error = decode_selection(&serde_json::to_vec(&chosen).unwrap()).unwrap_err().to_string();
            assert_eq!(error, if count > 16 { "AGENT_DESKTOP_POOL_LIMIT" } else { "AGENT_DESKTOP_BINDING_INVALID" });
        }
        let duplicate = serde_json::to_string(&valid).unwrap().replacen(
            "\"version\":1", "\"version\":1,\"version\":1",1);
        assert!(decode_selection(duplicate.as_bytes()).is_err(), "duplicate selection fields are ambiguous");
    }
    #[test]
    fn cua_interactive_app_changes_the_seal_without_expanding_old_selections() {
        let old=selection();
        let check=|v:&Value|decode_selection(&serde_json::to_vec(v).unwrap());
        assert_eq!(serde_json::to_value(check(&old).unwrap()).unwrap(),old);
        let mut chosen=old.clone();
        for invalid in ["fixture.exe","C:/apps/../fixture.exe","C:/apps/fixture.txt"] {
            chosen["cua_interactive_app"]=json!(invalid);assert!(check(&chosen).is_err());
        }
        chosen["cua_interactive_foreground"]=json!(true);
        chosen.as_object_mut().unwrap().remove("cua_interactive_app");
        assert!(check(&chosen).is_err(),"foreground is never a stand-alone grant");
        chosen["cua_interactive_app"]=json!("C:/apps/fixture.exe");
        if cfg!(windows) {
            let parsed=check(&chosen).unwrap();
            assert_eq!(serde_json::to_value(&parsed).unwrap(),chosen);
            assert_ne!(canonical_digest(&old).unwrap(),canonical_digest(&chosen).unwrap());
            let passive={let mut value=chosen.clone();value.as_object_mut().unwrap().remove("cua_interactive_foreground");value};
            assert_ne!(canonical_digest(&passive).unwrap(),canonical_digest(&chosen).unwrap());
        } else {
            assert!(check(&chosen).is_err());
        }
    }
    #[test]
    fn handoff_catalogue_is_explicit_and_preserves_old_selection_bytes() {
        let old = selection();
        let legacy = decode_selection(&serde_json::to_vec(&old).unwrap()).unwrap();
        assert!(!legacy.mission_handoff);
        let serialized = serde_json::to_value(&legacy).unwrap();
        assert_eq!(serialized, old);
        assert_eq!(selected_tool_names(false).count(), 46);
        assert!(!selected_tool_names(false).any(|name| name == "agent_bridge_mission_handoff"));
        let mut opt_in = old.clone();
        opt_in["mission_handoff"] = json!(true);
        let selected = decode_selection(&serde_json::to_vec(&opt_in).unwrap()).unwrap();
        assert!(selected.mission_handoff);
        assert_eq!(selected_tool_names(true).count(), 47);
        assert_eq!(serde_json::to_value(&selected).unwrap(), opt_in);
        assert_ne!(canonical_digest(&old).unwrap(), canonical_digest(&opt_in).unwrap());
        let mut attempts = opt_in.clone();
        attempts["attempt_maintenance"] = json!({
            "mission_id":format!("mis_{}","1".repeat(32)),
            "subtask_id":format!("sub_{}","2".repeat(32)),
            "base_commit":"a".repeat(40)
        });
        let selected = decode_selection(&serde_json::to_vec(&attempts).unwrap()).unwrap();
        assert!(selected.attempt_maintenance.is_some());
        assert_eq!(serde_json::to_value(&selected).unwrap(),attempts);
        assert_ne!(canonical_digest(&opt_in).unwrap(),canonical_digest(&attempts).unwrap());
        attempts["mission_handoff"]=json!(false);
        assert!(decode_selection(&serde_json::to_vec(&attempts).unwrap()).is_err());
    }

    #[test]
    fn remote_attempts_selection_is_opt_in_exclusive_and_counts_48_tools() {
        let old = selection();
        let legacy = decode_selection(&serde_json::to_vec(&old).unwrap()).unwrap();
        assert!(legacy.is_unified_edition(false));
        assert!(legacy.remote_attempts.is_none());

        let mission_id = format!("mis_{}", "1".repeat(32));
        let valid_bindings = json!([
            {"binding_id":"chatgpt-1","provider":"chatgpt","account_ref":"acct-a","conversation_id":"conv-1"},
            {"binding_id":"chatgpt-1-alias","provider":"chatgpt","account_ref":"acct-a","conversation_id":"conv-1"},
            {"binding_id":"mcp-main","provider":"mcp","account_ref":"srv-1","conversation_id":"sess-2"}
        ]);

        let mut remote = old.clone();
        remote["mission_handoff"] = json!(true);
        remote["remote_attempts"] = json!({"mission_id": mission_id, "bindings": valid_bindings});
        let selected = decode_selection(&serde_json::to_vec(&remote).unwrap()).unwrap();
        assert!(!selected.is_unified_edition(false));
        assert_eq!(selected.remote_attempts.as_ref().unwrap().bindings.len(), 3);
        assert_ne!(canonical_digest(&old).unwrap(), canonical_digest(&remote).unwrap());

        let expected_names: std::collections::BTreeSet<_> = selected_tool_names(selected.mission_handoff)
            .chain(selected.remote_attempts.is_some().then_some(crate::attempt_maintenance::TOOL_NAME))
            .collect();
        assert_eq!(expected_names.len(), 48);
        assert!(expected_names.contains("agent_bridge_mission_handoff"));
        assert!(expected_names.contains("agent_bridge_mission_attempt"));

        // Refused without mission_handoff.
        let mut no_handoff = remote.clone();
        no_handoff["mission_handoff"] = json!(false);
        assert!(decode_selection(&serde_json::to_vec(&no_handoff).unwrap()).is_err());

        // Exclusive with attempt_maintenance.
        let mut both = remote.clone();
        both["attempt_maintenance"] = json!({
            "mission_id": mission_id,
            "subtask_id": format!("sub_{}", "2".repeat(32)),
            "base_commit": "a".repeat(40)
        });
        assert!(decode_selection(&serde_json::to_vec(&both).unwrap()).is_err());

        // Duplicate binding_id refused.
        let mut dup = remote.clone();
        dup["remote_attempts"]["bindings"] = json!([
            {"binding_id":"dup","provider":"chatgpt","account_ref":"acct-a","conversation_id":"c1"},
            {"binding_id":"dup","provider":"gemini","account_ref":"acct-b","conversation_id":"c2"}
        ]);
        assert!(decode_selection(&serde_json::to_vec(&dup).unwrap()).is_err());

        // Unknown field on remote_attempts or binding refused.
        let mut extra_top = remote.clone();
        extra_top["remote_attempts"]["extra"] = json!(true);
        assert!(decode_selection(&serde_json::to_vec(&extra_top).unwrap()).is_err());
        let mut extra_binding = remote.clone();
        extra_binding["remote_attempts"]["bindings"][0]["url"] = json!("https://example.invalid");
        assert!(decode_selection(&serde_json::to_vec(&extra_binding).unwrap()).is_err());

        // Invalid binding counts (0 or 9), invalid account_ref with '@', invalid provider, invalid binding_id.
        let mut empty = remote.clone();
        empty["remote_attempts"]["bindings"] = json!([]);
        assert!(decode_selection(&serde_json::to_vec(&empty).unwrap()).is_err());
        let nine: Vec<_> = (0..9).map(|i| json!({"binding_id":format!("b-{i}"),"provider":"mcp","account_ref":"a","conversation_id":"c"})).collect();
        let mut too_many = remote.clone();
        too_many["remote_attempts"]["bindings"] = Value::Array(nine);
        assert!(decode_selection(&serde_json::to_vec(&too_many).unwrap()).is_err());
        let mut bad_acct = remote.clone();
        bad_acct["remote_attempts"]["bindings"][0]["account_ref"] = json!("user@example.invalid");
        assert!(decode_selection(&serde_json::to_vec(&bad_acct).unwrap()).is_err());
        let mut bad_prov = remote.clone();
        bad_prov["remote_attempts"]["bindings"][0]["provider"] = json!("claude");
        assert!(decode_selection(&serde_json::to_vec(&bad_prov).unwrap()).is_err());
        let mut bad_id = remote.clone();
        bad_id["remote_attempts"]["bindings"][0]["binding_id"] = json!("Bad_ID");
        assert!(decode_selection(&serde_json::to_vec(&bad_id).unwrap()).is_err());
    }

    #[test]
    fn specialized_selection_is_strict_and_preserves_the_historical_default() {
        let original=selection();
        let implicit=decode_selection(&serde_json::to_vec(&original).unwrap()).unwrap();
        assert!(implicit.catalogue.is_unified());
        let mut explicit=original.clone();
        explicit["catalogue"]=json!("unified");
        assert_eq!(serde_json::to_value(decode_selection(&serde_json::to_vec(&explicit).unwrap()).unwrap()).unwrap(),original);
        for (name,count) in [("core",19),("code",19),("desktop",10),("automation",18),("extensions",6)] {
            let mut raw=original.clone();
            raw["catalogue"]=json!(name);
            let parsed=decode_selection(&serde_json::to_vec(&raw).unwrap()).unwrap();
            assert_eq!(serde_json::to_value(&parsed).unwrap(),raw);
            assert_eq!(selected_tool_names(false).filter(|tool|parsed.catalogue.allows(tool)).count(),count);
            assert_ne!(canonical_digest(&raw).unwrap(),canonical_digest(&original).unwrap());
        }
        for invalid in [json!("unknown"),json!("Core"),json!("code "),json!(null),json!(["core"])] {
            let mut raw=original.clone();raw["catalogue"]=invalid;
            assert!(decode_selection(&serde_json::to_vec(&raw).unwrap()).is_err());
        }
        let duplicate=serde_json::to_string(&explicit).unwrap()
            .replacen("\"catalogue\":\"unified\"","\"catalogue\":\"core\",\"catalogue\":\"unified\"",1);
        assert!(decode_selection(duplicate.as_bytes()).is_err());
    }

    #[test]
    fn code_mode_requires_an_explicit_compatible_sealed_view() {
        let mut original = selection();
        let parse = |v: &Value| decode_selection(&serde_json::to_vec(v).unwrap());
        let legacy = serde_json::to_value(parse(&original).unwrap()).unwrap();
        assert!(legacy.get("code_mode").is_none());
        original["code_mode"] = json!(true);
        let enabled = parse(&original).unwrap();
        assert!(!enabled.is_unified_edition(false));
        for catalog in ["core", "desktop", "extensions", "automation"] {
            original["catalogue"] = json!(catalog);
            assert!(parse(&original).is_err());
        }
        original["catalogue"] = json!("web-code");
        original["allow_import"] = json!(false);
        original["file_scope"] = json!({"kind":"workspace"});
        original["read_batches"] = json!(true);
        assert!(parse(&original).is_ok());
        original["file_scope"] = json!({"kind":"os-user"});
        assert!(parse(&original).is_err());

        original["catalogue"] = json!("portable");
        original["catalogue_sha256"] = json!(PORTABLE_CODE_SHA256);
        for field in ["browser", "windows", "agent_desktop"] {
            assert!(parse(&original).is_err(), "portable must exclude {field}");
            original.as_object_mut().unwrap().remove(field);
        }
        assert!(parse(&original).is_ok());
        for (field, value) in [
            ("catalogue", json!("unified")), ("catalogue", json!("portable-web-code")),
            ("catalogue_sha256", json!(PORTABLE_RESTRICTED_SHA256)),
            ("catalogue_sha256", json!(CODE_MODE_CATALOGUE_SHA256)),
            ("allow_import", json!(true)), ("mission_handoff", json!(true)),
            ("code_mode", json!(false)), ("read_batches", json!(false)),
        ] {
            let mut bad = original.clone();
            bad[field] = value;
            assert!(parse(&bad).is_err(), "invalid portable field {field}");
        }
        let mut native = selection();
        native["catalogue_sha256"] = json!(PORTABLE_CODE_SHA256);
        assert!(parse(&native).is_err(), "portable seals must not attest native bundles");
    }

    #[test]
    fn terminal_admin_is_a_windows_local_opt_in_that_changes_the_seal() {
        let original = selection();
        let parse = |v: &Value| decode_selection(&serde_json::to_vec(v).unwrap());
        let legacy = parse(&original).unwrap();
        assert!(!legacy.terminal_admin);
        assert_eq!(serde_json::to_value(&legacy).unwrap(), original, "existing seals keep their bytes");
        let mut admin = original.clone();
        admin["terminal_admin"] = json!(true);
        assert_ne!(canonical_digest(&original).unwrap(), canonical_digest(&admin).unwrap());
        if cfg!(windows) {
            let selected = parse(&admin).unwrap();
            assert!(selected.terminal_admin);
            assert_eq!(serde_json::to_value(&selected).unwrap(), admin);
        } else {
            assert!(parse(&admin).is_err(), "UAC elevation is refused outside Windows");
        }
        for catalogue in ["core", "desktop", "extensions"] {
            let mut narrow = admin.clone();
            narrow["catalogue"] = json!(catalogue);
            assert!(parse(&narrow).is_err(), "{catalogue} has no terminal to elevate");
        }
        for invalid in [json!("true"), json!(1), json!(null)] {
            let mut bad = original.clone();
            bad["terminal_admin"] = invalid;
            assert!(parse(&bad).is_err());
        }
    }

    #[test]
    fn capability_manifest_digest_is_canonical_and_covers_every_policy_field() {
        let original = selection();
        let first = canonical_digest(&original).unwrap();
        assert_eq!(first.len(),64);
        let same: Value = serde_json::from_str(&serde_json::to_string_pretty(&original).unwrap()).unwrap();
        assert_eq!(canonical_digest(&same).unwrap(),first);
        for name in ["allow_import","catalogue_sha256","file_scope","browser"] {
            let mut changed = original.clone(); changed[name]=json!(null);
            assert_ne!(canonical_digest(&changed).unwrap(),first,"{name} must change the seal");
        }
    }
    #[test]
    fn capability_catalogue_seal_covers_schemas_descriptions_and_unique_names() {
        let a = ToolDefinition::new("a",Some("first".into()),json!({"type":"object"}));
        let b = ToolDefinition::new("b",None,json!({"type":"object","properties":{"safe":{"type":"boolean"}}}));
        let first = catalogue_digest(&[a.clone(),b.clone()]).expect("real definitions must have a digest");
        assert_eq!(first,catalogue_digest(&[b.clone(),a.clone()]).unwrap());
        assert!(catalogue_digest(&[a.clone(),a.clone()]).is_err());
        assert!(catalogue_digest(&[]).is_err());
        let mut changed = b.clone(); changed.input_schema["additionalProperties"]=json!(true);
        assert_ne!(first,catalogue_digest(&[a.clone(),changed]).unwrap());
        let changed = ToolDefinition::new("b",Some("another description".into()),b.input_schema.clone());
        assert_ne!(first,catalogue_digest(&[a,changed]).unwrap());
    }
    struct PhysicalFixture {
        manifest: QualifiedManifest,
        root: PathBuf,
    }
    impl PhysicalFixture {
        fn new() -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let base=crate::test_state_base();
            let root=base.join(format!("manifest-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
            std::fs::create_dir_all(&root).unwrap();
            for path in ["settings","oauth","lifecycle","db","private"] {
                agent_bridge_lifecycle::initialize_operator_settings(&root.join(path)).unwrap();
            }
            for path in ["workspace","browser-bundle","windows-bundle","private/browser","private/windows","private/desktops"] {
                std::fs::create_dir_all(root.join(path)).unwrap();
            }
            let mut selected=selection();
            selected["private_root"]=json!(root.join("private"));
            selected["browser"]["bundle_root"]=json!(root.join("browser-bundle"));
            selected["browser"]["state_root"]=json!(root.join("private/browser"));
            selected["windows"]["bundle_root"]=json!(root.join("windows-bundle"));
            selected["windows"]["state_root"]=json!(root.join("private/windows"));
            selected["agent_desktop"]["bundle_root"]=json!(root.join("windows-bundle"));
            selected["agent_desktop"]["state_root"]=json!(root.join("private/desktops"));
            crate::write_private(root.join("settings/unified-v1.json"),selected.to_string());
            drop(agent_bridge_core::CoreDatabase::initialize_new(root.join("db/core.sqlite")).unwrap());
            let context=ManifestContext {
                workspace:root.join("workspace"),
                protected_roots:["settings","oauth","lifecycle","db"].map(|p|root.join(p)).to_vec(),
                legacy_authority:json!({"purpose":"synthetic","resource":"https://synthetic.invalid/mcp",
                    "database_boundary":crate::gemini::scope_file(&root.join("db/core.sqlite")).unwrap()}),
            };
            let manifest=QualifiedManifest::load(&root.join("settings"),context)
                .expect("complete physical local selection must qualify without starting providers");
            Self {manifest,root}
        }
    }
    impl Drop for PhysicalFixture { fn drop(&mut self) { let _=std::fs::remove_dir_all(&self.root); } }

    #[test]
    fn capability_manifest_rechecks_private_selection_commands_and_physical_incarnation() {
        let fixture=PhysicalFixture::new();
        fixture.manifest.verify().unwrap();
        let settings=fixture.root.join("settings");
        let original=std::fs::read(settings.join("unified-v1.json")).unwrap();
        let mut changed:Value=serde_json::from_slice(&original).unwrap();
        changed["allow_import"]=json!(false);
        std::fs::write(settings.join("unified-v1.json"),changed.to_string()).unwrap();
        assert!(fixture.manifest.verify().is_err(),"selection drift invalidates unified authority");
        std::fs::write(settings.join("unified-v1.json"),original).unwrap();
        fixture.manifest.verify().unwrap();
        let commands=std::fs::read(settings.join("commands.json")).unwrap();
        std::fs::write(settings.join("commands.json"),b"{\"version\":1,\"programs\":{\"new\":{}}}").unwrap();
        assert!(fixture.manifest.verify().is_err(),"fixed commands are authority, not merely directory identity");
        std::fs::write(settings.join("commands.json"),commands).unwrap();
        fixture.manifest.verify().unwrap();
        std::fs::rename(fixture.root.join("private/browser"),fixture.root.join("private/old-browser")).unwrap();
        std::fs::create_dir(fixture.root.join("private/browser")).unwrap();
        assert!(fixture.manifest.verify().is_err(),"same path cannot authorize a replacement private state root");
    }

    #[test]
    fn portable_workstation_seals_real_handlers_and_enforces_live_file_scope() {
        use agent_bridge_desktop::DesktopProfile::*;
        use agent_bridge_gateway::on_demand::CALL;
        for (startup, edition, scope, count, on_demand) in [
            (ReadOnly,"restricted-code-mode","workspace",43,false),
            (WorkspaceWrite,"restricted-code-mode","workspace",43,false),
            (FullControl,"restricted-code-mode","workspace",43,false),
            (FullyUnlocked,"code-mode","os-user",43,false),
            (ReadOnly,"web-code","workspace",10,false),
            (WorkspaceWrite,"restricted-code-mode","workspace",43,true),
            (FullyUnlocked,"code-mode","os-user",43,true),
        ] {
            let fix=PhysicalFixture::new();
            let settings=fix.root.join("portable-settings");
            agent_bridge_lifecycle::initialize_operator_settings(&settings).unwrap();
            let project=fix.root.join("workspace");
            let private=fix.root.join("private");
            let mut args=vec!["generate".into(),settings.clone().into_os_string(),"--portable".into(),
                "--private-root".into(),private.into_os_string(),"--project".into(),project.clone().into_os_string(),
                "--file-scope".into(),scope.into(),"--edition".into(),edition.into()];
            args.extend(["--release".into(),fix.root.clone().into_os_string()]);
            assert!(crate::manifest_cli::run(&args).is_err());
            args.truncate(args.len()-2);
            args.push("--on-demand".into());
            if count==10 { assert!(crate::manifest_cli::run(&args).is_err()); }
            if !on_demand { args.pop(); }
            crate::manifest_cli::run(&args).unwrap();
            let written=std::fs::read_to_string(settings.join("unified-v1.json")).unwrap();
            assert_eq!(written.contains("on_demand"),on_demand,"existing manifests keep their exact bytes");
            assert!(crate::manifest_cli::run(&args).is_err(), "must not overwrite an existing selection");
            crate::manifest_cli::run(&["check".into(),settings.clone().into_os_string(),
                "--project".into(),project.clone().into_os_string()]).unwrap();
            assert!(crate::manifest_cli::run(&["check".into(), settings.clone().into_os_string(),
                "--release".into(), fix.root.clone().into_os_string()]).is_err());
            let mut context=fix.manifest.context.clone();
            context.protected_roots.push(settings.clone());
            let manifest=QualifiedManifest::load(&settings,context).unwrap();
            manifest.preflight_providers().unwrap();
            let profile=crate::session_profile::ProfileControl::new(startup);
            let mut owners=vec![];
            let mut sessions=vec![];
            let authority=crate::runtime::workstation_extension_authority(&settings).unwrap();
            let runtime=crate::runtime::unified_router(&manifest,&fix.root.join("db/core.sqlite"),None,
                &settings,&authority,profile.clone(),crate::operation_admission::OperationAdmission::default(),&mut sessions,&mut owners).unwrap();
            let tools:Vec<_>=runtime.router.published_tools().into_iter().cloned().collect();
            manifest.verify_catalogue(&tools).unwrap();
            assert_eq!(tools.len(),count);
            let listed:Value=serde_json::from_str(&runtime.router.handle_str(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).unwrap()).unwrap();
            assert_eq!(listed["result"]["tools"].as_array().unwrap().len(),
                if on_demand {crate::catalogue_selection::ON_DEMAND.len()+2} else {count});
            let summary=manifest.summary().unwrap();
            assert_eq!(summary["total_tools"],count);
            assert!(summary["resources"].is_null());
            for component in ["windows_ui", "agent_desktop", "browser"] {
                assert_eq!(summary["components"][component]["implementation"], "excluded");
            }
            assert!(!runtime.router.has_published_tool("desktop_agent_desktop"));
            assert!(!runtime.router.has_published_tool("desktop_browser_act"));
            assert!(runtime.router.has_published_tool("bridge_execute"));
            if count==43 {
                let marker=fix.root.join("outside.txt");
                std::fs::write(&marker,"synthetic-outside").unwrap();
                std::fs::write(project.join("marker.txt"),"synthetic-project").unwrap();
                let call=|name:&str,args:Value| {
                    let params=if on_demand && !crate::catalogue_selection::ON_DEMAND.contains(&name) {
                        json!({"name":CALL,"arguments":{"tool":name,"arguments":args}})}
                        else {json!({"name":name,"arguments":args})};
                    let frame=json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":params}).to_string();
                    let frame=runtime.router.unwrap_call(&frame).unwrap_or(frame);
                    let reply:Value=serde_json::from_str(&runtime.router.handle_str(&frame).unwrap()).unwrap();
                    assert!(reply.get("error").is_none(),"{name}: {reply}");
                    reply["result"].clone()
                };
                let read=|path:&Path| call("desktop_read_file",json!({"path":path}));
                assert!(read(Path::new("marker.txt")).to_string().contains("synthetic-project"));
                let outside=read(&marker);
                assert_eq!(outside.to_string().contains("synthetic-outside"),startup==FullyUnlocked);
                assert_eq!(read(&settings.join("unified-v1.json"))["isError"],true);
                if startup==FullyUnlocked {
                    let seen:Value=serde_json::from_str(outside["content"][0]["text"].as_str().unwrap()).unwrap();
                    let write=json!({"path":marker,"mode":"rewrite","content":"updated",
                        "observation_id":seen["observation_id"]});
                    assert_ne!(call("desktop_write_file",write.clone())["isError"],true);
                    assert_eq!(std::fs::read_to_string(&marker).unwrap(),"updated");
                    assert_eq!(call("desktop_write_file",write)["isError"],true);
                }
                if startup!=ReadOnly { profile.set(ReadOnly).unwrap(); }
                assert_eq!(read(&marker)["isError"],true);
            }
            for session in &mut sessions { session.shutdown().unwrap(); }
            for owner in &mut owners { owner.shutdown().unwrap(); }
            manifest.verify().unwrap();
        }
    }

    #[test]
    fn web_code_has_only_project_reads_and_requires_transport_authority() {
        use std::sync::Arc;
        let fix = PhysicalFixture::new();
        let path = fix.root.join("settings/unified-v1.json");
        let mut selected: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        selected["catalogue"] = json!("web-code");
        selected["code_mode"] = json!(true);
        selected["read_batches"] = json!(true);
        selected["allow_import"] = json!(false);
        crate::write_private(&path, selected.to_string());
        let manifest = QualifiedManifest::load(&fix.root.join("settings"), fix.manifest.context.clone()).unwrap();
        let mut providers = vec![];
        let mut supervisors = vec![];
        let runtime = crate::runtime::unified_router(&manifest, &fix.root.join("db/core.sqlite"), None,
            &fix.root.join("settings"), &json!({}),
            crate::session_profile::ProfileControl::new(agent_bridge_desktop::DesktopProfile::FullyUnlocked),
            crate::operation_admission::OperationAdmission::default(),&mut supervisors, &mut providers).unwrap();
        assert!(runtime.extension_scope.is_none() && supervisors.is_empty());
        let router = runtime.router;
        let tools: Vec<_> = router.published_tools().into_iter().cloned().collect();
        assert_eq!(tools.len(), 10);
        let rpc = |name, args: Value| {
            let frame = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}});
            serde_json::from_str::<Value>(&router.handle_str(&frame.to_string()).unwrap()).unwrap()
        };
        assert!(rpc("desktop_write_file", json!({})).get("error").is_some());
        assert_eq!(rpc("bridge_execute", json!({"code":"return 7"}))["result"]["isError"], true);
        assert!(rpc("bridge_execute", json!({"code":"return 7","grant":true})).get("error").is_some());
        assert_eq!(rpc("desktop_read_file", json!({"path":"credentials.json"}))["result"]["isError"], true);
        assert!(rpc("bridge_search", json!({"query":"file"})).to_string().contains("readFile"));
        assert!(rpc("bridge_describe", json!({"name":"readFile"})).to_string().contains("content:string"));
        assert!(!rpc("desktop_policy_status", json!({})).to_string().contains("manifest-"));
        let dir = fix.root.join("workspace");
        std::fs::write(dir.join("credentials.json"),"withheld").unwrap();
        std::fs::write(dir.join("report.md"),"safe").unwrap();
        assert_eq!(rpc("desktop_read_file", json!({"path":"report.md"}))["result"]["isError"], true);
        let read = |name, args| crate::read_batches::with_observed_authority(Arc::default(), Default::default(),
            |charge| { assert!(!charge, "direct HTTP read is already charged"); Ok(()) },
            |_| true, || rpc(name, args)).0;
        let list = read("desktop_list_directory", json!({"path":".","output":"names"})).to_string();
        assert!(list.contains("report.md") && !list.contains("credentials"), "{list}");
        let file = read("desktop_read_file", json!({"path":"report.md"})).to_string();
        assert!(file.contains("safe") && !file.contains("observation_id"), "{file}");
        let revoked = std::cell::Cell::new(false);
        let (response, receipts, stats) = crate::read_batches::with_observed_authority(Arc::default(), Default::default(),
            move |_| if revoked.replace(true) { Err("READ_BATCH_AUTHORITY_CHANGED") } else { Ok(()) },
            |_| true, || rpc("desktop_read_file", json!({"path":"report.md"})));
        assert!(stats.is_none());
        assert!(receipts.is_empty() && !response.to_string().contains("safe"));
        assert_eq!(response["result"]["isError"], true);
        assert_eq!(catalogue_digest(&tools).unwrap(), WEB_CODE_CATALOGUE_SHA256);
        let wrong = fix.root.join("db/wrong.sqlite");
        let owner = agent_bridge_core::CoreDatabase::initialize_new(&wrong).unwrap();
        let result = crate::runtime::unified_router(&manifest, &fix.root.join("db/core.sqlite"),
            Some(Arc::new(std::sync::Mutex::new(owner))), &fix.root.join("settings"), &json!({}),
            crate::session_profile::ProfileControl::new(agent_bridge_desktop::DesktopProfile::ReadOnly),
            crate::operation_admission::OperationAdmission::default(),&mut supervisors, &mut providers);
        assert!(result.err().unwrap().to_string().contains("DATABASE_AUTHORITY_CHANGED"));
    }

    #[test]
    fn specialized_selection_changes_the_physical_manifest_even_with_the_same_digest() {
        let fixture=PhysicalFixture::new();
        let path=fixture.root.join("settings/unified-v1.json");
        let original=std::fs::read(&path).unwrap();
        let mut selected:Value=serde_json::from_slice(&original).unwrap();
        selected["catalogue"]=json!("core");
        std::fs::write(&path,selected.to_string()).unwrap();
        assert!(fixture.manifest.verify().is_err());
        let narrow=QualifiedManifest::load(&fixture.root.join("settings"),fixture.manifest.context.clone()).unwrap();
        assert_ne!(narrow.identity().unwrap(),fixture.manifest.identity().unwrap());
        assert_eq!(narrow.expected_tool_names().count(),19);
        assert_eq!(narrow.summary().unwrap()["catalogue"],"core");
        assert_eq!(narrow.summary().unwrap()["components"]["extensions"]["implementation"],"excluded");
        // The on-demand view requires new consent even for the same tools.
        selected["catalogue"]=json!("unified");
        selected["on_demand"]=json!(true);
        std::fs::write(&path,selected.to_string()).unwrap();
        assert!(fixture.manifest.verify().is_err());
        let shown=QualifiedManifest::load(&fixture.root.join("settings"),fixture.manifest.context.clone()).unwrap();
        assert_ne!(shown.identity().unwrap(),fixture.manifest.identity().unwrap());
        assert!(shown.expected_tool_names().eq(fixture.manifest.expected_tool_names()));
        selected["catalogue"]=json!("core");
        assert!(decode_selection(selected.to_string().as_bytes()).is_err());
        std::fs::write(&path,&original).unwrap();
        assert!(narrow.verify().is_err());
        fixture.manifest.verify().unwrap();

        let mut remote_raw:Value=serde_json::from_slice(&original).unwrap();
        remote_raw["mission_handoff"]=json!(true);
        remote_raw["remote_attempts"]=json!({
            "mission_id":format!("mis_{}","1".repeat(32)),
            "bindings":[{"binding_id":"b-1","provider":"chatgpt","account_ref":"acct-a","conversation_id":"conv-1"}]
        });
        std::fs::write(&path,remote_raw.to_string()).unwrap();
        let remote=QualifiedManifest::load(&fixture.root.join("settings"),fixture.manifest.context.clone()).unwrap();
        assert_eq!(remote.expected_tool_names().count(),48);
        assert_eq!(remote.summary().unwrap()["components"]["remote_attempts"]["qualification"],"pending-local-qualification");
        std::fs::write(&path,&original).unwrap();
    }

    #[test]
    fn capability_manifest_os_user_scope_requires_new_authority() {
        let fixture=PhysicalFixture::new();
        let settings=fixture.root.join("settings");
        let path=settings.join("unified-v1.json");
        let original=std::fs::read(&path).unwrap();
        let old_authority=fixture.manifest.authority_bytes().unwrap();
        let mut selected:Value=serde_json::from_slice(&original).unwrap();
        selected["file_scope"]=json!({"kind":"os-user"});
        std::fs::write(&path,selected.to_string()).unwrap();
        assert!(fixture.manifest.verify().is_err(),"an old workspace authorization cannot widen to OS-user");
        let widened=QualifiedManifest::load(&settings,fixture.manifest.context.clone()).unwrap();
        widened.verify().unwrap();
        assert_ne!(widened.authority_bytes().unwrap(),old_authority);
        assert!(matches!(widened.file_config().scope,agent_bridge_desktop::unified::FileScope::OsUser));
        std::fs::write(&path,original).unwrap();
        fixture.manifest.verify().unwrap();
        assert!(widened.verify().is_err(),"a stale widened manifest must also refuse policy drift");
    }

    #[test]
    fn capability_manifest_excludes_private_authority_roots_from_every_file_scope() {
        let fixture=PhysicalFixture::new();
        let settings=fixture.root.join("settings");
        let original=std::fs::read(settings.join("unified-v1.json")).unwrap();
        for (field,path) in [
            ("private_root",fixture.root.join("workspace")),
            ("browser.state_root",fixture.root.join("workspace")),
            ("browser.bundle_root",fixture.root.join("workspace")),
        ] {
            let mut bad:Value=serde_json::from_slice(&original).unwrap();
            if let Some((parent,child))=field.split_once('.') {bad[parent][child]=json!(path);}
            else {bad[field]=json!(path);}
            std::fs::write(settings.join("unified-v1.json"),bad.to_string()).unwrap();
            assert!(QualifiedManifest::load(&settings,fixture.manifest.context.clone()).is_err(),"{field}");
        }
        let mut bad:Value=serde_json::from_slice(&original).unwrap();
        bad["file_scope"]=json!({"kind":"allowed-roots","roots":[fixture.root.join("oauth")]});
        std::fs::write(settings.join("unified-v1.json"),bad.to_string()).unwrap();
        assert!(QualifiedManifest::load(&settings,fixture.manifest.context.clone()).is_err());
    }


    #[test]
    fn capability_fix_manifest_rechecks_database_incarnation() {
        let fixture=PhysicalFixture::new();
        let database=fixture.root.join("db/core.sqlite");
        drop(agent_bridge_core::CoreDatabase::initialize_new(fixture.root.join("db/replacement.sqlite")).unwrap());
        // A retained OS pin may prevent replacement altogether. Otherwise the
        // manifest must refuse the new incarnation at the original path.
        if std::fs::rename(&database,fixture.root.join("db/original.sqlite")).is_err() {
            fixture.manifest.verify().unwrap();
            return;
        }
        std::fs::rename(fixture.root.join("db/replacement.sqlite"),&database).unwrap();
        assert!(fixture.manifest.verify().is_err(),"the copied legacy DB value is not a fresh identity check");
    }

    #[test]
    fn capability_fix_unified_checks_the_actual_shared_core_owner() {
        use std::sync::{Arc,Mutex};
        let fixture=PhysicalFixture::new();
        let other=fixture.root.join("db/other.sqlite");
        drop(agent_bridge_core::CoreDatabase::initialize_new(&other).unwrap());
        for use_shared in [false,true] {
            let shared=if use_shared {
                Some(Arc::new(Mutex::new(agent_bridge_core::CoreDatabase::open_existing(&other).unwrap())))
            }else{None};
            let mut supervisors=Vec::new();let mut providers=Vec::new();
            let selected=if shared.is_some(){fixture.root.join("db/core.sqlite")}else{other.clone()};
            let result=crate::runtime::unified_router(&fixture.manifest,&selected,
                shared,&fixture.root.join("settings"),&json!({}),
                crate::session_profile::ProfileControl::new(agent_bridge_desktop::DesktopProfile::FullyUnlocked),
                crate::operation_admission::OperationAdmission::default(),&mut supervisors,&mut providers);
            let refused=result.err().expect("a different database must be rejected");
            assert!(refused.to_string().contains("DATABASE_AUTHORITY_CHANGED"),
                "database mismatch must be detected before any provider attachment, including legacy Core=None: {refused}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn capability_fix_actual_sqlite_handle_is_bound_and_pin_follows_core() {
        let mut fixture=PhysicalFixture::new();
        let other=PhysicalFixture::new();
        let path=fixture.root.join("db/core.sqlite");
        let owner=fixture.manifest.acquire_database(&path,None).unwrap();
        let different=std::fs::File::open(other.root.join("db/core.sqlite")).unwrap();
        assert!(owner.lock().unwrap().bind_authority_file(&different).is_err(),
            "a different open file must not bind even when its SQLite schema is identical");
        let manifest=std::mem::replace(&mut fixture.manifest,other.manifest.clone());
        drop(manifest);
        let renamed=fixture.root.join("db/closed.sqlite");
        assert!(std::fs::rename(&path,&renamed).is_err(),"the Core owner must retain the no-DELETE authority pin");
        drop(owner);
        std::fs::rename(&path,&renamed).unwrap();
    }

    #[cfg(any(target_os="linux",target_os="macos"))]
    #[test]
    fn capability_fix_unix_rechecks_the_live_sqlite_owner_without_reopening_the_database() {
        use std::sync::{Arc,Mutex};
        let fixture=PhysicalFixture::new();
        let path=fixture.root.join("db/core.sqlite");
        let other=agent_bridge_core::CoreDatabase::initialize_new(fixture.root.join("db/other.sqlite")).unwrap();
        let wrong=Arc::new(Mutex::new(other));
        assert!(fixture.manifest.acquire_database(&path,Some(wrong.clone())).is_err());
        fixture.manifest.verify().expect("a rejected owner must not poison the manifest");
        #[cfg(target_os="linux")]
        let file=std::fs::File::open(&path).unwrap();
        let owner=fixture.manifest.acquire_database(&path,None).unwrap();
        let shared=fixture.manifest.acquire_database(&path,Some(owner.clone())).unwrap();
        assert!(std::sync::Arc::ptr_eq(&owner,&shared));
        fixture.manifest.verify().unwrap();

        #[cfg(target_os="linux")]
        {
            // An OFD lock query sees the process's own POSIX locks. Closing
            // any descriptor for this inode would release SQLite's locks.
            use std::os::fd::AsRawFd;
            let mut lock=unsafe {std::mem::zeroed::<libc::flock>()};
            lock.l_type=libc::F_RDLCK as _;
            lock.l_len=1;
            assert_eq!(unsafe {libc::fcntl(file.as_raw_fd(),libc::F_SETLK,&lock)},0);
            fixture.manifest.verify().unwrap();
            std::thread::scope(|threads| {
                threads.spawn(|| {
                    let second=QualifiedManifest::load(&fixture.root.join("settings"),
                        fixture.manifest.context.clone()).unwrap();
                    second.verify().unwrap();
                });
            });
            lock.l_type=libc::F_WRLCK as _;
            assert_eq!(unsafe {libc::fcntl(file.as_raw_fd(),libc::F_OFD_GETLK,&mut lock)},0);
            assert_eq!(i32::from(lock.l_type),libc::F_RDLCK);
        }

        let moved=fixture.root.join("db/original.sqlite");
        std::fs::rename(&path,&moved).unwrap();
        std::os::unix::fs::symlink(&moved,&path).unwrap();
        assert!(fixture.manifest.verify().is_err());
        std::fs::remove_file(&path).unwrap();
        std::fs::rename(moved,&path).unwrap();
        fixture.manifest.verify().unwrap();

        *owner.lock().unwrap()=Arc::into_inner(wrong).unwrap().into_inner().unwrap();
        assert!(fixture.manifest.verify().is_err(),"the selected path alone cannot prove the live owner");
    }

    #[cfg(target_os="linux")]
    #[test]
    fn capability_fix_database_pin_spans_qualification_through_owner_drop() {
        use std::os::unix::fs::MetadataExt;
        let mut fixture=PhysicalFixture::new();
        let path=fixture.root.join("db/core.sqlite");
        let expected=std::fs::metadata(&path).unwrap();
        let is_pin=|fd:&Path|std::fs::metadata(fd).is_ok_and(|md|
            (md.dev(),md.ino())==(expected.dev(),expected.ino()));
        let pin=std::fs::read_dir("/proc/self/fd").unwrap().flatten()
            .map(|entry|entry.path()).find(|fd|is_pin(fd))
            .expect("the selected inode must stay allocated before SQLite acquisition");
        let owner=fixture.manifest.acquire_database(&path,None).unwrap();
        let other=PhysicalFixture::new();
        fixture.manifest=other.manifest.clone();
        assert!(is_pin(&pin),"the SQLite owner must keep the original pin");
        drop(owner);
        assert!(!is_pin(&pin),"the last owner must release the pin");
    }

}
