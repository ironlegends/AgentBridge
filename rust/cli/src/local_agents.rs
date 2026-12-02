//! Local-only agent catalogue and owned process admission for operator-approved
//! Codex Rust source reviews. Not exposed as an MCP tool or arbitrary launcher.
use crate::provider_owner::ProviderOwner;
use crate::runtime::RuntimeError;
use crate::session_profile::{rank, ProfileControl, ReviewAdmission, ReviewAuthority};
mod codex_review;
#[cfg(all(windows, not(test)))]
mod codex_release;
mod maintenance;
pub(crate) use maintenance::RunReduction;
use agent_bridge_desktop::DesktopProfile;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Only closed internal error-code syntax crosses the operator boundary.
pub(crate) fn public_error(error: &RuntimeError) -> String {
    let code = error.to_string();
    if code.len() <= 96
        && (code.starts_with("AGENT_") || code.starts_with("PROFILE_"))
        && code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        code
    } else {
        "AGENT_OPERATION_REFUSED".into()
    }
}

const MAX_DEFINITIONS: usize = 32;
const MAX_CONCURRENT: usize = 16;
const MAX_CATALOGUE_BYTES: usize = 65_536;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCatalogue {
    version: u32,
    max_concurrent: usize,
    definitions: Vec<Definition>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Definition {
    name: String,
    approved: bool,
    executable: PathBuf,
    sha256: String,
    arguments: Vec<String>,
    model: String,
    effort: String,
    max_concurrent: usize,
    #[serde(default)]
    maintenance: Option<MaintenanceSelection>,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct MaintenanceSelection {
    mission_id: String,
    subtask_id: String,
    source_review: codex_review::Selection,
}

impl Definition {
    fn adapter(&self) -> &'static str {
        if self.maintenance.is_some() {
            "codex_review"
        } else {
            "unqualified"
        }
    }
}

fn label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && !value.to_ascii_lowercase().contains("ctx_")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

pub(crate) fn fixed_argument(value: &str) -> bool {
    // There is no runtime interpolation, credential injection, shell or URL
    // parameter. Actual provider-specific option semantics must also be
    // qualified before admitting an adapter; this is not an egress sandbox.
    if value.is_empty() || value.len() > 1024 || value.chars().any(char::is_control) {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    ![
        "ctx_",
        "context_handle",
        "context-handle",
        "invitation",
        "://",
        "api-key",
        "api_key",
        "client-secret",
        "client_secret",
        "access_token",
        "refresh_token",
        "bearer ",
        "${",
        "{{",
        "--token",
        "--password",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn valid_executable(path: &Path) -> bool {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir | std::path::Component::CurDir))
    {
        return false;
    }
    let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    // Do not register shell/interpreter entry points as generic agent adapters.
    if matches!(
        lower.as_str(),
        "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "mshta.exe"
            | "rundll32.exe"
            | "python.exe"
            | "python3.exe"
            | "node.exe"
            | "bash"
            | "sh"
            | "bash.exe"
            | "sh.exe"
            | "wsl.exe"
            | "sudo"
            | "doas"
    ) {
        return false;
    }
    #[cfg(windows)]
    {
        let Some(raw) = path.to_str() else {
            return false;
        };
        let bytes = raw.as_bytes();
        if bytes.len() < 4
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || !matches!(bytes[2], b'/' | b'\\')
            || raw[2..].contains(':')
        {
            return false;
        }
        if !lower.ends_with(".exe") {
            return false;
        }
    }
    true
}

struct Catalogue {
    digest: String,
    max_concurrent: usize,
    definitions: BTreeMap<String, Definition>,
}

/// Schedule admission shares the manager's complete validation of operator-approved definitions.
pub(crate) fn schedule_catalogue(
    settings: &Path,
) -> Result<agent_bridge_missions::automation::ValidatedAgentsCatalogue, RuntimeError> {
    use agent_bridge_missions::automation::ValidatedAgentsCatalogue;
    Ok(match Catalogue::load(settings)? {
        Some(catalogue) => ValidatedAgentsCatalogue {
            digest: catalogue.digest,
            max_concurrent: catalogue.max_concurrent,
            approved_names: catalogue.definitions.into_keys().collect(),
        },
        None => ValidatedAgentsCatalogue::empty_unconfigured(),
    })
}

impl Catalogue {
    fn decode(bytes: &[u8]) -> Result<Self, RuntimeError> {
        if bytes.len() > MAX_CATALOGUE_BYTES {
            return Err("AGENT_CATALOGUE_LIMIT".into());
        }
        let raw: RawCatalogue =
            serde_json::from_slice(bytes).map_err(|_| "AGENT_CATALOGUE_INVALID")?;
        if raw.version != 1
            || !(1..=MAX_CONCURRENT).contains(&raw.max_concurrent)
            || raw.definitions.len() > MAX_DEFINITIONS
        {
            return Err("AGENT_CATALOGUE_INVALID".into());
        }
        let mut definitions = BTreeMap::new();
        let mut assignments = std::collections::BTreeSet::new();
        for definition in raw.definitions {
            let arguments_bytes = definition.arguments.iter().map(|arg| arg.len()).sum::<usize>();
            if !definition.approved
                || !label(&definition.name)
                || !label(&definition.model)
                || !label(&definition.effort)
                || !valid_executable(&definition.executable)
                || definition.sha256.len() != 64
                || !definition
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                || definition.arguments.len() > 32
                || arguments_bytes > 16_384
                || !definition.arguments.iter().all(|arg| fixed_argument(arg))
                || !(1..=raw.max_concurrent).contains(&definition.max_concurrent)
            {
                return Err("AGENT_DEFINITION_INVALID".into());
            }
            if let Some(selection) = &definition.maintenance {
                let valid_adapter = definition.name.len() <= 64
                    && definition
                        .name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
                    && selection
                        .source_review
                        .valid(&definition.model, &definition.effort, &definition.arguments);
                if !agent_bridge_missions::valid_id("mis", &selection.mission_id)
                    || !agent_bridge_missions::valid_id("sub", &selection.subtask_id)
                    || definition.max_concurrent != 1
                    || !valid_adapter
                {
                    return Err("AGENT_MAINTENANCE_DEFINITION_INVALID".into());
                }
                if !assignments.insert((selection.mission_id.clone(), selection.subtask_id.clone())) {
                    return Err("AGENT_MAINTENANCE_ASSIGNMENT_DUPLICATE".into());
                }
            }
            let name = definition.name.to_ascii_lowercase();
            if definitions.insert(name, definition).is_some() {
                return Err("AGENT_DEFINITION_DUPLICATE".into());
            }
        }
        Ok(Self {
            digest: hex::encode(Sha256::digest(bytes)),
            max_concurrent: raw.max_concurrent,
            definitions,
        })
    }

    fn load(settings: &Path) -> Result<Option<Self>, RuntimeError> {
        // A missing opt-in file preserves the historical workstation startup.
        // A present link or unsafe file is never treated as an empty catalogue.
        match std::fs::symlink_metadata(settings.join("agents.json")) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("AGENT_CATALOGUE_UNAVAILABLE".into()),
            Ok(_) => {}
        }
        match agent_bridge_lifecycle::read_operator_setting(settings, "agents.json") {
            Ok(bytes) => Self::decode(&bytes).map(Some),
            Err(_) => Err("AGENT_CATALOGUE_UNAVAILABLE".into()),
        }
    }

    fn verify_unchanged(&self, settings: &Path) -> Result<(), RuntimeError> {
        let current = Self::load(settings)?.ok_or("AGENT_CATALOGUE_CHANGED")?;
        if current.digest != self.digest {
            return Err("AGENT_CATALOGUE_CHANGED".into());
        }
        Ok(())
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::owned_children::OwnedChild;
    use crate::windows_tools::bundle;
    use agent_bridge_lifecycle::workspace_access::PinnedProjectDirectory;
    use std::ffi::OsString;
    use std::fs::File;
    use std::io::Read;

    const IMAGE_LIMIT: u64 = 512 * 1024 * 1024;

    pub(super) struct Image {
        path: PathBuf,
        file: File,
        identity: String,
        _parent: PinnedProjectDirectory,
    }

    fn path_key(path: &Path) -> String {
        path.to_string_lossy().replace('/', "\\").to_ascii_lowercase()
    }

    impl Image {
        pub(super) fn open(
            definition: &Definition,
            workspace: &Path,
            settings: &Path,
        ) -> Result<Self, RuntimeError> {
            let path = bundle::ordinary(&definition.executable)?;
            if !valid_executable(&path) {
                return Err("AGENT_EXECUTABLE_REFUSED".into());
            }
            // No approved executable may be an agent-writable workspace file
            // or an operator-state file. Hold the real parent across launch.
            let key = path_key(&path);
            for root in [workspace, settings] {
                let root = path_key(&bundle::ordinary(root)?);
                if key == root || key.starts_with(&(root.trim_end_matches('\\').to_owned() + "\\")) {
                    return Err("AGENT_EXECUTABLE_SCOPE_REFUSED".into());
                }
            }
            let parent = PinnedProjectDirectory::open(path.parent().ok_or("AGENT_IMAGE_PARENT")?)?;
            let mut file = bundle::pin(&path, false)?;
            let identity = agent_bridge_core::physical_file_identity(&file)?;
            let size = file.metadata()?.len();
            if size == 0 || size > IMAGE_LIMIT {
                return Err("AGENT_IMAGE_SIZE".into());
            }
            let mut digest = Sha256::new();
            let mut bytes = 0u64;
            let mut buffer = [0u8; 65536];
            loop {
                let count = file.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                bytes += count as u64;
                if bytes > IMAGE_LIMIT {
                    return Err("AGENT_IMAGE_SIZE".into());
                }
                digest.update(&buffer[..count]);
            }
            if bytes != size || hex::encode(digest.finalize()) != definition.sha256 {
                return Err("AGENT_EXECUTABLE_PIN_CHANGED".into());
            }
            let image = Self {
                path,
                file,
                identity,
                _parent: parent,
            };
            image.verify()?;
            Ok(image)
        }

        fn verify(&self) -> Result<(), RuntimeError> {
            if agent_bridge_core::physical_file_identity(&self.file)? != self.identity
                || agent_bridge_core::physical_file_identity(&bundle::pin(&self.path, false)?)?
                    != self.identity
            {
                return Err("AGENT_EXECUTABLE_PIN_CHANGED".into());
            }
            Ok(())
        }
    }

    pub(super) struct Running {
        pub(super) child: OwnedChild,
        _image: Image,
        _workspace: PinnedProjectDirectory,
        review_directories: codex_review::windows::Directories,
        binary: codex_review::BinaryIdentity,
    }

    pub(super) struct PreparedReview {
        image: Image,
        project: PinnedProjectDirectory,
        review_directories: codex_review::windows::Directories,
        binary: codex_review::BinaryIdentity,
        argv: Vec<OsString>,
        approved: Catalogue,
    }

    impl PreparedReview {
        pub(super) fn prepare(
            definition: &Definition,
            workspace: &Path,
            settings: &Path,
        ) -> Result<Self, RuntimeError> {
            if definition.maintenance.is_none() {
                return Err("AGENT_ADAPTER_UNQUALIFIED".into());
            }
            // Reuse the verified interactive account check; no elevated,
            // SYSTEM or unevaluable token is eligible to start an agent.
            let _ = agent_bridge_lifecycle::private_directory_sddl()?;
            // Signature verification and pinning must not carry a revoked
            // definition into spawn; keep the same catalogue bytes and assignment.
            let approved = Catalogue::load(settings)?.ok_or("AGENT_CATALOGUE_CHANGED")?;
            if approved.definitions.get(&definition.name.to_ascii_lowercase()) != Some(definition) {
                return Err("AGENT_CATALOGUE_CHANGED".into());
            }
            let workspace = bundle::ordinary(workspace)?;
            let project = PinnedProjectDirectory::open(&workspace)?;
            let image = Image::open(definition, &workspace, settings)?;
            image.verify()?;
            let binary = Running::verify_codex(definition, &image)?;
            let review_directories =
                codex_review::windows::directories(settings, &definition.name, false)?;
            let argv: Vec<OsString> =
                codex_review::arguments(&definition.model, &definition.effort);
            Ok(Self { image, project, review_directories, binary, argv, approved })
        }

        pub(super) fn verify(&self, settings: &Path) -> Result<(), RuntimeError> {
            self.approved.verify_unchanged(settings)?;
            self.image.verify()
        }

        // All expensive signature and source qualification precedes the final
        // admission gate. This consumes the very same pinned executable.
        pub(super) fn spawn(self) -> Result<Running, RuntimeError> {
            let Self { image, project, review_directories, binary, argv, .. } = self;
            let child = OwnedChild::spawn_with_environment(
                &image.path,
                &argv,
                review_directories.cwd.as_path(),
                &review_directories.environment,
            )
            .map_err(|_| "AGENT_PROCESS_START_FAILED")?;
            Ok(Running {
                child,
                _image: image,
                _workspace: project,
                review_directories,
                binary,
            })
        }

    }

    impl Running {
        pub(super) fn approved_codex_review(
            definition: &Definition,
            workspace: &Path,
            settings: &Path,
        ) -> Result<(), RuntimeError> {
            if definition.maintenance.is_none() {
                return Err("AGENT_ADAPTER_UNQUALIFIED".into());
            }
            let image = Image::open(definition, workspace, settings)?;
            Self::verify_codex(definition, &image)?;
            let _ = codex_review::windows::directories(settings, &definition.name, false)?;
            Ok(())
        }

        pub(super) fn review_protocol(
            &self,
            definition: &Definition,
            sources: Vec<codex_review::Source>,
        ) -> codex_review::Protocol {
            // Directories already validated Unicode before spawn. Never
            // abandon a successfully created Job because of a later parse.
            codex_review::Protocol::new(
                &definition.model,
                &definition.effort,
                self.review_directories.home.to_string_lossy().into_owned(),
                self.review_directories.cwd.to_string_lossy().into_owned(),
                sources,
                self.binary.clone(),
            )
        }

        pub(super) fn verify_codex(
            definition: &Definition,
            image: &Image,
        ) -> Result<codex_review::BinaryIdentity, RuntimeError> {
            #[cfg(not(test))]
            codex_release::windows::qualify(&image.path, &image.file)?;
            #[cfg(test)]
            {
                let expected = bundle::ordinary(&crate::test_process_fixture::program())?;
                if !image.path.eq(&expected)
                    || agent_bridge_core::physical_file_identity(&bundle::pin(&expected, false)?)?
                        != image.identity
                {
                    return Err("AGENT_ADAPTER_UNQUALIFIED".into());
                }
            }
            image.verify()?;
            Ok(codex_review::BinaryIdentity {
                // Image::open compared the complete pinned file to this exact digest.
                binary_sha256: Some(definition.sha256.clone()),
                fixture: cfg!(test),
            })
        }

        pub(super) fn request_stop(&mut self) -> Result<(), RuntimeError> {
            self.child.terminate().map_err(|_| "AGENT_STOP_UNCONFIRMED".into())
        }
    }
}

#[derive(Default)]
struct State {
    closed: bool,
    cleanup_pending: bool,
}

pub(crate) struct LocalAgentManager {
    catalogue: Catalogue,
    settings: PathBuf,
    workspace: PathBuf,
    state: Mutex<State>,
    #[cfg(windows)]
    maintenance: std::sync::OnceLock<Arc<maintenance::Engine>>,
}

impl LocalAgentManager {
    pub(crate) fn load(settings: &Path, workspace: &Path) -> Result<Option<Arc<Self>>, RuntimeError> {
        let Some(catalogue) = Catalogue::load(settings)? else {
            return Ok(None);
        };
        Ok(Some(Arc::new(Self {
            catalogue,
            settings: settings.to_owned(),
            workspace: workspace.to_owned(),
            state: Mutex::new(State::default()),
            #[cfg(windows)]
            maintenance: std::sync::OnceLock::new(),
        })))
    }

    pub(crate) fn codex_review_seal(&self) -> Option<&str> {
        self.catalogue
            .definitions
            .values()
            .any(|definition| definition.maintenance.is_some())
            .then_some(self.catalogue.digest.as_str())
    }

    #[cfg(test)]
    pub(crate) fn catalogue_seal(settings: &Path) -> Result<String, RuntimeError> {
        let catalogue = Catalogue::load(settings)?.ok_or("AGENT_CATALOGUE_UNAVAILABLE")?;
        if !catalogue
            .definitions
            .values()
            .any(|definition| definition.maintenance.is_some())
        {
            return Err("AGENT_MAINTENANCE_DEFINITION_REQUIRED".into());
        }
        Ok(catalogue.digest)
    }

    #[cfg(all(windows, test))]
    pub(crate) fn set_maintenance_paused(&self, paused: bool) {
        if let Some(engine) = self.maintenance.get() {
            engine.pause.store(paused, std::sync::atomic::Ordering::Release);
        }
    }

    #[cfg(all(windows, test))]
    pub(crate) fn assert_contended_maintenance_stop(&self, id: &str) {
        self.maintenance.get().unwrap().assert_contended_stop(id);
    }

    #[cfg(all(windows, test))]
    pub(crate) fn pause_after_source_chunk(&self, paused: bool) {
        if let Some(engine) = self.maintenance.get() {
            engine.pause_source_after_chunk.store(paused, std::sync::atomic::Ordering::Release);
        }
    }
    #[cfg(all(windows, test))]
    pub(crate) fn source_bytes_written(&self) -> usize {
        self.maintenance.get().map(|engine| engine.source_bytes.load(std::sync::atomic::Ordering::Acquire)).unwrap_or(0)
    }

    pub(crate) fn enable_maintenance(
        &self,
        seal: &str,
        database: crate::runtime::SharedCoreDatabase,
        audit: Arc<crate::request_audit::RequestAudit>,
        effects: crate::operation_admission::OperationAdmission,
        authority: ReviewAuthority,
    ) -> Result<(), RuntimeError> {
        if self.catalogue.digest != seal {
            return Err("AGENT_CATALOGUE_CHANGED".into());
        }
        self.catalogue.verify_unchanged(&self.settings)?;
        #[cfg(windows)]
        {
            // Attaching the supervisor grants no executable admission. The
            // selected definition is checked at prepare/start and repinned
            // immediately before spawn; unavailable optional binaries must
            // not prevent the workstation or another definition from starting.
            if self.codex_review_seal().is_none() {
                return Ok(());
            }
            let engine = maintenance::Engine::new(
                &self.settings,
                &self.workspace,
                seal,
                self.catalogue.max_concurrent,
                database,
                audit,
                effects,
                authority,
            )?;
            self.maintenance
                .set(engine)
                .map_err(|_| "AGENT_MANAGER_ALREADY_ENABLED")?;
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = (database, audit, effects, authority);
            Ok(()) // Optional review adapter stays unavailable on this platform.
        }
    }

    /// Native operator and the explicitly approved in-process scheduler.
    pub(crate) fn command(&self, profile: &ProfileControl, payload: Value) -> Result<Value, RuntimeError> {
        let fields = payload.as_object().ok_or("AGENT_ARGUMENTS_REFUSED")?;
        let action = fields
            .get("action")
            .and_then(Value::as_str)
            .ok_or("AGENT_ACTION_INVALID")?;
        let expected: &[&str] = match action {
            "status" | "stop_all" => &["action"],
            "prepare" => &["action", "definition", "if_revision"],
            "attach" | "start" => &["action", "definition"],
            "stop" => &["action", "definition", "run_id"],
            _ => return Err("AGENT_ACTION_INVALID".into()),
        };
        if fields.len() != expected.len() || fields.keys().any(|key| !expected.contains(&key.as_str())) {
            return Err("AGENT_ARGUMENTS_REFUSED".into());
        }
        if action == "status" {
            return Ok(self.snapshot(*profile.read()?));
        }
        // Reduction must not wait for the profile read gate. Ordinary
        // prepare/attach still hold it; start captures a ticket then releases
        // it during expensive qualification, reacquiring at final admission.
        let active = if matches!(action, "stop" | "stop_all") { None } else { Some(profile.read()?) };
        if active.as_ref().is_some_and(|p| rank(**p) < rank(DesktopProfile::FullControl)) {
            return Err("AGENT_PROFILE_REFUSED".into());
        }
        #[cfg(windows)]
        {
            if action == "stop_all" {
                self.emergency_stop()?;
                return Ok(json!({ "status": "stopped" }));
            }
            let name = fields
                .get("definition")
                .and_then(Value::as_str)
                .filter(|name| label(name))
                .ok_or("AGENT_DEFINITION_UNKNOWN")?
                .to_ascii_lowercase();
            let definition = self
                .catalogue
                .definitions
                .get(&name)
                .ok_or("AGENT_DEFINITION_UNKNOWN")?;
            let revision = fields
                .get("if_revision")
                .and_then(Value::as_i64)
                .filter(|r| (1..=9_007_199_254_740_991).contains(r));
            let run_id = fields.get("run_id").and_then(Value::as_str).filter(|id| {
                id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            });
            if action == "prepare" && revision.is_none() || action == "stop" && run_id.is_none() {
                return Err("AGENT_ARGUMENTS_REFUSED".into());
            }
            if definition.maintenance.is_none() {
                return Err("AGENT_ADAPTER_UNQUALIFIED".into());
            }
            let engine = self
                .maintenance
                .get()
                .ok_or("AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED")?;
            if action == "start" {
                let authority = profile.review_authority();
                let admission = ReviewAdmission::new(authority.clone(), authority.stamp(),
                    **active.as_ref().ok_or("AGENT_PROFILE_REFUSED")?,
                    std::time::Instant::now() + std::time::Duration::from_secs(120), None);
                drop(active);
                return engine.start(&name, definition, admission);
            }
            engine.command(action, &name, definition, revision, run_id)
        }
        #[cfg(not(windows))]
        Err("AGENT_PLATFORM_UNQUALIFIED".into())
    }

    // Only an internal scheduler ticket can reach this path. Native JSON
    // keeps exactly its previous accepted fields and cannot forge a ticket.
    pub(crate) fn start_scheduled(&self, name: &str, admission: ReviewAdmission) -> Result<Value, RuntimeError> {
        #[cfg(windows)]
        {
            let name = name.to_ascii_lowercase();
            let definition = self.catalogue.definitions.get(&name).ok_or("AGENT_DEFINITION_UNKNOWN")?;
            self.maintenance.get().ok_or("AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED")?
                .start(&name, definition, admission)
        }
        #[cfg(not(windows))]
        { let _ = (name, admission); Err("AGENT_PLATFORM_UNQUALIFIED".into()) }
    }

    pub(crate) fn emergency_stop(&self) -> Result<(), RuntimeError> {
        #[cfg(windows)]
        if let Some(engine) = self.maintenance.get() {
            return engine.emergency_stop();
        }
        // Without a bound Core authority this native request cannot attest
        // a durable global stop. The scheduler's own stop remains available.
        Err("AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED".into())
    }

    pub(crate) fn reduction_targets(&self) -> Vec<(String, String)> {
        #[cfg(windows)]
        if let Some(engine) = self.maintenance.get() {
            return engine.reduction_targets();
        }
        Vec::new()
    }

    pub(crate) fn stop_selected_run(&self, id: &str) -> RunReduction {
        #[cfg(windows)]
        if let Some(engine) = self.maintenance.get() {
            return engine.stop_selected_run(id);
        }
        let _ = id;
        RunReduction::Refused
    }

    pub(crate) fn owner(self: &Arc<Self>) -> ProviderOwner {
        let revoke = self.clone();
        let shutdown = self.clone();
        ProviderOwner::new(
            Arc::new(move || revoke.stop_all(false)),
            Arc::new(move || shutdown.stop_all(true)),
        )
    }

    pub(crate) fn stop_all(&self, final_shutdown: bool) -> Result<(), RuntimeError> {
        // Never acquire the profile lock: this may run during revocation.
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.closed |= final_shutdown;
        state.cleanup_pending = true;
        #[cfg(windows)]
        if let Some(engine) = self.maintenance.get() {
            engine.stop_all(final_shutdown)?;
        }
        state.cleanup_pending = false;
        Ok(())
    }

    pub(crate) fn snapshot(&self, active: DesktopProfile) -> Value {
        let Ok(state) = self.state.lock() else {
            return json!({ "available": false, "reason": "AGENT_MANAGER_UNAVAILABLE" });
        };
        let definitions: Vec<_> = self
            .catalogue
            .definitions
            .values()
            .map(|definition| {
                json!({
                    "name": definition.name,
                    "model": definition.model,
                    "effort": definition.effort,
                    "max_concurrent": definition.max_concurrent,
                    "adapter": definition.adapter()
                })
            })
            .collect();
        let catalogue_current = self.catalogue.verify_unchanged(&self.settings).is_ok();
        let mut snapshot = json!({
            "available": !state.closed && catalogue_current,
            "catalogue_current": catalogue_current,
            "pin_validation": "not_checked",
            "minimum_profile": "full-control",
            "profile_allows_start": rank(active) >= rank(DesktopProfile::FullControl),
            "launch_available": false,
            "launch_reason": if !cfg!(windows) && self.codex_review_seal().is_some() {
                "AGENT_PLATFORM_UNQUALIFIED"
            } else {
                "AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED"
            },
            "launch_validation": "on_use",
            "max_concurrent": self.catalogue.max_concurrent,
            "cleanup_pending": state.cleanup_pending,
            "definitions": definitions,
            "running": []
        });
        drop(state);
        #[cfg(windows)]
        if let Some(engine) = self.maintenance.get() {
            let view = engine.view(&self.catalogue.definitions);
            // Availability is supervisor/profile eligibility, not a
            // qualification of any executable or its next handshake.
            snapshot["launch_available"] = json!(
                catalogue_current
                    && view["available"] == true
                    && view["cleanup_pending"] != true
                    && view["emergency_stop"] == false
                    && view["stop_state_available"] == true
                    && rank(active) >= rank(DesktopProfile::FullControl)
            );
            snapshot["launch_reason"] = if snapshot["launch_available"] == true {
                Value::Null
            } else {
                json!("AGENT_LIVE_ADMISSION_REFUSED")
            };
            snapshot["cleanup_pending"] = json!(
                snapshot["cleanup_pending"] == true || view["cleanup_pending"] == true
            );
            snapshot["running"] = view["running"].clone();
            snapshot["maintenance"] = view;
        }
        snapshot
    }
}

/// Local-only provisioning, deliberately no sign-in or credential reading.
pub(crate) fn initialize_review_home(settings: &Path, name: &str) -> Result<Value, RuntimeError> {
    let catalogue = Catalogue::load(settings)?.ok_or("AGENT_CATALOGUE_UNAVAILABLE")?;
    let definition = catalogue
        .definitions
        .get(name)
        .ok_or("AGENT_DEFINITION_UNKNOWN")?;
    if definition.name != name || definition.maintenance.is_none() {
        return Err("AGENT_CODEX_DEFINITION_REQUIRED".into());
    }
    #[cfg(windows)]
    {
        let dirs = codex_review::windows::directories(settings, name, true)?;
        Ok(json!({
            "codex_home": dirs.home,
            "working_directory": dirs.cwd,
            "status": "dedicated_home_provisioned",
            "login_required": true
        }))
    }
    #[cfg(not(windows))]
    Err("AGENT_PLATFORM_UNQUALIFIED".into())
}

pub(crate) fn validate_local(settings: &Path, workspace: &Path) -> Result<Value, RuntimeError> {
    let manager =
        LocalAgentManager::load(settings, workspace)?.ok_or("AGENT_CATALOGUE_UNAVAILABLE")?;
    #[cfg(windows)]
    let qualified = {
        let mut qualified = Vec::new();
        for definition in manager.catalogue.definitions.values() {
            // Validate, then release the temporary handles. Start must repin
            // and verify the signature again; this is not a launch ticket.
            let image = windows::Image::open(definition, &manager.workspace, &manager.settings)
                .map_err(|_| "AGENT_EXECUTABLE_QUALIFICATION_FAILED")?;
            if definition.maintenance.is_some() {
                let _ = agent_bridge_lifecycle::private_directory_sddl()?;
                let binary = windows::Running::verify_codex(definition, &image)?;
                qualified.push(json!({
                    "definition": definition.name,
                    "binary_sha256": binary.binary_sha256,
                    "fixture": binary.fixture,
                    "authenticode": if binary.fixture { "not_checked" } else { "passed" },
                    "handshake": "not_checked"
                }));
            }
        }
        qualified
    };
    #[cfg(not(windows))]
    if !manager.catalogue.definitions.is_empty() {
        return Err("AGENT_PLATFORM_UNQUALIFIED".into());
    }
    manager.catalogue.verify_unchanged(settings)?;
    let snapshot = manager.snapshot(DesktopProfile::ReadOnly);
    if snapshot["catalogue_current"] != true {
        return Err("AGENT_CATALOGUE_CHANGED".into());
    }
    #[cfg(windows)]
    let snapshot = {
        let mut snapshot = snapshot;
        snapshot["pin_validation"] = json!("passed");
        snapshot["codex_binary_validation"] = json!(qualified);
        snapshot
    };
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Root(PathBuf);
    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn root() -> Root {
        let path = crate::test_state_base().join(format!(
            "local-agents-{}",
            agent_bridge_missions::operator::random_token_hex(16)
        ));
        std::fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::create_dir(path.join("workspace")).unwrap();
        agent_bridge_lifecycle::initialize_operator_settings(&path.join("settings")).unwrap();
        Root(path)
    }

    fn definition(name: &str, path: &Path, pin: &str, args: Vec<String>) -> Value {
        json!({
            "name": name,
            "approved": true,
            "executable": path,
            "sha256": pin,
            "arguments": args,
            "model": "fixture-model",
            "effort": "high",
            "max_concurrent": 1
        })
    }

    fn example_definition() -> Value {
        #[cfg(windows)]
        let path = Path::new(r"C:\approved\agent.exe");
        #[cfg(not(windows))]
        let path = Path::new("/approved/agent");
        definition(
            "agent",
            path,
            &"01".repeat(32),
            vec!["--model".into(), "fixture-model".into()],
        )
    }

    fn catalogue(definitions: Vec<Value>, limit: usize) -> Value {
        json!({
            "version": 1,
            "max_concurrent": limit,
            "definitions": definitions
        })
    }

    fn decode(value: &Value) -> Result<Catalogue, RuntimeError> {
        Catalogue::decode(&serde_json::to_vec(value).unwrap())
    }

    fn store(root: &Root, value: &Value) {
        crate::write_private(
            root.0.join("settings/agents.json"),
            serde_json::to_vec(value).unwrap(),
        );
    }

    #[test]
    fn catalogue_refuses_unapproved_duplicates_limits_and_unsafe_arguments() {
        let good = example_definition();
        assert!(decode(&catalogue(vec![good.clone()], 1)).is_ok());
        let mut duplicate = good.clone();
        duplicate["name"] = json!("AGENT");
        assert!(decode(&catalogue(vec![good.clone(), duplicate], 2)).is_err());
        assert!(decode(&catalogue(vec![good.clone()], 0)).is_err());
        assert!(decode(&catalogue(vec![good.clone()], 17)).is_err());
        for (key, value) in [
            ("approved", json!(false)),
            ("sha256", json!("bad")),
            ("max_concurrent", json!(2)),
            ("executable", json!("relative.exe")),
            ("arguments", json!(["https://example.invalid"])),
            ("arguments", json!(["--context-handle", "synthetic"])),
            ("arguments", json!(["--password", "synthetic"])),
            ("arguments", json!(["{{dynamic}}"])),
            ("name", json!("ctx_synthetic")),
            ("command", json!("not an allowed field")),
        ] {
            let mut invalid = good.clone();
            invalid[key] = value;
            assert!(decode(&catalogue(vec![invalid], 1)).is_err(), "{key}");
        }
    }

    #[test]
    fn private_catalogue_requires_explicit_creation_and_refuses_drift() {
        let root = root();
        let settings = root.0.join("settings");
        let workspace = root.0.join("workspace");
        assert!(LocalAgentManager::load(&settings, &workspace).unwrap().is_none());
        agent_bridge_lifecycle::initialize_agent_settings(&settings).unwrap();
        assert!(agent_bridge_lifecycle::initialize_agent_settings(&settings).is_err());
        let manager = LocalAgentManager::load(&settings, &workspace).unwrap().unwrap();
        let before = manager.snapshot(DesktopProfile::FullControl);
        assert_eq!(before["max_concurrent"], 1);
        assert_eq!(before["launch_available"], false);
        assert_eq!(before["catalogue_current"], true);
        store(&root, &catalogue(vec![], 2));
        let after = manager.snapshot(DesktopProfile::FullControl);
        assert_eq!(after["catalogue_current"], false);
        assert_eq!(after["available"], false);
        assert_eq!(after["max_concurrent"], 1);
    }
}
