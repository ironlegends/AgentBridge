//! Project-scoped Git change review, diff redaction, private-ref checkpoints,
//! guarded restore, and profile-gated stage/commit/push/PR operations.

use agent_bridge_desktop::{DesktopConfig, DesktopFiles, DesktopProfile, GitRestoreCreatedParents, GitRestoreState, GIT_RESTORE_EXISTING_MUTATIONS_SUPPORTED};
use sha2::{Digest, Sha256};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, Metadata, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod diff_presentation;
pub use diff_presentation::{is_sensitive_diff_path, redact_diff_text};
use diff_presentation::{
    decode_git_diff_stdout, format_untracked_diff_bytes, present_diff_response,
    sensitive_diff_response,
};

const MAX_CHANGES: usize = 200;
const MAX_CHECKPOINTS: usize = 25;
const MAX_DIFF_BYTES: usize = 64 * 1024;
const MAX_BLOB_BYTES: usize = 16 * 1024 * 1024;
const MAX_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_PATH_BYTES: usize = 4096;
const MAX_COMMIT_MSG_BYTES: usize = 4096;
const MAX_PR_TITLE_BYTES: usize = 256;
const MAX_PR_BODY_BYTES: usize = 16 * 1024;
const MAX_ATTRIBUTION_ENTRIES: usize = 256;
const CHECKPOINT_REF_PREFIX: &str = "refs/agent-bridge/checkpoints/";
const LOCAL_COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
const NETWORK_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub details: Option<Value>,
}

impl GitError {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn to_response_value(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("error".to_owned(), json!(self.code));
        obj.insert("message".to_owned(), json!(self.message));
        if let Some(details) = &self.details {
            obj.insert("details".to_owned(), details.clone());
        }
        Value::Object(obj)
    }
}

impl std::fmt::Display for GitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for GitError {}

pub fn require_write_profile(profile: DesktopProfile) -> Result<(), GitError> {
    if matches!(
        profile,
        DesktopProfile::WorkspaceWrite | DesktopProfile::FullControl | DesktopProfile::FullyUnlocked
    ) {
        Ok(())
    } else {
        Err(GitError::new(
            403,
            "WRITE_PROFILE_REQUIRED",
            "This Git write action requires Workspace Write or higher.",
        ))
    }
}

pub fn can_write_profile(profile: DesktopProfile) -> bool {
    require_write_profile(profile).is_ok()
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileAttribution {
    pub session_id: String,
    pub provider: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mission_id: Option<String>,
    pub tool_name: String,
    pub updated_at: String,
}

#[derive(Default)]
struct TrackerState {
    project: Option<PathBuf>,
    entries: HashMap<String, FileAttribution>,
    order: VecDeque<String>,
    checkpointed_sessions: HashSet<String>,
}

#[derive(Default)]
pub struct GitActivityTracker {
    state: Mutex<TrackerState>,
}

impl std::fmt::Debug for GitActivityTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitActivityTracker").finish()
    }
}

impl GitActivityTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bind_project(&self, project: PathBuf, _profile: Option<Arc<RwLock<DesktopProfile>>>) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.project.as_ref() != Some(&project) {
            guard.entries.clear();
            guard.order.clear();
            guard.checkpointed_sessions.clear();
        }
        guard.project = Some(project);
    }

    // Called at the authorized file handler's first filesystem effect, not
    // from a raw request frame. The lock serializes competing first effects.
    pub fn maybe_pre_agent_checkpoint(&self, session_key: &str, tool_name: &str, workspace: &Path) -> Result<(), GitError> {
        let mut guard = self.state.lock().map_err(|_| unsafe_repo())?;
        let Some(project) = guard.project.as_ref() else { return Ok(()); };
        if !is_mutating_workspace_tool(tool_name) || session_key.is_empty() {
            return Err(GitError::new(409, "CHECKPOINT_SESSION_UNAVAILABLE", "No admitted checkpoint session."));
        }
        if fs::canonicalize(workspace).map_err(|_| unsafe_repo())? != fs::canonicalize(project).map_err(|_| unsafe_repo())? {
            // This hook is only for the selected Git project. A separately
            // authorized root is not implicitly enrolled in Git checkpoints.
            return Ok(());
        }
        match fs::symlink_metadata(project.join(".git")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(unsafe_repo()),
            Ok(_) => {}
        }
        if guard.checkpointed_sessions.contains(session_key) { return Ok(()); }
        if guard.checkpointed_sessions.len() >= MAX_ATTRIBUTION_ENTRIES {
            return Err(GitError::new(429, "CHECKPOINT_SESSION_LIMIT", "Checkpoint session capacity reached."));
        }
        // The live profile guard is held by the real dispatch, so do not
        // recursively acquire its RwLock or infer authority from a saved mode.
        let repo = ApprovedProject::open(project)?;
        create_checkpoint_internal(&repo, Some(&format!("Before {tool_name}")), "pre-agent", Some(session_key), None)?;
        guard.checkpointed_sessions.insert(session_key.to_owned());
        Ok(())
    }

    pub(crate) fn has_checkpoint(&self, session_key: &str) -> bool {
        self.state.lock().map(|state| state.checkpointed_sessions.contains(session_key)).unwrap_or(true)
    }

    pub(crate) fn forget_session(&self, session_key: &str) {
        if let Ok(mut state) = self.state.lock() { state.checkpointed_sessions.remove(session_key); }
    }

    pub fn record_tool_success(
        &self,
        tool_name: &str,
        arguments: &Value,
        session_id: Option<&str>,
        provider: Option<&str>,
        context_id: Option<&str>,
        mission_id: Option<&str>,
    ) {
        if !is_mutating_workspace_tool(tool_name) {
            return;
        }
        let Some(session_id) = session_id.filter(|s| !s.is_empty()) else {
            return;
        };
        let provider = provider.filter(|s| !s.is_empty()).unwrap_or("local");
        let paths = extract_tool_paths(tool_name, arguments);
        if paths.is_empty() {
            return;
        }
        let updated_at = agent_bridge_missions::operator::utc_timestamp(SystemTime::now());
        let attribution = FileAttribution {
            session_id: session_id.to_owned(),
            provider: provider.to_owned(),
            context_id: context_id.map(str::to_owned),
            mission_id: mission_id.map(str::to_owned),
            tool_name: tool_name.to_owned(),
            updated_at,
        };
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for rel in paths {
            if guard.entries.contains_key(&rel) {
                guard.order.retain(|item| item != &rel);
            } else if guard.entries.len() >= MAX_ATTRIBUTION_ENTRIES {
                if let Some(oldest) = guard.order.pop_front() {
                    guard.entries.remove(&oldest);
                }
            }
            guard.entries.insert(rel.clone(), attribution.clone());
            guard.order.push_back(rel);
        }
    }

    pub fn snapshot(&self) -> HashMap<String, FileAttribution> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .clone()
    }
}

pub fn is_mutating_workspace_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "desktop_write_file" | "desktop_edit_file" | "desktop_move_file" | "desktop_create_directory"
    )
}

fn extract_tool_paths(tool_name: &str, arguments: &Value) -> Vec<String> {
    let Some(obj) = arguments.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let keys: &[&str] = if tool_name == "desktop_move_file" {
        &["source", "destination"]
    } else {
        &["path"]
    };
    for key in keys {
        if let Some(raw) = obj.get(*key).and_then(Value::as_str) {
            if let Ok(rel) = normalize_relative_path(raw) {
                out.push(rel);
            }
        }
    }
    out
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckpointRecord {
    pub id: String,
    pub ref_name: String,
    pub commit_oid: String,
    pub tree_oid: String,
    pub kind: String,
    pub label: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_oid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mission_id: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ChangedFileEntry {
    pub path: String,
    pub index_status: String,
    pub worktree_status: String,
    pub staged: bool,
    pub unstaged: bool,
    pub untracked: bool,
    pub sensitive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribution: Option<FileAttribution>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RestoreAction {
    Restore,
    Create,
    Delete,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestoreFilePlan {
    pub path: String,
    pub action: RestoreAction,
}

struct ApprovedProject {
    root: PathBuf,
    canonical_root: PathBuf,
    admin: PathBuf,
    common: PathBuf,
    identity: Value,
    git_executable: PathBuf,
    // On Windows the handles deny directory deletion/rename for the operation.
    _pins: Vec<fs::File>,
    config_files: Vec<(PathBuf, fs::File, String)>,
    index_identity: std::cell::RefCell<Option<Value>>,
}

fn unsafe_repo() -> GitError {
    GitError::new(400, "GIT_UNSAFE_REPOSITORY", "Repository layout or Git configuration is unsupported or changed.")
}

fn physical_entry(path: &Path, directory: bool) -> Result<(fs::File, Value), GitError> {
    let md = fs::symlink_metadata(path).map_err(|_| unsafe_repo())?;
    if md.file_type().is_symlink() || is_reparse(&md) ||
        (if directory { !md.is_dir() } else { !md.is_file() }) { return Err(unsafe_repo()); }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(if directory { 3 } else { 7 })
            .custom_flags(0x0020_0000 | if directory { 0x0200_0000 } else { 0 });
    }
    let file = options.open(path).map_err(|_| unsafe_repo())?;
    let opened = file.metadata().map_err(|_| unsafe_repo())?;
    if is_reparse(&opened) || (if directory { !opened.is_dir() } else { !opened.is_file() }) {
        return Err(unsafe_repo());
    }
    #[cfg(windows)]
    let id = {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
        let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
            return Err(unsafe_repo());
        }
        let info = unsafe { info.assume_init() };
        if info.dwFileAttributes & 0x400 != 0 || (!directory && info.nNumberOfLinks != 1) {
            return Err(unsafe_repo());
        }
        json!([info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow])
    };
    #[cfg(unix)]
    let id = {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != md.dev() || opened.ino() != md.ino() || (!directory && opened.nlink() != 1) {
            return Err(unsafe_repo());
        }
        json!([opened.dev(), opened.ino()])
    };
    #[cfg(not(any(unix, windows)))]
    let id: Value = return Err(unsafe_repo());
    Ok((file, json!([fs::canonicalize(path).map_err(|_| unsafe_repo())?, id])))
}

fn optional_regular(path: &Path) -> Result<Option<Value>, GitError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(unsafe_repo()),
        Ok(_) => Ok(Some(physical_entry(path, false)?.1)),
    }
}

fn pointer_path(file: &Path, prefix: &str) -> Result<PathBuf, GitError> {
    let (handle, _) = physical_entry(file, false)?;
    let mut bytes = Vec::new();
    handle.take((MAX_PATH_BYTES + 1) as u64).read_to_end(&mut bytes).map_err(|_| unsafe_repo())?;
    if bytes.len() > MAX_PATH_BYTES { return Err(unsafe_repo()); }
    let text = std::str::from_utf8(&bytes).map_err(|_| unsafe_repo())?.trim_end_matches(['\r', '\n']);
    let text = text.strip_prefix(prefix).ok_or_else(unsafe_repo)?;
    if text.is_empty() || text.chars().any(char::is_control) { return Err(unsafe_repo()); }
    let path = file.parent().ok_or_else(unsafe_repo)?.join(text);
    // Resolve the conventional relative commondir pointer, but never follow
    // a symlink/reparse component, including in the backlink.
    let mut normal = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => { inspect_directory_chain(&normal)?; if !normal.pop() { return Err(unsafe_repo()); } }
            Component::CurDir => {},
            other => normal.push(other.as_os_str()),
        }
    }
    validate_project_path(&normal)
}

fn repository_layout(root: &Path) -> Result<(PathBuf, PathBuf, Value, Vec<fs::File>), GitError> {
    inspect_directory_chain(root)?;
    let (root_pin, root_id) = physical_entry(root, true)?;
    let dot = root.join(".git");
    let md = fs::symlink_metadata(&dot).map_err(|_| GitError::new(400, "GIT_NOT_REPOSITORY", "The selected workspace is not a Git repository."))?;
    if md.file_type().is_symlink() || is_reparse(&md) { return Err(unsafe_repo()); }
    let (admin, common, pointer) = if md.is_dir() {
        if optional_regular(&dot.join("commondir"))?.is_some() { return Err(unsafe_repo()); }
        (dot.clone(), dot.clone(), None)
    } else if md.is_file() {
        let admin = pointer_path(&dot, "gitdir: ")?;
        inspect_directory_chain(&admin)?;
        let common = pointer_path(&admin.join("commondir"), "")?;
        inspect_directory_chain(&common)?;
        let registrations = common.join("worktrees");
        inspect_directory_chain(&registrations)?;
        if fs::canonicalize(admin.parent().ok_or_else(unsafe_repo)?).map_err(|_| unsafe_repo())?
            != fs::canonicalize(&registrations).map_err(|_| unsafe_repo())? { return Err(unsafe_repo()); }
        let backlink = pointer_path(&admin.join("gitdir"), "")?;
        inspect_directory_chain(backlink.parent().ok_or_else(unsafe_repo)?)?;
        let back_id = physical_entry(&backlink, false)?.1;
        let dot_id = physical_entry(&dot, false)?.1;
        if back_id != dot_id || fs::canonicalize(&backlink).map_err(|_| unsafe_repo())? != fs::canonicalize(&dot).map_err(|_| unsafe_repo())? {
            return Err(unsafe_repo());
        }
        (admin, common, Some(dot_id))
    } else { return Err(unsafe_repo()); };
    inspect_directory_chain(&admin)?;
    inspect_directory_chain(&common)?;
    let (admin_pin, admin_id) = physical_entry(&admin, true)?;
    let (common_pin, common_id) = physical_entry(&common, true)?;
    inspect_directory_chain(&common.join("objects"))?;
    inspect_directory_chain(&common.join("objects/info"))?;
    inspect_directory_chain(&common.join("objects/pack"))?;
    optional_regular(&common.join("packed-refs"))?;
    if optional_regular(&common.join("objects/info/alternates"))?.is_some()
        || optional_regular(&common.join("objects/info/http-alternates"))?.is_some() {
        return Err(unsafe_repo());
    }
    optional_regular(&admin.join("index"))?;
    physical_entry(&admin.join("HEAD"), false)?;
    physical_entry(&common.join("config"), false)?;
    inspect_directory_chain(&common.join("refs"))?;
    let identity = json!({"root":root_id,"admin":admin_id,"common":common_id,"pointer":pointer});
    Ok((admin, common, identity, vec![root_pin, admin_pin, common_pin]))
}

// Qualify the existing writable administrative trees before Git uses them.
// Keep directory handles through each writing child (Windows denies rename or
// deletion of the opened directories). Missing optional trees are not created
// here: Git may create them beneath a qualified parent during the operation.
const MAX_ADMIN_DIRECTORIES: usize = 4096;
const MAX_ADMIN_ENTRIES: usize = 262_144;

fn pin_administration(admin: &Path, common: &Path) -> Result<Vec<fs::File>, GitError> {
    fn walk(path: &Path, objects: bool, depth: usize, entries: &mut usize,
            pins: &mut Vec<fs::File>) -> Result<(), GitError> {
        if depth > 64 || pins.len() >= MAX_ADMIN_DIRECTORIES { return Err(unsafe_repo()); }
        let md = match fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && depth == 0 => return Ok(()),
            Err(_) => return Err(unsafe_repo()),
            Ok(md) => md,
        };
        if !md.is_dir() || md.file_type().is_symlink() || is_reparse(&md) { return Err(unsafe_repo()); }
        let (pin, _) = physical_entry(path, true)?;
        pins.push(pin);
        for child in fs::read_dir(path).map_err(|_| unsafe_repo())? {
            *entries += 1;
            if *entries > MAX_ADMIN_ENTRIES { return Err(unsafe_repo()); }
            let child = child.map_err(|_| unsafe_repo())?;
            let md = child.metadata().map_err(|_| unsafe_repo())?;
            if md.file_type().is_symlink() || is_reparse(&md) { return Err(unsafe_repo()); }
            if md.is_dir() {
                walk(&child.path(), objects, depth + 1, entries, pins)?;
            } else if !md.is_file() {
                return Err(unsafe_repo());
            } else if !objects {
                // Ref/reflog/state files may be updated in place. Immutable
                // object files can legitimately be hard-linked by local clone.
                physical_entry(&child.path(), false)?;
            }
        }
        Ok(())
    }
    let mut pins = Vec::new();
    let mut entries = 0;
    let mut trees = BTreeSet::new();
    for root in [admin, common] {
        inspect_directory_chain(root)?;
        for name in ["refs", "logs", "rr-cache", "reftable", "rebase-apply", "rebase-merge", "sequencer"] {
            trees.insert(root.join(name));
        }
        // Git's mutable top-level files (including commit message/reflog
        // state) must not name an alias outside the approved administration.
        for name in ["HEAD", "index", "packed-refs", "ORIG_HEAD", "COMMIT_EDITMSG",
            "MERGE_HEAD", "MERGE_MSG", "MERGE_MODE", "MERGE_RR", "AUTO_MERGE",
            "CHERRY_PICK_HEAD", "REVERT_HEAD", "SQUASH_MSG", "FETCH_HEAD", "shallow"] {
            optional_regular(&root.join(name))?;
        }
    }
    if admin != common {
        // The reciprocal worktree registration lives below this parent.
        pins.push(physical_entry(&common.join("worktrees"), true)?.0);
    }
    walk(&common.join("objects"), true, 0, &mut entries, &mut pins)?;
    for path in trees { walk(&path, false, 0, &mut entries, &mut pins)?; }
    Ok(pins)
}

// Local repository configuration is data, not permission to launch a helper.
// Parse with Git's own config grammar, with includes disabled and no discovery.
fn allowed_config_key(key: &str) -> bool {
    matches!(key, "core.repositoryformatversion" | "core.filemode" | "core.bare" |
        "core.logallrefupdates" | "core.ignorecase" | "core.precomposeunicode" |
        "core.autocrlf" | "core.eol" | "core.safecrlf" | "core.symlinks" |
        "core.protectntfs" | "core.protecthfs" | "core.quotepath" | "core.longpaths" |
        "core.splitindex" | "core.untrackedcache" | "core.abbrev" | "core.checkstat" |
        "core.trustctime" | "core.fscache" | "core.sharedrepository" |
        "extensions.objectformat" | "extensions.worktreeconfig" | "extensions.refstorage" |
        "user.name" | "user.email" | "user.useconfigonly" | "commit.gpgsign" |
        "push.default" | "push.followtags" | "push.recursesubmodules" |
        "fetch.prune" | "fetch.prunetags" | "init.defaultbranch" |
        "diff.renames" | "status.renames" | "pull.rebase" | "pull.ff" |
        "gc.auto" | "maintenance.auto" | "rerere.enabled" | "rerere.autoupdate")
        || key.strip_prefix("remote.").and_then(|v| v.rsplit_once('.')).is_some_and(|(name, suffix)|
            validate_remote_name(name).is_ok() &&
            matches!(suffix, "url" | "pushurl" | "fetch" | "push" | "tagopt" | "mirror" | "prune"))
        || key.strip_prefix("branch.").and_then(|v| v.rsplit_once('.')).is_some_and(|(_, suffix)|
            matches!(suffix, "remote" | "merge" | "pushremote" | "rebase" | "description"))
}

fn clean_git_environment(cmd: &mut Command) {
    // Do not inherit repository/config/pathspec/trace/transport overrides.
    for (key, _) in std::env::vars_os() {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("GIT_") || matches!(upper.as_str(), "GCM_INTERACTIVE" | "SSH_ASKPASS" | "SSH_ASKPASS_REQUIRE") {
            cmd.env_remove(key);
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        let dirs = std::env::split_paths(&path).filter(|p| p.is_absolute()).collect::<Vec<_>>();
        if let Ok(path) = std::env::join_paths(dirs) { cmd.env("PATH", path); } else { cmd.env_remove("PATH"); }
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
        .env("GIT_NO_REPLACE_OBJECTS", "1").env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_LITERAL_PATHSPECS", "1").env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0").env("GCM_INTERACTIVE", "never")
        .env("SSH_ASKPASS_REQUIRE", "never");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
}

fn pin_config(path: &Path) -> Result<Option<(PathBuf, fs::File, String)>, GitError> {
    if optional_regular(path)?.is_none() { return Ok(None); }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1).custom_flags(0x0020_0000);
    }
    let file = options.open(path).map_err(|_| unsafe_repo())?;
    let md = file.metadata().map_err(|_| unsafe_repo())?;
    if !md.is_file() || is_reparse(&md) { return Err(unsafe_repo()); }
    let mut bytes = Vec::new();
    (&file).take((MAX_STDOUT_BYTES + 1) as u64).read_to_end(&mut bytes).map_err(|_| unsafe_repo())?;
    if bytes.len() > MAX_STDOUT_BYTES { return Err(unsafe_repo()); }
    Ok(Some((path.to_owned(), file, digest_bytes(&bytes))))
}

fn verify_config(executable: &Path, path: &Path) -> Result<(), GitError> {
    if optional_regular(path)?.is_none() { return Ok(()); }
    let mut cmd = Command::new(executable);
    clean_git_environment(&mut cmd);
    cmd.args(["config", "--no-includes", "--null", "--file"]).arg(path).arg("--list")
        .current_dir(clean_temp_base()).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let out = run_command_bounded(cmd, LOCAL_COMMAND_TIMEOUT, MAX_STDOUT_BYTES)?;
    if !out.status.success() { return Err(unsafe_repo()); }
    for record in out.stdout.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let record = std::str::from_utf8(record).map_err(|_| unsafe_repo())?;
        let (key, value) = record.split_once('\n').unwrap_or((record, ""));
        // Git's config listing preserves subsection case. Validate the actual
        // remote name before normalizing the key for the allowlist.
        if let Some((name, _)) = key.strip_prefix("remote.").and_then(|v| v.rsplit_once('.')) {
            validate_remote_name(name).map_err(|_| unsafe_repo())?;
        }
        let key = key.to_ascii_lowercase();
        if key == "extensions.worktreeconfig" && !matches!(value.to_ascii_lowercase().as_str(), "false" | "no" | "off" | "0") {
            // A missing config.worktree could become active after validation.
            // Conventional linked worktrees do not require this extension.
            return Err(unsafe_repo());
        }
        if key == "core.fsmonitor" && matches!(value.to_ascii_lowercase().as_str(), "false" | "no" | "off" | "0") { continue; }
        if key == "core.bare" && !matches!(value.to_ascii_lowercase().as_str(), "false" | "no" | "off" | "0") { return Err(unsafe_repo()); }
        if !allowed_config_key(&key) { return Err(unsafe_repo()); }
    }
    Ok(())
}

thread_local! {
    static EXPECTED_REPOSITORY: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

// Scope the displayed identity to the synchronous operator operation. Open
// compares it on the very ApprovedProject instance used by that operation.
pub fn with_repository_identity<T>(expected: &str, action: impl FnOnce() -> Result<T, GitError>) -> Result<T, GitError> {
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) { return Err(stale_repository()); }
    struct Reset(Option<String>);
    impl Drop for Reset { fn drop(&mut self) { EXPECTED_REPOSITORY.with(|slot| { slot.replace(self.0.take()); }); } }
    let _reset = Reset(EXPECTED_REPOSITORY.with(|slot| slot.replace(Some(expected.to_owned()))));
    action()
}

fn stale_repository() -> GitError {
    GitError::new(409, "GIT_REPOSITORY_CHANGED", "Repository changed. Refresh Changes before proceeding.")
}

impl ApprovedProject {
    fn open(project: &Path) -> Result<Self, GitError> {
        let root = validate_project_path(project)?;
        let (admin, common, identity, pins) = repository_layout(&root)?;
        let canonical_root = fs::canonicalize(&root).map_err(|_| unsafe_repo())?;
        let git_executable = external_executable("git", [&canonical_root, &admin, &common])?;
        // Refuse unsafe existing administrative descendants before repository
        // discovery. Writing subprocesses requalify and retain their own pins.
        let _administration = pin_administration(&admin, &common)?;
        let mut config_files = Vec::new();
        for path in [common.join("config"), admin.join("config.worktree")] {
            if let Some(pin) = pin_config(&path)? {
                verify_config(&git_executable, &path)?;
                config_files.push(pin);
            }
        }
        let index_identity = std::cell::RefCell::new(optional_regular(&admin.join("index"))?);
        let repo = Self { root, canonical_root, admin, common, identity, git_executable, _pins: pins, config_files, index_identity };
        let expected = EXPECTED_REPOSITORY.with(|slot| slot.borrow().clone());
        if let Some(expected) = expected {
            if repo.selection_identity()? != expected { return Err(stale_repository()); }
        }
        repo.verify_layout()?;
        let top = repo.run_git_read(&["rev-parse", "--show-toplevel"], None)?;
        let top = std::str::from_utf8(&top.stdout).map_err(|_| unsafe_repo())?.trim_end_matches(['\r', '\n']);
        if fs::canonicalize(top).map_err(|_| unsafe_repo())? != repo.canonical_root { return Err(unsafe_repo()); }
        Ok(repo)
    }

    fn selection_identity(&self) -> Result<String, GitError> {
        let index_path = self.admin.join("index");
        let index = optional_regular(&index_path)?;
        let index_hash = read_checkpoint_index(&index_path)?.as_deref().map(digest_bytes);
        let config_hashes: Vec<_> = self.config_files.iter().map(|(_, _, hash)| hash).collect();
        Ok(digest_bytes(&serde_json::to_vec(&json!([self.identity, index, index_hash, config_hashes])).map_err(|_| unsafe_repo())?))
    }

    fn verify_layout(&self) -> Result<(), GitError> {
        let (admin, common, identity, _pins) = repository_layout(&self.root)?;
        if admin != self.admin || common != self.common || identity != self.identity
            || optional_regular(&self.admin.join("index"))? != *self.index_identity.borrow() {
            return Err(stale_repository());
        }
        for path in [self.common.join("config"), self.admin.join("config.worktree")] {
            let pinned = self.config_files.iter().find(|(p, _, _)| p == &path);
            match (pinned, pin_config(&path)?) {
                (Some((_, _, expected)), Some((_, _, actual))) if *expected == actual => {},
                (None, None) => continue,
                _ => return Err(stale_repository()),
            }
        }
        Ok(())
    }

    fn roots(&self) -> [&Path; 3] { [&self.canonical_root, &self.admin, &self.common] }

    fn external_executable(&self, name: &str) -> Result<PathBuf, GitError> {
        external_executable(name, self.roots())
    }

    fn external_environment(&self, cmd: &mut Command) -> Result<(), GitError> {
        clean_git_environment(cmd);
        let roots = canonical_exclusion_roots(self.roots())?;
        if let Some(path) = std::env::var_os("PATH") {
            let dirs = std::env::split_paths(&path).filter(|p| p.is_absolute())
                .filter_map(|p| fs::canonicalize(p).ok())
                .filter(|p| roots.iter().all(|root| !within_path(p, root)))
                .collect::<Vec<_>>();
            cmd.env("PATH", std::env::join_paths(dirs).map_err(|_| unsafe_repo())?);
        }
        // Neither a Git credential exchange nor a PR needs verbose GH HTTP
        // tracing or an interactive terminal.
        cmd.env_remove("GH_DEBUG").env_remove("GH_FORCE_TTY").env_remove("GH_PAGER")
            .env("GH_PROMPT_DISABLED", "1");
        Ok(())
    }

    fn command(&self, hooks: &EmptyHooksDir, args: &[&str], index: Option<&Path>,
               credential: Option<&HttpsCredential>) -> Result<Command, GitError> {
        self.verify_layout()?;
        let mut cmd = Command::new(&self.git_executable);
        self.external_environment(&mut cmd)?;
        if matches!(args.first().copied(), Some("push" | "ls-remote")) {
            // For SSH transport, select an ordinary operator-installed image
            // outside the repository instead of letting Git resolve a local helper.
            if args.iter().any(|arg| arg.starts_with("ssh://") ||
                (!Path::new(arg).is_absolute() && !arg.contains("://") && arg.split_once(':').is_some_and(|(host, _)| host.contains('@')))) {
                let ssh = self.external_executable(if cfg!(windows) { "ssh.exe" } else { "ssh" })?;
                cmd.env("GIT_SSH", ssh).env("GIT_SSH_VARIANT", "ssh");
            }
        }
        cmd.arg("--no-pager");
        if let Some(credential) = credential {
            // A fixed first-party helper, explicitly approved by the local
            // operator, only for the confirmed GitHub HTTPS transport.
            cmd.args(["-c", "credential.helper=", "-c", "http.followRedirects=false"])
                .arg("-c").arg(&credential.config);
        }
        cmd.arg("-c").arg(format!("core.hooksPath={}", hooks.path.display()))
            .args(["-c", "core.fsmonitor=false",
                "-c", "commit.gpgSign=false", "-c", "gc.auto=0", "-c", "maintenance.auto=false",
                "-c", "submodule.recurse=false", "-c", "status.submoduleSummary=false",
                "-c", "diff.renames=false", "-c", "status.renames=false", "-c", "protocol.ext.allow=never",
                "-c", "push.followTags=false", "-c", "push.recurseSubmodules=no"])
            .args(if index.is_some() { &["-c", "core.splitIndex=false"][..] } else { &[] })
            .args(args).current_dir(&self.root)
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .env("GIT_DIR", &self.admin).env("GIT_COMMON_DIR", &self.common)
            .env("GIT_WORK_TREE", &self.root)
            .env("GIT_INDEX_FILE", index.map(Path::to_path_buf).unwrap_or_else(|| self.admin.join("index")));
        Ok(cmd)
    }

    fn https_credential(&self, args: &[&str]) -> Result<Option<HttpsCredential>, GitError> {
        // Callers pass the exact resolved destination after `--`, never a
        // remote name. Preparation and all local commands are helper-free.
        if !matches!(args.first().copied(), Some("push" | "ls-remote")) ||
            !args.iter().position(|arg| *arg == "--").and_then(|i| args.get(i + 1))
                .is_some_and(|url| github_https(url)) {
            return Ok(None);
        }
        let Some(digest) = std::env::var_os("AGENT_BRIDGE_GIT_HTTPS_GH_SHA256") else { return Ok(None); };
        let digest = digest.to_str().ok_or_else(credential_unavailable)?;
        let gh = self.external_executable("gh").map_err(|_| credential_unavailable())?;
        Ok(Some(qualify_https_credential(&gh, digest)?))
    }

    fn run_git_read(&self, args: &[&str], index_override: Option<&Path>) -> Result<Output, GitError> {
        self.run_git(args, true, LOCAL_COMMAND_TIMEOUT, index_override, None)
    }

    fn run_git_write(&self, args: &[&str], index_override: Option<&Path>, timeout: Duration) -> Result<Output, GitError> {
        self.run_git(args, false, timeout, index_override, None)
    }

    fn run_git(&self, args: &[&str], read_only: bool, timeout: Duration, index_override: Option<&Path>, extra_env: Option<&[(&str, &str)]>) -> Result<Output, GitError> {
        let hooks = EmptyHooksDir::create()?;
        // These handles outlive the child, including failure and timeout.
        let _administration = if read_only { Vec::new() } else { pin_administration(&self.admin, &self.common)? };
        let credential = self.https_credential(args)?;
        let mut cmd = self.command(&hooks, args, index_override, credential.as_ref())?;
        if let Some(pairs) = extra_env { for (k, v) in pairs { cmd.env(k, v); } }
        let output = run_command_bounded(cmd, timeout, MAX_STDOUT_BYTES)?;
        if !output.status.success() {
            // Git stderr can contain credentials, paths, or file content.
            return Err(GitError::new(400, "GIT_COMMAND_FAILED", format!("Git exited with status {}.", output.status)));
        }
        if index_override.is_none() && matches!(args.first().copied(), Some("add" | "update-index" | "reset" | "rm" | "commit")) {
            *self.index_identity.borrow_mut() = optional_regular(&self.admin.join("index"))?;
        }
        if !matches!(args.first().copied(), Some("push" | "update-ref")) { self.verify_layout()?; }
        Ok(output)
    }

    fn run_git_status_code(&self, args: &[&str]) -> Result<i32, GitError> {
        let hooks = EmptyHooksDir::create()?;
        let cmd = self.command(&hooks, args, None, None)?;
        let status = run_command_bounded(cmd, LOCAL_COMMAND_TIMEOUT, MAX_STDOUT_BYTES)?.status.code().unwrap_or(-1);
        self.verify_layout()?;
        Ok(status)
    }

    fn head_oid(&self) -> Option<String> {
        self.run_git_read(&["rev-parse", "--verify", "--quiet", "HEAD"], None)
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .filter(|s| is_valid_oid(s))
    }

    fn branch_state(&self) -> (Option<String>, bool, bool) {
        if let Ok(sym) = self.run_git_read(&["symbolic-ref", "--short", "HEAD"], None) {
            let name = String::from_utf8_lossy(&sym.stdout).trim().to_owned();
            if !name.is_empty() {
                let unborn = self.head_oid().is_none();
                return (Some(name), false, unborn);
            }
        }
        let unborn = self.head_oid().is_none();
        (None, !unborn, unborn)
    }

    fn cat_file_blob(&self, oid: &str) -> Result<Vec<u8>, GitError> {
        if !is_valid_oid(oid) {
            return Err(GitError::new(400, "INVALID_GIT_INPUT", "Invalid Git object ID."));
        }
        let hooks = EmptyHooksDir::create()?;
        let cmd = self.command(&hooks, &["cat-file", "blob", oid], None, None)?;
        let output = run_command_bounded(cmd, LOCAL_COMMAND_TIMEOUT, MAX_BLOB_BYTES)?;
        if !output.status.success() {
            return Err(GitError::new(
                400,
                "GIT_COMMAND_FAILED",
                "Unable to read checkpoint object content.",
            ));
        }
        self.verify_layout()?;
        Ok(output.stdout)
    }
}

struct EmptyHooksDir {
    path: PathBuf,
}

impl EmptyHooksDir {
    fn create() -> Result<Self, GitError> {
        let dir = create_unique_temp_dir("ab-git-hooks")?;
        Ok(Self { path: dir })
    }
}

impl Drop for EmptyHooksDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, GitError> {
        Ok(Self {
            path: create_unique_temp_dir(prefix)?,
        })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_unique_temp_dir(prefix: &str) -> Result<PathBuf, GitError> {
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|_| {
        GitError::new(500, "INTERNAL_ERROR", "Unable to generate temporary directory nonce.")
    })?;
    let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let base = clean_temp_base();
    let dir = base.join(format!("{prefix}-{}-{hex}", std::process::id()));
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    };
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    builder.create(&dir).map_err(|e| {
        GitError::new(500, "FILESYSTEM_ERROR", format!("Cannot create temporary directory: {e}"))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

fn clean_temp_base() -> PathBuf {
    let raw = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
    #[cfg(windows)]
    {
        if let Some(stripped) = raw.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
            return PathBuf::from(stripped);
        }
    }
    raw
}

fn run_command_bounded(
    mut cmd: Command,
    timeout: Duration,
    max_stdout: usize,
) -> Result<Output, GitError> {
    let mut child = cmd.spawn().map_err(|e| {
        GitError::new(500, "GIT_COMMAND_FAILED", format!("Failed to start subprocess: {e}"))
    })?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || read_pipe_bounded(stdout_pipe, max_stdout));
    let err_handle = std::thread::spawn(move || read_pipe_bounded(stderr_pipe, 64 * 1024));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(GitError::new(
                        504,
                        "GIT_COMMAND_TIMEOUT",
                        "Git operation timed out.",
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(GitError::new(
                    500,
                    "GIT_COMMAND_FAILED",
                    format!("Subprocess status check failed: {e}"),
                ));
            }
        }
    };
    let (stdout, out_overflow) = out_handle
        .join()
        .map_err(|_| GitError::new(500, "GIT_COMMAND_FAILED", "Stdout reader failed."))?;
    let (stderr, _) = err_handle
        .join()
        .map_err(|_| GitError::new(500, "GIT_COMMAND_FAILED", "Stderr reader failed."))?;
    if out_overflow {
        return Err(GitError::new(
            413,
            "GIT_OUTPUT_TOO_LARGE",
            "Git command output exceeded safety limit.",
        ));
    }
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn read_pipe_bounded(pipe: Option<impl Read>, limit: usize) -> (Vec<u8>, bool) {
    let Some(mut reader) = pipe else {
        return (Vec::new(), false);
    };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut overflow = false;
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = limit.saturating_sub(buf.len());
                if remaining == 0 {
                    overflow = true;
                } else {
                    let take = n.min(remaining);
                    buf.extend_from_slice(&chunk[..take]);
                    if take < n {
                        overflow = true;
                    }
                }
            }
            Err(_) => break,
        }
    }
    (buf, overflow)
}

fn locate_executable(name: &str) -> Result<PathBuf, GitError> {
    let candidates: &[&str] = if cfg!(windows) {
        match name {
            "git" => &["git.exe"],
            "gh" => &["gh.exe"],
            _ => &[name],
        }
    } else {
        &[name]
    };
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            for candidate in candidates {
                let full = dir.join(candidate);
                if dir.is_absolute() && full.is_file() {
                    return fs::canonicalize(full).map_err(|_| unsafe_repo());
                }
            }
        }
    }
    if name == "gh" {
        Err(GitError::new(
            503,
            "GH_CLI_UNAVAILABLE",
            "GitHub CLI (gh) was not found on PATH.",
        ))
    } else {
        Err(GitError::new(
            503,
            "GIT_UNAVAILABLE",
            "Git executable was not found on PATH.",
        ))
    }
}

fn canonical_exclusion_roots(roots: [&Path; 3]) -> Result<Vec<PathBuf>, GitError> {
    roots.into_iter().map(|p| fs::canonicalize(p).map_err(|_| unsafe_repo())).collect()
}

fn within_path(path: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        let path = path.components().map(|p| p.as_os_str().to_string_lossy().to_lowercase()).collect::<Vec<_>>();
        let root = root.components().map(|p| p.as_os_str().to_string_lossy().to_lowercase()).collect::<Vec<_>>();
        path.starts_with(&root)
    }
    #[cfg(not(windows))]
    { path.starts_with(root) }
}

fn external_executable(name: &str, roots: [&Path; 3]) -> Result<PathBuf, GitError> {
    qualify_external_executable(locate_executable(name)?, roots)
}

fn qualify_external_executable(executable: PathBuf, roots: [&Path; 3]) -> Result<PathBuf, GitError> {
    if canonical_exclusion_roots(roots)?.iter().any(|root| within_path(&executable, root)) {
        return Err(unsafe_repo());
    }
    Ok(executable)
}

struct HttpsCredential {
    config: String,
    _image: fs::File,
}

fn credential_unavailable() -> GitError {
    GitError::new(403, "GIT_CREDENTIAL_PROVIDER_UNAVAILABLE", "The locally approved GitHub HTTPS credential provider could not be verified.")
}

fn github_https(destination: &str) -> bool {
    destination.starts_with("https://github.com/") && github_repository(destination).is_ok()
}

fn credential_helper_config(path: &Path) -> Result<String, GitError> {
    // Git invokes credential helpers via its shell. Construct only a fixed
    // built-in gh subcommand and restrict the single quoted path to ordinary
    // executable-path characters. Git for Windows uses slash drive paths.
    let text = path.to_str().ok_or_else(credential_unavailable)?;
    #[cfg(windows)]
    let text = text.strip_prefix(r"\\?\").unwrap_or(text).replace('\\', "/");
    #[cfg(not(windows))]
    let text = text.to_owned();
    if text.is_empty() || !path.is_absolute() || !text.bytes().all(|b|
        b.is_ascii_alphanumeric() || b" /:._-()+".contains(&b)) {
        return Err(credential_unavailable());
    }
    let (parent, _) = text.rsplit_once('/').ok_or_else(credential_unavailable)?;
    let parent = if parent.is_empty() { "/" } else { parent };
    #[cfg(windows)]
    let parent = if parent.ends_with(':') { &text[..parent.len() + 1] } else { parent };
    // Do not run even the approved helper with a repository working directory.
    Ok(format!("credential.https://github.com.helper=!cd '{parent}' && exec '{text}' auth git-credential"))
}

fn qualify_https_credential(path: &Path, expected: &str) -> Result<HttpsCredential, GitError> {
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(credential_unavailable());
    }
    let config = credential_helper_config(path)?;
    let parent = path.parent().ok_or_else(credential_unavailable)?;
    inspect_directory_chain(parent).map_err(|_| credential_unavailable())?;
    let (_, before) = physical_entry(path, false).map_err(|_| credential_unavailable())?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Hold a read-only, no-delete/no-write share through the Git child.
        options.share_mode(1).custom_flags(0x0020_0000);
    }
    let mut file = options.open(path).map_err(|_| credential_unavailable())?;
    let metadata = file.metadata().map_err(|_| credential_unavailable())?;
    const MAX_IMAGE_BYTES: u64 = 128 * 1024 * 1024;
    if !metadata.is_file() || is_reparse(&metadata) || metadata.len() > MAX_IMAGE_BYTES {
        return Err(credential_unavailable());
    }
    let mut sha = Sha256::new();
    let mut input = (&mut file).take(MAX_IMAGE_BYTES + 1);
    let mut chunk = [0u8; 65536];
    let mut size = 0u64;
    loop {
        let n = input.read(&mut chunk).map_err(|_| credential_unavailable())?;
        if n == 0 { break; }
        size += n as u64;
        sha.update(&chunk[..n]);
    }
    if size != metadata.len() || size > MAX_IMAGE_BYTES ||
        !hex::encode(sha.finalize()).eq_ignore_ascii_case(expected) ||
        physical_entry(path, false).map_err(|_| credential_unavailable())?.1 != before {
        return Err(credential_unavailable());
    }
    Ok(HttpsCredential { config, _image: file })
}

fn validate_project_path(raw: &Path) -> Result<PathBuf, GitError> {
    let text = raw.to_str().ok_or_else(|| {
        GitError::new(400, "PROJECT_NOT_CONFIGURED", "Workspace path must be valid UTF-8.")
    })?;
    if text.is_empty() || text.len() > MAX_PATH_BYTES || !raw.is_absolute() {
        return Err(GitError::new(
            400,
            "PROJECT_NOT_CONFIGURED",
            "An approved absolute workspace directory is required.",
        ));
    }
    if text.starts_with(r"\\") || text.starts_with("//") {
        return Err(GitError::new(
            400,
            "PROJECT_UNSAFE",
            "UNC, device, and verbatim paths are not permitted.",
        ));
    }
    let mut has_normal = false;
    for component in raw.components() {
        match component {
            Component::Prefix(prefix) => {
                #[cfg(windows)]
                if !matches!(prefix.kind(), std::path::Prefix::Disk(_)) {
                    return Err(GitError::new(
                        400,
                        "PROJECT_UNSAFE",
                        "Only ordinary local drive roots are permitted.",
                    ));
                }
                let _ = prefix;
            }
            Component::RootDir => {}
            Component::Normal(seg) => {
                has_normal = true;
                let s = seg.to_str().ok_or_else(|| {
                    GitError::new(400, "PROJECT_UNSAFE", "Workspace path contains non-UTF-8 text.")
                })?;
                if s.is_empty() || s.contains('\0') {
                    return Err(GitError::new(400, "PROJECT_UNSAFE", "Invalid workspace component."));
                }
            }
            Component::CurDir | Component::ParentDir => {
                return Err(GitError::new(
                    400,
                    "PROJECT_UNSAFE",
                    "Dot and parent traversal segments are not allowed in workspace path.",
                ));
            }
        }
    }
    if !has_normal {
        return Err(GitError::new(
            400,
            "PROJECT_UNSAFE",
            "Filesystem volume root cannot be selected as a project.",
        ));
    }
    Ok(raw.to_path_buf())
}

fn inspect_directory_chain(path: &Path) -> Result<(), GitError> {
    for ancestor in path.ancestors() {
        let md = fs::symlink_metadata(ancestor).map_err(|_| {
            GitError::new(400, "PROJECT_UNAVAILABLE", "Workspace directory or ancestor is unavailable.")
        })?;
        if !md.is_dir() || md.file_type().is_symlink() || is_reparse(&md) {
            return Err(GitError::new(
                400,
                "PROJECT_UNSAFE",
                "Linked or reparse directory components are refused.",
            ));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn is_reparse(metadata: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x0000_0400 != 0
}

#[cfg(not(windows))]
fn is_reparse(_metadata: &Metadata) -> bool {
    false
}

pub fn normalize_relative_path(raw: &str) -> Result<String, GitError> {
    if raw.is_empty() || raw.len() > MAX_PATH_BYTES || raw.contains('\0') || raw.contains(':') {
        return Err(GitError::new(400, "INVALID_GIT_INPUT", "Invalid relative path."));
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') || normalized.starts_with('-') {
        return Err(GitError::new(400, "INVALID_GIT_INPUT", "Invalid relative file path."));
    }
    let mut parts = Vec::new();
    for segment in normalized.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.eq_ignore_ascii_case(".git")
            || (cfg!(windows) && segment.contains(['~', '*', '?', '<', '>', '|', '"']))
            || segment.ends_with(' ')
            || segment.ends_with('.')
            || segment.chars().any(|c| c.is_control())
        {
            return Err(GitError::new(400, "INVALID_GIT_INPUT", "Unsafe relative path component."));
        }
        let stem = segment.split('.').next().unwrap_or("").to_ascii_uppercase();
        let reserved = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && matches!(stem.as_bytes()[3], b'1'..=b'9'));
        if reserved {
            return Err(GitError::new(400, "INVALID_GIT_INPUT", "Reserved device filename refused."));
        }
        parts.push(segment);
    }
    if parts.is_empty() {
        return Err(GitError::new(400, "INVALID_GIT_INPUT", "Relative file path cannot be empty."));
    }
    Ok(parts.join("/"))
}

fn is_valid_oid(oid: &str) -> bool {
    matches!(oid.len(), 40 | 64)
        && oid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_checkpoint_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn overview(
    project: &Path,
    profile: DesktopProfile,
    tracker: Option<&GitActivityTracker>,
) -> Result<Value, GitError> {
    let repo = ApprovedProject::open(project)?;
    let (branch, detached, unborn) = repo.branch_state();
    let head_oid = repo.head_oid();
    let head_short = head_oid.as_deref().map(|h| h[..h.len().min(8)].to_owned());
    let (changes, changes_truncated) = list_status_entries(&repo, tracker)?;
    let checkpoints = list_checkpoints_internal(&repo)?;
    let gh_available = repo.external_executable("gh").is_ok();
    Ok(json!({
        "ok": true,
        "project": repo.root.display().to_string(),
        "repository_identity": repo.selection_identity()?,
        "active_profile": profile,
        "can_write": can_write_profile(profile),
        "branch": branch,
        "detached": detached,
        "unborn": unborn,
        "head_oid": head_oid,
        "head_short": head_short,
        "gh_available": gh_available,
        "changes": changes,
        "changes_truncated": changes_truncated,
        "checkpoints": checkpoints,
        "limits": {
            "max_files": MAX_CHANGES,
            "max_diff_bytes": MAX_DIFF_BYTES,
            "max_checkpoints_listed": MAX_CHECKPOINTS,
            "force_push_allowed": false,
            "git_hooks_disabled": true,
            "generic_commands_allowed": false,
            "mcp_catalogue_unchanged": true,
        },
    }))
}

fn list_status_entries(
    repo: &ApprovedProject,
    tracker: Option<&GitActivityTracker>,
) -> Result<(Vec<ChangedFileEntry>, bool), GitError> {
    let out = repo.run_git_read(&["status", "--porcelain=v1", "-z", "-uall", "--no-renames", "--ignore-submodules=all"], None)?;
    let attribution_map = tracker.map(GitActivityTracker::snapshot).unwrap_or_default();
    let raw = &out.stdout;
    let mut entries = Vec::new();
    let mut truncated = false;
    let mut pos = 0usize;

    while pos < raw.len() {
        let Some(nul) = raw[pos..].iter().position(|b| *b == 0) else {
            break;
        };
        let record = &raw[pos..pos + nul];
        pos += nul + 1;
        if record.len() < 4 {
            continue;
        }
        let x = record[0] as char;
        let y = record[1] as char;
        let path_bytes = &record[3..];
        let Ok(raw_path) = std::str::from_utf8(path_bytes) else { continue; };
        // In `-z` mode, renames emit the original path as a second NUL record.
        if matches!(x, 'R' | 'C') {
            if let Some(next_nul) = raw[pos..].iter().position(|b| *b == 0) {
                pos += next_nul + 1;
            }
        }
        if raw_path.contains('\\') { continue; }
        let Ok(rel_path) = normalize_relative_path(raw_path) else {
            continue;
        };
        if entries.len() >= MAX_CHANGES {
            truncated = true;
            break;
        }
        let untracked = x == '?' && y == '?';
        let staged = !untracked && x != ' ' && x != '!';
        let unstaged = !untracked && y != ' ' && y != '!';
        let sensitive = is_sensitive_diff_path(&rel_path);
        let attribution = attribution_map.get(&rel_path).cloned();
        entries.push(ChangedFileEntry {
            path: rel_path,
            index_status: x.to_string(),
            worktree_status: y.to_string(),
            staged,
            unstaged,
            untracked,
            sensitive,
            attribution,
        });
    }
    Ok((entries, truncated))
}

fn exact_file_selection(repo: &ApprovedProject, rel: &str) -> Result<(), GitError> {
    let mut known = list_non_ignored_worktree_files(repo)?;
    let index = repo.run_git_read(&["ls-files", "--stage", "-z", "--", rel], None)?;
    for raw in index.stdout.split(|b| *b == 0).filter(|v| !v.is_empty()) {
        let text = std::str::from_utf8(raw).map_err(|_| unsafe_repo())?;
        let (header, path) = text.split_once('\t').ok_or_else(unsafe_repo)?;
        if path != rel || !matches!(header.split_ascii_whitespace().next(), Some("100644" | "100755")) {
            return Err(unsafe_repo());
        }
    }
    if let Some(head) = repo.head_oid() {
        let out = repo.run_git_read(&["ls-tree", "-r", "-z", &head], None)?;
        for raw in out.stdout.split(|b| *b == 0).filter(|v| !v.is_empty()) {
            let text = std::str::from_utf8(raw).map_err(|_| unsafe_repo())?;
            let (header, path) = text.split_once('\t').ok_or_else(unsafe_repo)?;
            if path == rel && !matches!(header.split_ascii_whitespace().next(), Some("100644" | "100755")) {
                return Err(unsafe_repo());
            }
            known.insert(path.to_owned());
        }
    }
    if !known.contains(rel) || known.iter().any(|p| p.strip_prefix(rel).is_some_and(|tail| tail.starts_with('/'))) {
        return Err(GitError::new(400, "INVALID_GIT_INPUT", "Select one exact known file, not a directory or pattern."));
    }
    let mut current = repo.root.clone();
    let parts: Vec<_> = rel.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Ok(md) if !md.file_type().is_symlink() && !is_reparse(&md) &&
                (if i + 1 == parts.len() { md.is_file() } else { md.is_dir() }) => {},
            _ => return Err(unsafe_repo()),
        }
    }
    Ok(())
}

pub fn diff(project: &Path, path: &str, staged: bool) -> Result<Value, GitError> {
    let repo = ApprovedProject::open(project)?;
    if cfg!(unix) && path.contains('\\') { return Err(unsafe_repo()); }
    let rel = normalize_relative_path(path)?;
    exact_file_selection(&repo, &rel)?;
    if is_sensitive_diff_path(&rel) {
        return Ok(sensitive_diff_response(&rel, staged));
    }

    let args: Vec<&str> = if staged {
        vec!["diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color", "--raw", "-z", "--patch", "--no-renames", "--ignore-submodules=all", "--", &rel]
    } else {
        vec!["diff", "--no-ext-diff", "--no-textconv", "--no-color", "--raw", "-z", "--patch", "--no-renames", "--ignore-submodules=all", "--", &rel]
    };
    let output = repo.run_git_read(&args, None)?;
    let mut raw_text = String::new();
    let mut binary = false;

    if output.stdout.is_empty() && !staged {
        // Untracked file or empty diff: inspect safely if untracked.
        let status_out = repo.run_git_read(&["status", "--porcelain=v1", "-z", "-uall", "--no-renames", "--ignore-submodules=all", "--", &rel], None)?;
        let mut expected = b"?? ".to_vec();
        expected.extend_from_slice(rel.as_bytes());
        expected.push(0);
        let is_untracked = status_out.stdout == expected;
        if is_untracked {
            let (synthetic, is_bin) = format_untracked_diff(&repo, &rel)?;
            raw_text = synthetic;
            binary = is_bin;
        }
    } else {
        let (decoded, is_bin) = decode_git_diff_stdout(exact_patch_bytes(&output.stdout, &rel)?);
        raw_text = decoded;
        binary = is_bin;
    }

    Ok(present_diff_response(&rel, staged, &raw_text, binary, MAX_DIFF_BYTES))
}

// --raw -z --patch returns NUL-delimited path records, then a NUL and
// the human-readable patch. Require exactly one matching regular-file record
// before any patch text reaches the redaction/presentation layer.
fn exact_patch_bytes<'a>(raw: &'a [u8], rel: &str) -> Result<&'a [u8], GitError> {
    if raw.is_empty() { return Ok(raw); }
    let mut fields = raw.splitn(4, |b| *b == 0);
    let header = fields.next().ok_or_else(unsafe_repo)?;
    let path = fields.next().ok_or_else(unsafe_repo)?;
    let separator = fields.next().ok_or_else(unsafe_repo)?;
    let patch = fields.next().ok_or_else(unsafe_repo)?;
    let header = std::str::from_utf8(header).map_err(|_| unsafe_repo())?;
    let mut modes = header.split_ascii_whitespace();
    if !matches!(modes.next(), Some(":100644" | ":100755" | ":000000")) ||
        !matches!(modes.next(), Some("100644" | "100755" | "000000")) ||
        path != rel.as_bytes() || !separator.is_empty() || !patch.starts_with(b"diff --git ") {
        return Err(unsafe_repo());
    }
    Ok(patch)
}

fn format_untracked_diff(repo: &ApprovedProject, rel: &str) -> Result<(String, bool), GitError> {
    let target = resolve_existing_regular_file(&repo.root, rel)?;
    let (file, _) = physical_entry(&target, false)?;
    let mut buf = Vec::new();
    file.take((MAX_DIFF_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| GitError::new(400, "FILESYSTEM_ERROR", format!("Read failed: {e}")))?;
    Ok(format_untracked_diff_bytes(rel, &buf))
}

pub fn create_checkpoint(
    project: &Path,
    profile: DesktopProfile,
    label: Option<&str>,
    kind: Option<&str>,
    session_id: Option<&str>,
    mission_id: Option<&str>,
) -> Result<CheckpointRecord, GitError> {
    require_write_profile(profile)?;
    let repo = ApprovedProject::open(project)?;
    let kind_clean = match kind.map(str::trim).filter(|s| !s.is_empty()) {
        Some("pre-agent") => "pre-agent",
        Some("pre-restore") => "pre-restore",
        Some("manual") | None => "manual",
        Some(_) => {
            return Err(GitError::new(
                400,
                "INVALID_GIT_INPUT",
                "Checkpoint kind must be manual, pre-agent, or pre-restore.",
            ));
        }
    };
    create_checkpoint_internal(&repo, label, kind_clean, session_id, mission_id)
}

fn read_checkpoint_index(path: &Path) -> Result<Option<Vec<u8>>, GitError> {
    let directory = path.parent().filter(|_| path.file_name().is_some_and(|name| name == "index"))
        .ok_or_else(|| GitError::new(400, "GIT_UNSAFE_REPOSITORY", "Invalid worktree index location."))?;
    let files = DesktopFiles::open(DesktopConfig::new(directory)).map_err(|e| {
        GitError::new(400, "GIT_UNSAFE_REPOSITORY", format!("Cannot qualify worktree index directory: {}", e.code))
    })?;
    files.git_checkpoint_index_bytes().map_err(|e| {
        GitError::new(400, "GIT_UNSAFE_REPOSITORY", format!("Cannot read confined worktree index: {}", e.code))
    })
}

fn create_checkpoint_internal(
    repo: &ApprovedProject,
    label: Option<&str>,
    kind: &str,
    session_id: Option<&str>,
    mission_id: Option<&str>,
) -> Result<CheckpointRecord, GitError> {
    let clean_label = sanitize_single_line(label.unwrap_or("Manual checkpoint"), 120);
    let label_final = if clean_label.is_empty() {
        "Manual checkpoint".to_owned()
    } else {
        clean_label
    };
    let mut nonce = [0u8; 4];
    getrandom::fill(&mut nonce)
        .map_err(|_| GitError::new(500, "INTERNAL_ERROR", "Randomness unavailable."))?;
    let unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let id = if kind == "pre-agent" {
        let session = session_id.filter(|s| !s.is_empty()).ok_or_else(unsafe_repo)?;
        format!("pre-agent-{}", &digest_bytes(session.as_bytes())[..48])
    } else { format!("{unix_ms}-{hex}") };
    let ref_name = format!("{CHECKPOINT_REF_PREFIX}{id}");
    if kind == "pre-agent" {
        if let Some(existing) = read_checkpoint_ref(repo, &ref_name)? {
            if existing.kind != kind || existing.session_id.as_deref() != session_id {
                return Err(unsafe_repo());
            }
            return Ok(existing);
        }
    }
    let created_at = agent_bridge_missions::operator::utc_timestamp(SystemTime::now());
    let head_oid = repo.head_oid();

    let temp_dir = TempDirGuard::create("ab-git-index")?;
    // Git initializes a missing GIT_INDEX_FILE path cleanly; a 0-byte file would fail.
    let temp_index = temp_dir.path.join("index");
    // Resolve the selected worktree's index, not the common Git directory or
    // an inherited GIT_INDEX_FILE. An absent index is seeded from HEAD.
    let index_path = repo.admin.join("index");
    let original_index = read_checkpoint_index(&index_path)?;
    if let Some(bytes) = &original_index {
        fs::write(&temp_index, bytes).map_err(|_| {
            GitError::new(500, "FILESYSTEM_ERROR", "Cannot seed private checkpoint index.")
        })?;
        // Expand a split index using its existing repository-owned shared
        // index; all changes are directed exclusively to the temporary index.
        repo.run_git_write(&["update-index", "--no-split-index"], Some(&temp_index), LOCAL_COMMAND_TIMEOUT)?;
    } else if let Some(head) = head_oid.as_deref() {
        repo.run_git_write(&["read-tree", head], Some(&temp_index), LOCAL_COMMAND_TIMEOUT)?;
    }
    repo.run_git_write(&["add", "-A"], Some(&temp_index), LOCAL_COMMAND_TIMEOUT)?;
    let tree_out = repo.run_git_write(&["write-tree"], Some(&temp_index), LOCAL_COMMAND_TIMEOUT)?;
    let tree_oid = String::from_utf8_lossy(&tree_out.stdout).trim().to_owned();
    if repo.head_oid() != head_oid || read_checkpoint_index(&index_path)? != original_index {
        return Err(GitError::new(409, "CHECKPOINT_SOURCE_CHANGED", "HEAD or the project index changed during checkpoint creation."));
    }
    if !is_valid_oid(&tree_oid) {
        return Err(GitError::new(500, "GIT_COMMAND_FAILED", "Checkpoint tree OID is invalid."));
    }

    let record = CheckpointRecord {
        id: id.clone(),
        ref_name: ref_name.clone(),
        commit_oid: String::new(),
        tree_oid: tree_oid.clone(),
        kind: kind.to_owned(),
        label: label_final.clone(),
        created_at: created_at.clone(),
        head_oid: head_oid.clone(),
        session_id: session_id.map(str::to_owned),
        mission_id: mission_id.map(str::to_owned),
    };
    let meta_json = serde_json::to_string(&json!({
        "v": 1,
        "id": record.id,
        "kind": record.kind,
        "label": record.label,
        "created_at": record.created_at,
        "head_oid": record.head_oid,
        "session_id": record.session_id,
        "mission_id": record.mission_id,
    }))
    .map_err(|_| GitError::new(500, "INTERNAL_ERROR", "Cannot serialize checkpoint metadata."))?;
    let msg_file = temp_dir.path.join("message.txt");
    let commit_message = format!("agent-bridge checkpoint: {kind} - {label_final}\n\n{meta_json}\n");
    fs::write(&msg_file, commit_message.as_bytes()).map_err(|e| {
        GitError::new(500, "FILESYSTEM_ERROR", format!("Cannot stage checkpoint message: {e}"))
    })?;

    let msg_arg = msg_file.to_string_lossy().into_owned();
    let mut commit_args = vec!["commit-tree", tree_oid.as_str()];
    if let Some(parent) = head_oid.as_deref() {
        commit_args.push("-p");
        commit_args.push(parent);
    }
    commit_args.push("-F");
    commit_args.push(&msg_arg);
    let commit_env = [
        ("GIT_AUTHOR_NAME", "Agent Bridge"),
        ("GIT_AUTHOR_EMAIL", "checkpoint@agent-bridge.local"),
        ("GIT_COMMITTER_NAME", "Agent Bridge"),
        ("GIT_COMMITTER_EMAIL", "checkpoint@agent-bridge.local"),
    ];
    let commit_out = repo.run_git(&commit_args, false, LOCAL_COMMAND_TIMEOUT, None, Some(&commit_env))?;
    let commit_oid = String::from_utf8_lossy(&commit_out.stdout).trim().to_owned();
    if !is_valid_oid(&commit_oid) {
        return Err(GitError::new(500, "GIT_COMMAND_FAILED", "Checkpoint commit OID is invalid."));
    }
    repo.run_git_write(
        &["update-ref", "--no-deref", &ref_name, &commit_oid, &"0".repeat(commit_oid.len())],
        None,
        LOCAL_COMMAND_TIMEOUT,
    )?;

    Ok(CheckpointRecord {
        commit_oid,
        ..record
    })
}

pub fn list_checkpoints(project: &Path) -> Result<Vec<CheckpointRecord>, GitError> {
    let repo = ApprovedProject::open(project)?;
    list_checkpoints_internal(&repo)
}

fn list_checkpoints_internal(repo: &ApprovedProject) -> Result<Vec<CheckpointRecord>, GitError> {
    let out = repo.run_git_read(
        &[
            "for-each-ref",
            "--sort=-creatordate",
            "--count=25",
            "--format=%(refname)%00%(objectname)%00%(tree)%00%(contents)%00%00",
            "refs/agent-bridge/checkpoints",
        ],
        None,
    )?;
    let raw = String::from_utf8_lossy(&out.stdout);
    let mut list = Vec::new();
    for entry in raw.split("\0\0") {
        if entry.trim().is_empty() {
            continue;
        }
        let mut parts = entry.splitn(4, '\0');
        let ref_name = parts.next().unwrap_or("").trim();
        let commit_oid = parts.next().unwrap_or("").trim();
        let tree_oid = parts.next().unwrap_or("").trim();
        let contents = parts.next().unwrap_or("");
        let Some(id) = ref_name.strip_prefix(CHECKPOINT_REF_PREFIX) else {
            continue;
        };
        if !is_valid_checkpoint_id(id) || !is_valid_oid(commit_oid) || !is_valid_oid(tree_oid) {
            continue;
        }
        let parsed = parse_checkpoint_metadata(id, ref_name, commit_oid, tree_oid, contents);
        list.push(parsed);
    }
    Ok(list)
}

fn read_checkpoint_ref(repo: &ApprovedProject, ref_name: &str) -> Result<Option<CheckpointRecord>, GitError> {
    // show-ref --verify checks the entire stored ref, not a prefix or suffix.
    let status = repo.run_git_status_code(&["show-ref", "--verify", "--quiet", ref_name])?;
    if status == 1 { return Ok(None); }
    if status != 0 || repo.run_git_status_code(&["symbolic-ref", "--quiet", ref_name])? != 1 {
        return Err(unsafe_repo());
    }
    let out = repo.run_git_read(&["show-ref", "--verify", "--hash", ref_name], None)?;
    let commit = std::str::from_utf8(&out.stdout).map_err(|_| unsafe_repo())?.trim();
    if !is_valid_oid(commit) { return Err(unsafe_repo()); }
    let metadata = repo.run_git_read(&["show", "--no-patch", "--no-notes", "--no-show-signature", "--format=%H%x00%T%x00%B", commit], None)?;
    let text = std::str::from_utf8(&metadata.stdout).map_err(|_| unsafe_repo())?;
    let mut fields = text.splitn(3, '\0');
    if fields.next() != Some(commit) { return Err(unsafe_repo()); }
    let tree = fields.next().ok_or_else(unsafe_repo)?;
    if !is_valid_oid(tree) { return Err(unsafe_repo()); }
    let id = ref_name.strip_prefix(CHECKPOINT_REF_PREFIX).ok_or_else(unsafe_repo)?;
    Ok(Some(parse_checkpoint_metadata(id, ref_name, commit, tree, fields.next().unwrap_or(""))))
}

fn parse_checkpoint_metadata(
    id: &str,
    ref_name: &str,
    commit_oid: &str,
    tree_oid: &str,
    contents: &str,
) -> CheckpointRecord {
    let meta = contents
        .lines()
        .rev()
        .find(|line| line.trim_start().starts_with('{'))
        .and_then(|line| serde_json::from_str::<Value>(line).ok());
    let kind = meta
        .as_ref()
        .and_then(|m| m["kind"].as_str())
        .unwrap_or("manual")
        .to_owned();
    let label = meta
        .as_ref()
        .and_then(|m| m["label"].as_str())
        .unwrap_or(id)
        .to_owned();
    let created_at = meta
        .as_ref()
        .and_then(|m| m["created_at"].as_str())
        .unwrap_or("")
        .to_owned();
    let head_oid = meta
        .as_ref()
        .and_then(|m| m["head_oid"].as_str())
        .map(str::to_owned);
    let session_id = meta
        .as_ref()
        .and_then(|m| m["session_id"].as_str())
        .map(str::to_owned);
    let mission_id = meta
        .as_ref()
        .and_then(|m| m["mission_id"].as_str())
        .map(str::to_owned);
    CheckpointRecord {
        id: id.to_owned(),
        ref_name: ref_name.to_owned(),
        commit_oid: commit_oid.to_owned(),
        tree_oid: tree_oid.to_owned(),
        kind,
        label,
        created_at,
        head_oid,
        session_id,
        mission_id,
    }
}

struct TreeBlob {
    executable: bool,
    oid: String,
}

struct RestorePlan {
    checkpoint: CheckpointRecord,
    files: Vec<RestoreFilePlan>,
    exact_files: Vec<String>,
    blobs: BTreeMap<String, TreeBlob>,
    target_hashes: BTreeMap<String, String>,
    states: BTreeMap<String, GitRestoreState>,
    fingerprint: String,
}

fn restore_error(e: agent_bridge_desktop::DesktopError) -> GitError {
    let status = if matches!(e.code, "STALE_OBSERVATION" | "WORKSPACE_ROOT_CHANGED" | "RESTORE_EXCLUSIVE_OWNERSHIP_REFUSED") {409} else {400};
    GitError::new(status, "RESTORE_FILE_REFUSED", format!("{}: {}", e.code, e.message))
}

fn restore_platform_block(plan: &RestorePlan) -> Option<&'static str> {
    if !GIT_RESTORE_EXISTING_MUTATIONS_SUPPORTED &&
        plan.files.iter().any(|file|file.action != RestoreAction::Create) {
        Some("This platform cannot guarantee exclusive existing-file restoration; choose only absent files to create.")
    } else { None }
}

// The verified private backup remains available even if a later per-file
// effect refuses or fails. Include its ID in the human-facing error, since
// the standalone backend presents the message rather than structured details.
fn restore_effect_error(error: agent_bridge_desktop::DesktopError, backup:&CheckpointRecord, path:&str)->GitError {
    let mut error=restore_error(error);
    error.message=format!("{}; pre-restore checkpoint {} retained. Inspect {} and refresh preview; earlier files may already have been restored.",error.message,backup.id,path);
    error.with_details(json!({"backup_checkpoint_id":backup.id,"file":path}))
}

fn restore_workspace(repo: &ApprovedProject, profile: DesktopProfile) -> Result<DesktopFiles, GitError> {
    let config = DesktopConfig::new(&repo.root).with_session_profile(profile);
    DesktopFiles::open(if can_write_profile(profile) { config.allow_workspace_write() } else { config })
        .map_err(restore_error)
}

fn digest_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn restore_fingerprint(
    repo: &ApprovedProject, checkpoint: &CheckpointRecord,
    selection: &Option<BTreeSet<String>>,
    states: &BTreeMap<String, GitRestoreState>,
    files: &[RestoreFilePlan],
    target_hashes: &BTreeMap<String, String>,
) -> Result<String, GitError> {
    let data = serde_json::to_vec(&json!({
        "version": 2, "repository": repo.selection_identity()?,
        "checkpoint_id": checkpoint.id, "commit_oid": checkpoint.commit_oid,
        "tree_oid": checkpoint.tree_oid, "selection": selection,
        "states": states, "actions": files, "target_hashes": target_hashes,
    })).map_err(|_| GitError::new(500, "INTERNAL_ERROR", "Cannot bind restore preview."))?;
    Ok(digest_bytes(&data))
}

pub fn preview_restore(
    project: &Path,
    checkpoint_id: &str,
    paths: Option<&[String]>,
) -> Result<Value, GitError> {
    let repo = ApprovedProject::open(project)?;
    let workspace = restore_workspace(&repo, DesktopProfile::ReadOnly)?;
    let plan = compute_restore_plan(&repo, &workspace, checkpoint_id, paths)?;
    Ok(json!({
        "ok": true,
        "checkpoint": plan.checkpoint,
        "files": plan.files,
        "exact_files": plan.exact_files,
        "preview_fingerprint": plan.fingerprint,
        "has_changes": !plan.files.is_empty(),
        "preserves_index": true,
        "preserves_head": true,
        "creates_backup_first": true,
        "restore_blocked_reason": restore_platform_block(&plan),
    }))
}

pub fn apply_restore(
    project: &Path,
    profile: DesktopProfile,
    checkpoint_id: &str,
    paths: Option<&[String]>,
    confirmed_files: &[String],
    confirm: &str,
    preview_fingerprint: &str,
) -> Result<Value, GitError> {
    require_write_profile(profile)?;
    if confirm != "RESTORE" {
        return Err(GitError::new(
            403,
            "CONFIRMATION_REQUIRED",
            "Explicit confirm='RESTORE' is required before restoring files.",
        ));
    }
    if confirmed_files.is_empty() {
        return Err(GitError::new(
            400,
            "RESTORE_CONFIRMATION_MISMATCH",
            "Confirm the exact non-empty file list before restoring.",
        ));
    }
    let mut normalized_confirmed = Vec::with_capacity(confirmed_files.len());
    let mut seen = BTreeSet::new();
    for raw in confirmed_files {
        if cfg!(unix) && raw.contains('\\') { return Err(unsafe_repo()); }
        let rel = normalize_relative_path(raw)?;
        if !seen.insert(rel.clone()) {
            return Err(GitError::new(
                400,
                "INVALID_GIT_INPUT",
                "Duplicate file in confirmed restore list.",
            ));
        }
        normalized_confirmed.push(rel);
    }
    normalized_confirmed.sort();

    let repo = ApprovedProject::open(project)?;
    let workspace = restore_workspace(&repo, profile)?;
    let plan = compute_restore_plan(&repo, &workspace, checkpoint_id, paths)?;
    if preview_fingerprint.len() != 64 || plan.fingerprint != preview_fingerprint {
        return Err(GitError::new(409, "RESTORE_PREVIEW_STALE", "Restore contents, type, selection or checkpoint changed; obtain and confirm a new preview."));
    }
    if plan.files.is_empty() {
        return Err(GitError::new(
            400,
            "RESTORE_NO_CHANGES",
            "Working tree already matches the selected checkpoint.",
        ));
    }
    if normalized_confirmed != plan.exact_files {
        return Err(GitError::new(
            409,
            "RESTORE_CONFIRMATION_MISMATCH",
            "Working tree changed since preview; refresh and confirm the exact file list.",
        )
        .with_details(json!({ "expected_files": plan.exact_files })));
    }

    if let Some(reason)=restore_platform_block(&plan) {
        return Err(GitError::new(400,"RESTORE_EXISTING_MUTATION_UNSUPPORTED",reason));
    }

    let backup = create_checkpoint_internal(
        &repo,
        Some(&format!("Before restore to {}", plan.checkpoint.id)),
        "pre-restore",
        None,
        None,
    )?;

    // The pre-restore checkpoint must actually preserve each overwritten
    // or deleted file. Refuse if filters/ignored state prevent an exact
    // backup, or if the source changed while making the backup.
    let backup_blobs = read_checkpoint_tree(&repo, &backup.commit_oid)?;
    for entry in &plan.files {
        if let Some(expected) = plan.states[&entry.path].sha256.as_deref() {
            let blob = backup_blobs.get(&entry.path).ok_or_else(|| {
                GitError::new(409, "RESTORE_BACKUP_MISMATCH", "Pre-restore backup is missing a selected file.")
            })?;
            if digest_bytes(&repo.cat_file_blob(&blob.oid)?) != expected
                || executable_differs(plan.states[&entry.path].executable, blob.executable) {
                return Err(GitError::new(409, "RESTORE_BACKUP_MISMATCH", "Pre-restore backup does not contain the exact selected bytes and mode."));
            }
        }
    }
    let after_backup = compute_restore_plan(&repo, &workspace, checkpoint_id, paths)?;
    if after_backup.fingerprint != plan.fingerprint {
        return Err(GitError::new(409, "RESTORE_PREVIEW_STALE", "Working tree or checkpoint changed while saving the backup; no restore was applied."));
    }

    let mut restored_files = Vec::new();
    let mut created_files = Vec::new();
    let mut deleted_files = Vec::new();
    let mut created_parents = GitRestoreCreatedParents::default();

    for entry in &plan.files {
        match entry.action {
            RestoreAction::Create | RestoreAction::Restore => {
                let blob = plan.blobs.get(&entry.path).ok_or_else(|| {
                    GitError::new(500, "INTERNAL_ERROR", "Missing checkpoint blob for file.")
                })?;
                let bytes = repo.cat_file_blob(&blob.oid)?;
                if plan.target_hashes.get(&entry.path) != Some(&digest_bytes(&bytes)) {
                    return Err(GitError::new(409, "RESTORE_PREVIEW_STALE", "Checkpoint target bytes changed; restore stopped.")
                        .with_details(json!({"backup_checkpoint_id": backup.id, "file": entry.path})));
                }
                workspace.git_restore_file(&entry.path, &plan.states[&entry.path], Some((&bytes, blob.executable)), &mut created_parents)
                    .map_err(|e| restore_effect_error(e,&backup,&entry.path))?;
                if entry.action == RestoreAction::Create {
                    created_files.push(entry.path.clone());
                } else {
                    restored_files.push(entry.path.clone());
                }
            }
            RestoreAction::Delete => {
                workspace.git_restore_file(&entry.path, &plan.states[&entry.path], None, &mut created_parents)
                    .map_err(|e| restore_effect_error(e,&backup,&entry.path))?;
                deleted_files.push(entry.path.clone());
            }
        }
    }

    Ok(json!({
        "ok": true,
        "checkpoint_id": plan.checkpoint.id,
        "backup_checkpoint": backup,
        "restored_files": restored_files,
        "created_files": created_files,
        "deleted_files": deleted_files,
        "index_preserved": true,
        "head_preserved": true,
    }))
}

fn compute_restore_plan(
    repo: &ApprovedProject,
    workspace: &DesktopFiles,
    checkpoint_id: &str,
    paths: Option<&[String]>,
) -> Result<RestorePlan, GitError> {
    if !is_valid_checkpoint_id(checkpoint_id) {
        return Err(GitError::new(400, "INVALID_GIT_INPUT", "Invalid checkpoint ID."));
    }
    let ref_name = format!("{CHECKPOINT_REF_PREFIX}{checkpoint_id}");
    let checkpoint = read_checkpoint_ref(repo, &ref_name)?
        .filter(|cp| cp.id == checkpoint_id)
        .ok_or_else(|| {
            GitError::new(
                404,
                "CHECKPOINT_NOT_FOUND",
                format!("Checkpoint '{checkpoint_id}' was not found."),
            )
        })?;
    let commit_spec = format!("{ref_name}^{{commit}}");
    let verified = repo.run_git_read(&["rev-parse", "--verify", "--quiet", &commit_spec], None)?;
    let verified_oid = String::from_utf8_lossy(&verified.stdout).trim().to_owned();
    if verified_oid != checkpoint.commit_oid {
        return Err(GitError::new(
            409,
            "CHECKPOINT_CHANGED",
            "Checkpoint reference changed during inspection.",
        ));
    }

    let scoped_filter: Option<BTreeSet<String>> = match paths {
        Some(list) => {
            if list.is_empty() || list.len() > MAX_CHANGES {
                return Err(GitError::new(
                    400,
                    "INVALID_GIT_INPUT",
                    "Too many selected files for restore.",
                ));
            }
            let mut set = BTreeSet::new();
            for raw in list {
                if cfg!(unix) && raw.contains('\\') { return Err(unsafe_repo()); }
                if !set.insert(normalize_relative_path(raw)?) {
                    return Err(GitError::new(400, "INVALID_GIT_INPUT", "Duplicate restore selection."));
                }
            }
            Some(set)
        }
        None => None,
    };

    let blobs = read_checkpoint_tree(repo, &checkpoint.commit_oid)?;
    let current_files = list_non_ignored_worktree_files(repo)?;

    let mut candidates = BTreeSet::new();
    if let Some(filter) = &scoped_filter {
        for p in filter {
            candidates.insert(p.clone());
        }
    } else {
        for p in blobs.keys() {
            candidates.insert(p.clone());
        }
        for p in &current_files {
            candidates.insert(p.clone());
        }
    }

    let mut files = Vec::new();
    let mut states = BTreeMap::new();
    let mut target_hashes = BTreeMap::new();
    for rel in candidates {
        if !blobs.contains_key(&rel) && !current_files.contains(&rel) {
            return Err(GitError::new(400, "INVALID_GIT_INPUT", "Unknown exact restore path."));
        }
        let state = workspace.git_restore_state(&rel).map_err(restore_error)?;
        let in_cp = blobs.get(&rel);
        match (in_cp, state.sha256.as_deref()) {
            (Some(blob), None) => {
                // Verify every target before making the first worktree change.
                target_hashes.insert(rel.clone(), digest_bytes(&repo.cat_file_blob(&blob.oid)?));
                files.push(RestoreFilePlan { path: rel.clone(), action: RestoreAction::Create });
            }
            (Some(blob), Some(disk_hash)) => {
                let target_bytes = repo.cat_file_blob(&blob.oid)?;
                let hash = digest_bytes(&target_bytes);
                target_hashes.insert(rel.clone(), hash.clone());
                if hash != disk_hash || executable_differs(state.executable, blob.executable) {
                    files.push(RestoreFilePlan { path: rel.clone(), action: RestoreAction::Restore });
                }
            }
            (None, Some(_)) => {
                if !current_files.contains(&rel) {
                    return Err(GitError::new(400, "RESTORE_IGNORED_FILE_REFUSED", "An ignored or untracked-unapproved file cannot be deleted by restore."));
                }
                files.push(RestoreFilePlan { path: rel.clone(), action: RestoreAction::Delete });
            }
            (None, None) => {}
        }
        states.insert(rel, state);
    }
    let exact_files = files.iter().map(|item| item.path.clone()).collect();
    let fingerprint = restore_fingerprint(repo, &checkpoint, &scoped_filter, &states, &files, &target_hashes)?;
    Ok(RestorePlan { checkpoint, files, exact_files, blobs, target_hashes, states, fingerprint })
}

#[cfg(unix)]
fn executable_differs(disk_exec: bool, blob_exec: bool) -> bool {
    disk_exec != blob_exec
}

#[cfg(not(unix))]
fn executable_differs(_disk_exec: bool, _blob_exec: bool) -> bool {
    false
}

fn read_checkpoint_tree(
    repo: &ApprovedProject,
    commit_oid: &str,
) -> Result<BTreeMap<String, TreeBlob>, GitError> {
    let out = repo.run_git_read(&["ls-tree", "-r", "-z", commit_oid], None)?;
    let mut blobs = BTreeMap::new();
    for record in out.stdout.split(|b| *b == 0) {
        if record.is_empty() {
            continue;
        }
        let text = std::str::from_utf8(record).map_err(|_| {
            GitError::new(400, "INVALID_GIT_INPUT", "Checkpoint contains non-UTF-8 path.")
        })?;
        let Some((header, raw_path)) = text.split_once('\t') else {
            continue;
        };
        let mut fields = header.split_ascii_whitespace();
        let mode = fields.next().unwrap_or("");
        let kind = fields.next().unwrap_or("");
        let oid = fields.next().unwrap_or("");
        if kind != "blob" || !matches!(mode, "100644" | "100755") || !is_valid_oid(oid) {
            return Err(GitError::new(
                400,
                "GIT_UNSAFE_CHECKPOINT",
                "Checkpoint contains unsupported symlinks or non-blob entries.",
            ));
        }
        if raw_path.contains('\\') {
            return Err(GitError::new(400, "GIT_UNSAFE_CHECKPOINT", "Nonportable Git path refused."));
        }
        let rel = normalize_relative_path(raw_path)?;
        blobs.insert(
            rel,
            TreeBlob {
                executable: mode == "100755",
                oid: oid.to_owned(),
            },
        );
    }
    Ok(blobs)
}

fn list_non_ignored_worktree_files(repo: &ApprovedProject) -> Result<BTreeSet<String>, GitError> {
    let out = repo.run_git_read(
        &["ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        None,
    )?;
    let mut files = BTreeSet::new();
    for record in out.stdout.split(|b| *b == 0) {
        if record.is_empty() {
            continue;
        }
        let raw = std::str::from_utf8(record).map_err(|_| {
            GitError::new(400, "INVALID_GIT_INPUT", "Working tree contains non-UTF-8 path.")
        })?;
        if raw.contains('\\') {
            return Err(GitError::new(400, "GIT_UNSAFE_CHECKPOINT", "Nonportable worktree path refused."));
        }
        files.insert(normalize_relative_path(raw)?);
    }
    Ok(files)
}

fn resolve_existing_regular_file(root: &Path, rel: &str) -> Result<PathBuf, GitError> {
    let mut current = root.to_path_buf();
    let segments: Vec<&str> = rel.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        current.push(seg);
        let md = fs::symlink_metadata(&current).map_err(|_| {
            GitError::new(404, "FILESYSTEM_ERROR", format!("File unavailable: {rel}"))
        })?;
        if md.file_type().is_symlink() || is_reparse(&md) {
            return Err(GitError::new(
                400,
                "UNSAFE_WORKTREE_ENTRY",
                format!("Symlink or reparse entry refused: {rel}"),
            ));
        }
        if idx + 1 < segments.len() {
            if !md.is_dir() {
                return Err(GitError::new(
                    400,
                    "UNSAFE_WORKTREE_ENTRY",
                    format!("Parent is not a directory: {rel}"),
                ));
            }
        } else if !md.is_file() {
            return Err(GitError::new(
                400,
                "UNSAFE_WORKTREE_ENTRY",
                format!("Target is not a regular file: {rel}"),
            ));
        }
    }
    Ok(current)
}

pub fn stage_files(
    project: &Path,
    profile: DesktopProfile,
    paths: &[String],
    staged: bool,
) -> Result<Value, GitError> {
    require_write_profile(profile)?;
    if paths.is_empty() || paths.len() > MAX_CHANGES {
        return Err(GitError::new(
            400,
            "INVALID_GIT_INPUT",
            "Provide between 1 and 200 valid paths to stage or unstage.",
        ));
    }
    let mut clean_paths = Vec::with_capacity(paths.len());
    for raw in paths {
        if cfg!(unix) && raw.contains('\\') { return Err(unsafe_repo()); }
        clean_paths.push(normalize_relative_path(raw)?);
    }
    let repo = ApprovedProject::open(project)?;
    for path in &clean_paths { exact_file_selection(&repo, path)?; }
    if staged {
        let mut args: Vec<&str> = vec!["update-index", "--add", "--remove", "--"];
        for p in &clean_paths {
            args.push(p.as_str());
        }
        repo.run_git_write(&args, None, LOCAL_COMMAND_TIMEOUT)?;
    } else if repo.head_oid().is_some() {
        let mut args: Vec<&str> = vec!["reset", "-q", "HEAD", "--"];
        for p in &clean_paths {
            args.push(p.as_str());
        }
        repo.run_git_write(&args, None, LOCAL_COMMAND_TIMEOUT)?;
    } else {
        let mut args: Vec<&str> = vec!["rm", "--cached", "-q", "--ignore-unmatch", "--"];
        for p in &clean_paths {
            args.push(p.as_str());
        }
        repo.run_git_write(&args, None, LOCAL_COMMAND_TIMEOUT)?;
    }
    Ok(json!({
        "ok": true,
        "staged": staged,
        "paths": clean_paths,
    }))
}

pub fn commit_changes(
    project: &Path,
    profile: DesktopProfile,
    message: &str,
) -> Result<Value, GitError> {
    require_write_profile(profile)?;
    let trimmed = message.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_COMMIT_MSG_BYTES || trimmed.contains('\0') {
        return Err(GitError::new(
            400,
            "INVALID_GIT_INPUT",
            "Commit message must be 1..=4096 UTF-8 bytes without NUL.",
        ));
    }
    let repo = ApprovedProject::open(project)?;
    let staged_code = repo.run_git_status_code(&["diff", "--cached", "--quiet"])?;
    if staged_code == 0 {
        return Err(GitError::new(
            400,
            "NOTHING_STAGED",
            "Stage at least one file before committing.",
        ));
    }
    if staged_code != 1 {
        return Err(GitError::new(
            400,
            "GIT_COMMAND_FAILED",
            "Unable to inspect staged index changes.",
        ));
    }
    repo.run_git_write(
        &["commit", "--no-verify", "-m", trimmed],
        None,
        LOCAL_COMMAND_TIMEOUT,
    )?;
    let commit_oid = repo.head_oid();
    let (branch, _, _) = repo.branch_state();
    Ok(json!({
        "ok": true,
        "commit_oid": commit_oid,
        "branch": branch,
        "summary": sanitize_single_line(trimmed, 120),
    }))
}

// Local operator publication is deliberately two-phase. Preparation reads
// local state only; applying consumes a short-lived, process-local challenge
// bound to the action, exact inputs, project, profile, commit and destination.
// A rejected, expired or already-used challenge never reaches a remote command.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationConfirmation {
    pub id: String,
    pub confirm: String,
}

struct PublicationGrant {
    binding: String,
    issued: Instant,
}

static PUBLICATION_GRANTS: std::sync::OnceLock<Mutex<HashMap<String, PublicationGrant>>> =
    std::sync::OnceLock::new();
const PUBLICATION_TTL: Duration = Duration::from_secs(120);

fn publication_grants() -> &'static Mutex<HashMap<String, PublicationGrant>> {
    PUBLICATION_GRANTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn confirmation_required() -> GitError {
    GitError::new(403, "PUBLICATION_CONFIRMATION_REQUIRED",
        "Prepare and explicitly confirm this exact publication first.")
}

fn publication_binding(
    repo: &ApprovedProject, profile: DesktopProfile, plan: &Value,
) -> Result<String, GitError> {
    let bytes = serde_json::to_vec(&json!({
        "version": 2, "repository": repo.selection_identity()?, "profile": profile, "plan": plan,
    })).map_err(|_| GitError::new(500, "INTERNAL_ERROR", "Cannot bind publication."))?;
    Ok(digest_bytes(&bytes))
}

fn prepare_publication(
    repo: &ApprovedProject, profile: DesktopProfile, plan: Value,
) -> Result<Value, GitError> {
    let binding = publication_binding(repo, profile, &plan)?;
    let mut random = [0u8; 32];
    getrandom::fill(&mut random)
        .map_err(|_| GitError::new(500, "INTERNAL_ERROR", "Cannot issue publication confirmation."))?;
    let id: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let mut grants = publication_grants().lock()
        .map_err(|_| GitError::new(500, "INTERNAL_ERROR", "Publication confirmation unavailable."))?;
    grants.retain(|_, grant| grant.issued.elapsed() < PUBLICATION_TTL);
    if grants.len() >= 64 {
        return Err(GitError::new(429, "PUBLICATION_CONFIRMATION_LIMIT", "Too many pending confirmations."));
    }
    grants.insert(id.clone(), PublicationGrant { binding, issued: Instant::now() });
    Ok(json!({ "ok": true, "prepared": true, "confirmation_id": id, "plan": plan,
        "expires_in_seconds": PUBLICATION_TTL.as_secs() }))
}

fn consume_publication(
    repo: &ApprovedProject, profile: DesktopProfile, plan: &Value,
    confirmation: Option<&PublicationConfirmation>,
) -> Result<(), GitError> {
    let confirmation = confirmation.ok_or_else(confirmation_required)?;
    if confirmation.id.len() != 64 { return Err(confirmation_required()); }
    let mut grants = publication_grants().lock()
        .map_err(|_| confirmation_required())?;
    let grant = grants.remove(&confirmation.id).ok_or_else(confirmation_required)?;
    if grant.issued.elapsed() >= PUBLICATION_TTL
        || grant.binding != publication_binding(repo, profile, plan)?
        || Some(confirmation.confirm.as_str()) != plan["confirm_text"].as_str()
    {
        return Err(GitError::new(409, "PUBLICATION_CONFIRMATION_MISMATCH",
            "Publication action, destination, commit, input or confirmation changed; prepare again."));
    }
    Ok(())
}

fn publication_branch(repo: &ApprovedProject) -> Result<(String, String), GitError> {
    let (branch, detached, unborn) = repo.branch_state();
    if detached || unborn {
        return Err(GitError::new(400, "DETACHED_HEAD", "Checkout a committed named branch before publication."));
    }
    let branch = branch.ok_or_else(|| GitError::new(400, "DETACHED_HEAD", "Named branch required."))?;
    validate_branch_name(&branch)?;
    let head = repo.head_oid().ok_or_else(|| GitError::new(400, "DETACHED_HEAD", "Committed HEAD required."))?;
    Ok((branch, head))
}

fn remote_destination(repo: &ApprovedProject, remote: &str, push: bool) -> Result<String, GitError> {
    validate_remote_name(remote)?;
    let args = if push {
        vec!["remote", "get-url", "--push", "--all", remote]
    } else {
        vec!["remote", "get-url", "--all", remote]
    };
    let output = repo.run_git_read(&args, None)?;
    let text = std::str::from_utf8(&output.stdout)
        .map_err(|_| GitError::new(400, "INVALID_GIT_INPUT", "Remote URL is not UTF-8."))?;
    let mut lines = text.lines();
    let destination = lines.next().unwrap_or("");
    // Never display credentials or ambiguously select among several URLs.
    let unsafe_url = destination.is_empty() || destination.len() > MAX_PATH_BYTES
        || lines.next().is_some() || destination.starts_with('-')
        || destination.chars().any(char::is_control)
        || destination.contains(['?', '#'])
        || destination.contains("::")
        || if let Some((scheme, rest)) = destination.split_once("://") {
            let authority = rest.split('/').next().unwrap_or("");
            !matches!(scheme, "https" | "ssh")
                || authority.is_empty()
                || (scheme == "https" && authority.contains('@'))
                || (scheme == "ssh" && authority.split_once('@').is_some_and(|(user, _)| user.contains(':')))
        } else {
            // Only ordinary SSH scp syntax or a local absolute repository path.
            let local = Path::new(destination);
            if local.is_absolute() { inspect_directory_chain(local).is_err() }
            else { !destination.split_once(':').is_some_and(|(host, path)|
                !host.is_empty() && !path.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric() || b"@.-_".contains(&b))) }
        };
    if unsafe_url {
        return Err(GitError::new(400, "PUBLICATION_DESTINATION_UNSUPPORTED",
            "Publication requires one unambiguous, credential-free destination."));
    }
    // A resolved literal URL must not be rewritten again by Git at execution.
    if repo.run_git_status_code(&["config", "--get-regexp", r"^url\..*\.(insteadof|pushinsteadof)$"])? != 1 {
        return Err(GitError::new(400, "PUBLICATION_DESTINATION_UNSUPPORTED",
            "URL rewriting is not supported for confirmed publication."));
    }
    Ok(destination.to_owned())
}

fn push_plan(repo: &ApprovedProject, remote: Option<&str>) -> Result<Value, GitError> {
    let remote = remote.map(str::trim).filter(|v| !v.is_empty()).unwrap_or("origin");
    validate_remote_name(remote)?;
    let (branch, head) = publication_branch(repo)?;
    let destination = remote_destination(repo, remote, true)?;
    Ok(json!({
        "action": "push", "confirm_text": "PUSH", "remote": remote,
        "destination": destination, "branch": branch, "head_oid": head,
        "target_ref": format!("refs/heads/{branch}"),
    }))
}

pub fn push_branch(
    project: &Path,
    profile: DesktopProfile,
    remote: Option<&str>,
    prepare: bool,
    confirmation: Option<&PublicationConfirmation>,
) -> Result<Value, GitError> {
    require_write_profile(profile)?;
    if (!prepare && confirmation.is_none()) || (prepare && confirmation.is_some()) {
        return Err(confirmation_required());
    }
    let repo = ApprovedProject::open(project)?;
    let plan = push_plan(&repo, remote)?;
    if prepare { return prepare_publication(&repo, profile, plan); }
    consume_publication(&repo, profile, &plan, confirmation)?;
    if push_plan(&repo, remote)? != plan {
        return Err(GitError::new(409, "PUBLICATION_CONFIRMATION_MISMATCH", "Publication changed before execution."));
    }
    let destination = plan["destination"].as_str().ok_or_else(confirmation_required)?;
    let head = plan["head_oid"].as_str().ok_or_else(confirmation_required)?;
    let target = plan["target_ref"].as_str().ok_or_else(confirmation_required)?;
    // Use the immutable confirmed commit and literal destination, not a
    // mutable local branch/ref or an inferred/mirror push.
    let refspec = format!("{head}:{target}");
    repo.run_git_write(
        &["push", "--no-verify", "--no-follow-tags", "--recurse-submodules=no", "--", destination, &refspec], None, NETWORK_COMMAND_TIMEOUT,
    )?;
    Ok(json!({ "ok": true, "remote": plan["remote"], "branch": plan["branch"],
        "head_oid": head, "force_push": false }))
}

fn github_repository(destination: &str) -> Result<String, GitError> {
    let path = ["https://github.com/", "ssh://git@github.com/", "git@github.com:"]
        .iter().find_map(|prefix| destination.strip_prefix(prefix))
        .ok_or_else(|| GitError::new(400, "PUBLICATION_DESTINATION_UNSUPPORTED", "PR requires an explicit GitHub origin."))?;
    let path = path.strip_suffix(".git").unwrap_or(path);
    let parts: Vec<_> = path.split('/').collect();
    if parts.len() != 2 || parts.iter().any(|p| p.is_empty() || p.len() > 100
        || matches!(*p, "." | "..") || !p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))) {
        return Err(GitError::new(400, "PUBLICATION_DESTINATION_UNSUPPORTED", "GitHub origin must identify exactly one owner/repository."));
    }
    Ok(format!("github.com/{path}"))
}

fn pr_plan(repo: &ApprovedProject, title: &str, body: &str, base: Option<&str>, draft: bool) -> Result<Value, GitError> {
    let title = title.trim();
    if title.is_empty() || title.len() > MAX_PR_TITLE_BYTES || title.contains(['\0', '\r', '\n'])
        || body.len() > MAX_PR_BODY_BYTES || body.contains('\0') {
        return Err(GitError::new(400, "INVALID_GIT_INPUT", "Invalid pull request title or body."));
    }
    let (branch, head) = publication_branch(repo)?;
    let destination = remote_destination(repo, "origin", false)?;
    let repository = github_repository(&destination)?;
    // An unspecified base must be resolved locally; do not let gh silently
    // select another destination or default branch after confirmation.
    let base = match base.map(str::trim).filter(|s| !s.is_empty()) {
        Some(base) => base.to_owned(),
        None => {
            let out = repo.run_git_read(&["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"], None)?;
            let text = std::str::from_utf8(&out.stdout)
                .map_err(|_| GitError::new(400, "INVALID_GIT_INPUT", "Invalid remote default branch."))?;
            text.trim().strip_prefix("refs/remotes/origin/")
                .ok_or_else(|| GitError::new(400, "INVALID_GIT_INPUT", "Specify an explicit PR base."))?.to_owned()
        }
    };
    validate_branch_name(&base)?;
    if base == branch {
        return Err(GitError::new(400, "INVALID_GIT_INPUT", "PR head and base must differ."));
    }
    Ok(json!({ "action": "open_pr", "confirm_text": "CREATE PR", "destination": destination,
        "repository": repository, "branch": branch, "head_oid": head,
        "base": base, "title": title, "body": body, "draft": draft,
        "head_binding": "Remote branch is mutable. Confirmation authorizes a PR from this branch, including changes after the observed commit." }))
}

pub fn open_pr(
    project: &Path,
    profile: DesktopProfile,
    title: &str,
    body: &str,
    base: Option<&str>,
    draft: bool,
    prepare: bool,
    confirmation: Option<&PublicationConfirmation>,
) -> Result<Value, GitError> {
    require_write_profile(profile)?;
    if (!prepare && confirmation.is_none()) || (prepare && confirmation.is_some()) {
        return Err(confirmation_required());
    }
    let repo = ApprovedProject::open(project)?;
    let plan = pr_plan(&repo, title, body, base, draft)?;
    if prepare { return prepare_publication(&repo, profile, plan); }
    consume_publication(&repo, profile, &plan, confirmation)?;
    if pr_plan(&repo, title, body, base, draft)? != plan {
        return Err(GitError::new(409, "PUBLICATION_CONFIRMATION_MISMATCH", "PR changed before execution."));
    }
    let head = plan["head_oid"].as_str().ok_or_else(confirmation_required)?;
    let branch = plan["branch"].as_str().ok_or_else(confirmation_required)?;
    let destination = plan["destination"].as_str().ok_or_else(confirmation_required)?;
    let repository = plan["repository"].as_str().ok_or_else(confirmation_required)?;
    let base_branch = plan["base"].as_str().ok_or_else(confirmation_required)?;
    let ref_name = format!("refs/heads/{branch}");
    // Refuse an unqualified gh before even inspecting the remote tip.
    let gh = repo.external_executable("gh")?;
    // A PR references a remote branch. Never implicitly push, fork or create
    // a PR from a branch that was not observed at the confirmed commit.
    let remote_tip = repo.run_git_read(&["ls-remote", "--heads", "--", destination, &ref_name], None)?;
    let expected = format!("{head}\t{ref_name}");
    if std::str::from_utf8(&remote_tip.stdout).ok().map(str::trim) != Some(expected.as_str())
        || pr_plan(&repo, title, body, base, draft)? != plan {
        return Err(GitError::new(409, "PUBLICATION_CONFIRMATION_MISMATCH", "Remote branch or local PR plan changed; no PR created."));
    }
    if repo.external_executable("gh")? != gh { return Err(unsafe_repo()); }
    let mut cmd = Command::new(&gh);
    cmd.args(["pr", "create", "--repo", repository, "--head", branch, "--base", base_branch,
        "--title", plan["title"].as_str().ok_or_else(confirmation_required)?, "--body", body]);
    if draft { cmd.arg("--draft"); }
    repo.external_environment(&mut cmd)?;
    repo.verify_layout()?;
    // Explicit repository and head; do not give gh a repository working directory.
    let isolated = EmptyHooksDir::create()?;
    cmd.current_dir(&isolated.path)
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .env("GH_PROMPT_DISABLED", "1").env("GIT_TERMINAL_PROMPT", "0");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = run_command_bounded(cmd, NETWORK_COMMAND_TIMEOUT, MAX_STDOUT_BYTES)?;
    if !out.status.success() {
        return Err(GitError::new(400, "GH_PR_FAILED", "Confirmed pull request creation failed."));
    }
    let url = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    Ok(json!({ "ok": true, "url": url, "branch": branch, "base": base_branch, "draft": draft }))
}

fn validate_remote_name(name: &str) -> Result<(), GitError> {
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(GitError::new(400, "INVALID_GIT_INPUT", "Invalid remote name."));
    }
    Ok(())
}

fn validate_branch_name(name: &str) -> Result<(), GitError> {
    if name.is_empty()
        || name.len() > 128
        || name.starts_with('-')
        || name.contains("..")
        || name.contains('+')
        || name.contains(':')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
    {
        return Err(GitError::new(400, "INVALID_GIT_INPUT", "Invalid branch name."));
    }
    Ok(())
}

fn sanitize_single_line(text: &str, max_chars: usize) -> String {
    text.chars()
        .map(|c| if c == '\n' || c == '\r' || c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max_chars)
        .collect()
}

#[cfg(test)]
mod tests;
