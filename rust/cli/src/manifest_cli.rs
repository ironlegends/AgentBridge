use crate::capability_manifest::{
    check_physical_selection, collect_resource_seal_errors, decode_selection, strict_hash,
    verify_resource_seals, BundleSelection, DesktopSelection, FileScopeSelection, UnifiedSelection,
    DOCUMENTED_CATALOGUE_SHA256, INVITATIONS_CATALOGUE_SHA256, ORIGINAL_CATALOGUE_SHA256,
    RESTRICTED_DOCUMENTED_CATALOGUE_SHA256, RESTRICTED_INVITATIONS_CATALOGUE_SHA256,
    RESTRICTED_ORIGINAL_CATALOGUE_SHA256, WEB_CODE_CATALOGUE_SHA256,
    CODE_MODE_CATALOGUE_SHA256, RESTRICTED_CODE_MODE_CATALOGUE_SHA256,
    PORTABLE_CODE_SHA256, PORTABLE_RESTRICTED_SHA256,
};
use crate::catalogue_selection::CatalogueSelection;
use crate::runtime::RuntimeError;
use crate::windows_tools::bundle;
use agent_bridge_lifecycle::{
    private_store::verify_private_dir, read_operator_setting, write_new_unified_manifest,
    LifecycleError,
};
use serde::Deserialize;
use std::ffi::OsString;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

const MAX_RELEASE_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PROTECTED_ROOTS: usize = 16;

const EDITIONS: &[(&str, &str)] = &[
    ("original", ORIGINAL_CATALOGUE_SHA256),
    ("documented", DOCUMENTED_CATALOGUE_SHA256),
    ("invitations", INVITATIONS_CATALOGUE_SHA256),
    ("restricted-original", RESTRICTED_ORIGINAL_CATALOGUE_SHA256),
    ("restricted-documented", RESTRICTED_DOCUMENTED_CATALOGUE_SHA256),
    ("restricted-invitations", RESTRICTED_INVITATIONS_CATALOGUE_SHA256),
    ("web-code", WEB_CODE_CATALOGUE_SHA256),
    ("code-mode", CODE_MODE_CATALOGUE_SHA256),
    ("restricted-code-mode", RESTRICTED_CODE_MODE_CATALOGUE_SHA256),
];

pub(crate) const USAGE: &str = "\
agent-bridge manifest generate <private-settings-directory> (--portable | --release <extracted-release-directory>) --private-root <private-automation-directory> --file-scope <workspace|allowed-roots|os-user> [--allowed-root <directory>]... [--project <absolute-project-directory>] [--protected-root <directory>]... [--edition <original|documented|invitations|restricted-original|restricted-documented|restricted-invitations|web-code|code-mode|restricted-code-mode>] [--on-demand]
agent-bridge manifest check <private-settings-directory> [--project <absolute-project-directory>] [--protected-root <directory>]... [--release <extracted-release-directory>]
Use --portable on Windows, macOS or Linux with restricted-code-mode, code-mode or web-code. Generation defaults to restricted-code-mode. For Code Mode with fully-unlocked startup, specify --edition code-mode. --on-demand lists a few tools and makes the others searchable.";

#[derive(Deserialize)]
struct ReleaseManifest {
    schema: u32,
    application: String,
    components: ReleaseComponents,
}

#[derive(Deserialize)]
struct ReleaseComponents {
    browser: ReleaseComponent,
    native: ReleaseComponent,
}

#[derive(Deserialize)]
struct ReleaseComponent {
    path: String,
    manifest_sha256: String,
}

struct ReleaseBundles {
    browser_root: PathBuf,
    browser_sha256: String,
    native_root: PathBuf,
    native_sha256: String,
}

pub(crate) fn run(options: &[OsString]) -> Result<(), RuntimeError> {
    match options {
        [help] if help == "--help" || help == "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        [action, settings_dir, rest @ ..] if action == "generate" => {
            generate(Path::new(settings_dir), rest)
        }
        [action, settings_dir, rest @ ..] if action == "check" => {
            check(Path::new(settings_dir), rest)
        }
        _ => Err(USAGE.into()),
    }
}

fn read_release_manifest(release_dir: &Path) -> Result<ReleaseBundles, RuntimeError> {
    let release_root = bundle::ordinary(release_dir)
        .map_err(|e| format!("Invalid --release directory: {e}"))?;
    let manifest_path = release_root.join("release-manifest.json");
    let file = bundle::pin(&manifest_path, false)
        .map_err(|e| format!("Cannot read release-manifest.json: {e}"))?;
    if file.metadata()?.len() > MAX_RELEASE_MANIFEST_BYTES {
        return Err("release-manifest.json exceeds 4 MiB limit".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_RELEASE_MANIFEST_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RELEASE_MANIFEST_BYTES {
        return Err("release-manifest.json exceeds 4 MiB limit".into());
    }
    let manifest: ReleaseManifest = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Invalid release-manifest.json: {e}"))?;
    if manifest.schema != 1 || manifest.application != "agent-bridge-desktop-app" {
        return Err("Unsupported release-manifest.json schema or application".into());
    }
    if manifest.components.browser.path != "resources/automation/browser"
        || !strict_hash(&manifest.components.browser.manifest_sha256)
    {
        return Err("Invalid components.browser entry in release-manifest.json".into());
    }
    if manifest.components.native.path != "resources/automation/native"
        || !strict_hash(&manifest.components.native.manifest_sha256)
    {
        return Err("Invalid components.native entry in release-manifest.json".into());
    }
    let browser_root = bundle::ordinary(&release_root.join("resources").join("automation").join("browser"))
        .map_err(|e| format!("Invalid browser bundle directory in release: {e}"))?;
    let native_root = bundle::ordinary(&release_root.join("resources").join("automation").join("native"))
        .map_err(|e| format!("Invalid native bundle directory in release: {e}"))?;
    Ok(ReleaseBundles {
        browser_root,
        browser_sha256: manifest.components.browser.manifest_sha256,
        native_root,
        native_sha256: manifest.components.native.manifest_sha256,
    })
}

fn next_flag_value<'a>(
    iter: &mut std::slice::Iter<'a, OsString>,
    flag: &str,
) -> Result<&'a OsString, RuntimeError> {
    iter.next()
        .ok_or_else(|| format!("Missing value for {flag}. See agent-bridge manifest --help.").into())
}

fn next_flag_str<'a>(
    iter: &mut std::slice::Iter<'a, OsString>,
    flag: &str,
) -> Result<&'a str, RuntimeError> {
    next_flag_value(iter, flag)?
        .to_str()
        .ok_or_else(|| format!("Invalid UTF-8 value for {flag}").into())
}

fn generation_edition(name: Option<&str>) -> Result<(&'static str, &'static str), RuntimeError> {
    let name = name.unwrap_or("restricted-code-mode");
    EDITIONS.iter().copied().find(|(edition, _)| *edition == name)
        .ok_or_else(|| format!("Unsupported --edition. {USAGE}").into())
}

fn generate(settings_dir: &Path, options: &[OsString]) -> Result<(), RuntimeError> {
    let mut release_dir: Option<PathBuf> = None;
    let mut private_root: Option<PathBuf> = None;
    let mut file_scope_kind: Option<String> = None;
    let mut allowed_roots: Vec<PathBuf> = Vec::new();
    let mut project: Option<PathBuf> = None;
    let mut protected_roots: Vec<PathBuf> = Vec::new();
    let mut edition = None;
    let mut portable = false;
    let mut on_demand = false;

    let mut iter = options.iter();
    while let Some(flag_os) = iter.next() {
        let flag = flag_os.to_str().ok_or(USAGE)?;
        match flag {
            "--portable" if !portable => portable = true,
            "--on-demand" if !on_demand => on_demand = true,
            "--release" if release_dir.is_none() => {
                release_dir = Some(PathBuf::from(next_flag_value(&mut iter, flag)?));
            }
            "--private-root" if private_root.is_none() => {
                private_root = Some(PathBuf::from(next_flag_value(&mut iter, flag)?));
            }
            "--file-scope" if file_scope_kind.is_none() => {
                file_scope_kind = Some(next_flag_str(&mut iter, flag)?.to_owned());
            }
            "--allowed-root" => {
                if allowed_roots.len() >= 32 {
                    return Err("At most 32 --allowed-root entries are supported".into());
                }
                allowed_roots.push(PathBuf::from(next_flag_value(&mut iter, flag)?));
            }
            "--project" if project.is_none() => {
                project = Some(PathBuf::from(next_flag_value(&mut iter, flag)?));
            }
            "--protected-root" => {
                if protected_roots.len() >= MAX_PROTECTED_ROOTS {
                    return Err("At most 16 --protected-root entries are supported".into());
                }
                protected_roots.push(PathBuf::from(next_flag_value(&mut iter, flag)?));
            }
            "--edition" if edition.is_none() => {
                edition = Some(next_flag_str(&mut iter, flag)?);
            }
            _ => return Err(USAGE.into()),
        }
    }

    let (edition_name, standard_seal) = generation_edition(edition)?;
    if portable == release_dir.is_some() {
        return Err("Choose exactly one of --portable or --release <extracted-release-directory>".into());
    }
    let catalogue_sha256 = match (portable, edition_name) {
        (true, "restricted-code-mode") => PORTABLE_RESTRICTED_SHA256,
        (true, "code-mode") => PORTABLE_CODE_SHA256,
        (true, "web-code") | (false, _) => standard_seal,
        _ => return Err("Portable workstations support restricted-code-mode, code-mode or web-code".into()),
    };
    let raw_private_root = private_root.ok_or("Missing required --private-root <private-automation-directory>")?;
    let scope_kind = file_scope_kind.ok_or("Missing required --file-scope <workspace|allowed-roots|os-user>")?;

    let file_scope = match scope_kind.as_str() {
        "workspace" => {
            if !allowed_roots.is_empty() {
                return Err("--allowed-root requires --file-scope allowed-roots".into());
            }
            FileScopeSelection::Workspace {}
        }
        "os-user" => {
            if !allowed_roots.is_empty() {
                return Err("--allowed-root requires --file-scope allowed-roots".into());
            }
            FileScopeSelection::OsUser {}
        }
        "allowed-roots" => {
            if allowed_roots.is_empty() {
                return Err("--file-scope allowed-roots requires at least one --allowed-root".into());
            }
            let mut resolved = Vec::with_capacity(allowed_roots.len());
            for root in &allowed_roots {
                resolved.push(
                    bundle::ordinary(root)
                        .map_err(|e| format!("Invalid --allowed-root {}: {e}", root.display()))?,
                );
            }
            FileScopeSelection::AllowedRoots { roots: resolved }
        }
        _ => return Err("Invalid --file-scope (expected workspace, allowed-roots, or os-user)".into()),
    };

    let web = edition_name == "web-code";
    let code = web || matches!(edition_name, "code-mode" | "restricted-code-mode");

    let settings_dir = verify_private_dir(settings_dir)
        .map_err(|e| format!("Invalid private settings directory: {e}"))?;
    let manifest_target = settings_dir.join("unified-v1.json");
    match std::fs::symlink_metadata(&manifest_target) {
        Ok(_) => return Err("Refusing to overwrite existing unified-v1.json".into()),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let private_root = bundle::ordinary(&raw_private_root)
        .map_err(|e| format!("Invalid --private-root: {e}"))?;
    let release = release_dir.as_deref().map(read_release_manifest).transpose()?;
    let (browser, windows, agent_desktop) = if let Some(release) = &release {
        let state = |name: &str| bundle::ordinary(&private_root.join(name))
            .map_err(|e| format!("Missing or invalid private_root child directory {name}: {e}"));
        (
            Some(BundleSelection {
                bundle_root: release.browser_root.clone(),
                manifest_sha256: release.browser_sha256.clone(),
                state_root: state("browser")?,
            }),
            Some(BundleSelection {
                bundle_root: release.native_root.clone(),
                manifest_sha256: release.native_sha256.clone(),
                state_root: state("windows")?,
            }),
            Some(DesktopSelection {
                bundle_root: release.native_root.clone(),
                manifest_sha256: release.native_sha256.clone(),
                state_root: state("desktops")?,
                desktops: Vec::new(),
            }),
        )
    } else {
        (None, None, None)
    };

    let selection = UnifiedSelection {
        version: 1,
        policy_version: 1,
        catalogue_sha256: catalogue_sha256.to_owned(),
        catalogue: match (portable, web) {
            (true, true) => CatalogueSelection::PortableWebCode,
            (true, false) => CatalogueSelection::Portable,
            (false, true) => CatalogueSelection::WebCode,
            (false, false) => CatalogueSelection::Unified,
        },
        focused_mission_id: None,
        private_root,
        file_scope,
        allow_import: false,
        mission_handoff: false,
        attempt_maintenance: None,
        remote_attempts: None,
        on_demand,
        read_batches: code,
        code_mode: code,
        terminal_admin: false,
        browser,
        windows,
        cua_interactive_app: None,
        cua_interactive_foreground:false,
        agent_desktop,
    };

    let mut bytes = serde_json::to_vec_pretty(&selection)?;
    bytes.push(b'\n');
    let selection = decode_selection(&bytes)?;

    let mut all_protected = Vec::with_capacity(1 + protected_roots.len());
    all_protected.push(settings_dir.clone());
    all_protected.extend(protected_roots);
    check_physical_selection(project.as_deref(), &all_protected, &selection)?;
    verify_resource_seals(&selection)?;

    if let Err(error) = write_new_unified_manifest(&settings_dir, &bytes) {
        return match error {
            LifecycleError::Io(io_err) if io_err.kind() == ErrorKind::AlreadyExists => {
                Err("Refusing to overwrite existing unified-v1.json".into())
            }
            other => Err(other.into()),
        };
    }

    println!(
        "{}",
        serde_json::json!({
            "status": "generated",
            "manifest": manifest_target,
            "catalogue_sha256": catalogue_sha256,
            "catalogue_edition": edition_name,
            "file_scope": selection.file_scope,
            "catalogue": selection.catalogue.name(),
            "on_demand": selection.on_demand,
            "browser_manifest_sha256": release.as_ref().map(|r| &r.browser_sha256),
            "native_manifest_sha256": release.as_ref().map(|r| &r.native_sha256),
            "workspace_checked": project.is_some(),
        })
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CatalogueCheck {
    Verified(&'static str),
    PartialCustom,
}

fn check_catalogue_seal(selection: &UnifiedSelection) -> Result<CatalogueCheck, String> {
    if selection.catalogue.is_portable() {
        return selection.portable_edition().map(CatalogueCheck::Verified)
            .ok_or_else(|| "The portable selection does not match its seal.".to_owned());
    }
    if selection.catalogue == CatalogueSelection::WebCode || selection.catalogue_sha256 == WEB_CODE_CATALOGUE_SHA256 {
        return if selection.catalogue == CatalogueSelection::WebCode && selection.catalogue_sha256 == WEB_CODE_CATALOGUE_SHA256 {
            Ok(CatalogueCheck::Verified("web-code"))
        } else {
            Err("The web-code seal requires the matching Web Code selection.".into())
        };
    }
    let standard_edition = EDITIONS.iter().find(|(_, seal)| *seal == selection.catalogue_sha256)
        .map(|(name, _)| *name);
    if let Some(edition @ ("code-mode" | "restricted-code-mode")) = standard_edition {
        return if selection.is_unified_edition(true) {
            Ok(CatalogueCheck::Verified(edition))
        } else {
            Err("The Code Mode seal requires the unified catalogue with code_mode and read_batches.".into())
        };
    }
    match (selection.is_unified_edition(false), standard_edition) {
        (true, Some(edition)) => Ok(CatalogueCheck::Verified(edition)),
        (true, None) => Err(
            "catalogue_sha256 does not match a standard 46-tool seal. Startup verifies the exact runtime digest.".into(),
        ),
        (false, Some(edition)) => Err(format!(
            "standard 46-tool {edition} catalogue_sha256 does not match non-default selection (catalogue={})",
            selection.catalogue.name()
        )),
        (false, None) => Ok(CatalogueCheck::PartialCustom),
    }
}

fn check(settings_dir: &Path, options: &[OsString]) -> Result<(), RuntimeError> {
    let mut project: Option<PathBuf> = None;
    let mut protected_roots: Vec<PathBuf> = Vec::new();
    let mut release_dir: Option<PathBuf> = None;

    let mut iter = options.iter();
    while let Some(flag_os) = iter.next() {
        let flag = flag_os.to_str().ok_or(USAGE)?;
        match flag {
            "--project" if project.is_none() => {
                project = Some(PathBuf::from(next_flag_value(&mut iter, flag)?));
            }
            "--protected-root" => {
                if protected_roots.len() >= MAX_PROTECTED_ROOTS {
                    return Err("At most 16 --protected-root entries are supported".into());
                }
                protected_roots.push(PathBuf::from(next_flag_value(&mut iter, flag)?));
            }
            "--release" if release_dir.is_none() => {
                release_dir = Some(PathBuf::from(next_flag_value(&mut iter, flag)?));
            }
            _ => return Err(USAGE.into()),
        }
    }

    let bytes = read_operator_setting(settings_dir, "unified-v1.json")?;
    let selection = decode_selection(&bytes)?;

    let mut all_protected = Vec::with_capacity(1 + protected_roots.len());
    all_protected.push(settings_dir.to_path_buf());
    all_protected.extend(protected_roots);

    let mut violations = Vec::new();
    let catalogue_check = match check_catalogue_seal(&selection) {
        Ok(check) => Some(check),
        Err(error) => {
            violations.push(format!("catalogue: {error}"));
            None
        }
    };
    if let Err(error) = check_physical_selection(project.as_deref(), &all_protected, &selection) {
        violations.push(format!("disjointness: {error}"));
    }
    for error in collect_resource_seal_errors(&selection) {
        violations.push(format!("digest: {error}"));
    }
    if let Some(release_dir) = &release_dir {
        let bundles = selection.native_bundles()?.ok_or("A portable selection cannot attest --release bundles")?;
        match read_release_manifest(release_dir) {
            Err(error) => violations.push(format!("release-manifest: {error}")),
            Ok(release) => {
                if bundles.browser.manifest_sha256 != release.browser_sha256 {
                    violations.push("digest: browser.manifest_sha256 does not match release-manifest.json".into());
                }
                if bundles.windows.manifest_sha256 != release.native_sha256 {
                    violations.push("digest: windows.manifest_sha256 does not match release-manifest.json".into());
                }
                if bundles.agent_desktop.manifest_sha256 != release.native_sha256 {
                    violations.push("digest: agent_desktop.manifest_sha256 does not match release-manifest.json".into());
                }
            }
        }
    }
    if !violations.is_empty() {
        return Err(violations.join("; ").into());
    }

    let (status, catalogue_edition, catalogue_verification) = match catalogue_check {
        Some(CatalogueCheck::Verified(edition)) => ("ok", edition, "verified"),
        Some(CatalogueCheck::PartialCustom) => ("partial", "custom", "unverified-offline"),
        None => unreachable!("catalogue check failure returned early"),
    };

    println!(
        "{}",
        serde_json::json!({
            "status": status,
            "manifest": settings_dir.join("unified-v1.json"),
            "catalogue": selection.catalogue.name(),
            "on_demand": selection.on_demand,
            "catalogue_sha256": selection.catalogue_sha256,
            "catalogue_edition": catalogue_edition,
            "catalogue_verification": catalogue_verification,
            "file_scope": selection.file_scope,
            "workspace_checked": project.is_some(),
            "protected_roots_checked": all_protected.len(),
            "bundles": selection.native_bundles()?.map(|_| serde_json::json!({
                "browser": "verified",
                "windows": "verified",
                "agent_desktop": "verified",
            }))
        })
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability_manifest::AttemptSelection;

    fn sample_selection() -> UnifiedSelection {
        let bundle = |state: &str| BundleSelection {
            bundle_root: PathBuf::from("C:/qualified/bundle"),
            manifest_sha256: "b".repeat(64),
            state_root: PathBuf::from(format!("C:/qualified/private/{state}")),
        };
        UnifiedSelection {
            version: 1,
            policy_version: 1,
            catalogue_sha256: ORIGINAL_CATALOGUE_SHA256.to_owned(),
            catalogue: CatalogueSelection::Unified,
            focused_mission_id: None,
            private_root: PathBuf::from("C:/qualified/private"),
            file_scope: FileScopeSelection::Workspace {},
            allow_import: false,
            mission_handoff: false,
            attempt_maintenance: None,
            remote_attempts: None,
            on_demand: false,
            read_batches: false,
            code_mode: false,
            terminal_admin: false,
            browser: Some(bundle("browser")),
            windows: Some(bundle("windows")),
            cua_interactive_app: None,
            cua_interactive_foreground:false,
            agent_desktop: Some(DesktopSelection {
                bundle_root: PathBuf::from("C:/qualified/bundle"),
                manifest_sha256: "b".repeat(64),
                state_root: PathBuf::from("C:/qualified/private/desktops"),
                desktops: Vec::new(),
            }),
        }
    }

    #[test]
    fn generation_defaults_to_restricted_code_mode_and_respects_explicit_editions() {
        assert_eq!(generation_edition(None).unwrap(),
            ("restricted-code-mode", RESTRICTED_CODE_MODE_CATALOGUE_SHA256));
        for &(name, seal) in EDITIONS {
            assert_eq!(generation_edition(Some(name)).unwrap(), (name, seal));
        }
        for unknown in ["", "restricted", "code-mode "] {
            assert!(generation_edition(Some(unknown)).is_err());
        }
    }

    #[test]
    fn check_catalogue_seal_validates_standard_and_partial_custom_selections() {
        for &(name, seal) in EDITIONS {
            let mut selection = sample_selection();
            selection.catalogue_sha256 = seal.to_owned();
            if name != "web-code" {
                let mut foreground = selection.clone();
                let code = matches!(name, "code-mode" | "restricted-code-mode");
                foreground.cua_interactive_app = Some(PathBuf::from("C:/qualified/fixture.exe"));
                foreground.cua_interactive_foreground = true;
                foreground.read_batches = code;
                foreground.code_mode = code;
                assert!(check_catalogue_seal(&foreground).is_err(), "{name}: passive seal");
                foreground.catalogue_sha256 = "c".repeat(64);
                assert_eq!(check_catalogue_seal(&foreground), Ok(CatalogueCheck::PartialCustom), "{name}");
            }
            if matches!(name, "web-code" | "code-mode" | "restricted-code-mode") {
                assert!(check_catalogue_seal(&selection).is_err());
                if name == "web-code" { selection.catalogue = CatalogueSelection::WebCode; }
                selection.read_batches = true;
                selection.code_mode = true;
                assert_eq!(check_catalogue_seal(&selection), Ok(CatalogueCheck::Verified(name)));
                selection.catalogue = CatalogueSelection::Code;
                assert!(check_catalogue_seal(&selection).is_err());
                selection.catalogue_sha256 = ORIGINAL_CATALOGUE_SHA256.into();
                assert!(check_catalogue_seal(&selection).is_err());
                continue;
            }
            assert_eq!(check_catalogue_seal(&selection), Ok(CatalogueCheck::Verified(name)));
            selection.read_batches = true;
            assert!(check_catalogue_seal(&selection).is_err());
        }

        for arbitrary in ["0".repeat(64), "a".repeat(64)] {
            let mut bad = sample_selection();
            bad.catalogue_sha256 = arbitrary;
            assert!(check_catalogue_seal(&bad).is_err());
        }

        let mut narrowed = sample_selection();
        narrowed.catalogue = CatalogueSelection::Core;
        assert!(check_catalogue_seal(&narrowed).is_err());

        let mut handoff = sample_selection();
        handoff.mission_handoff = true;
        handoff.catalogue_sha256 = DOCUMENTED_CATALOGUE_SHA256.to_owned();
        assert!(check_catalogue_seal(&handoff).is_err());

        let mut batches = sample_selection();
        batches.read_batches = true;
        assert!(check_catalogue_seal(&batches).is_err());

        let mut attempt = sample_selection();
        attempt.mission_handoff = true;
        attempt.attempt_maintenance = Some(AttemptSelection {
            mission_id: format!("mis_{}", "1".repeat(32)),
            subtask_id: format!("sub_{}", "2".repeat(32)),
            base_commit: "a".repeat(40),
        });
        assert!(check_catalogue_seal(&attempt).is_err());

        let mut remote = sample_selection();
        remote.mission_handoff = true;
        remote.remote_attempts = Some(crate::capability_manifest::RemoteAttemptSelection {
            mission_id: format!("mis_{}", "1".repeat(32)),
            bindings: vec![agent_bridge_missions::attempts::remote::RemoteBinding {
                binding_id: "b-1".into(),
                provider: agent_bridge_missions::attempts::remote::RemoteProvider::Chatgpt,
                account_ref: "acct-1".into(),
                conversation_id: "conv-1".into(),
            }],
        });
        assert!(check_catalogue_seal(&remote).is_err());

        for mut custom in [narrowed, handoff, batches, remote] {
            custom.catalogue_sha256 = "c".repeat(64);
            assert_eq!(
                check_catalogue_seal(&custom),
                Ok(CatalogueCheck::PartialCustom)
            );
        }
    }

    #[test]
    fn generate_rejects_arbitrary_catalogue_sha256_override() {
        let args: Vec<OsString> = [
            "generate",
            "C:/qualified/settings",
            "--release",
            "C:/qualified/release",
            "--private-root",
            "C:/qualified/private",
            "--file-scope",
            "workspace",
            "--catalogue-sha256",
            &"a".repeat(64),
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        let err = run(&args).unwrap_err().to_string();
        assert!(err.contains("agent-bridge manifest generate"));
        assert!(!err.contains("--catalogue-sha256"));
    }
}
