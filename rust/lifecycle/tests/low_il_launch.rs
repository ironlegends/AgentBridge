#![cfg(windows)]
// Exercise the actual one-shot and interactive Low-IL launchers.
use agent_bridge_lifecycle::{initialize_operator_settings, workspace_access::inspect_project_access,
    git_revision_windows::{prepare_project_command, GitRevisionError, ProjectCommandSpec}};
use sha2::{Digest, Sha256};
use std::{os::windows::process::CommandExt, path::PathBuf, process::Command, time::Duration};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let base = base.to_str().and_then(|path| path.strip_prefix(r"\\?\")).map(PathBuf::from).unwrap_or(base);
        let root = base.join(format!("ab-low-il-launch-{:016x}", getrandom::u64().unwrap()));
        std::fs::create_dir(&root).unwrap();
        Self(root)
    }
}
impl Drop for Fixture { fn drop(&mut self) { std::fs::remove_dir_all(&self.0).unwrap(); } }

#[test]
fn project_command_refuses_ancestor_cwd_and_executable_directory() {
    let fixture = Fixture::new();
    let root = fixture.0.join("ancestor");
    std::fs::create_dir(&root).unwrap();
    let project = root.join("project");
    std::fs::create_dir(&project).unwrap();
    let state = fixture.0.join("state");
    initialize_operator_settings(&state).unwrap();
    let exe = root.join("outside.exe");
    std::fs::write(&exe, b"synthetic image").unwrap();
    let spec = ProjectCommandSpec {
        executable: &exe, expected_sha256: Sha256::digest(b"synthetic image").into(),
        workspace: &project, cwd: &project, args: &[], operator_catalog_file: &state.join("commands.json"),
        database_file: &state.join("extensions.json"), additional_private_paths: &[], deadline: Duration::from_secs(10),
    };
    let inside = project.join("inside.exe");
    std::fs::copy(&exe, &inside).unwrap();
    for invalid in [ProjectCommandSpec { executable: &inside, cwd: &root, ..spec }, spec] {
        assert!(matches!(prepare_project_command(&invalid), Err(GitRevisionError::Refused(_))),
            "ancestor must be refused before token access checks: {:?}", invalid.executable);
    }
}

#[test]
fn low_il_child_starts_and_cannot_write_outside_the_project() {
    let fixture = Fixture::new();
    let root = &fixture.0;
    let (project, state, outside) = (root.join("project"), root.join("state"), root.join("outside.txt"));
    std::fs::create_dir(&project).unwrap();
    std::fs::write(&outside, b"unchanged").unwrap();
    // The restricted token cannot read the dynamic CRT. Build the checked-in
    // probe privately with static linkage so the default suite needs no external specimen.
    let probe = root.join("probe.exe");
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/low_il_probe.rs");
    let output = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .creation_flags(CREATE_NO_WINDOW).current_dir(root)
        .args(["--edition", "2021", "-C", "target-feature=+crt-static", "-o"])
        .arg(&probe).arg(source).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    // Grant read and execute to the same project SID reported by workspace inspect.
    let sid = inspect_project_access(&project).unwrap().project_sid;
    let grant = format!("$p='{}';$a=Get-Acl -LiteralPath $p;$a.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(\
        [Security.Principal.SecurityIdentifier]'{sid}','ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'));\
        Set-Acl -LiteralPath $p $a", project.display().to_string().replace('\'', "''"));
    assert!(Command::new("powershell").creation_flags(CREATE_NO_WINDOW).env_remove("PSModulePath")
        .args(["-NoProfile", "-NonInteractive", "-Command", &grant]).status().unwrap().success());
    let exe = project.join("low_il_probe.exe");
    std::fs::copy(&probe, &exe).unwrap();
    initialize_operator_settings(&state).unwrap();
    let (catalog, database) = (state.join("commands.json"), state.join("extensions.json"));
    let args = [outside.display().to_string()];
    // Listing the project can expose direct children. Keep private witnesses below a non-inheriting directory.
    let private = project.join("private");
    initialize_operator_settings(&private).unwrap();
    let repo = private.join("repo");
    initialize_operator_settings(&repo).unwrap();
    let git = repo.join(".git");
    initialize_operator_settings(&git).unwrap();
    let spec = ProjectCommandSpec { executable: &exe, expected_sha256: Sha256::digest(std::fs::read(&exe).unwrap()).into(),
        workspace: &project, cwd: &project, args: &args, operator_catalog_file: &catalog, database_file: &database,
        additional_private_paths: &[&repo, &git], deadline: Duration::from_secs(10) };
    let private_cwd = ProjectCommandSpec { cwd: &git, ..spec };
    assert!(matches!(prepare_project_command(&private_cwd), Err(GitRevisionError::Refused(_))));
    // The suspended token is verified before resume. The child itself must observe ERROR_ACCESS_DENIED (5).
    let result = prepare_project_command(&spec).unwrap().run().unwrap();
    assert_eq!((result.exit_code, result.stdout.trim()), (0, "READY file=5 registry=5"), "{}", result.stderr);
    let mut session = prepare_project_command(&spec).unwrap().start().unwrap();
    let result = loop {
        let snapshot = session.snapshot().unwrap();
        if !snapshot.running { break snapshot; }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(result.output_complete);
    assert_eq!((result.exit_code, result.stdout.trim()), (Some(0), "READY file=5 registry=5"), "{}", result.stderr);
    assert_eq!(std::fs::read(&outside).unwrap(), b"unchanged");
    drop(session);
    // A readable .git control file must block startup.
    let control = project.join(".git");
    std::fs::write(&control, b"synthetic git control").unwrap();
    let denied = ProjectCommandSpec { additional_private_paths: &[&control], ..spec };
    assert!(matches!(prepare_project_command(&denied),
        Err(GitRevisionError::Os { stage: "LOW_TOKEN_PRIVATE_BOUNDARY", .. })));
}
