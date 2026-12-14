#![cfg(windows)]
// Lancement réel par le chemin restreint Low-IL. La CI compile la sonde et
// fournit son chemin dans AB_LOW_IL_PROBE (voir docs/QUICKSTART.md).
use agent_bridge_lifecycle::{initialize_operator_settings, workspace_access::inspect_project_access,
    git_revision_windows::{prepare_project_command, ProjectCommandSpec}};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, process::Command, time::Duration};

#[test]
fn low_il_child_starts_and_cannot_write_outside_the_project() {
    let probe = PathBuf::from(std::env::var_os("AB_LOW_IL_PROBE").expect("AB_LOW_IL_PROBE: sonde à CRT statique"));
    let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let base = base.to_str().and_then(|path| path.strip_prefix(r"\\?\")).map(PathBuf::from).unwrap_or(base);
    let root = base.join(format!("ab-low-il-launch-{}", std::process::id()));
    let (project, state, outside) = (root.join("project"), root.join("state"), root.join("outside.txt"));
    std::fs::create_dir_all(&project).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let _cleanup = Cleanup(root.clone());
    std::fs::write(&outside, b"unchanged").unwrap();
    // Comme l'opérateur, d'après `workspace inspect` : lecture et exécution pour le seul SID projet.
    let sid = inspect_project_access(&project).unwrap().project_sid;
    let grant = format!("$p='{}';$a=Get-Acl -LiteralPath $p;$a.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(\
        [Security.Principal.SecurityIdentifier]'{sid}','ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'));\
        Set-Acl -LiteralPath $p $a", project.display().to_string().replace('\'', "''"));
    assert!(Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", &grant]).status().unwrap().success());
    let exe = project.join("low_il_probe.exe");
    std::fs::copy(&probe, &exe).unwrap();
    initialize_operator_settings(&state).unwrap();
    let (catalog, database) = (state.join("commands.json"), state.join("extensions.json"));
    let args = [outside.display().to_string()];
    let spec = ProjectCommandSpec { executable: &exe, expected_sha256: Sha256::digest(std::fs::read(&exe).unwrap()).into(),
        workspace: &project, cwd: &project, args: &args, operator_catalog_file: &catalog, database_file: &database,
        additional_private_paths: &[], deadline: Duration::from_secs(10) };
    // Le jeton Low-IL de l'enfant suspendu est vérifié avant la reprise ;
    // 5 = ERROR_ACCESS_DENIED, observé par l'enfant lui-même.
    let result = prepare_project_command(&spec).unwrap().run().unwrap();
    assert_eq!((result.exit_code, result.stdout.trim()), (0, "READY file=5 registry=5"), "{}", result.stderr);
    assert_eq!(std::fs::read(&outside).unwrap(), b"unchanged");
}
