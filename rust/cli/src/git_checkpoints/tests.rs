use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn hidden_git() -> Command {
    let mut cmd = Command::new("git");
    cmd.args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

struct TempRepo {
    root: PathBuf,
    remote: Option<PathBuf>,
}

impl TempRepo {
    fn new(label: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = clean_temp_base().join(format!(
            "ab-git-cp-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let repo = Self {
            root: dir,
            remote: None,
        };
        repo.git(&["init", "-b", "main"]);
        repo.git(&["config", "core.autocrlf", "false"]);
        repo.git(&["config", "user.name", "Test Operator"]);
        repo.git(&["config", "user.email", "operator@example.invalid"]);
        fs::write(repo.root.join("README.md"), "hello\n").unwrap();
        fs::write(repo.root.join("keep.txt"), "initial\n").unwrap();
        repo.git(&["add", "README.md", "keep.txt"]);
        repo.git(&["commit", "-m", "initial"]);
        repo
    }

    fn git(&self, args: &[&str]) -> String {
        let out = hidden_git()
            .args(args)
            .current_dir(&self.root)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn init_bare_remote(&mut self) -> PathBuf {
        let bare = self.root.with_file_name(format!(
            "{}-bare.git",
            self.root.file_name().unwrap().to_string_lossy()
        ));
        let _ = fs::remove_dir_all(&bare);
        let out = hidden_git()
            .args(["init", "--bare"])
            .arg(&bare)
            .output()
            .unwrap();
        assert!(out.status.success());
        self.git(&["remote", "add", "origin", &bare.to_string_lossy()]);
        self.remote = Some(bare.clone());
        bare
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
        if let Some(remote) = &self.remote {
            let _ = fs::remove_dir_all(remote);
        }
    }
}

#[test]
fn checkpoint_and_restore_round_trip_preserves_head_index_and_other_files() {
    let repo = TempRepo::new("roundtrip");
    fs::write(repo.root.join("app.txt"), "v1\n").unwrap();
    let cp1 = create_checkpoint(
        &repo.root,
        DesktopProfile::WorkspaceWrite,
        Some("Before agent edit"),
        Some("manual"),
        None,
        None,
    )
    .unwrap();
    assert!(cp1.ref_name.starts_with(CHECKPOINT_REF_PREFIX));

    let head_before = repo.git(&["rev-parse", "HEAD"]);
    // Stage a separate change in index and keep an unrelated modified file.
    fs::write(repo.root.join("staged.txt"), "staged-content\n").unwrap();
    repo.git(&["add", "staged.txt"]);
    fs::write(repo.root.join("other.txt"), "untouched-change\n").unwrap();
    let index_before = fs::read(repo.root.join(".git/index")).unwrap();

    // Mutate tracked and untracked files after checkpoint.
    fs::write(repo.root.join("app.txt"), "v2-broken\n").unwrap();
    fs::write(repo.root.join("extra.txt"), "unexpected\n").unwrap();
    fs::remove_file(repo.root.join("keep.txt")).unwrap();

    // Preview restore of app.txt, keep.txt, extra.txt only (leaving other.txt and staged.txt alone).
    let scope = vec![
        "app.txt".to_owned(),
        "keep.txt".to_owned(),
        "extra.txt".to_owned(),
    ];
    let preview = preview_restore(&repo.root, &cp1.id, Some(&scope)).unwrap();
    // Read-only preview must not touch index or HEAD.
    assert_eq!(repo.git(&["rev-parse", "HEAD"]), head_before);
    assert_eq!(fs::read(repo.root.join(".git/index")).unwrap(), index_before);
    let expected: Vec<String> = serde_json::from_value(preview["exact_files"].clone()).unwrap();
    assert_eq!(expected, vec!["app.txt", "extra.txt", "keep.txt"]);

    let fingerprint = preview["preview_fingerprint"].as_str().unwrap();
    // Confirmation mismatch and missing RESTORE verb must fail closed.
    let mismatch = apply_restore(
        &repo.root,
        DesktopProfile::WorkspaceWrite,
        &cp1.id,
        Some(&scope),
        &["app.txt".to_owned()],
        "RESTORE",
        fingerprint,
    )
    .unwrap_err();
    assert_eq!(mismatch.code, "RESTORE_CONFIRMATION_MISMATCH");

    let no_confirm = apply_restore(
        &repo.root,
        DesktopProfile::WorkspaceWrite,
        &cp1.id,
        Some(&scope),
        &expected,
        "YES",
        fingerprint,
    )
    .unwrap_err();
    assert_eq!(no_confirm.code, "CONFIRMATION_REQUIRED");

    // On hosts without mandatory exact-object exclusion, the full
    // plan must refuse before creating or mutating any selected file.
    if !GIT_RESTORE_EXISTING_MUTATIONS_SUPPORTED {
        assert!(preview["restore_blocked_reason"].is_string());
        let error=apply_restore(&repo.root,DesktopProfile::WorkspaceWrite,&cp1.id,
            Some(&scope),&expected,"RESTORE",fingerprint).unwrap_err();
        assert_eq!(error.code,"RESTORE_EXISTING_MUTATION_UNSUPPORTED");
        assert_eq!(fs::read_to_string(repo.root.join("app.txt")).unwrap(),"v2-broken\n");
        assert_eq!(fs::read_to_string(repo.root.join("extra.txt")).unwrap(),"unexpected\n");
        assert!(!repo.root.join("keep.txt").exists());
        assert_eq!(fs::read(repo.root.join(".git/index")).unwrap(),index_before);
        assert_eq!(repo.git(&["rev-parse","HEAD"]),head_before);
        assert_eq!(list_checkpoints(&repo.root).unwrap().len(),1);
        return;
    }

    // Apply restore and verify backup checkpoint, restored contents, index, HEAD, and other files.
    let receipt = apply_restore(
        &repo.root,
        DesktopProfile::WorkspaceWrite,
        &cp1.id,
        Some(&scope),
        &expected,
        "RESTORE",
        fingerprint,
    )
    .unwrap();
    assert_eq!(receipt["index_preserved"], true);
    assert_eq!(receipt["head_preserved"], true);
    assert_eq!(receipt["backup_checkpoint"]["kind"], "pre-restore");
    assert_eq!(fs::read_to_string(repo.root.join("app.txt")).unwrap(), "v1\n");
    assert_eq!(fs::read_to_string(repo.root.join("keep.txt")).unwrap(), "initial\n");
    assert!(!repo.root.join("extra.txt").exists());
    assert_eq!(fs::read_to_string(repo.root.join("other.txt")).unwrap(), "untouched-change\n");
    assert_eq!(fs::read_to_string(repo.root.join("staged.txt")).unwrap(), "staged-content\n");
    assert_eq!(fs::read(repo.root.join(".git/index")).unwrap(), index_before);
    assert_eq!(repo.git(&["rev-parse", "HEAD"]), head_before);

    // Verify the automatic pre-restore backup captured v2-broken.
    let backup_id = receipt["backup_checkpoint"]["id"].as_str().unwrap();
    let backup_preview = preview_restore(&repo.root, backup_id, Some(&["app.txt".to_owned()])).unwrap();
    assert_eq!(backup_preview["exact_files"], json!(["app.txt"]));
}

#[test]
fn profile_refusals_block_mutations_but_allow_reads() {
    let repo = TempRepo::new("profiles");
    fs::write(repo.root.join("README.md"), "modified\n").unwrap();

    let ov = overview(&repo.root, DesktopProfile::ReadOnly, None).unwrap();
    assert_eq!(ov["can_write"], false);
    let d = diff(&repo.root, "README.md", false).unwrap();
    assert!(d["diff"].as_str().unwrap().contains("+modified"));

    assert_eq!(
        create_checkpoint(&repo.root, DesktopProfile::ReadOnly, None, None, None, None)
            .unwrap_err()
            .code,
        "WRITE_PROFILE_REQUIRED"
    );
    assert_eq!(
        stage_files(&repo.root, DesktopProfile::ReadOnly, &["README.md".into()], true)
            .unwrap_err()
            .code,
        "WRITE_PROFILE_REQUIRED"
    );
    assert_eq!(
        commit_changes(&repo.root, DesktopProfile::ReadOnly, "msg")
            .unwrap_err()
            .code,
        "WRITE_PROFILE_REQUIRED"
    );
    assert_eq!(
        push_branch(&repo.root, DesktopProfile::ReadOnly, None, false, None)
            .unwrap_err()
            .code,
        "WRITE_PROFILE_REQUIRED"
    );
    assert_eq!(
        open_pr(&repo.root, DesktopProfile::ReadOnly, "Title", "Body", None, false, false, None)
            .unwrap_err()
            .code,
        "WRITE_PROFILE_REQUIRED"
    );
    assert_eq!(
        apply_restore(
            &repo.root,
            DesktopProfile::ReadOnly,
            "123-abcd",
            None,
            &["README.md".into()],
            "RESTORE",
            ""
        )
        .unwrap_err()
        .code,
        "WRITE_PROFILE_REQUIRED"
    );
}

#[test]
fn stage_commit_and_push_reject_force_and_hook_execution() {
    let mut repo = TempRepo::new("push");
    let bare = repo.init_bare_remote();

    // Plant a failing pre-commit hook to prove core.hooksPath override disables repo hooks.
    let hook_path = repo.root.join(".git/hooks/pre-commit");
    fs::write(&hook_path, "#!/bin/sh\necho HOOK_RAN >&2\nexit 1\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fs::write(repo.root.join("feature.txt"), "ok\n").unwrap();
    stage_files(&repo.root, DesktopProfile::WorkspaceWrite, &["feature.txt".into()], true).unwrap();
    let committed = commit_changes(&repo.root, DesktopProfile::WorkspaceWrite, "Add feature").unwrap();
    assert_eq!(committed["ok"], true);
    let prepared = push_branch(&repo.root, DesktopProfile::WorkspaceWrite, Some("origin"), true, None).unwrap();
    let consent = PublicationConfirmation { id: prepared["confirmation_id"].as_str().unwrap().into(), confirm: "PUSH".into() };
    let pushed = push_branch(&repo.root, DesktopProfile::WorkspaceWrite, Some("origin"), false, Some(&consent)).unwrap();
    assert_eq!(pushed["force_push"], false);
    assert_eq!(pushed["branch"], "main");

    // Verify bare remote received commit without rewriting history or running hook.
    let remote_log = hidden_git()
        .args(["--git-dir", &bare.to_string_lossy(), "log", "--oneline", "main"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&remote_log.stdout).contains("Add feature"));

    // Invalid remote rejected cleanly.
    assert_eq!(
        push_branch(&repo.root, DesktopProfile::WorkspaceWrite, Some("--force"), true, None)
            .unwrap_err()
            .code,
        "INVALID_GIT_INPUT"
    );

    // Diverge bare remote via sibling temp clone and verify non-fast-forward push fails.
    struct TempClone(PathBuf);
    impl Drop for TempClone {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let clone_dir = TempClone(repo.root.with_file_name(format!(
        "{}-clone",
        repo.root.file_name().unwrap().to_string_lossy()
    )));
    let _ = fs::remove_dir_all(&clone_dir.0);
    let clone_out = hidden_git()
        .args(["clone", "--branch", "main"])
        .arg(&bare)
        .arg(&clone_dir.0)
        .output()
        .unwrap();
    assert!(clone_out.status.success());
    let run_clone = |args: &[&str]| {
        let out = hidden_git()
            .args(args)
            .current_dir(&clone_dir.0)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} in clone failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_clone(&["config", "user.name", "Other Operator"]);
    run_clone(&["config", "user.email", "other@example.invalid"]);
    fs::write(clone_dir.0.join("remote_ahead.txt"), "remote\n").unwrap();
    run_clone(&["add", "remote_ahead.txt"]);
    run_clone(&["commit", "-m", "Remote advance"]);
    run_clone(&["push", "origin", "HEAD:refs/heads/main"]);

    let remote_tip_before = hidden_git()
        .arg("--git-dir")
        .arg(&bare)
        .args(["rev-parse", "refs/heads/main"])
        .output()
        .unwrap();
    let remote_tip_before = String::from_utf8_lossy(&remote_tip_before.stdout).trim().to_owned();

    fs::write(repo.root.join("local_diverge.txt"), "local\n").unwrap();
    stage_files(&repo.root, DesktopProfile::WorkspaceWrite, &["local_diverge.txt".into()], true).unwrap();
    commit_changes(&repo.root, DesktopProfile::WorkspaceWrite, "Diverging local commit").unwrap();
    let prepared = push_branch(&repo.root, DesktopProfile::WorkspaceWrite, Some("origin"), true, None).unwrap();
    let consent = PublicationConfirmation { id: prepared["confirmation_id"].as_str().unwrap().into(), confirm: "PUSH".into() };
    let non_ff = push_branch(&repo.root, DesktopProfile::WorkspaceWrite, Some("origin"), false, Some(&consent)).unwrap_err();
    assert_eq!(non_ff.code, "GIT_COMMAND_FAILED");

    let remote_tip_after = hidden_git()
        .arg("--git-dir")
        .arg(&bare)
        .args(["rev-parse", "refs/heads/main"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&remote_tip_after.stdout).trim(),
        remote_tip_before
    );
}

#[test]
fn full_restore_preserves_ignored_files_index_and_head() {
    let repo = TempRepo::new("full-restore");
    fs::write(repo.root.join(".gitignore"), "ignored.log\n").unwrap();
    fs::write(repo.root.join("ignored.log"), "initial-ignored\n").unwrap();

    let cp = create_checkpoint(
        &repo.root,
        DesktopProfile::WorkspaceWrite,
        Some("Full snapshot"),
        Some("manual"),
        None,
        None,
    )
    .unwrap();

    fs::write(repo.root.join("README.md"), "changed\n").unwrap();
    fs::write(repo.root.join("extra_untracked.txt"), "remove-me\n").unwrap();
    fs::write(repo.root.join("ignored.log"), "keep-ignored-mutation\n").unwrap();
    fs::write(repo.root.join("keep.txt"), "staged-new\n").unwrap();
    repo.git(&["add", "keep.txt"]);
    let head_before = repo.git(&["rev-parse", "HEAD"]);
    let index_before = fs::read(repo.root.join(".git/index")).unwrap();

    let preview = preview_restore(&repo.root, &cp.id, None).unwrap();
    let exact_files: Vec<String> = serde_json::from_value(preview["exact_files"].clone()).unwrap();
    assert_eq!(
        exact_files,
        vec!["README.md", "extra_untracked.txt", "keep.txt"]
    );

    let applied = apply_restore(
        &repo.root,
        DesktopProfile::WorkspaceWrite,
        &cp.id,
        None,
        &exact_files,
        "RESTORE",
        preview["preview_fingerprint"].as_str().unwrap(),
    );
    if !GIT_RESTORE_EXISTING_MUTATIONS_SUPPORTED {
        assert_eq!(applied.unwrap_err().code,"RESTORE_EXISTING_MUTATION_UNSUPPORTED");
        assert_eq!(fs::read_to_string(repo.root.join("README.md")).unwrap(),"changed\n");
        assert_eq!(fs::read_to_string(repo.root.join("keep.txt")).unwrap(),"staged-new\n");
        assert_eq!(fs::read_to_string(repo.root.join("extra_untracked.txt")).unwrap(),"remove-me\n");
        assert_eq!(fs::read_to_string(repo.root.join("ignored.log")).unwrap(),"keep-ignored-mutation\n");
        assert_eq!(fs::read(repo.root.join(".git/index")).unwrap(),index_before);
        assert_eq!(repo.git(&["rev-parse","HEAD"]),head_before);
        return;
    }
    let receipt=applied.unwrap();
    assert_eq!(receipt["backup_checkpoint"]["kind"], "pre-restore");
    assert_eq!(fs::read_to_string(repo.root.join("README.md")).unwrap(), "hello\n");
    assert_eq!(fs::read_to_string(repo.root.join("keep.txt")).unwrap(), "initial\n");
    assert!(!repo.root.join("extra_untracked.txt").exists());
    assert_eq!(
        fs::read_to_string(repo.root.join("ignored.log")).unwrap(),
        "keep-ignored-mutation\n"
    );
    assert_eq!(fs::read(repo.root.join(".git/index")).unwrap(), index_before);
    assert_eq!(repo.git(&["rev-parse", "HEAD"]), head_before);
}

#[cfg(windows)]
#[test]
fn restore_with_open_editor_refuses_after_backup_and_preserves_editor_bytes() {
    use std::os::windows::fs::OpenOptionsExt;
    use std::io::Write;
    let repo=TempRepo::new("locked-editor");
    let profile=DesktopProfile::WorkspaceWrite;
    let cp=create_checkpoint(&repo.root,profile,None,None,None,None).unwrap();
    let path=repo.root.join("keep.txt");
    fs::write(&path,b"editor unsaved-to-checkpoint bytes\n").unwrap();
    let scope=vec!["keep.txt".to_owned()];
    let preview=preview_restore(&repo.root,&cp.id,Some(&scope)).unwrap();
    let index=fs::read(repo.root.join(".git/index")).unwrap();
    let head=repo.git(&["rev-parse","HEAD"]);
    // This ordinary editor shares reads (including the backup's Git
    // read), but retains write access until the restore refuses.
    let mut editor=OpenOptions::new().read(true).write(true).share_mode(7).open(&path).unwrap();
    let error=apply_restore(&repo.root,profile,&cp.id,Some(&scope),&scope,"RESTORE",
        preview["preview_fingerprint"].as_str().unwrap()).unwrap_err();
    assert_eq!(error.status,409,"{error}");
    assert!(error.message.contains("RESTORE_EXCLUSIVE_OWNERSHIP_REFUSED"),"{error}");
    let details=error.details.unwrap();
    let backup_id=details["backup_checkpoint_id"].as_str().unwrap();
    let backup=list_checkpoints(&repo.root).unwrap().into_iter()
        .find(|cp|cp.id==backup_id).unwrap();
    assert_eq!(backup.kind,"pre-restore");
    assert_eq!(repo.git(&["show",&format!("{}:keep.txt",backup.commit_oid)]),
        "editor unsaved-to-checkpoint bytes");
    assert_eq!(fs::read(&path).unwrap(),b"editor unsaved-to-checkpoint bytes\n");
    editor.write_all(b"editor continued\n").unwrap();
    editor.set_len(17).unwrap();
    editor.sync_all().unwrap();
    drop(editor);
    assert_eq!(fs::read(&path).unwrap(),b"editor continued\n");
    assert_eq!(fs::read(repo.root.join(".git/index")).unwrap(),index);
    assert_eq!(repo.git(&["rev-parse","HEAD"]),head);
}

#[test]
fn stale_restore_preview_refuses_same_paths_new_bytes_or_selection() {
    let repo = TempRepo::new("stale-preview");
    let cp = create_checkpoint(&repo.root, DesktopProfile::WorkspaceWrite, None, None, None, None).unwrap();
    let scope = vec!["keep.txt".to_owned()];
    fs::write(repo.root.join("keep.txt"), "new content\n").unwrap();
    let preview = preview_restore(&repo.root, &cp.id, Some(&scope)).unwrap();
    let fingerprint = preview["preview_fingerprint"].as_str().unwrap();
    let initial_index = fs::read(repo.root.join(".git/index")).unwrap();
    let initial_head = repo.git(&["rev-parse", "HEAD"]);
    // Same path/action, different contents. Must reject before backup or mutation.
    fs::write(repo.root.join("keep.txt"), "later work\n").unwrap();
    assert_eq!(apply_restore(&repo.root, DesktopProfile::WorkspaceWrite, &cp.id,
        Some(&scope), &scope, "RESTORE", fingerprint).unwrap_err().code, "RESTORE_PREVIEW_STALE");
    assert_eq!(fs::read_to_string(repo.root.join("keep.txt")).unwrap(), "later work\n");
    assert_eq!(list_checkpoints(&repo.root).unwrap().len(), 1);
    assert_eq!(fs::read(repo.root.join(".git/index")).unwrap(), initial_index);
    assert_eq!(repo.git(&["rev-parse", "HEAD"]), initial_head);

    let current = preview_restore(&repo.root, &cp.id, Some(&scope)).unwrap();
    assert_eq!(apply_restore(&repo.root, DesktopProfile::WorkspaceWrite, &cp.id,
        None, &scope, "RESTORE", current["preview_fingerprint"].as_str().unwrap()).unwrap_err().code,
        "RESTORE_PREVIEW_STALE");
}

#[test]
fn restore_recreates_multiple_files_in_its_own_missing_parent() {
    let repo = TempRepo::new("missing-parent");
    fs::create_dir_all(repo.root.join("nested/sub")).unwrap();
    fs::write(repo.root.join("nested/a.txt"), "first\n").unwrap();
    fs::write(repo.root.join("nested/sub/b.txt"), "second\n").unwrap();
    let profile = DesktopProfile::WorkspaceWrite;
    let cp = create_checkpoint(&repo.root, profile, None, None, None, None).unwrap();
    fs::remove_dir_all(repo.root.join("nested")).unwrap();
    let scope = vec!["nested/a.txt".to_owned(), "nested/sub/b.txt".to_owned()];
    let preview = preview_restore(&repo.root, &cp.id, Some(&scope)).unwrap();
    let fingerprint = preview["preview_fingerprint"].as_str().unwrap();
    apply_restore(&repo.root, profile, &cp.id, Some(&scope), &scope, "RESTORE", fingerprint).unwrap();
    assert_eq!(fs::read_to_string(repo.root.join("nested/a.txt")).unwrap(), "first\n");
    assert_eq!(fs::read_to_string(repo.root.join("nested/sub/b.txt")).unwrap(), "second\n");
}

#[test]
fn restore_refuses_changed_checkpoint_revision_and_target_type() {
    let repo = TempRepo::new("changed-checkpoint");
    let profile = DesktopProfile::WorkspaceWrite;
    let cp = create_checkpoint(&repo.root, profile, None, None, None, None).unwrap();
    fs::write(repo.root.join("keep.txt"), "alternate snapshot\n").unwrap();
    let other = create_checkpoint(&repo.root, profile, None, None, None, None).unwrap();
    let scope = vec!["keep.txt".to_owned()];
    fs::write(repo.root.join("keep.txt"), "later content\n").unwrap();
    let preview = preview_restore(&repo.root, &cp.id, Some(&scope)).unwrap();
    repo.git(&["update-ref", &format!("refs/agent-bridge/checkpoints/{}", cp.id), &other.commit_oid]);
    assert_eq!(apply_restore(&repo.root, profile, &cp.id, Some(&scope), &scope, "RESTORE",
        preview["preview_fingerprint"].as_str().unwrap()).unwrap_err().code, "RESTORE_PREVIEW_STALE");
    assert_eq!(fs::read_to_string(repo.root.join("keep.txt")).unwrap(), "later content\n");
    let preview = preview_restore(&repo.root, &cp.id, Some(&scope)).unwrap();
    fs::remove_file(repo.root.join("keep.txt")).unwrap();
    fs::create_dir(repo.root.join("keep.txt")).unwrap();
    assert!(apply_restore(&repo.root, profile, &cp.id, Some(&scope), &scope, "RESTORE",
        preview["preview_fingerprint"].as_str().unwrap()).is_err());
    assert!(repo.root.join("keep.txt").is_dir());
}

#[test]
fn checkpoint_preserves_tracked_ignored_and_real_index_even_when_absent() {
    let repo = TempRepo::new("tracked-ignored");
    fs::write(repo.root.join(".gitignore"), "keep.txt\nignored.txt\n").unwrap();
    fs::write(repo.root.join("keep.txt"), "tracked now ignored\n").unwrap();
    fs::write(repo.root.join("new.txt"), "new allowed\n").unwrap();
    fs::write(repo.root.join("ignored.txt"), "ignored\n").unwrap();
    let head = repo.git(&["rev-parse", "HEAD"]);
    let index_path = repo.root.join(".git/index");
    let index = fs::read(&index_path).unwrap();
    let cp = create_checkpoint(&repo.root, DesktopProfile::WorkspaceWrite, None, None, None, None).unwrap();
    let tree = repo.git(&["ls-tree", "-r", "--name-only", &cp.commit_oid]);
    assert!(tree.lines().any(|p| p == "keep.txt"));
    assert!(tree.lines().any(|p| p == "new.txt"));
    assert!(!tree.lines().any(|p| p == "ignored.txt"));
    assert_eq!(repo.git(&["show", &format!("{}:keep.txt",cp.commit_oid)]), "tracked now ignored");
    assert_eq!(fs::read(&index_path).unwrap(), index);
    assert_eq!(repo.git(&["rev-parse", "HEAD"]), head);

    fs::remove_file(&index_path).unwrap();
    let absent_cp = create_checkpoint(&repo.root, DesktopProfile::WorkspaceWrite, None, None, None, None).unwrap();
    assert!(!index_path.exists());
    assert_eq!(repo.git(&["show", &format!("{}:keep.txt",absent_cp.commit_oid)]), "tracked now ignored");
    assert_eq!(repo.git(&["rev-parse", "HEAD"]), head);
}

#[test]
fn linked_worktree_checkpoint_uses_its_own_index() {
    let repo = TempRepo::new("linked-worktree");
    let checkout = repo.root.with_file_name(format!("{}-linked",repo.root.file_name().unwrap().to_string_lossy()));
    struct Cleanup(PathBuf);
    impl Drop for Cleanup { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
    let _cleanup = Cleanup(checkout.clone());
    repo.git(&["worktree", "add", "-b", "linked", checkout.to_str().unwrap()]);
    fs::write(checkout.join(".gitignore"), "keep.txt\n").unwrap();
    fs::write(checkout.join("keep.txt"), "linked tracked\n").unwrap();
    let linked = ApprovedProject::open(&checkout).unwrap();
    let index_out = linked.run_git_read(&["rev-parse","--path-format=absolute","--git-path","index"],None).unwrap();
    let index_path = PathBuf::from(std::str::from_utf8(&index_out.stdout).unwrap().trim());
    let index = fs::read(&index_path).unwrap();
    let main_index = fs::read(repo.root.join(".git/index")).unwrap();
    let head = linked.head_oid().unwrap();
    let cp = create_checkpoint(&checkout, DesktopProfile::WorkspaceWrite, None, None, None, None).unwrap();
    let bytes = linked.run_git_read(&["show",&format!("{}:keep.txt",cp.commit_oid)],None).unwrap().stdout;
    assert_eq!(bytes,b"linked tracked\n");
    assert_eq!(fs::read(&index_path).unwrap(),index);
    assert_eq!(fs::read(repo.root.join(".git/index")).unwrap(),main_index);
    assert_eq!(linked.head_oid().unwrap(),head);
}

#[test]
fn restore_refuses_unproven_linked_file_and_keeps_other_file() {
    let repo = TempRepo::new("refused-link");
    let cp = create_checkpoint(&repo.root, DesktopProfile::WorkspaceWrite, None, None, None, None).unwrap();
    let keep = repo.root.join("keep.txt");
    fs::write(&keep, "later content\n").unwrap();
    let alias = repo.root.join("alias.txt");
    fs::hard_link(&keep, &alias).unwrap();
    assert!(preview_restore(&repo.root, &cp.id, Some(&["keep.txt".into()])).is_err());
    assert_eq!(fs::read_to_string(&keep).unwrap(), "later content\n");
    assert_eq!(fs::read_to_string(&alias).unwrap(), "later content\n");
}

#[test]
fn publication_requires_exact_single_use_consent_without_network() {
    let repo = TempRepo::new("publication-consent");
    repo.git(&["remote", "add", "origin", "https://github.com/example/first.git"]);
    let profile = DesktopProfile::WorkspaceWrite;
    assert_eq!(push_branch(&repo.root, profile, None, false, None).unwrap_err().code,
        "PUBLICATION_CONFIRMATION_REQUIRED");
    assert_eq!(open_pr(&repo.root, profile, "Title", "Body", Some("release"), false, false, None)
        .unwrap_err().code, "PUBLICATION_CONFIRMATION_REQUIRED");
    let prepared = push_branch(&repo.root, profile, None, true, None).unwrap();
    assert_eq!(prepared["plan"]["head_oid"],repo.git(&["rev-parse","HEAD"]));
    assert_eq!(prepared["plan"]["destination"],"https://github.com/example/first.git");
    let consent = PublicationConfirmation { id: prepared["confirmation_id"].as_str().unwrap().into(), confirm:"PUSH".into() };
    repo.git(&["remote","set-url","origin","https://github.com/example/second.git"]);
    assert_eq!(push_branch(&repo.root,profile,None,false,Some(&consent)).unwrap_err().code,
        "PUBLICATION_CONFIRMATION_MISMATCH");
    assert_eq!(push_branch(&repo.root,profile,None,false,Some(&consent)).unwrap_err().code,
        "PUBLICATION_CONFIRMATION_REQUIRED");

    let pr = open_pr(&repo.root,profile,"Title","Body",Some("release"),false,true,None).unwrap();
    let consent = PublicationConfirmation{id:pr["confirmation_id"].as_str().unwrap().into(),confirm:"CREATE PR".into()};
    assert_eq!(open_pr(&repo.root,profile,"Title","Different body",Some("release"),false,false,Some(&consent)).unwrap_err().code,
        "PUBLICATION_CONFIRMATION_MISMATCH");

    let prepared = push_branch(&repo.root,profile,None,true,None).unwrap();
    let consent=PublicationConfirmation{id:prepared["confirmation_id"].as_str().unwrap().into(),confirm:"PUSH".into()};
    repo.git(&["commit","--allow-empty","-m","New head"]);
    assert_eq!(push_branch(&repo.root,profile,None,false,Some(&consent)).unwrap_err().code,
        "PUBLICATION_CONFIRMATION_MISMATCH");

    // The matching challenge can be consumed exactly once, but never
    // dispatch a real push or PR in this refusal-only test.
    let approved = ApprovedProject::open(&repo.root).unwrap();
    let plan = push_plan(&approved,None).unwrap();
    let prepared = prepare_publication(&approved,profile,plan.clone()).unwrap();
    let consent=PublicationConfirmation{id:prepared["confirmation_id"].as_str().unwrap().into(),confirm:"PUSH".into()};
    consume_publication(&approved,profile,&plan,Some(&consent)).unwrap();
    assert!(consume_publication(&approved,profile,&plan,Some(&consent)).is_err());
}

#[test]
fn diff_redacts_sensitive_files_and_inline_secrets() {
    let repo = TempRepo::new("redact");
    fs::write(repo.root.join(".env"), "API_KEY=supersecret\n").unwrap();
    let env_diff = diff(&repo.root, ".env", false).unwrap();
    assert_eq!(env_diff["redacted"], true);
    assert_eq!(env_diff["diff_redacted_reason"], "sensitive_file");
    assert_eq!(env_diff["diff"], "");

    let fake_gh = concat!("gh", "p_", "1234567890abcdef123456");
    let fake_oai = concat!("sk-", "1234567890abcdef123456");
    fs::write(
        repo.root.join("README.md"),
        format!("token = \"{fake_gh}\"\nBearer {fake_oai}\nnormal = 42\n"),
    )
    .unwrap();
    let readme_diff = diff(&repo.root, "README.md", false).unwrap();
    assert_eq!(readme_diff["redacted"], true);
    let text = readme_diff["diff"].as_str().unwrap();
    assert!(!text.contains(fake_gh));
    assert!(!text.contains(fake_oai));
    assert!(text.contains("[REDACTED]"));
    assert!(text.contains("normal = 42"));
}

#[test]
fn activity_tracker_creates_pre_agent_checkpoint_and_records_attribution() {
    let repo = TempRepo::new("tracker");
    let tracker = GitActivityTracker::new();
    tracker.bind_project(repo.root.clone(), None);
    tracker.maybe_pre_agent_checkpoint("sess_1", "desktop_write_file", &repo.root).unwrap();
    tracker.record_tool_success(
        "desktop_write_file",
        &json!({"path": "README.md", "content": "x", "mode": "rewrite"}),
        Some("sess_1"),
        Some("gemini"),
        Some("ctx_11111111111111111111111111111111"),
        Some("mis_22222222222222222222222222222222"),
    );

    let ov = overview(&repo.root, DesktopProfile::ReadOnly, Some(&tracker)).unwrap();
    assert_eq!(ov["checkpoints"].as_array().unwrap().len(), 1);
    assert_eq!(ov["checkpoints"][0]["kind"], "pre-agent");

    fs::write(repo.root.join("README.md"), "updated\n").unwrap();
    let ov2 = overview(&repo.root, DesktopProfile::ReadOnly, Some(&tracker)).unwrap();
    let entry = &ov2["changes"][0];
    assert_eq!(entry["path"], "README.md");
    assert_eq!(entry["attribution"]["session_id"], "sess_1");
    assert_eq!(entry["attribution"]["mission_id"], "mis_22222222222222222222222222222222");
}

#[test]
fn path_validation_blocks_traversal_and_option_injection() {
    assert!(normalize_relative_path("../secret").is_err());
    assert!(normalize_relative_path("-rf").is_err());
    assert!(normalize_relative_path(".git/config").is_err());
    assert!(normalize_relative_path("CON.txt").is_err());
    assert_eq!(normalize_relative_path(r"src\main.rs").unwrap(), "src/main.rs");
}


#[test]
fn git_selection_is_literal_and_requires_a_known_leaf() {
    let repo = TempRepo::new("exact-leaf");
    fs::create_dir(repo.root.join("src")).unwrap();
    fs::write(repo.root.join("src/a.txt"), "ordinary text\n").unwrap();
    fs::write(repo.root.join("src/b.txt"), "other text\n").unwrap();
    assert!(diff(&repo.root, "src", false).is_err());
    assert!(diff(&repo.root, "missing.txt", false).is_err());
    assert!(stage_files(&repo.root, DesktopProfile::WorkspaceWrite, &["src".into()], true).is_err());
    assert!(stage_files(&repo.root, DesktopProfile::WorkspaceWrite, &["src/a.txt".into()], true).is_ok());
    assert_eq!(repo.git(&["diff", "--cached", "--name-only"]), "src/a.txt");
    fs::remove_file(repo.root.join("keep.txt")).unwrap();
    stage_files(&repo.root, DesktopProfile::WorkspaceWrite, &["keep.txt".into()], true).unwrap();
    assert!(diff(&repo.root, "keep.txt", true).unwrap()["diff"].as_str().unwrap().contains("initial"));
    stage_files(&repo.root, DesktopProfile::WorkspaceWrite, &["keep.txt".into()], false).unwrap();
    assert!(diff(&repo.root, "keep.txt", false).is_ok());
}

#[test]
fn git_identity_rejects_stale_index_and_unknown_selection() {
    let repo = TempRepo::new("view-identity");
    let view = overview(&repo.root, DesktopProfile::ReadOnly, None).unwrap();
    let identity = view["repository_identity"].as_str().unwrap();
    fs::write(repo.root.join("README.md"), "changed\n").unwrap();
    repo.git(&["add", "README.md"]);
    let error = with_repository_identity(identity, || diff(&repo.root, "README.md", true)).unwrap_err();
    assert_eq!(error.code, "GIT_REPOSITORY_CHANGED");
    let cp = create_checkpoint(&repo.root, DesktopProfile::WorkspaceWrite, None, None, None, None).unwrap();
    assert!(preview_restore(&repo.root, &cp.id, Some(&["missing.txt".into()])).is_err());
    assert!(preview_restore(&repo.root, &cp.id, Some(&[])).is_err());
}

#[test]
fn auto_checkpoint_concurrent_first_effect_and_retry() {
    let repo = TempRepo::new("checkpoint-retry");
    let tracker = Arc::new(GitActivityTracker::new());
    tracker.bind_project(repo.root.clone(), None);
    // Unsupported benign config must refuse rather than mark success.
    repo.git(&["config", "core.commentChar", ";"]);
    assert!(tracker.maybe_pre_agent_checkpoint("session", "desktop_write_file", &repo.root).is_err());
    repo.git(&["config", "--unset", "core.commentChar"]);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            let tracker = &tracker;
            let root = &repo.root;
            scope.spawn(move || tracker.maybe_pre_agent_checkpoint("session", "desktop_write_file", root).unwrap());
        }
    });
    assert_eq!(list_checkpoints(&repo.root).unwrap().len(), 1);
}


#[test]
fn checkpoint_lookup_is_independent_of_the_display_limit() {
    let repo = TempRepo::new("checkpoint-display-limit");
    let cp = create_checkpoint(&repo.root, DesktopProfile::WorkspaceWrite, None, None, None, None).unwrap();
    let mut ids = vec![cp.id.clone()];
    for i in 0..26 {
        let id = format!("fixture-{i:02}");
        repo.git(&["update-ref", &format!("{CHECKPOINT_REF_PREFIX}{id}"), &cp.commit_oid]);
        ids.push(id);
    }
    let displayed = list_checkpoints(&repo.root).unwrap();
    assert_eq!(displayed.len(), MAX_CHECKPOINTS);
    let omitted = ids.iter().find(|id| !displayed.iter().any(|row| &row.id == *id)).unwrap();
    fs::write(repo.root.join("keep.txt"), "different ordinary text\n").unwrap();
    let view = preview_restore(&repo.root, omitted, Some(&["keep.txt".into()])).unwrap();
    assert_eq!(view["checkpoint"]["id"], omitted.as_str());
    assert_eq!(view["exact_files"], json!(["keep.txt"]));
}

#[test]
fn all_remote_subsections_use_the_selected_name_grammar() {
    for name in ["origin", "team.backup", "Release-2", "work_mirror"] {
        assert!(allowed_config_key(&format!("remote.{name}.url")));
    }
    for name in ["", "two words", "team/backup", "-option", "name:port"] {
        assert!(!allowed_config_key(&format!("remote.{name}.url")));
    }
    let repo = TempRepo::new("remote-subsection");
    repo.git(&["config", "remote.team/backup.url", "https://example.invalid/repo.git"]);
    assert!(ApprovedProject::open(&repo.root).is_err());
}

#[test]
fn administrative_tree_qualification_is_read_only_and_checks_descendants() {
    let repo = TempRepo::new("admin-tree");
    let admin = repo.root.join(".git");
    let nested = admin.join("refs/agent-bridge/checkpoints");
    fs::create_dir_all(&nested).unwrap();
    let pins = pin_administration(&admin, &admin).unwrap();
    assert!(pins.len() >= 5);
    drop(pins);
    // An absent optional tree is fine; an existing non-directory is not.
    fs::write(admin.join("rr-cache"), "ordinary fixture\n").unwrap();
    assert!(pin_administration(&admin, &admin).is_err());
    assert_eq!(fs::read_to_string(admin.join("rr-cache")).unwrap(), "ordinary fixture\n");
}

#[cfg(unix)]
#[test]
fn administrative_tree_qualification_refuses_linked_directory_entries() {
    use std::os::unix::fs::symlink;
    let repo = TempRepo::new("admin-link-check");
    let admin = repo.root.join(".git");
    let empty = repo.root.join("empty-fixture");
    fs::create_dir(&empty).unwrap();
    for parent in ["refs", "objects", "logs"] {
        let link = admin.join(parent).join("fixture-directory");
        symlink(&empty, &link).unwrap();
        assert!(pin_administration(&admin, &admin).is_err());
        fs::remove_file(link).unwrap();
        assert_eq!(fs::read_dir(&empty).unwrap().count(), 0);
    }
}

#[test]
fn external_path_qualification_covers_admin_and_worktree() {
    let repo = TempRepo::new("external-path");
    let admin = repo.root.join(".git");
    let roots = canonical_exclusion_roots([&repo.root, &admin, &admin]).unwrap();
    let physical = fs::canonicalize(&repo.root).unwrap();
    assert!(roots.iter().any(|root| within_path(&physical.join("gh.exe"), root)));
    assert!(roots.iter().any(|root| within_path(&physical.join(".git/gh.exe"), root)));
    assert!(roots.iter().all(|root| !within_path(&physical.with_file_name("other-gh.exe"), root)));
    assert!(qualify_external_executable(physical.join("gh.exe"), [&repo.root, &admin, &admin]).is_err());
    assert!(qualify_external_executable(physical.join(".git/gh.exe"), [&repo.root, &admin, &admin]).is_err());
}

#[test]
fn github_https_credential_approval_checks_exact_bytes_without_running_helper() {
    assert!(github_https("https://github.com/example/repo.git"));
    assert!(!github_https("https://example.invalid/example/repo.git"));
    assert!(!github_https("ssh://git@github.com/example/repo.git"));
    let dir = TempDirGuard::create("ab-credential-fixture").unwrap();
    let path = dir.path.join(if cfg!(windows) { "gh.exe" } else { "gh" });
    fs::write(&path, b"ordinary non-executable fixture").unwrap();
    let digest = digest_bytes(b"ordinary non-executable fixture");
    let approval = qualify_https_credential(&path, &digest).unwrap();
    assert!(approval.config.starts_with("credential.https://github.com.helper=!cd '"));
    assert!(approval.config.contains("' && exec '"));
    assert!(approval.config.ends_with("' auth git-credential"));
    assert!(qualify_https_credential(&path, &"0".repeat(64)).is_err());
    drop(approval);
    assert!(qualify_https_credential(&path, "").is_err());
}
