use agent_bridge_core::{
    inspect_existing, migration_checksum_matches, CoreDatabase, CoreError, CURRENT_SCHEMA_VERSION,
};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = { let t = std::env::temp_dir(); if cfg!(unix) { std::fs::canonicalize(&t).unwrap_or(t) } else { t } }.join(format!("ab-core-test-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn core_initialize_inspect_open_and_sidecar_safety_regressions() {
    let tmp = TempDir::new("init");
    let db_path = tmp.0.join("missions.sqlite");

    // Relative path must fail closed
    assert!(matches!(
        CoreDatabase::initialize_new("relative/missions.sqlite"),
        Err(CoreError::InvalidPath(_))
    ));

    // Initialize fresh DB at the current schema, with no pending migrations.
    let db = CoreDatabase::initialize_new(&db_path).expect("initialize_new");
    assert_eq!(db.schema_version(), CURRENT_SCHEMA_VERSION);

    // While open in WAL mode with sidecar files, inspect_existing MUST fail closed
    let live_inspect = inspect_existing(&db_path);
    assert!(
        matches!(live_inspect, Err(CoreError::UnsafeHistory(_))),
        "live WAL sidecar must be rejected: {live_inspect:?}"
    );
    drop(db);

    // Offline DB after clean close passes inspect_existing and open_existing
    let status = inspect_existing(&db_path).expect("inspect offline db");
    assert_eq!(status.version, CURRENT_SCHEMA_VERSION);
    assert_eq!(status.pending_migrations, 0);

    let reopened = CoreDatabase::open_existing(&db_path).expect("open_existing");
    assert_eq!(reopened.schema_version(), CURRENT_SCHEMA_VERSION);

    // Verify each current ledger row matches its embedded SQL.
    let mut stmt = reopened
        .connection()
        .prepare("SELECT version, checksum FROM schema_migrations ORDER BY version")
        .unwrap();
    let rows: Vec<(i64, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(rows.len(), CURRENT_SCHEMA_VERSION as usize);
    for (version, checksum) in rows {
        assert!(
            migration_checksum_matches(version, &checksum),
            "checksum mismatch for migration {version}"
        );
    }
    assert!(!migration_checksum_matches(1, "0000000000000000000000000000000000000000000000000000000000000000"));
    assert!(!migration_checksum_matches(99, "abcd"));

    drop(stmt);
    reopened.connection().execute("UPDATE schema_migrations SET checksum='altered' WHERE version=1", []).unwrap();
    drop(reopened);
    assert!(matches!(inspect_existing(&db_path), Err(CoreError::IncompatibleSchema(_))));
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn unix_authority_requires_both_the_sqlite_descriptor_and_the_physical_path() {
    let dir = TempDir::new("authority");
    let path = dir.0.join("core.sqlite");
    let replacement = dir.0.join("replacement.sqlite");
    let original = dir.0.join("original.sqlite");
    drop(CoreDatabase::initialize_new(&replacement).unwrap());
    let mut core = CoreDatabase::initialize_new(&path).unwrap();
    let expected = fs::File::open(&path).unwrap();
    let other = fs::File::open(&replacement).unwrap();
    core.bind_authority_file(&expected).unwrap();
    assert!(core.bind_authority_file(&other).is_err());

    fs::rename(&path, &original).unwrap();
    fs::rename(&replacement, &path).unwrap();
    assert!(core.bind_authority_file(&other).is_err(), "stale SQLite descriptor");
    assert!(core.bind_authority_file(&expected).is_err(), "stale path");
    fs::rename(&path, &replacement).unwrap();
    std::os::unix::fs::symlink(&original, &path).unwrap();
    assert!(core.bind_authority_file(&expected).is_err(), "symlink to the same inode");
    fs::remove_file(&path).unwrap();
    fs::rename(&original, &path).unwrap();
    core.bind_authority_file(&expected).unwrap();
    // Even the same inode under another SQLite filename selects different
    // WAL and journal sidecars.
    fs::hard_link(&path, &original).unwrap();
    *core.connection_mut() = rusqlite::Connection::open(&original).unwrap();
    assert!(core.bind_authority_file(&expected).is_err(), "different SQLite filename");
    fs::remove_file(&original).unwrap();
    *core.connection_mut() = rusqlite::Connection::open_with_flags_and_vfs(
        &path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE, "unix-excl",
    ).unwrap();
    assert!(core.bind_authority_file(&expected).is_err(), "unqualified VFS");
    *core.connection_mut() = rusqlite::Connection::open_in_memory().unwrap();
    assert!(matches!(
        core.bind_authority_file(&expected),
        Err(CoreError::UnsafeHistory(reason)) if reason.starts_with("DATABASE_AUTHORITY_CHANGED")
    ), "a replacement without a backing file must fail the path check");
}

#[test]
fn schema_seven_cancellation_migration_preserves_history_and_backup() {
    use rusqlite::{params, Connection};
    use sha2::{Digest, Sha256};
    let dir = TempDir::new("mission-cancellation");
    let original = dir.0.join("history.sqlite");
    let migrated = dir.0.join("candidate.sqlite");
    {
        let db = Connection::open(&original).unwrap();
        db.execute_batch("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY,
            checksum TEXT NOT NULL, applied_at TEXT NOT NULL, compatibility_min INTEGER NOT NULL);")
            .unwrap();
        for (index, source) in [
            include_str!("../../../contracts/sqlite/001_initial.sql"),
            include_str!("../../../contracts/sqlite/002_execution.sql"),
            include_str!("../../../contracts/sqlite/003_collaboration.sql"),
            include_str!("../../../contracts/sqlite/004_scheduler.sql"),
            include_str!("../../../contracts/sqlite/005_legacy_import.sql"),
            include_str!("../../../contracts/sqlite/006_legacy_events.sql"),
            include_str!("../../../contracts/sqlite/007_legacy_mission_owners.sql"),
        ].into_iter().enumerate() {
            let sql = source.trim_start_matches('\u{feff}');
            db.execute_batch(sql).unwrap();
            let lf = sql.replace("\r\n", "\n");
            for text in [&lf, &lf.replace('\n', "\r\n")] {
                let digest: String = Sha256::digest(text.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect();
                assert!(migration_checksum_matches((index + 1) as i64, &digest));
            }
            let checksum: String = Sha256::digest(sql.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect();
            db.execute("INSERT INTO schema_migrations VALUES (?1,?2,'test',1)",
                params![(index+1) as i64, checksum]).unwrap();
        }
        db.execute_batch("INSERT INTO missions(mission_id,goal,status,current_revision,
            actor_context_handle,create_idempotency_key,created_at,updated_at)
            VALUES('witness','Preserve history','blocked',4,'actor','key','test','test');
            INSERT INTO events(mission_id,event_type,payload_redacted,created_at)
            VALUES('witness','migration.witness','{}','test');").unwrap();
    }
    let baseline = fs::read(&original).unwrap();
    fs::copy(&original, &migrated).unwrap();
    let file_id = |path: &std::path::Path| {
        agent_bridge_core::physical_file_identity(&fs::File::open(path).unwrap()).unwrap()
    };
    let original_identity = file_id(&migrated);
    assert_eq!(inspect_existing(&original).unwrap().version, 7);
    assert!(matches!(CoreDatabase::open_existing(&migrated), Err(CoreError::IncompatibleSchema(_))));
    {
        let upgraded = CoreDatabase::migrate_existing(&migrated).unwrap();
        assert_eq!(upgraded.schema_version(), 8);
        let db = upgraded.connection();
        assert_eq!(db.query_row("SELECT compatibility_min FROM schema_migrations WHERE version=8",
            [], |row| row.get::<_, i64>(0)).unwrap(), 8);
        let previous: (String, i64) = db.query_row(
            "SELECT status,current_revision FROM missions WHERE mission_id='witness'", [],
            |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!(previous, ("blocked".into(), 4));
        assert_eq!(db.query_row("SELECT COUNT(*) FROM events WHERE mission_id='witness'",
            [], |r| r.get::<_, i64>(0)).unwrap(), 1);
        db.execute("UPDATE missions SET status='cancelled' WHERE mission_id='witness'", []).unwrap();
        assert!(db.execute_batch("DELETE FROM missions WHERE mission_id='witness'").is_err());
    }
    assert_eq!(inspect_existing(&migrated).unwrap().version, 8);
    assert_eq!(file_id(&migrated), original_identity);
    assert_eq!(fs::read(&original).unwrap(), baseline);
    fs::write(&migrated, &baseline).unwrap();
    assert_eq!(file_id(&migrated), original_identity);
    assert_eq!(inspect_existing(&migrated).unwrap().version, 7);
    assert_eq!(fs::read(&migrated).unwrap(), baseline);
    let rolled_back = Connection::open(&migrated).unwrap();
    assert!(rolled_back.execute_batch("UPDATE missions SET status='cancelled' WHERE mission_id='witness'").is_err());
}
