//! SQLite storage foundation for Agent Bridge.
//!
//! The SQLite schema is shared with the existing C# Core. No database or
//! migration is opened implicitly. Callers must supply an **offline, isolated**
//! absolute database path. A running Core's database is never an acceptable
//! migration target.
//!
//! `inspect_existing` uses SQLite's immutable read-only URI and rejects WAL,
//! SHM and rollback-journal sidecars. This deliberately cannot inspect a live
//! WAL database or recover uncheckpointed transactions.
//!
//! New initialization and upgrades are separate, explicit operations. Both
//! verify the original embedded SQL and the native migrations that follow it.

mod legacy_owners;

use std::fs::{self, Metadata, OpenOptions};
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use rusqlite::{params, Connection, OpenFlags, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};

pub const CURRENT_SCHEMA_VERSION: u32 = 8;
pub const MAX_INSPECTION_BYTES: u64 = 256 * 1024 * 1024;

const MIGRATIONS: [&str; CURRENT_SCHEMA_VERSION as usize] = [
    include_str!("../../../contracts/sqlite/001_initial.sql"),
    include_str!("../../../contracts/sqlite/002_execution.sql"),
    include_str!("../../../contracts/sqlite/003_collaboration.sql"),
    include_str!("../../../contracts/sqlite/004_scheduler.sql"),
    include_str!("../../../contracts/sqlite/005_legacy_import.sql"),
    include_str!("../../../contracts/sqlite/006_legacy_events.sql"),
    include_str!("../../../contracts/sqlite/007_legacy_mission_owners.sql"),
    include_str!("../../../contracts/sqlite/008_mission_cancellation.sql"),
];

const MIGRATION_LEDGER: &str = "CREATE TABLE IF NOT EXISTS schema_migrations(\
    version INTEGER PRIMARY KEY, checksum TEXT NOT NULL, applied_at TEXT NOT NULL, \
    compatibility_min INTEGER NOT NULL)";

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("invalid Core database path: {0}")]
    InvalidPath(&'static str),
    #[error("Core history cannot be inspected safely: {0}")]
    UnsafeHistory(&'static str),
    #[error("incompatible Core schema: {0}")]
    IncompatibleSchema(&'static str),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, CoreError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaStatus {
    /// Highest verified, contiguous schema migration in the existing database.
    pub version: u32,
    /// Number of first-party migrations still required to reach current schema.
    pub pending_migrations: u32,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix_pin {
    use super::*;
    use std::fs::File;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::sync::{Arc, Mutex, Weak};

    // POSIX locks belong to the process. Independent guards for an inode
    // must share one fd, even if a second guard never acquires SQLite.
    struct Pins {
        live: Vec<Weak<File>>,
        // A path can switch to an already locked inode during open. Defer
        // closing that fd until the live pins are gone. Allow at most one
        // such fd, so repeated swaps cannot exhaust the process fd limit.
        rejected: Option<File>,
    }
    static PINS: Mutex<Pins> = Mutex::new(Pins { live: Vec::new(), rejected: None });

    #[derive(Clone)]
    pub struct UnixDatabasePin(Option<Arc<File>>);

    impl UnixDatabasePin {
        pub fn open(path: &Path) -> Result<Self> {
            let selected = fs::symlink_metadata(qualified_path(path)?)?;
            Self::open_selected(path, &selected)
        }

        fn open_selected(path: &Path, selected: &Metadata) -> Result<Self> {
            let mut pins = PINS.lock().map_err(|_| CoreError::UnsafeHistory("database pin unavailable"))?;
            if !selected.is_file() || selected.nlink() != 1 {
                return Err(CoreError::UnsafeHistory("DATABASE_AUTHORITY_CHANGED"));
            }
            for file in pins.live.iter().filter_map(Weak::upgrade) {
                let opened = file.metadata()?;
                if (opened.dev(), opened.ino()) == (selected.dev(), selected.ino()) {
                    return Ok(Self(Some(file)));
                }
            }
            if pins.rejected.is_some() {
                return Err(CoreError::UnsafeHistory("DATABASE_AUTHORITY_CHANGED"));
            }
            let file = OpenOptions::new().read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
            if !file.metadata().is_ok_and(|opened| opened.is_file() && opened.nlink() == 1
                && (opened.dev(), opened.ino()) == (selected.dev(), selected.ino()))
            {
                if !pins.live.is_empty() {
                    pins.rejected = Some(file);
                }
                return Err(CoreError::UnsafeHistory("DATABASE_AUTHORITY_CHANGED"));
            }
            let file = Arc::new(file);
            pins.live.push(Arc::downgrade(&file));
            Ok(Self(Some(file)))
        }

        pub fn identity(&self) -> Result<String> {
            physical_file_identity(self.0.as_deref().expect("pin held until drop"))
        }
    }

    impl Drop for UnixDatabasePin {
        fn drop(&mut self) {
            // Serialize the last close with the next open of the same inode.
            let mut pins = PINS.lock().unwrap_or_else(|error| error.into_inner());
            drop(self.0.take());
            pins.live.retain(|pin| pin.strong_count() != 0);
            if pins.live.is_empty() {
                pins.rejected = None;
            }
        }
    }

    #[test]
    fn replacing_a_selected_path_with_a_locked_inode_preserves_the_live_lock() {
        use std::os::fd::AsRawFd;
        use std::process::Command;

        // F_GETLK ignores locks held by the caller. A second process checks
        // the inherited file descriptor without opening another file in the owner.
        const PROBE: &str = "AGENT_BRIDGE_TEST_POSIX_LOCK_OWNER";
        let mut lock = unsafe { std::mem::zeroed::<libc::flock>() };
        lock.l_len = 1;
        if let Ok(pid) = std::env::var(PROBE) {
            lock.l_type = libc::F_WRLCK as _;
            assert_eq!(unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_GETLK, &mut lock) }, 0);
            let read_lock: libc::c_short = libc::F_RDLCK as _;
            assert_eq!(lock.l_type, read_lock);
            assert_eq!(lock.l_pid, pid.parse::<libc::pid_t>().unwrap());
            println!("owner lock observed");
            return;
        }

        let root = fs::canonicalize(std::env::temp_dir()).unwrap()
            .join(format!("ab-pin-{}-{}", std::process::id(), Utc::now().timestamp_nanos_opt().unwrap()));
        fs::create_dir(&root).unwrap();
        let a = root.join("a");
        let b = root.join("b");
        let owner = File::create_new(&a).unwrap();
        fs::write(&b, []).unwrap();
        let pin = UnixDatabasePin::open(&a).unwrap();
        let selected = fs::symlink_metadata(&b).unwrap();
        lock.l_type = libc::F_RDLCK as _;
        assert_eq!(unsafe { libc::fcntl(owner.as_raw_fd(), libc::F_SETLK, &lock) }, 0);
        fs::remove_file(&b).unwrap();
        fs::hard_link(&a, &b).unwrap();
        let rejected = UnixDatabasePin::open_selected(&b, &selected).is_err();
        assert!(UnixDatabasePin::open(&b).is_err());
        fs::remove_file(&b).unwrap();
        let probe = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "unix_pin::replacing_a_selected_path_with_a_locked_inode_preserves_the_live_lock", "--nocapture"])
            .env(PROBE, std::process::id().to_string())
            .stdin(owner)
            .output().unwrap();
        drop(pin);
        drop(UnixDatabasePin::open(&a).unwrap());
        fs::remove_file(a).unwrap();
        fs::remove_dir(root).unwrap();
        assert!(rejected);
        assert!(probe.status.success(), "{}", String::from_utf8_lossy(&probe.stderr));
        assert!(String::from_utf8_lossy(&probe.stdout).contains("owner lock observed"));
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use unix_pin::UnixDatabasePin;
#[cfg(any(target_os = "linux", target_os = "macos"))]
type AuthorityFile = UnixDatabasePin;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
type AuthorityFile = std::fs::File;

/// A single caller-owned SQLite connection. No background worker, scheduler,
/// replica, or migration is started by constructing this value.
pub struct CoreDatabase {
    path: PathBuf,
    connection: Connection,
    // Optional unified authority pin; SQLite closes before this handle drops.
    _authority_file: Option<AuthorityFile>,
}

impl CoreDatabase {
    /// Open a *fully migrated* offline database without creating or modifying
    /// its schema. An immutable read-only qualification happens first.
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Self> {
        let path = qualified_path(path.as_ref())?;
        let status = inspect_existing(&path)?;
        if status.version != CURRENT_SCHEMA_VERSION {
            return Err(CoreError::IncompatibleSchema("migration required before opening"));
        }
        preflight_existing(&path)?;
        let connection = open_read_write(&path)?;
        if validate_schema(&connection)?.version != status.version {
            return Err(CoreError::IncompatibleSchema("schema changed during qualification"));
        }
        Ok(Self { path, connection, _authority_file: None })
    }

    /// Open an offline database for inspection without creating SQLite files.
    pub fn open_existing_read_only(path: impl AsRef<Path>) -> Result<Self> {
        let path = qualified_path(path.as_ref())?;
        let (connection, status) = inspect_connection(&path)?;
        if status.version != CURRENT_SCHEMA_VERSION {
            return Err(CoreError::IncompatibleSchema("migration required before opening"));
        }
        Ok(Self { path, connection, _authority_file: None })
    }

    /// Create a database only if the target path does NOT exist. The parent
    /// directory must already exist and must not traverse links/reparse points.
    /// WAL is enabled as in the C# Core, followed by all migrations in
    /// one transaction (including the guarded v7 legacy-owner backfill).
    pub fn initialize_new(path: impl AsRef<Path>) -> Result<Self> {
        let path = qualified_path(path.as_ref())?;
        reject_sidecars(&path)?;
        let mut creation = OpenOptions::new();
        creation.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            creation.mode(0o600);
        }
        // create_new is essential: never treat a pre-existing empty file as a
        // new database or use SQLite OPEN_CREATE to race into a real history.
        drop(creation.open(&path)?);

        let mut connection = open_read_write(&path)?;
        enable_wal(&connection)?;
        migrate_offline(&mut connection, 0)?;
        Ok(Self { path, connection, _authority_file: None })
    }

    /// Upgrade a *quiescent, offline* legacy Core database (verified schema
    /// before the current version). The initial check is strictly read-only; the ledger
    /// is checked again under the migration's SQLite write transaction.
    /// Already-current databases can be opened without migration.
    pub fn migrate_existing(path: impl AsRef<Path>) -> Result<Self> {
        let path = qualified_path(path.as_ref())?;
        let before = inspect_existing(&path)?;
        if before.version == CURRENT_SCHEMA_VERSION {
            return Self::open_existing(&path);
        }
        preflight_existing(&path)?;
        let mut connection = open_read_write(&path)?;
        enable_wal(&connection)?;
        migrate_offline(&mut connection, before.version)?;
        Ok(Self { path, connection, _authority_file: None })
    }

    pub fn schema_version(&self) -> u32 {
        CURRENT_SCHEMA_VERSION
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Bind a caller-owned authority pin to the file actually opened by
    /// SQLite. Legacy opens never call this method or acquire this policy.
    pub fn bind_authority_file(&mut self, expected:&std::fs::File)->Result<()> {
        #[cfg(windows)]
        {
            use std::os::windows::io::{FromRawHandle,RawHandle};
            let mut handle:RawHandle=std::ptr::null_mut();
            // The bundled Windows VFS implements WIN32_GET_HANDLE (29), not
            // HAS_MOVED. The handle remains owned by the live connection.
            let status=unsafe {rusqlite::ffi::sqlite3_file_control(
                self.connection.handle(),c"main".as_ptr(),
                rusqlite::ffi::SQLITE_FCNTL_WIN32_GET_HANDLE,
                (&mut handle as *mut RawHandle).cast(),
            )};
            if status!=rusqlite::ffi::SQLITE_OK || handle.is_null()
                || handle as isize == -1 {
                return Err(CoreError::UnsafeHistory("UNIFIED_DATABASE_HANDLE_IDENTITY_UNAVAILABLE"));
            }
            let sqlite_file=std::mem::ManuallyDrop::new(unsafe {
                std::fs::File::from_raw_handle(handle)
            });
            if physical_file_identity(&sqlite_file)?!=physical_file_identity(expected)? {
                return Err(CoreError::UnsafeHistory("DATABASE_AUTHORITY_CHANGED: opened SQLite file differs"));
            }
            self._authority_file=Some(expected.try_clone()?);
            Ok(())
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            self.verify_unix_authority(&physical_file_identity(expected)?)
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _=expected;
            Err(CoreError::UnsafeHistory("UNIFIED_DATABASE_HANDLE_IDENTITY_UNAVAILABLE"))
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn bind_unix_pin(&mut self, pin: &UnixDatabasePin) -> Result<()> {
        let expected=pin.identity()?;
        self.verify_unix_authority(&expected)?;
        if let Some(retained) = &self._authority_file {
            if retained.identity()? != expected {
                return Err(CoreError::UnsafeHistory("DATABASE_AUTHORITY_CHANGED"));
            }
        } else {
            self._authority_file=Some(pin.clone());
        }
        Ok(())
    }

    /// Compare the selected identity with the live SQLite descriptor and path.
    /// Never reopen the database here. Closing an unrelated fd can drop all
    /// process-owned POSIX locks on the same file.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn verify_unix_authority(&self, expected: &str) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let changed = CoreError::UnsafeHistory("DATABASE_AUTHORITY_CHANGED: opened SQLite file differs");
        // A replacement connection can have no backing file at all.
        if self.connection.path().map(Path::new) != Some(self.path.as_path()) {
            return Err(changed);
        }
        let opened = unix_database_stat(&self.connection)?;
        let current = fs::symlink_metadata(qualified_path(&self.path)?)?;
        if !current.is_file() || current.nlink() != 1 || opened.st_nlink != 1
            || format!("unix:{}:{}", current.dev(), current.ino()) != expected
            || opened.st_dev as u64 != current.dev()
            || opened.st_ino as u64 != current.ino()
        {
            return Err(changed);
        }
        Ok(())
    }

    /// Use the existing SQLite format directly; the caller controls its SQL,
    /// transaction scope and the lifetime of this one connection.
    pub fn connection_mut(&mut self) -> &mut Connection {
        &mut self.connection
    }

    pub fn connection(&self) -> &Connection {
        &self.connection
    }
}

// HAS_MOVED checks only inode, and FILESTAT is disabled in bundled SQLite.
// The prefix through h is invariant across locking styles in this specific
// amalgamation. Recheck it in os_unix.c before qualifying another version.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn unix_database_stat(connection: &Connection) -> Result<libc::stat> {
    use rusqlite::ffi;
    use std::ffi::{c_int, c_void, CStr};
    use std::ptr::NonNull;

    #[repr(C)]
    struct UnixFilePrefix {
        methods: *const ffi::sqlite3_io_methods,
        vfs: *mut ffi::sqlite3_vfs,
        inode: *mut c_void,
        fd: c_int,
    }
    let unavailable = || CoreError::UnsafeHistory("UNIFIED_DATABASE_HANDLE_IDENTITY_UNAVAILABLE");
    let mut vfs: *mut ffi::sqlite3_vfs = std::ptr::null_mut();
    let mut file: *mut ffi::sqlite3_file = std::ptr::null_mut();
    let mut moved: c_int = -1;
    // SAFETY: SQLite owns the registered VFS and the connection's main file.
    // Keep both borrows local and validate each file-control output before use.
    unsafe {
        let control = |op, arg| ffi::sqlite3_file_control(connection.handle(), c"main".as_ptr(), op, arg);
        if ffi::SQLITE_VERSION_NUMBER != 3_055_000
            || CStr::from_ptr(ffi::sqlite3_sourceid()) != ffi::SQLITE_SOURCE_ID
            || control(ffi::SQLITE_FCNTL_VFS_POINTER, (&raw mut vfs).cast()) != ffi::SQLITE_OK
        {
            return Err(unavailable());
        }
        let unix = NonNull::new(ffi::sqlite3_vfs_find(c"unix".as_ptr())).ok_or_else(unavailable)?;
        if vfs != unix.as_ptr()
            || unix.as_ref().szOsFile < std::mem::size_of::<UnixFilePrefix>() as c_int
            || control(ffi::SQLITE_FCNTL_HAS_MOVED, (&raw mut moved).cast()) != ffi::SQLITE_OK
        {
            return Err(unavailable());
        }
        if moved != 0 {
            return Err(CoreError::UnsafeHistory("DATABASE_AUTHORITY_CHANGED: SQLite file moved"));
        }
        if control(ffi::SQLITE_FCNTL_FILE_POINTER, (&raw mut file).cast()) != ffi::SQLITE_OK {
            return Err(unavailable());
        }
        // Only the pinned native Unix implementation has this audited prefix.
        let prefix = NonNull::new(file).ok_or_else(unavailable)?.cast::<UnixFilePrefix>();
        if !prefix.is_aligned() {
            return Err(unavailable());
        }
        let opened = prefix.as_ref();
        let mut stat = std::mem::MaybeUninit::uninit();
        if opened.methods.is_null() || opened.vfs != vfs || opened.fd < 0
            || libc::fstat(opened.fd, stat.as_mut_ptr()) != 0
        {
            return Err(unavailable());
        }
        Ok(stat.assume_init())
    }
}

/// Stable identity of an already-open file, never a reopened pathname.
pub fn physical_file_identity(file:&std::fs::File)->Result<String> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        #[repr(C)]
        struct FileIdInfo { volume_serial_number:u64, file_id:[u8;16] }
        #[link(name="kernel32")]
        extern "system" {
            fn GetFileInformationByHandleEx(handle:*mut std::ffi::c_void,
                class:i32,information:*mut std::ffi::c_void,size:u32)->i32;
        }
        let mut info=FileIdInfo {volume_serial_number:0,file_id:[0;16]};
        if unsafe {GetFileInformationByHandleEx(file.as_raw_handle(),18,
            (&mut info as *mut FileIdInfo).cast(),std::mem::size_of::<FileIdInfo>() as u32)}==0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let id=info.file_id.iter().map(|byte|format!("{byte:02x}")).collect::<String>();
        Ok(format!("windows:{:016x}:{id}",info.volume_serial_number))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata=file.metadata()?;
        Ok(format!("unix:{}:{}",metadata.dev(),metadata.ino()))
    }
    #[cfg(not(any(windows,unix)))]
    {
        let _=file;
        Err(CoreError::UnsafeHistory("physical file identity unavailable"))
    }
}

/// Verify an existing offline Core SQLite file without any write-capable open,
/// journal recovery, checkpoint, migration or schema creation. The returned
/// version may be 1..7; gaps, unknown versions and mismatched checksums fail.
pub fn inspect_existing(path: impl AsRef<Path>) -> Result<SchemaStatus> {
    let path = qualified_path(path.as_ref())?;
    inspect_connection(&path).map(|(_, status)| status)
}

fn inspect_connection(path: &Path) -> Result<(Connection, SchemaStatus)> {
    preflight_existing(path)?;
    let uri = immutable_uri(path)?;
    let connection = Connection::open_with_flags(
        Path::new(&uri),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.busy_timeout(Duration::from_secs(3))?;
    connection.execute_batch("PRAGMA query_only=ON; PRAGMA foreign_keys=ON;")?;
    let status = validate_schema(&connection)?;
    Ok((connection, status))
}

fn open_read_write(path: &Path) -> Result<Connection> {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.pragma_update(None, "foreign_keys", 1_i64)?;
    Ok(connection)
}

fn enable_wal(connection: &Connection) -> Result<()> {
    let mode: String =
        connection.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(CoreError::UnsafeHistory("SQLite WAL mode could not be enabled"));
    }
    Ok(())
}

fn migrate_offline(connection: &mut Connection, version: u32) -> Result<()> {
    // SQLite requires this outside the transaction while rebuilding the
    // referenced missions table. Validation restores the invariant before commit.
    connection.pragma_update(None, "foreign_keys", false)?;
    let result = (|| {
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if version == 0 {
            tx.execute_batch(MIGRATION_LEDGER)?;
        } else if validate_schema(&tx)?.version != version {
            return Err(CoreError::IncompatibleSchema("schema changed during qualification"));
        }
        apply_migrations(&tx, version)?;
        assert_current(&tx)?;
        tx.commit()?;
        Ok(())
    })();
    connection.pragma_update(None, "foreign_keys", true)?;
    result
}

fn apply_migrations(tx: &Transaction<'_>, already_applied: u32) -> Result<()> {
    for (index, source) in MIGRATIONS.iter().enumerate().skip(already_applied as usize) {
        let version = (index + 1) as u32;
        let sql = migration_source(source);
        tx.execute_batch(sql)?;
        if version == 7 {
            // 007.sql alone is NOT the full v7 migration: the C# Core also
            // verifies ownership and redacts replay snapshots in this tx.
            legacy_owners::apply(tx)?;
        }
        tx.execute(
            "INSERT INTO schema_migrations(version,checksum,applied_at,compatibility_min) \
             VALUES(?1,?2,?3,?4)",
            params![
                version,
                checksum(sql),
                Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, false),
                migration_compatibility_min(i64::from(version)),
            ],
        )?;
    }
    Ok(())
}

fn assert_current(connection: &Connection) -> Result<()> {
    if validate_schema(connection)?.version != CURRENT_SCHEMA_VERSION {
        return Err(CoreError::IncompatibleSchema("migration did not reach the current schema"));
    }
    let mut broken = connection.prepare("PRAGMA foreign_key_check")?;
    if broken.query([])?.next()?.is_some() {
        return Err(CoreError::IncompatibleSchema("foreign-key violations after migration"));
    }
    Ok(())
}

/// Read exactly the C# resource's logical UTF-8 text. StreamReader removes a
/// leading UTF-8 BOM; the SQL files themselves remain owned by Agent Bridge.
fn migration_source(source: &str) -> &str {
    source.strip_prefix('\u{feff}').unwrap_or(source)
}

fn checksum(sql: &str) -> String {
    Sha256::digest(sql.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn migration_checksum_matches(version: i64, recorded: &str) -> bool {
    if !(1..=i64::from(CURRENT_SCHEMA_VERSION)).contains(&version) {
        return false;
    }
    // Only embedded SQL is immutable. Compare every ledger row on every check.
    static DIGESTS: LazyLock<[[String; 3]; MIGRATIONS.len()]> = LazyLock::new(|| {
        MIGRATIONS.map(|source| {
            let original = migration_source(source);
            // The Unix C# bootstrap accepts only LF/CRLF variants of the same SQL.
            let lf = original.replace("\r\n", "\n");
            let crlf = lf.replace('\n', "\r\n");
            [checksum(original), checksum(&lf), checksum(&crlf)]
        })
    });
    DIGESTS[(version - 1) as usize].iter().any(|digest| digest == recorded)
}

pub const fn migration_compatibility_min(version: i64) -> i64 {
    if version == 8 { 8 } else { 1 }
}

fn validate_schema(connection: &Connection) -> Result<SchemaStatus> {
    let integrity: String =
        connection.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    if integrity != "ok" {
        return Err(CoreError::UnsafeHistory("SQLite quick_check failed"));
    }

    if !table_exists(connection, "schema_migrations")? {
        return Err(CoreError::IncompatibleSchema("migration ledger is absent"));
    }
    let mut statement = connection.prepare(
        "SELECT version,checksum,compatibility_min FROM schema_migrations ORDER BY version",
    )?;
    let mut rows = statement.query([])?;
    let mut count = 0_usize;
    while let Some(row) = rows.next()? {
        let version: i64 = row.get(0)?;
        let recorded: String = row.get(1)?;
        let min_supported: i64 = row.get(2)?;
        if count >= MIGRATIONS.len()
            || version != (count + 1) as i64
            || min_supported != migration_compatibility_min(version)
            || !migration_checksum_matches(version, &recorded)
        {
            return Err(CoreError::IncompatibleSchema(
                "unknown, incomplete or modified migration ledger",
            ));
        }
        count += 1;
    }
    if count == 0 {
        return Err(CoreError::IncompatibleSchema("empty migration ledger"));
    }
    for table in ["missions", "operations", "agent_contexts"] {
        if !table_exists(connection, table)? {
            return Err(CoreError::IncompatibleSchema("required Core table is absent"));
        }
    }
    if count >= 3 && !table_exists(connection, "mission_memberships")? {
        return Err(CoreError::IncompatibleSchema("membership table is absent"));
    }
    Ok(SchemaStatus {
        version: count as u32,
        pending_migrations: CURRENT_SCHEMA_VERSION - count as u32,
    })
}

fn table_exists(connection: &Connection, name: &str) -> Result<bool> {
    let count: i64 = connection.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1",
        [name],
        |row| row.get(0),
    )?;
    Ok(count == 1)
}

fn qualified_path(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(CoreError::InvalidPath("a fully qualified file path is required"));
    }
    let raw = path.to_str().ok_or(CoreError::InvalidPath(
        "database path must be valid Unicode",
    ))?;
    if raw.starts_with("\\\\") || raw.starts_with("//") {
        return Err(CoreError::InvalidPath("remote or device paths are not supported"));
    }
    if path.components().any(|component| {
        matches!(component, Component::ParentDir | Component::CurDir)
    }) {
        return Err(CoreError::InvalidPath("dot and parent components are forbidden"));
    }
    // Reject ancestor symlinks and Windows junctions/reparse points before
    // opening the file. The caller must retain exclusive ownership of this
    // offline directory; these checks are not an inter-process lock.
    let parent = path
        .parent()
        .ok_or(CoreError::InvalidPath("missing parent directory"))?;
    for ancestor in parent.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        reject_reparse(&metadata)?;
        if !metadata.is_dir() {
            return Err(CoreError::InvalidPath("database parent is not a directory"));
        }
    }
    Ok(path.to_path_buf())
}

fn reject_reparse(metadata: &Metadata) -> Result<()> {
    if metadata.file_type().is_symlink() {
        return Err(CoreError::UnsafeHistory("symbolic link in database path"));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (metadata.file_attributes() & 0x400) != 0 {
            return Err(CoreError::UnsafeHistory("reparse point in database path"));
        }
    }
    Ok(())
}

fn preflight_existing(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    reject_reparse(&metadata)?;
    if !metadata.is_file() {
        return Err(CoreError::UnsafeHistory("not a regular SQLite file"));
    }
    if metadata.len() > MAX_INSPECTION_BYTES {
        return Err(CoreError::UnsafeHistory("history exceeds inspection size limit"));
    }
    reject_sidecars(path)
}

fn reject_sidecars(path: &Path) -> Result<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        match fs::symlink_metadata(Path::new(&name)) {
            Ok(_) => return Err(CoreError::UnsafeHistory("SQLite sidecar present")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn immutable_uri(path: &Path) -> Result<String> {
    let native = path.to_str().ok_or(CoreError::InvalidPath(
        "database path must be valid Unicode",
    ))?;
    let forward = native.replace('\\', "/");
    let absolute = if cfg!(windows) {
        format!("/{forward}")
    } else {
        forward
    };
    let mut uri = String::from("file://");
    for byte in absolute.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'/' | b':' | b'-' | b'_' | b'.' | b'~')
        {
            uri.push(byte as char);
        } else {
            uri.push_str(&format!("%{byte:02X}"));
        }
    }
    uri.push_str("?immutable=1");
    Ok(uri)
}
