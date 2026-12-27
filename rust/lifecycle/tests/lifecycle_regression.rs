use agent_bridge_lifecycle::{
    launch, parse_host_invocation, stop, LaunchOptions, LifecycleError, StopOptions,
};
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        #[cfg(unix)]
        let parent = fs::canonicalize(
            std::env::var_os("HOME").expect("HOME must be set"),
        )
        .expect("canonicalize HOME");

        #[cfg(not(unix))]
        let parent = std::env::temp_dir();

        loop {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = parent.join(format!(
                "ab-lifecycle-test-{label}-{}-{n}",
                std::process::id()
            ));

            #[cfg(unix)]
            let result = {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(&dir)
            };

            #[cfg(not(unix))]
            let result = fs::create_dir(&dir);

            match result {
                Ok(()) => return Self(dir),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create temp dir {}: {error}", dir.display()),
            }
        }
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn host_invocation_parsing_and_fail_closed_lifecycle_guards() {
    // 1. Normal CLI args return Ok(None)
    assert!(parse_host_invocation(&[OsString::from("start"), OsString::from("--port")])
        .unwrap()
        .is_none());

    // 2. Malformed internal host args fail closed
    assert!(matches!(
        parse_host_invocation(&[OsString::from("--agent-bridge-lifecycle-host")]),
        Err(LifecycleError::Invalid(_))
    ));
    assert!(matches!(
        parse_host_invocation(&[
            OsString::from("--agent-bridge-lifecycle-host"),
            OsString::from("--state-dir"),
            OsString::from("/tmp/state"),
            OsString::from("--session-id"),
            OsString::from("../bad-id"),
            OsString::from("--"),
        ]),
        Err(LifecycleError::Invalid(_))
    ));

    // 3. Valid internal host invocation parses cleanly
    let valid_id = "0123456789abcdef0123456789abcdef";
    let parsed = parse_host_invocation(&[
        OsString::from("--agent-bridge-lifecycle-host"),
        OsString::from("--state-dir"),
        OsString::from("C:\\temp\\state"),
        OsString::from("--session-id"),
        OsString::from(valid_id),
        OsString::from("--"),
        OsString::from("--port"),
        OsString::from("18888"),
    ])
    .expect("parse valid host invocation")
    .expect("Some(HostInvocation)");
    assert_eq!(parsed.session_id(), valid_id);
    assert_eq!(parsed.host_args().len(), 2);

    // 4. Launch refuses directory containing arbitrary non-lifecycle files (never adopts foreign data)
    let dirty = TempDir::new("dirty");
    fs::write(dirty.0.join("missions.sqlite"), b"not-lifecycle").unwrap();
    let dirty_res = launch(LaunchOptions {
        state_dir: dirty.0.clone(),
        host_args: vec![],
        timeout: Duration::from_secs(2),
    });
    assert!(dirty_res.is_err(), "launch must refuse foreign directory: {dirty_res:?}");

    // 5. Out-of-bounds timeout rejected
    let empty = TempDir::new("timeout");
    let bad_timeout = launch(LaunchOptions {
        state_dir: empty.0.join("fresh"),
        host_args: vec![],
        timeout: Duration::from_millis(5),
    });
    assert!(matches!(bad_timeout, Err(LifecycleError::Invalid(_))));

    // 6. Stop on nonexistent state directory fails closed (no PID-only or force-kill fallback)
    let missing_stop = stop(StopOptions {
        state_dir: empty.0.join("never-created"),
        timeout: Duration::from_secs(2),
    });
    assert!(missing_stop.is_err(), "stop on missing dir must fail: {missing_stop:?}");
}

#[test]
fn scheduler_state_can_be_replaced_up_to_the_settings_limit() {
    use agent_bridge_lifecycle::{
        initialize_operator_settings, read_operator_setting, write_operator_setting_state,
    };

    let root = TempDir::new("state-size");
    let settings = root.0.join("settings");
    initialize_operator_settings(&settings).unwrap();
    let name = "schedules.state.json";
    let mut state = b"{}".to_vec();
    for size in [8192, 8193, 12_768, 128 * 1024] {
        state.resize(size, b' ');
        write_operator_setting_state(&settings, name, &state).unwrap();
        assert_eq!(read_operator_setting(&settings, name).unwrap(), state);
    }
    assert!(write_operator_setting_state(&settings, name, &vec![0; 128 * 1024 + 1]).is_err());
    assert_eq!(read_operator_setting(&settings, name).unwrap(), state);
    write_operator_setting_state(&settings, name, b"{}").unwrap();
    assert_eq!(read_operator_setting(&settings, name).unwrap(), b"{}");

    let path = settings.join(name);
    fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(128 * 1024 + 1).unwrap();
    assert!(write_operator_setting_state(&settings, name, b"{}").is_err());
    assert_eq!(fs::metadata(path).unwrap().len(), 128 * 1024 + 1);
}

#[test]
fn operator_settings_read_and_state_write_enforce_allowlist() {
    use agent_bridge_lifecycle::{
        initialize_operator_settings, read_operator_setting, write_operator_setting_state,
    };

    let root = TempDir::new("op-settings");
    let settings = root.0.join("settings");
    initialize_operator_settings(&settings).unwrap();

    use agent_bridge_lifecycle::private_store::{open_private_file, OpenMode};
    use std::io::Write;

    open_private_file(&settings.join("schedules.json"), OpenMode::CreateNew)
        .unwrap()
        .write_all(br#"{"version":1,"max_concurrent":1,"schedules":[]}"#)
        .unwrap();

    open_private_file(&settings.join("agents.json"), OpenMode::CreateNew)
        .unwrap()
        .write_all(br#"{"version":1,"max_concurrent":1,"definitions":[]}"#)
        .unwrap();

    assert!(read_operator_setting(&settings, "schedules.json").is_ok());
    assert!(read_operator_setting(&settings, "agents.json").is_ok());
    assert!(matches!(
        read_operator_setting(&settings, "unknown.json"),
        Err(LifecycleError::Invalid(_))
    ));

    // Config catalogues remain strictly read-only from runtime state writers.
    assert!(matches!(
        write_operator_setting_state(&settings, "schedules.json", b"{}"),
        Err(LifecycleError::Invalid(_))
    ));
    assert!(matches!(
        write_operator_setting_state(&settings, "agents.json", b"{}"),
        Err(LifecycleError::Invalid(_))
    ));

    write_operator_setting_state(&settings, "schedules.state.json", br#"{"version":1,"v":1}"#).unwrap();
    assert_eq!(
        read_operator_setting(&settings, "schedules.state.json").unwrap(),
        br#"{"version":1,"v":1}"#
    );
    write_operator_setting_state(&settings, "schedules.state.json", br#"{"version":1,"v":2}"#).unwrap();
    assert_eq!(
        read_operator_setting(&settings, "schedules.state.json").unwrap(),
        br#"{"version":1,"v":2}"#
    );
}
