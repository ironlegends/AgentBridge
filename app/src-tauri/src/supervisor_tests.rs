use super::*;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

fn safe_policy() -> TaskPolicy {
    TaskPolicy { enabled: true, on_demand: true, current_user: true, least_privilege: true, ignore_new: true }
}

#[test]
fn task_policy_rejects_each_authority_or_ownership_mismatch() {
    assert!(safe_policy().validate().is_ok());
    for index in 0..5 {
        let mut policy = safe_policy();
        match index {
            0 => policy.enabled = false,
            1 => policy.on_demand = false,
            2 => policy.current_user = false,
            3 => policy.least_privilege = false,
            _ => policy.ignore_new = false,
        }
        assert!(policy.validate().is_err(), "unsafe policy accepted at {index}");
    }
}

#[test]
fn supervisor_configuration_accepts_only_a_literal_local_task_name() {
    let valid: SupervisorConfig = serde_json::from_str(
        r#"{"kind":"windows-task","taskName":"\\AgentBridge-Rust-Workstation"}"#,
    ).unwrap();
    assert!(valid.validate().is_ok());
    for name in ["", " task ", "\\", "task*", "task?", "task\nother", "task\0other", "\\\\remote\\task"] {
        let value = serde_json::json!({"kind":"windows-task", "taskName":name});
        let config: SupervisorConfig = serde_json::from_value(value).unwrap();
        assert!(config.validate().is_err(), "accepted {name:?}");
    }
    for value in [
        serde_json::json!({"kind":"shell", "command":"anything"}),
        serde_json::json!({"kind":"windows-task", "taskName":"Task", "command":"anything"}),
    ] {
        assert!(serde_json::from_value::<SupervisorConfig>(value).is_err());
    }
}

#[test]
fn unix_supervisors_require_one_literal_user_service_or_gui_label() {
    for (kind, key, name) in [
        ("systemd-user", "unit", "agent-bridge.service"),
        ("launchd-gui", "label", "org.example.agent-bridge"),
    ] {
        let parse = |value: &str| serde_json::from_value::<SupervisorConfig>(
            serde_json::json!({"kind":kind, (key):value})
        ).unwrap().validate();
        assert!(parse(name).is_ok());
        for invalid in ["", "-a.service", "a.*.service", "a@.service", "a..b.service",
            "/tmp/a.service", "gui/0/a", "a\nb.service", "a b.service", &"a".repeat(256)] {
            assert!(parse(invalid).is_err(), "accepted {invalid:?}");
        }
        if kind == "systemd-user" {
            for invalid in ["a", "a.timer", "a.socket"] { assert!(parse(invalid).is_err()); }
        }
        for extra in ["uid", "command", "domain", "args"] {
            let config = serde_json::json!({"kind":kind, (key):name, (extra):"other"});
            assert!(serde_json::from_value::<SupervisorConfig>(config).is_err());
        }
    }
}

#[test]
fn systemd_requires_exact_identity_manual_start_and_consistent_state() {
    let service = "Id=fixture.service\nLoadState=loaded\nCanStart=yes\nRefuseManualStart=no\n\
        NeedDaemonReload=no\nRestart=no\nRestartForceExitStatus=\nTriggeredBy=\nUser=\n\
        DynamicUser=no\nRemainAfterExit=no\nOnSuccess=\nOnFailure=\nUpheldBy=\nJob=\n";
    let state = |record: &str| unix_supervisor::systemd_state("fixture.service", record);
    let idle = format!("{service}ActiveState=inactive\nSubState=dead\nMainPID=0\n");
    assert!(matches!(state(&idle), Ok(TaskState::Ready)));
    assert!(matches!(state(&idle.replace("Job=", "Job=17")), Ok(TaskState::Queued)));
    assert!(matches!(state(&format!("{service}ActiveState=active\nSubState=running\nMainPID=59\n")), Ok(TaskState::Running)));
    for (from, to) in [
        ("Id=fixture", "Id=other"), ("User=\n", "User=root\n"), ("CanStart=yes", "CanStart=no"),
        ("LoadState=loaded", "LoadState=masked"), ("Restart=no", "Restart=always"),
        ("Restart=no", "Restart=no\nRestart=no"), ("Restart=no\n", ""),
        ("RestartForceExitStatus=", "RestartForceExitStatus=0"), ("TriggeredBy=", "TriggeredBy=a.timer"),
        ("OnSuccess=", "OnSuccess=a.service"), ("OnFailure=", "OnFailure=a.service"),
        ("UpheldBy=", "UpheldBy=a.service"), ("Job=", "Job=0"), ("Job=", "Job=x"),
        ("MainPID=0", "MainPID=42"),
        ("SubState=dead", "SubState=failed"), ("NeedDaemonReload=no", "NeedDaemonReload=yes"),
    ] {
        assert!(state(&idle.replace(from, to)).is_err(), "accepted {to:?}");
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn unix_manager_client_rejects_excessive_output_and_timeouts() {
    use std::process::Command;
    let output = |count: &str| {
        let mut command = Command::new("/usr/bin/head");
        command.args(["-c", count, "/dev/zero"]);
        unix_supervisor::invoke(command)
    };
    assert_eq!(output("3").unwrap(), "\0\0\0");
    assert!(output("65537").is_err());
    let mut sleep = Command::new("/bin/sleep");
    sleep.arg("3");
    assert!(unix_supervisor::invoke(sleep).is_err());
}

// Drives the real adapter against a disposable unit in this account's live manager.
#[cfg(all(target_os = "linux", feature = "systemd-user-fixture"))]
#[test]
fn systemd_user_fixture_starts_and_rechecks_a_real_manual_unit() {
    use std::io::{Seek, Write};
    use std::os::unix::fs::MetadataExt;
    use std::process::Command;

    fn manager() -> Command {
        // SAFETY: getuid takes no arguments and cannot fail.
        let uid = unsafe { libc::getuid() };
        let mut command = Command::new("/usr/bin/systemctl");
        command.env_clear().env("LC_ALL", "C")
            .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
            .args(["--user", "--no-ask-password", "--no-pager"]);
        command
    }
    struct Unit { name: String, path: std::path::PathBuf, file: std::fs::File }
    impl Unit {
        fn owns_path(&self) -> bool {
            let (Ok(file), Ok(path)) = (self.file.metadata(), self.path.symlink_metadata()) else { return false };
            file.dev() == path.dev() && file.ino() == path.ino()
        }
        fn systemctl(&self, args: &[&str]) -> bool {
            self.owns_path() && manager().args(args).status().is_ok_and(|status| status.success())
        }
        fn write(&mut self, service: &str) {
            assert!(self.owns_path());
            self.file.rewind().unwrap();
            self.file.set_len(0).unwrap();
            writeln!(self.file, "[Service]\nExecStart={service}").unwrap();
            assert!(self.systemctl(&["daemon-reload"]));
        }
        fn wait(&self, owner: &mut Box<dyn TaskOwner>, done: impl Fn(Result<TaskState, String>) -> bool) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !done(owner.state()) {
                assert!(Instant::now() < deadline, "{} did not settle", self.name);
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    impl Drop for Unit {
        fn drop(&mut self) {
            let panicking = std::thread::panicking();
            if panicking {
                self.systemctl(&["status", &self.name]);
            }
            let stopped = self.systemctl(&["stop", &self.name]);
            if panicking {
                self.systemctl(&["reset-failed", &self.name]);
            }
            let removed = self.owns_path() && std::fs::remove_file(&self.path).is_ok();
            let reloaded = removed && manager().arg("daemon-reload").status().is_ok_and(|status| status.success());
            if !(stopped && removed && reloaded) {
                eprintln!("Fixture cleanup failed for {}", self.name);
                assert!(panicking, "systemd fixture cleanup failed");
            }
        }
    }
    let uuid = std::fs::read_to_string("/proc/sys/kernel/random/uuid").unwrap();
    let name = format!("agent-bridge-fixture-{}.service", uuid.trim());
    let mut owner = unix_supervisor::open(&name).unwrap();
    // Refuse loaded units and definitions elsewhere in the manager's search path.
    for action in ["list-units", "list-unit-files"] {
        let listing = manager().args([action, "--all", "--no-legend", "--plain"]).output().unwrap();
        assert!(listing.status.success());
        assert!(!String::from_utf8(listing.stdout).unwrap().lines()
            .any(|line| line.split_whitespace().next() == Some(name.as_str())));
    }
    let dir = std::path::PathBuf::from(std::env::var_os("HOME").unwrap()).join(".config/systemd/user");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(&name);
    // A stale file or symlink must abort before cleanup is armed.
    let file = std::fs::File::create_new(&path).unwrap();
    let mut unit = Unit { name, path, file };
    unit.write("/bin/sleep 300");
    assert!(owner.state().is_ok_and(|state| state == TaskState::Ready));
    assert!(owner.run(Some(Instant::now())).is_err(), "an expired deadline must not start the unit");
    assert!(owner.state().is_ok_and(|state| state == TaskState::Ready));
    owner.run(None).unwrap();
    unit.wait(&mut owner, |state| state.is_ok_and(|state| state == TaskState::Running));
    assert!(owner.run(None).is_err(), "a running unit must not be started twice");
    // The panel only starts; an external stop returns the same unit to Ready.
    assert!(unit.systemctl(&["stop", &unit.name]));
    assert!(owner.state().is_ok_and(|state| state == TaskState::Ready));
    // A clean exit returns to Ready without leaving a failed unit behind.
    unit.write("/bin/true");
    owner.run(None).unwrap();
    unit.wait(&mut owner, |state| state.is_ok_and(|state| state == TaskState::Ready));
    assert!(!unit.systemctl(&["is-failed", "--quiet", &unit.name]));
    // A failed run stays refused until its operator resets it; the panel never recovers it.
    unit.write("/bin/false");
    owner.run(None).unwrap();
    unit.wait(&mut owner, |state| state.is_err());
    assert!(unit.systemctl(&["is-failed", "--quiet", &unit.name]));
    assert!(owner.run(None).is_err());
    assert!(unit.systemctl(&["reset-failed", &unit.name]));
    assert!(owner.state().is_ok_and(|state| state == TaskState::Ready));
    // Manager-driven restarts are not a manual unit.
    unit.write("/bin/sleep 300\nRestart=on-failure");
    assert!(owner.state().is_err() && owner.run(None).is_err());
}

#[test]
fn launchd_requires_matching_gui_domain_loaded_agent_and_manual_policy() {
    let label = "org.example.fixture";
    let path = "/Users/test/Library/LaunchAgents/org.example.fixture.plist";
    let plist = serde_json::json!({"Label":label,"ProgramArguments":["/bin/sleep", "5"],"KeepAlive":false});
    let record = format!("gui/501/{label} = {{\n\tpath = {path}\n\ttype = LaunchAgent\n\
        \tdomain = gui/501 [100002]\n\tprogram = /bin/sleep\n\tproperties = inferred program\n");
    let state = |text: &str, job: &serde_json::Value| unix_supervisor::launchd_state(501, label, path, text, job);
    let idle = format!("{record}\tstate = not running\n}}\n");
    assert!(matches!(state(&idle, &plist), Ok(TaskState::Ready)));
    assert!(matches!(state(&format!("{record}\tstate = running\n\tpid = 123\n}}\n"), &plist), Ok(TaskState::Running)));
    for (from, to) in [
        ("gui/501", "gui/502"), ("org.example.fixture", "org.other"), ("LaunchAgent", "LaunchDaemon"),
        ("not running", "running"), ("not running", "not running\n\tpid = 123"),
        ("not running", "not running\n\tstate = running"), ("inferred program", "keepalive | inferred program"),
        ("inferred program", "inferred program\n\tevent triggers = {"), ("/bin/sleep", "/bin/other"),
    ] {
        assert!(state(&idle.replace(from, to), &plist).is_err(), "accepted {to:?}");
    }
    for key in ["KeepAlive", "RunAtLoad", "StartInterval", "Sockets", "UserName", "OnDemand"] {
        let mut invalid = plist.clone();
        invalid[key] = true.into();
        assert!(state(&idle, &invalid).is_err(), "accepted {key}");
    }
}

type Events = Rc<RefCell<Vec<&'static str>>>;
struct FakeOwner {
    events: Events, remaining: usize, runs: usize, reject_run: bool,
    after_auth: Option<Box<dyn Fn() -> Result<TaskState, String>>>,
}
impl TaskOwner for FakeOwner {
    fn state(&mut self) -> Result<TaskState, String> {
        if self.runs > 0 {
            if let Some(state) = &self.after_auth {
                if self.events.borrow().last() == Some(&"authenticate") { return state(); }
            }
            return Ok(TaskState::Running);
        }
        if self.remaining > 0 {
            self.remaining -= 1;
            self.events.borrow_mut().push("owner-running");
            Ok(TaskState::Running)
        } else {
            self.events.borrow_mut().push("owner-ready");
            Ok(TaskState::Ready)
        }
    }
    fn run(&mut self, _deadline: Option<Instant>) -> Result<(), String> {
        self.events.borrow_mut().push("run");
        if self.reject_run { return Err("owner refused".into()); }
        self.runs += 1;
        Ok(())
    }
}
struct FakeWorkstation {
    events: Events, sessions: VecDeque<Result<SessionMarker, String>>,
    closed: VecDeque<bool>, reject_shutdown: bool,
    probe_elapsed: Option<(Rc<Cell<u64>>, u64)>,
    readiness_elapsed: Option<(Rc<Cell<u64>>, u64)>,
}
impl Workstation for FakeWorkstation {
    fn session(&mut self) -> Result<SessionMarker, String> {
        self.events.borrow_mut().push("authenticate");
        self.sessions.pop_front().unwrap_or_else(|| Err("not ready".into()))
    }
    fn ready_session(&mut self) -> Result<SessionMarker, String> {
        if let Some((elapsed, cost)) = &self.readiness_elapsed { elapsed.set(elapsed.get() + cost); }
        self.session()
    }
    fn shutdown(&mut self) -> Result<(), String> {
        self.events.borrow_mut().push("shutdown");
        if self.reject_shutdown { Err("authentication refused".into()) } else { Ok(()) }
    }
    fn ports_closed(&mut self, _deadline: Option<Instant>) -> bool {
        self.events.borrow_mut().push("ports");
        if let Some((elapsed, cost)) = &self.probe_elapsed {
            elapsed.set(elapsed.get() + cost);
        }
        self.closed.pop_front().unwrap_or(true)
    }
}
struct FakeClock {
    epoch: Instant,
    elapsed: Rc<Cell<u64>>,
}

impl Default for FakeClock {
    fn default() -> Self {
        Self { epoch: Instant::now(), elapsed: Rc::default() }
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Instant { self.epoch + Duration::from_millis(self.elapsed.get()) }

    fn pause(&mut self, deadline: Instant) {
        if self.now() < deadline {
            self.elapsed.set(self.elapsed.get() + 1);
        }
    }
}
fn fixture() -> (Events, FakeOwner, FakeWorkstation) {
    let events = Rc::new(RefCell::new(Vec::new()));
    let owner = FakeOwner { events: events.clone(), remaining: 1, runs: 0, reject_run: false, after_auth: None };
    let workstation = FakeWorkstation {
        events: events.clone(),
        sessions: [Ok(SessionMarker::new("old".into())), Ok(SessionMarker::new("new".into()))].into(),
        closed: [false, true].into(), reject_shutdown: false, probe_elapsed: None, readiness_elapsed: None,
    };
    (events, owner, workstation)
}
fn limits() -> Limits {
    Limits { stop: Duration::from_millis(4), start: Duration::from_millis(4) }
}

#[test]
fn restart_waits_for_owner_and_ports_before_starting_and_authenticates_a_new_session() {
    let (events, mut owner, mut workstation) = fixture();
    execute(Action::Restart, &mut workstation, Some(&mut owner), &mut FakeClock::default(), limits()).unwrap();
    let events = events.borrow();
    let shutdown = events.iter().position(|event| *event == "shutdown").unwrap();
    let ready = events.iter().position(|event| *event == "owner-ready").unwrap();
    let run = events.iter().position(|event| *event == "run").unwrap();
    assert!(shutdown < ready && ready < run);
    assert_eq!(owner.runs, 1);
    assert_eq!(events.last(), Some(&"authenticate"));
}

#[test]
fn accepted_shutdown_does_not_restart_when_owner_never_finishes() {
    let (_, mut owner, mut workstation) = fixture();
    owner.remaining = 100;
    let result = execute(Action::Restart, &mut workstation, Some(&mut owner), &mut FakeClock::default(), limits());
    assert!(result.unwrap_err().contains("timed out"));
    assert_eq!(owner.runs, 0);
}

#[test]
fn closure_at_the_stop_deadline_cannot_start_a_replacement() {
    let (events, mut owner, mut workstation) = fixture();
    let mut clock = FakeClock::default();
    workstation.closed = [true].into();
    workstation.probe_elapsed = Some((clock.elapsed.clone(), 4));

    let result = execute(Action::Restart, &mut workstation, Some(&mut owner), &mut clock, limits());

    assert!(result.unwrap_err().contains("timed out"));
    assert_eq!(clock.elapsed.get(), 4);
    assert_eq!(owner.runs, 0);
    assert_eq!(events.borrow().as_slice(), ["authenticate", "owner-running", "shutdown", "owner-ready", "ports"]);
}

#[test]
fn refused_shutdown_never_runs_the_owner() {
    let (_, mut owner, mut workstation) = fixture();
    workstation.reject_shutdown = true;
    assert!(execute(Action::Restart, &mut workstation, Some(&mut owner), &mut FakeClock::default(), limits()).is_err());
    assert_eq!(owner.runs, 0);
}

#[test]
fn replacement_with_a_stale_authenticated_session_is_not_ready() {
    let (_, mut owner, mut workstation) = fixture();
    workstation.sessions = std::iter::repeat_with(|| Ok(SessionMarker::new("old".into()))).take(20).collect();
    let result = execute(Action::Restart, &mut workstation, Some(&mut owner), &mut FakeClock::default(), limits());
    assert!(result.unwrap_err().contains("timed out"));
    assert_eq!(owner.runs, 1);
}

#[test]
fn attachment_without_supervisor_can_stop_but_cannot_start_or_restart() {
    let (events, _, mut workstation) = fixture();
    execute(Action::Stop, &mut workstation, None, &mut FakeClock::default(), limits()).unwrap();
    assert!(events.borrow().contains(&"shutdown"));
    for action in [Action::Start, Action::Restart] {
        let (events, _, mut workstation) = fixture();
        assert!(execute(action, &mut workstation, None, &mut FakeClock::default(), limits()).is_err());
        assert!(!events.borrow().contains(&"shutdown"));
    }
}

#[test]
fn start_refuses_occupied_ports_without_touching_the_owner() {
    let (_, mut owner, mut workstation) = fixture();
    owner.remaining = 0;
    let result = execute(Action::Start, &mut workstation, Some(&mut owner), &mut FakeClock::default(), limits());
    assert!(result.is_err());
    assert_eq!(owner.runs, 0);
}

#[test]
fn task_start_error_does_not_claim_success() {
    let (_, mut owner, mut workstation) = fixture();
    owner.remaining = 0;
    owner.reject_run = true;
    workstation.closed = [true].into();
    let result = execute(Action::Start, &mut workstation, Some(&mut owner), &mut FakeClock::default(), limits());
    assert_eq!(result.unwrap_err(), "owner refused");
    assert_eq!(owner.runs, 0);
}

#[test]
fn lifecycle_guard_serializes_native_actions_and_releases_after_errors() {
    let controller = LifecycleController::default();
    let guard = controller.begin(Action::Restart).unwrap();
    assert!(controller.begin(Action::Stop).is_err());
    assert_eq!(controller.phase(), Some(Action::Restart));
    drop(guard);
    assert_eq!(controller.phase(), None);
    assert!(controller.begin(Action::Start).is_ok());
}

#[test]
fn restart_refuses_ready_or_queued_owner_before_shutdown() {
    struct InactiveOwner(TaskState);
    impl TaskOwner for InactiveOwner {
        fn state(&mut self) -> Result<TaskState, String> { Ok(self.0) }
        fn run(&mut self, _deadline: Option<Instant>) -> Result<(), String> { panic!("inactive owner must not be started"); }
    }
    for initial in [TaskState::Ready, TaskState::Queued] {
        let (events, _, mut workstation) = fixture();
        let mut owner = InactiveOwner(initial);
        let result = execute(Action::Restart, &mut workstation, Some(&mut owner), &mut FakeClock::default(), limits());
        assert!(!events.borrow().contains(&"shutdown"));
        assert!(result.is_err());
    }
}

#[test]
fn stale_start_never_shuts_down_or_runs_an_active_owner() {
    let (events, mut owner, mut workstation) = fixture();
    assert!(execute(Action::Start, &mut workstation, Some(&mut owner), &mut FakeClock::default(), limits()).is_err());
    assert!(!events.borrow().contains(&"shutdown"));
    assert_eq!(owner.runs, 0);
}

#[test]
fn readiness_requires_a_live_supervisor_before_the_deadline() {
    for action in [Action::Start, Action::Restart] {
        for (final_state, cost) in [
            (Ok(TaskState::Ready), 0), (Ok(TaskState::Queued), 0),
            (Err("status unavailable".into()), 0), (Ok(TaskState::Running), 4),
        ] {
            let (_, mut owner, mut workstation) = fixture();
            let mut clock = FakeClock::default();
            if action == Action::Start { owner.remaining = 0; }
            workstation.closed = [true].into();
            let elapsed = clock.elapsed.clone();
            owner.after_auth = Some(Box::new(move || {
                elapsed.set(elapsed.get() + cost);
                final_state.clone()
            }));
            assert!(execute(action, &mut workstation, Some(&mut owner), &mut clock, limits()).is_err());
            assert_eq!(owner.runs, 1);
        }
    }
}

#[test]
fn startup_ready_at_or_after_deadline_is_not_accepted() {
    for cost in [4, 5] {
        let (_, mut owner, mut workstation) = fixture();
        let mut clock = FakeClock::default();
        workstation.readiness_elapsed = Some((clock.elapsed.clone(), cost));
        owner.remaining = 0;
        workstation.closed = [true].into();
        let result = execute(Action::Start, &mut workstation, Some(&mut owner), &mut clock, limits());
        assert!(result.unwrap_err().contains("timed out"));
        assert_eq!(owner.runs, 1);
    }
}
