//! Only already configured, manually started services in this user's manager.
use super::TaskState;
use std::collections::HashMap;

const REFUSED: &str = "Cannot verify the current user's service, state or manual startup policy. Use its external owner.";

#[cfg(any(test, target_os = "linux"))]
pub(super) fn systemd_state(unit: &str, output: &str) -> Result<TaskState, String> {
    let mut fields = HashMap::new();
    for line in output.lines() {
        let (name, value) = line.split_once('=').ok_or(REFUSED)?;
        if fields.insert(name, value).is_some() { return Err(REFUSED.into()); }
    }
    for (key, expected) in [
        ("Id", unit), ("LoadState", "loaded"), ("CanStart", "yes"), ("RefuseManualStart", "no"),
        ("NeedDaemonReload", "no"), ("User", ""), ("DynamicUser", "no"), ("RemainAfterExit", "no"),
        ("Restart", "no"), ("RestartForceExitStatus", ""), ("TriggeredBy", ""),
        ("OnSuccess", ""), ("OnFailure", ""), ("UpheldBy", ""),
    ] {
        if fields.get(key) != Some(&expected) { return Err(REFUSED.into()); }
    }
    let value = |key: &str| fields.get(key).copied().ok_or(REFUSED);
    let pid = value("MainPID")?.parse::<u32>().map_err(|_| REFUSED)?;
    match (value("ActiveState")?, value("SubState")?, value("Job")?) {
        ("inactive", "dead", "") if pid == 0 => Ok(TaskState::Ready),
        // A nonblocking start can still be waiting for an ordered dependency.
        ("inactive", "dead", job) if pid == 0 && job.parse::<std::num::NonZeroU32>().is_ok() => Ok(TaskState::Queued),
        ("active", "running", "") if pid > 0 => Ok(TaskState::Running),
        ("activating" | "deactivating", _, _) => Ok(TaskState::Queued),
        _ => Err(REFUSED.into()),
    }
}

// launchctl print is diagnostic text. Require a recognized live record and independently
// check the owner's plist. Never infer a manual policy from the absence of a flag alone.
#[cfg(any(test, target_os = "macos"))]
pub(super) fn launchd_state(uid: u32, label: &str, path: &str, output: &str, job: &serde_json::Value)
    -> Result<TaskState, String>
{
    for (key, value) in job.as_object().ok_or(REFUSED)? {
        match key.as_str() {
            "Label" | "ProgramArguments" | "WorkingDirectory" | "EnvironmentVariables"
                | "StandardOutPath" | "StandardErrorPath" | "ProcessType" => (),
            "KeepAlive" | "RunAtLoad" | "Disabled" if value == false => (),
            _ => return Err(REFUSED.into()),
        }
    }
    let program = job["ProgramArguments"][0].as_str().ok_or(REFUSED)?;
    let domain = format!("gui/{uid}");
    if job["Label"] != label || !program.starts_with('/')
        || !output.starts_with(&format!("{domain}/{label} = {{\n")) || !output.ends_with("}\n")
    {
        return Err(REFUSED.into());
    }
    let mut fields = HashMap::new();
    for line in output.lines().filter_map(|line| line.strip_prefix('\t')) {
        if line.starts_with('\t') { continue; }
        if let Some((key, value)) = line.split_once(" = ") {
            if matches!(key, "event triggers" | "event channels" | "run interval" | "sockets" | "endpoints")
                || fields.insert(key, value).is_some()
            {
                return Err(REFUSED.into());
            }
        }
    }
    let value = |key: &str| fields.get(key).copied().ok_or(REFUSED);
    if value("type")? != "LaunchAgent" || value("path")? != path || value("program")? != program
        || value("domain")?.split_whitespace().next() != Some(domain.as_str())
        || !value("properties")?.split(" | ").all(|flag| matches!(flag,
            "inferred program" | "system service" | "managed LWCR" | "needs LWCR update" | "tle system"))
    {
        return Err(REFUSED.into());
    }
    match (value("state")?, fields.get("pid")) {
        ("not running", None) => Ok(TaskState::Ready),
        ("running", Some(pid)) if pid.parse::<u32>().is_ok_and(|n| n > 0) => Ok(TaskState::Running),
        ("starting" | "exiting", _) => Ok(TaskState::Queued),
        _ => Err(REFUSED.into()),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) use native::open;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(super) use native::invoke;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod native {
    use super::{TaskState, REFUSED};
    use super::super::TaskOwner;
    use std::io::{self, Read};
    use std::os::{fd::OwnedFd, unix::net::UnixStream};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const LIMIT: usize = 64 * 1024;

    struct UserService { uid: u32, name: String }

    pub(crate) fn open(name: &str) -> Result<Box<dyn TaskOwner>, String> {
        // SAFETY: these credential queries take no arguments and cannot fail.
        let (uid, effective, gid, group) = unsafe {
            (libc::getuid(), libc::geteuid(), libc::getgid(), libc::getegid())
        };
        if uid == 0 || uid != effective || gid != group { return Err(REFUSED.into()); }
        Ok(Box::new(UserService { uid, name: name.to_owned() }))
    }

    impl UserService {
        fn command(&self) -> Command {
            #[cfg(target_os = "linux")]
            let mut command = Command::new("/usr/bin/systemctl");
            #[cfg(target_os = "macos")]
            let mut command = Command::new("/bin/launchctl");
            command.current_dir("/").env_clear().env("LC_ALL", "C");
            #[cfg(target_os = "linux")]
            command.env("XDG_RUNTIME_DIR", format!("/run/user/{}", self.uid))
                .args(["--user", "--no-ask-password", "--no-pager"]);
            command
        }

        #[cfg(target_os = "macos")]
        fn target(&self) -> String { format!("gui/{}/{}", self.uid, self.name) }
    }

    impl TaskOwner for UserService {
        #[cfg(target_os = "linux")]
        fn state(&mut self) -> Result<TaskState, String> {
            let mut command = self.command();
            command.args(["show", "--all", concat!(
                "--property=Id,LoadState,CanStart,RefuseManualStart,NeedDaemonReload,User,DynamicUser,",
                "RemainAfterExit,Restart,RestartForceExitStatus,TriggeredBy,OnSuccess,OnFailure,UpheldBy,",
                "ActiveState,SubState,MainPID,Job"), "--", &self.name]);
            super::systemd_state(&self.name, &invoke(command)?)
        }

        #[cfg(target_os = "macos")]
        fn state(&mut self) -> Result<TaskState, String> {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            let path = std::env::home_dir().ok_or(REFUSED)?.join("Library/LaunchAgents")
                .join(format!("{}.plist", self.name));
            let file = std::fs::OpenOptions::new().read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path).map_err(|_| REFUSED)?;
            let metadata = file.metadata().map_err(|_| REFUSED)?;
            if !metadata.is_file() || metadata.uid() != self.uid || metadata.mode() & 0o022 != 0 {
                return Err(REFUSED.into());
            }
            let mut bytes = Vec::new();
            file.take(LIMIT as u64 + 1).read_to_end(&mut bytes).map_err(|_| REFUSED)?;
            if bytes.len() > LIMIT { return Err(REFUSED.into()); }
            let job = plist::from_bytes(&bytes).map_err(|_| REFUSED)?;
            let mut command = self.command();
            command.args(["print", &self.target()]);
            super::launchd_state(self.uid, &self.name, path.to_str().ok_or(REFUSED)?, &invoke(command)?, &job)
        }

        fn run(&mut self, deadline: Option<Instant>) -> Result<(), String> {
            if self.state()? != TaskState::Ready || deadline.is_some_and(|end| Instant::now() >= end) {
                return Err(REFUSED.into());
            }
            let mut command = self.command();
            #[cfg(target_os = "linux")]
            command.args(["start", "--job-mode=fail", "--no-block", "--", &self.name]);
            #[cfg(target_os = "macos")]
            command.args(["kickstart", &self.target()]);
            invoke(command).map(|_| ())
        }
    }

    pub(in super::super) fn invoke(mut command: Command) -> Result<String, String> {
        let (mut reader, writer) = UnixStream::pair().map_err(|_| REFUSED)?;
        reader.set_nonblocking(true).map_err(|_| REFUSED)?;
        let mut child = command.stdin(Stdio::null()).stderr(Stdio::null())
            .stdout(OwnedFd::from(writer)).spawn().map_err(|_| REFUSED)?;
        drop(command);
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut bytes = Vec::new();
        let mut buffer = [0; 4096];
        while Instant::now() < deadline {
            match reader.read(&mut buffer) {
                Ok(0) => match child.try_wait() {
                    Ok(Some(status)) if status.success() => return String::from_utf8(bytes).map_err(|_| REFUSED.into()),
                    Ok(None) => (),
                    _ => break,
                },
                Ok(n) if bytes.len() + n <= LIMIT => { bytes.extend_from_slice(&buffer[..n]); continue; }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                _ => break,
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        // This child is only the manager client. Never signal the service.
        let _ = child.kill();
        let _ = child.wait();
        Err(REFUSED.into())
    }
}
