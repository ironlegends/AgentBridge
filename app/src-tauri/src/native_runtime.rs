use crate::native_config::AppConfig;
use crate::native_tunnel::{ManagedTunnel, TunnelView};
use agent_bridge_runtime::backend::{
    self, BackendDescriptor, OperatorControl, OperatorRead, OperatorWrite, RunningWorkstation, TunnelAuditEvent,
};
use serde_json::{json, Value};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone, Default)]
pub struct NativeView {
    pub descriptor: Option<BackendDescriptor>,
    pub operator: Option<OperatorControl>,
    pub owned: bool,
    pub running: bool,
    pub cleanup_failed: bool,
    pub error: Option<String>,
    pub tunnel: TunnelView,
}
impl NativeView {
    fn operator(&self) -> Result<&OperatorControl, String> {
        if !self.running { return Err("The native workstation is not running.".into()); }
        self.operator.as_ref().ok_or_else(|| "The native workstation is not running.".into())
    }
    pub fn read(&self, operation: OperatorRead) -> Result<Value, String> {
        let reply = tauri::async_runtime::block_on(self.operator()?.get(operation))
            .map_err(|e| e.to_string())?;
        reply_body(reply)
    }
    pub fn write(&self, operation: OperatorWrite, payload: Value) -> Result<Value, String> {
        let reply = tauri::async_runtime::block_on(self.operator()?.post(operation, payload))
            .map_err(|e| e.to_string())?;
        reply_body(reply)
    }
}
/// Inherited `install.lock` owned until `NativeRuntime` drops.
/// Cleanup leaves it open. Startup does not replace this handle.
#[cfg(windows)]
struct ManagedLease {
    file: std::fs::File,
    volume: u32,
    index_high: u32,
    index_low: u32,
}
#[derive(Default)]
struct OwnedNative {
    backend: Option<RunningWorkstation>,
    tunnel: Option<ManagedTunnel>,
    #[cfg(windows)]
    lease: Option<ManagedLease>,
    #[cfg(windows)]
    core: Option<std::fs::File>,
    #[cfg(windows)]
    ready: Option<crate::native_windows::ManagedReady>,
}
#[derive(Default)]
pub struct NativeRuntime {
    owned: Mutex<OwnedNative>,
    view: Mutex<NativeView>,
    closing: AtomicBool,
}
impl NativeRuntime {
    #[cfg(test)]
    pub fn with_ownership_lock(&self, action: impl FnOnce()) {
        let _owned = self.owned.lock().unwrap();
        action();
    }
    pub fn snapshot(&self) -> NativeView {
        self.view.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    pub fn set_closing(&self, closing: bool) { self.closing.store(closing, Ordering::Release); }
    pub fn is_closing(&self) -> bool { self.closing.load(Ordering::Acquire) }

    /// Adopt the installer's inherited lock before a native generation starts.
    /// The official file is the LocalAppData Known Folder install.lock, not an argv path.
    pub(crate) fn adopt_managed_lease(&self, token: crate::launch::ManagedLeaseToken) -> Result<(), String> {
        #[cfg(not(windows))]
        {
            let _ = token;
            return Err("Managed installation startup is available on Windows only.".into());
        }
        #[cfg(windows)]
        {
            let official = crate::native_windows::official_lock_identity()?;
            self.take_inherited_lease(token, &official)
        }
    }

    #[cfg(windows)]
    fn take_inherited_lease(&self, token: crate::launch::ManagedLeaseToken, official: &std::fs::File) -> Result<(), String> {
        let mut slot = self.owned.lock().map_err(|_| "Native ownership is unavailable.")?;
        if slot.lease.is_some() {
            return Err("The managed installation lease is already held.".into());
        }
        let file = crate::native_windows::adopt_inherited_lock(
            token.handle, token.volume, token.index_high, token.index_low, official,
        )?;
        slot.lease = Some(ManagedLease {
            file, volume: token.volume, index_high: token.index_high, index_low: token.index_low,
        });
        Ok(())
    }

    pub(crate) fn adopt_managed_startup(&self, token: crate::launch::ManagedLeaseToken, core: i64, ready: i64) -> Result<(), String> {
        #[cfg(not(windows))]
        { let _ = (token, core, ready); return Err("Managed installation startup is available on Windows only.".into()); }
        #[cfg(windows)]
        {
            crate::native_windows::adopt_inherited_startup(token.handle, core, ready, false)?;
            self.adopt_managed_lease(token)?;
            let (core_file, ready_event) = crate::native_windows::adopt_inherited_startup(token.handle, core, ready, true)?
                .ok_or("Managed startup refused: Core handle was not adopted.")?;
            let mut slot = self.owned.lock().map_err(|_| "Native ownership is unavailable.")?;
            slot.core = Some(core_file);
            slot.ready = Some(ready_event);
            Ok(())
        }
    }
    pub(crate) fn signal_managed_ready(&self) -> Result<(), String> {
        #[cfg(not(windows))]
        { return Ok(()); }
        #[cfg(windows)]
        {
            let mut slot = self.owned.lock().map_err(|_| "Native ownership is unavailable.")?;
            match slot.ready.take() {
                Some(event) => crate::native_windows::signal_ready(event),
                None => Ok(()),
            }
        }
    }

    pub fn revalidate_view(&self, captured: &NativeView) -> Result<NativeView, String> {
        let changed = "The native workstation changed while its state was being read. Refresh its current state.";
        let owned = self.owned.try_lock().map_err(|error| match error {
            std::sync::TryLockError::WouldBlock => "Native state is temporarily busy. Refresh its current state.".to_owned(),
            std::sync::TryLockError::Poisoned(_) => "Native ownership is unavailable.".to_owned(),
        })?;
        let current = self.snapshot();
        let generation = |view: &NativeView| view.descriptor.as_ref().map(|d| d.generation);
        if generation(&current) != generation(captured)
            || current.running != captured.running || current.owned != captured.owned
            || current.cleanup_failed != captured.cleanup_failed || current.error != captured.error
        {
            return Err(changed.into());
        }
        if current.running && !owned.backend.as_ref().is_some_and(|running|
            Some(running.descriptor().generation) == generation(captured) && !running.is_finished())
        {
            return Err(changed.into());
        }
        Ok(current)
    }

    pub fn start(&self, config: &AppConfig) -> Result<(), String> {
        let mut owned = self.owned.lock().map_err(|_| "Native ownership is unavailable.")?;
        if self.closing.load(Ordering::Acquire) {
            return Err("Agent Bridge is quitting; a new generation cannot start.".into());
        }
        if owned.backend.is_some() || owned.tunnel.is_some() {
            return Err("The native workstation still owns its previous generation. Stop it before starting another.".into());
        }
        let runtime_config = backend::WorkstationConfig::from_cli_args(&config.arguments)
            .map_err(|e| e.to_string())?;
        #[cfg(windows)]
        let started = if let Some(lease) = owned.lease.as_ref() {
            let core = owned.core.as_ref().ok_or("Managed startup refused: Core handle was not adopted.")?;
            crate::native_windows::recheck_owned_lock(&lease.file, lease.volume, lease.index_high, lease.index_low)?;
            tauri::async_runtime::block_on(backend::start_backend_with_core_pin(runtime_config, core))
        } else {
            tauri::async_runtime::block_on(backend::start_backend(runtime_config))
        };
        #[cfg(not(windows))]
        let started = tauri::async_runtime::block_on(backend::start_backend(runtime_config));
        match started {
            Ok(running) => {
                let descriptor = running.descriptor().clone();
                let operator = running.operator();
                owned.backend = Some(running);
                *self.view.lock().unwrap_or_else(|e| e.into_inner()) = NativeView {
                    descriptor: Some(descriptor), operator: Some(operator), owned: true,
                    running: true, cleanup_failed: false, error: None, tunnel: TunnelView::default(),
                };
                if let Some(config) = &config.tunnel {
                    let mut tunnel = ManagedTunnel::new(config.clone());
                    let started = Instant::now();
                    tunnel.start();
                    let snapshot = tunnel.snapshot();
                    if let Some(running) = owned.backend.as_ref() {
                        running.record_tunnel_event(if snapshot.child_running {
                            TunnelAuditEvent::Started
                        } else {
                            TunnelAuditEvent::StartFailed
                        }, started);
                    }
                    self.view.lock().unwrap_or_else(|e| e.into_inner()).tunnel = snapshot;
                    owned.tunnel = Some(tunnel);
                    self.log_tunnel();
                }
                Ok(())
            }
            Err(error) => {
                let message = format!("Native workstation startup failed: {error}");
                self.view.lock().unwrap_or_else(|e| e.into_inner()).error = Some(message.clone());
                eprintln!("{message}");
                Err(message)
            }
        }
    }
    fn log_tunnel(&self) {
        let view = self.snapshot();
        eprintln!("native-tunnel generation={} state={} exit={:?} error={}",
            view.descriptor.as_ref().map(|d| d.generation).unwrap_or(0),
            view.tunnel.state, view.tunnel.last_exit_code,
            view.tunnel.error.as_deref().unwrap_or("none"));
    }
    fn mark_stopping(&self) {
        let mut view = self.view.lock().unwrap_or_else(|e| e.into_inner());
        view.running = false;
        view.operator = None;
    }
    fn cleanup_error(&self, message: String) -> String {
        let mut view = self.view.lock().unwrap_or_else(|e| e.into_inner());
        view.cleanup_failed = true;
        view.error = Some(message.clone());
        eprintln!("{message}");
        message
    }
    fn stop_tunnel(&self, owned: &mut OwnedNative) -> Result<(), String> {
        if let Some(tunnel) = owned.tunnel.as_mut() {
            let started = Instant::now();
            let result = tunnel.stop();
            if let Some(running) = owned.backend.as_ref() {
                running.record_tunnel_event(if result.is_ok() { TunnelAuditEvent::Stopped }
                    else { TunnelAuditEvent::CleanupFailed }, started);
            }
            self.view.lock().unwrap_or_else(|e| e.into_inner()).tunnel = tunnel.snapshot();
            self.log_tunnel();
            result.map_err(|error| self.cleanup_error(error))?;
            owned.tunnel = None;
        }
        Ok(())
    }
    pub fn stop(&self) -> Result<(), String> { self.stop_with_timeout(Duration::from_secs(45)) }

    pub(crate) fn stop_with_timeout(&self, timeout: Duration) -> Result<(), String> {
        let mut owned = self.owned.lock().map_err(|_| "Native ownership is unavailable.")?;
        self.mark_stopping();
        if let Some(running) = owned.backend.as_ref() {
            running.request_shutdown().map_err(|e| self.cleanup_error(e.to_string()))?;
        }
        self.stop_tunnel(&mut owned)?;
        let Some(running) = owned.backend.as_mut() else { return Ok(()); };
        let result = tauri::async_runtime::block_on(async {
            tokio::time::timeout(timeout, running.shutdown()).await
        });
        match result {
            Ok(Ok(report)) if report.clean => {
                owned.backend = None;
                let mut view = self.view.lock().unwrap_or_else(|e| e.into_inner());
                view.owned = false;
                view.cleanup_failed = false;
                view.error = None;
                Ok(())
            }
            result => {
                let message = match result {
                    Err(_) => "Native cleanup timed out. Ownership is retained; no replacement was started.".to_owned(),
                    Ok(Err(error)) => format!("Native cleanup is incomplete: {error}"),
                    _ => "Native cleanup was not confirmed. Ownership is retained.".to_owned(),
                };
                Err(self.cleanup_error(message))
            }
        }
    }

    pub fn observe_termination(&self) -> bool {
        let Ok(mut owned) = self.owned.try_lock() else { return false; };
        let Some(running) = owned.backend.as_ref() else { return false; };
        if self.snapshot().cleanup_failed { return false; }
        if !running.is_finished() {
            if self.closing.load(Ordering::Acquire) { return false; }
            let started = Instant::now();
            let changed = owned.tunnel.as_mut().is_some_and(ManagedTunnel::tick);
            if changed {
                let snapshot = owned.tunnel.as_ref().unwrap().snapshot();
                let event = match snapshot.state {
                    "running" => Some(TunnelAuditEvent::Started),
                    "configuration-error" => Some(TunnelAuditEvent::StartFailed),
                    "backoff" => Some(TunnelAuditEvent::Exited),
                    "cleanup-failed" => Some(TunnelAuditEvent::CleanupFailed),
                    _ => None,
                };
                if let (Some(running), Some(event)) = (owned.backend.as_ref(), event) {
                    running.record_tunnel_event(event, started);
                }
                self.view.lock().unwrap_or_else(|e| e.into_inner()).tunnel = snapshot;
                self.log_tunnel();
            }
            return changed;
        }
        self.mark_stopping();
        if let Err(error) = running.request_shutdown() {
            self.cleanup_error(error.to_string());
            return true;
        }
        if self.stop_tunnel(&mut owned).is_err() { return true; }
        let running = owned.backend.as_mut().unwrap();
        let result = tauri::async_runtime::block_on(async {
            tokio::time::timeout(Duration::from_secs(45), running.join()).await
        });
        let clean = matches!(result, Ok(Ok(ref report)) if report.clean);
        if clean { owned.backend = None; }
        let mut view = self.view.lock().unwrap_or_else(|e| e.into_inner());
        view.owned = !clean;
        view.cleanup_failed = !clean;
        view.error = Some(if clean {
            "The native workstation ended. Start it again when its configuration is ready."
        } else {
            "The native workstation ended, but cleanup is incomplete. Ownership is retained."
        }.to_owned());
        true
    }
    pub fn read(&self, operation: OperatorRead) -> Result<Value, String> {
        self.snapshot().read(operation)
    }
    pub fn write(&self, operation: OperatorWrite, payload: Value) -> Result<Value, String> {
        self.snapshot().write(operation, payload)
    }
    pub fn controls(&self, view: &NativeView, valid: bool, phase: Option<&str>, configuration_error: Option<String>) -> Value {
        let closing = self.closing.load(Ordering::Acquire);
        json!({
            "canStart": valid && !view.owned && phase.is_none() && !closing,
            "canStop": view.owned && phase.is_none(),
            "canRestart": valid && view.running && !view.cleanup_failed && phase.is_none() && !closing,
            "phase": phase,
            "reason": configuration_error.or_else(|| view.error.clone()),
        })
    }
}
fn reply_body(reply: backend::OperatorReply) -> Result<Value, String> {
    if (200..300).contains(&reply.status) { Ok(reply.body) }
    else { Err(crate::operator_connection::response_error(reply.status, reply.body["error"].as_str())) }
}

#[cfg(all(test, windows))]
mod managed_lease_ownership {
    use super::NativeRuntime;
    use crate::launch::ManagedLeaseToken;
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, IntoRawHandle};
    use std::os::windows::process::CommandExt;
    use windows::Win32::Foundation::{SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT};
    use windows::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    use windows::Win32::System::Threading::CREATE_NO_WINDOW;

    fn described(handle: HANDLE) -> BY_HANDLE_FILE_INFORMATION {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        unsafe { GetFileInformationByHandle(handle, &mut info).expect("disk identity") };
        info
    }

    fn token(info: &BY_HANDLE_FILE_INFORMATION, handle: i64) -> ManagedLeaseToken {
        ManagedLeaseToken {
            volume: info.dwVolumeSerialNumber,
            index_high: info.nFileIndexHigh,
            index_low: info.nFileIndexLow,
            handle,
        }
    }

    fn inherit(file: &std::fs::File) {
        unsafe {
            SetHandleInformation(HANDLE(file.as_raw_handle()), HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT)
                .expect("mark inherited");
        }
    }

    fn metadata(path: &std::path::Path) -> std::fs::File {
        OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES.0)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)
            .expect("metadata identity")
    }

    #[test]
    fn owns_exact_inherited_lock_through_cleanup() {
        const CHILD: &str = "AGENT_BRIDGE_TEST_ISOLATED_MANAGED_LEASE";
        const ARGS: [&str; 3] = [
            "--exact", "native_runtime::managed_lease_ownership::owns_exact_inherited_lock_through_cleanup", "--nocapture",
        ];
        const COMPLETE: &str = "managed-lease-fixture-cleaned";
        if std::env::var_os(CHILD).as_deref() == Some(std::ffi::OsStr::new("1"))
            && std::env::args_os().skip(1).eq(ARGS)
        {
            check_inherited_lock_through_cleanup();
            eprintln!("{COMPLETE}");
            return;
        }

        // A child spawned by a parallel test can otherwise inherit our fixture lock and block its removal.
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(ARGS).env(CHILD, "1").creation_flags(CREATE_NO_WINDOW.0)
            .output().expect("isolated managed lease test");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "isolated managed lease test failed: {stderr}");
        assert!(stderr.lines().any(|line| line == COMPLETE), "isolated managed lease test did not finish cleanup");
    }

    fn check_inherited_lock_through_cleanup() {
        let dir = std::env::temp_dir().join(format!("ab-managed-lease-{}", std::process::id()));
        std::fs::create_dir(&dir).expect("new fixture directory");
        let lock_path = dir.join("install.lock");
        let foreign_path = dir.join("foreign.lock");

        let shared = OpenOptions::new().read(true).write(true).create(true).truncate(true)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&lock_path)
            .expect("nonexclusive install.lock");
        let shared_info = described(HANDLE(shared.as_raw_handle()));
        let shared_meta = metadata(&lock_path);
        inherit(&shared);
        let shared_runtime = NativeRuntime::default();
        let shared_refusal = shared_runtime.take_inherited_lease(
            token(&shared_info, shared.as_raw_handle() as isize as i64), &shared_meta,
        ).expect_err("nonexclusive lease");
        assert!(shared_refusal.contains("lease is not exclusive"), "{shared_refusal}");
        assert!(shared.metadata().is_ok(), "refused nonexclusive adopt must leave the caller handle open");
        drop(shared);
        drop(shared_meta);

        let file = OpenOptions::new().read(true).write(true).create(true).truncate(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&lock_path)
            .expect("exclusive install.lock");
        let info = described(HANDLE(file.as_raw_handle()));
        assert_ne!((info.nFileIndexHigh, info.nFileIndexLow), (0, 0));
        assert_eq!(info.nNumberOfLinks, 1);
        assert_eq!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0, 0);
        let official = metadata(&lock_path);
        let official_info = described(HANDLE(official.as_raw_handle()));
        assert_eq!(
            (official_info.dwVolumeSerialNumber, official_info.nFileIndexHigh, official_info.nFileIndexLow),
            (info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow),
            "metadata open must identify the exclusive install.lock",
        );

        let attributes = metadata(&lock_path);
        inherit(&attributes);
        let attribute_runtime = NativeRuntime::default();
        let attribute_refusal = attribute_runtime.take_inherited_lease(
            token(&info, attributes.as_raw_handle() as isize as i64), &official,
        ).expect_err("attribute-only lease");
        assert!(attribute_refusal.contains("not the data lease"), "{attribute_refusal}");
        assert!(attributes.metadata().is_ok(), "refused attribute adopt must leave the caller handle open");
        assert!(file.metadata().is_ok(), "real owner stays open");
        drop(attributes);

        let bare = NativeRuntime::default();
        let inherited = bare.take_inherited_lease(
            token(&info, file.as_raw_handle() as isize as i64), &official,
        ).expect_err("inherit flag");
        assert!(inherited.contains("not inherited"), "{inherited}");
        assert!(file.metadata().is_ok(), "refused adopt must leave the caller handle open");
        inherit(&file);

        let wrong = ManagedLeaseToken {
            volume: info.dwVolumeSerialNumber.wrapping_add(1),
            index_high: info.nFileIndexHigh,
            index_low: info.nFileIndexLow,
            handle: file.as_raw_handle() as isize as i64,
        };
        let mismatch = NativeRuntime::default();
        let refused = mismatch.take_inherited_lease(wrong, &official).expect_err("mismatched pin");
        assert!(refused.contains("does not match the pinned lock"), "{refused}");
        assert!(file.metadata().is_ok(), "refused adopt must leave the caller handle open");
        assert!(mismatch.owned.lock().expect("ownership").lease.is_none());

        let duplicate = NativeRuntime::default();
        let duplicated = duplicate.take_inherited_lease(
            token(&info, file.as_raw_handle() as isize as i64), &file,
        ).expect_err("duplicate handle");
        assert!(duplicated.contains("duplicated"), "{duplicated}");
        assert!(file.metadata().is_ok(), "refused duplicate adopt must leave the caller handle open");

        let foreign = OpenOptions::new().read(true).write(true).create(true).truncate(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&foreign_path)
            .expect("foreign file");
        let foreign_info = described(HANDLE(foreign.as_raw_handle()));
        inherit(&foreign);
        let foreign_runtime = NativeRuntime::default();
        let foreign_refusal = foreign_runtime.take_inherited_lease(
            token(&foreign_info, foreign.as_raw_handle() as isize as i64), &official,
        ).expect_err("foreign filename");
        assert!(foreign_refusal.contains("official install.lock"), "{foreign_refusal}");
        assert!(foreign.metadata().is_ok(), "refused foreign adopt must leave the caller handle open");
        drop(foreign);

        let directory = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES.0)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(std::env::temp_dir())
            .expect("temporary directory");
        let directory_info = described(HANDLE(directory.as_raw_handle()));
        inherit(&directory);
        let directory_token = ManagedLeaseToken {
            volume: directory_info.dwVolumeSerialNumber,
            index_high: directory_info.nFileIndexHigh,
            index_low: directory_info.nFileIndexLow,
            handle: directory.as_raw_handle() as isize as i64,
        };
        let directories = NativeRuntime::default();
        let role = directories.take_inherited_lease(directory_token, &official).expect_err("directory lock");
        assert!(role.contains("not exclusive") || role.contains("unavailable"), "{role}");
        assert!(directory.metadata().is_ok(), "refused directory adopt must leave the caller handle open");

        let raw = file.into_raw_handle() as isize as i64;
        let runtime = NativeRuntime::default();
        runtime.take_inherited_lease(token(&info, raw), &official).expect("adopt same install.lock");
        runtime.stop().expect("cleanup without a generation");
        {
            let owned = runtime.owned.lock().expect("ownership");
            let lease = owned.lease.as_ref().expect("lease stays open through cleanup");
            crate::native_windows::recheck_owned_lock(
                &lease.file, lease.volume, lease.index_high, lease.index_low,
            ).expect("private owned identity");
        }
        drop(runtime);
        drop(official);
        std::fs::remove_file(&lock_path).expect("remove fixture lock");
        std::fs::remove_file(&foreign_path).expect("remove fixture decoy");
        std::fs::remove_dir(&dir).expect("remove fixture directory");
    }
}
