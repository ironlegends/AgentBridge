//! Windows Virtual Desktops selected locally, with revocable HUD-backed leases.
mod client;
pub(crate) use client::NativeWindow;
use client::NativeClient;
#[cfg(windows)]
use crate::owned_children::OwnedChild;
use crate::provider_owner::ProviderOwner;
use crate::runtime::RuntimeError;
use crate::session_profile::{rank, ProfileControl};
use crate::windows_tools::{self, bundle::{self, Resources}};
use agent_bridge_desktop::DesktopProfile;
use agent_bridge_gateway::{ToolDefinition, ToolMapHandler, ToolCallResult, ToolDispatchError};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
#[cfg(windows)]
use std::time::Instant;

pub(crate) use crate::capability_manifest::{DesktopBinding, DesktopSelection as AgentDesktopConfig};
pub(crate) type TaskBindingValidator = Arc<dyn Fn(&str, &str) -> Result<(), RuntimeError> + Send + Sync>;

#[derive(Clone)]
pub(crate) struct AgentDesktopHandle { runtime: Option<Arc<DesktopRuntime>> }
#[derive(Clone)]
pub(crate) struct DesktopLease {
    id: String, generation: u64, connection: u64,
    pub(crate) desktop: DesktopBinding,
    authority: Arc<()>,
}
impl DesktopLease {
    fn matches(&self, reply: &Value) -> bool {
        reply["active"] == true && reply["hud_ready"] == true && reply["lease_id"] == self.id
            && reply["generation"] == self.generation && reply["desktop_id"] == self.desktop.desktop_id
            && reply["desktop_number"] == self.desktop.desktop_number
    }
}
#[test]
fn hud_reply_must_identify_the_same_lease_and_desktop() {
    let desktop = DesktopBinding { desktop_number: 2, desktop_id: "second".into() };
    let lease = DesktopLease { id: "current".into(), generation: 2, connection: 3, desktop, authority: Arc::new(()) };
    let reply = json!({"active":true,"hud_ready":true,"lease_id":"current","generation":2,
        "desktop_id":"second","desktop_number":2,"hud_visible":false});
    assert!(lease.matches(&reply));
    for (field, value) in [("active", json!(false)), ("hud_ready", json!(false)), ("lease_id", json!("other")),
        ("generation", json!(3)), ("desktop_id", json!("other")), ("desktop_number", json!(3))] {
        let mut changed = reply.clone();
        changed[field] = value;
        assert!(!lease.matches(&changed), "{field}");
    }
}
#[derive(Clone)]
struct LeaseRecord { lease: DesktopLease, ready: bool, task: Option<(String, String)> }
struct DesktopRuntime {
    client: Arc<NativeClient>, config: AgentDesktopConfig, profile: Arc<std::sync::RwLock<DesktopProfile>>,
    validator: TaskBindingValidator, leases: Mutex<BTreeMap<String, LeaseRecord>>, operations: Mutex<()>,
    generation: AtomicU64, closed: AtomicBool,
}

pub(crate) fn bindings_valid(bindings: &[DesktopBinding]) -> Result<(), RuntimeError> {
    let mut ids = BTreeSet::new(); let mut numbers = BTreeSet::new();
    if bindings.len() > 16 { return Err("AGENT_DESKTOP_POOL_LIMIT".into()); }
    for item in bindings {
        if !bundle::valid_uuid(&item.desktop_id) || !(2..=128).contains(&item.desktop_number)
            || !ids.insert(item.desktop_id.to_ascii_lowercase()) || !numbers.insert(item.desktop_number) {
            return Err("AGENT_DESKTOP_BINDING_INVALID".into());
        }
    }
    Ok(())
}
pub(crate) fn validate_bundle(config: &AgentDesktopConfig) -> Result<(), RuntimeError> {
    bindings_valid(&config.desktops)?;
    Resources::verify(&config.bundle_root, &config.manifest_sha256).map(|_| ())
}
impl AgentDesktopHandle {
    pub(crate) fn disabled() -> Self { Self { runtime: None } }
    fn runtime(&self) -> Result<&Arc<DesktopRuntime>, RuntimeError> {
        self.runtime.as_ref().ok_or_else(|| "AGENT_DESKTOP_UNAVAILABLE".into())
    }
    pub(crate) fn verify_lease(&self, id: &str) -> Result<DesktopLease, RuntimeError> {
        self.runtime()?.verify(id)
    }
    pub(crate) fn window_candidates(&self) -> Result<Vec<(u64, u32)>, RuntimeError> {
        let value = self.runtime()?.client.call("window_candidates", json!({}), Duration::from_secs(2))?;
        value["windows"].as_array().filter(|rows| rows.len() <= 2048).ok_or("NATIVE_WINDOW_CANDIDATES_INVALID")?
            .iter().map(|row| {
                let hwnd = row["hwnd"].as_u64().filter(|v| *v != 0).ok_or("NATIVE_WINDOW_CANDIDATES_INVALID")?;
                let pid = row["pid"].as_u64().and_then(|v| u32::try_from(v).ok()).filter(|v| *v != 0)
                    .ok_or("NATIVE_WINDOW_CANDIDATES_INVALID")?;
                Ok((hwnd, pid))
            }).collect()
    }
    pub(crate) fn window(&self, hwnd: u64) -> Result<NativeWindow, RuntimeError> {
        self.runtime()?.client.window(hwnd)
    }
    pub(crate) fn current_desktop(&self) -> Result<String, RuntimeError> {
        self.runtime()?.client.current_desktop()
    }
    pub(crate) fn assert_window(&self, window: &NativeWindow, lease: &DesktopLease) -> Result<(), RuntimeError> {
        let current = self.verify_lease(&lease.id)?;
        if !Arc::ptr_eq(&current.authority, &lease.authority) || window.desktop_id != lease.desktop.desktop_id
            || window.desktop_number != lease.desktop.desktop_number || window.is_hud {
            return Err("WINDOW_OUTSIDE_AGENT_DESKTOP".into());
        }
        Ok(())
    }
    #[cfg(windows)]
    pub(crate) fn place_owned_tree(&self, lease: &DesktopLease, child: &OwnedChild, timeout: Duration) -> Result<(), RuntimeError> {
        let runtime = self.runtime()?;
        let deadline = Instant::now() + timeout.min(Duration::from_secs(15));
        loop {
            let active = self.verify_lease(&lease.id)?;
            if !Arc::ptr_eq(&active.authority, &lease.authority) { return Err("AGENT_DESKTOP_LEASE_EXPIRED".into()); }
            let candidates = runtime.client.call("window_candidates", json!({}), Duration::from_secs(2))?;
            let candidates = candidates["windows"].as_array().filter(|items| items.len() <= 2048).ok_or("NATIVE_WINDOW_CANDIDATES_INVALID")?;
            let mut placed = 0; let mut pending = false;
            for candidate in candidates {
                let pid = candidate["pid"].as_u64().filter(|pid| *pid > 0 && *pid <= u32::MAX as u64).ok_or("NATIVE_WINDOW_CANDIDATES_INVALID")? as u32;
                if !child.owns_process(pid)? { continue; }
                let hwnd = candidate["hwnd"].as_u64().filter(|hwnd| *hwnd > 0).ok_or("NATIVE_WINDOW_CANDIDATES_INVALID")?;
                let window = match runtime.client.window(hwnd) { Ok(window) => window, Err(_) => { pending = true; continue; } };
                if window.pid != pid || window.is_hud || !child.owns_process(window.pid)? { continue; }
                self.verify_lease(&lease.id)?;
                let final_window = if window.desktop_id == lease.desktop.desktop_id && window.desktop_number == lease.desktop.desktop_number {
                    window.clone()
                } else {
                    // Caller PIDs are never accepted: this membership comes from the retained Job.
                    if !child.owns_process(window.pid)? { return Err("OWNED_WINDOW_PROCESS_CHANGED".into()); }
                    let value = runtime.client.call("move_window", json!({"lease_id":lease.id,"generation":lease.generation,"window":window}), Duration::from_secs(2))?;
                    serde_json::from_value::<NativeWindow>(value)?
                };
                if !window.same_process_window(&final_window) || !child.owns_process(final_window.pid)? { return Err("OWNED_WINDOW_PROCESS_CHANGED".into()); }
                let verified = runtime.client.window(hwnd)?;
                if !final_window.same_target(&verified) { return Err("OWNED_WINDOW_PLACEMENT_CHANGED".into()); }
                self.assert_window(&verified, lease)?; placed += 1;
            }
            if placed > 0 && !pending { self.verify_lease(&lease.id)?; return Ok(()); }
            if Instant::now() >= deadline { return Err("OWNED_WINDOW_PLACEMENT_DEADLINE".into()); }
            std::thread::sleep(Duration::from_millis(40));
        }
    }

    // These are local operator operations, never registered as MCP tools. They
    // return candidate GUIDs; changing the selected pool requires a new seal.
    #[cfg(all(test, windows, feature = "qualification"))]
    pub(crate) fn local_pool_candidates(&self) -> Result<Vec<DesktopBinding>, RuntimeError> {
        let runtime = self.runtime()?; let profile = runtime.profile.read().map_err(|_| "PROFILE_STATE_UNAVAILABLE")?;
        if rank(*profile) < rank(DesktopProfile::FullControl) { return Err("PROFILE_FULL_CONTROL_REQUIRED".into()); }
        Ok(runtime.actual_desktops()?.0.into_iter().filter(|item| item.desktop_number != 1).collect())
    }
    #[cfg(all(test, windows, feature = "qualification"))]
    pub(crate) fn local_cleanup_status(&self, owned_id:&str, initial_id:&str) -> Result<(bool,bool), RuntimeError> {
        let runtime = self.runtime()?; let profile = runtime.profile.read().map_err(|_| "PROFILE_STATE_UNAVAILABLE")?;
        if rank(*profile) < rank(DesktopProfile::FullControl) { return Err("PROFILE_FULL_CONTROL_REQUIRED".into()); }
        let (all,current)=runtime.actual_desktops()?;
        Ok((!all.iter().any(|desktop|desktop.desktop_id.eq_ignore_ascii_case(owned_id)),current.eq_ignore_ascii_case(initial_id)))
    }
    #[cfg(all(test, windows, feature = "qualification"))]
    pub(crate) fn local_create_desktop(&self) -> Result<DesktopBinding, RuntimeError> {
        let runtime = self.runtime()?; let profile = runtime.profile.read().map_err(|_| "PROFILE_STATE_UNAVAILABLE")?;
        if rank(*profile) < rank(DesktopProfile::FullControl) { return Err("PROFILE_FULL_CONTROL_REQUIRED".into()); }
        let _operation = runtime.operations.lock().map_err(|_| "AGENT_DESKTOP_STATE_UNAVAILABLE")?;
        let result = runtime.client.call("create_desktop", json!({}), Duration::from_secs(3))?;
        let binding: DesktopBinding = serde_json::from_value(result)?; bindings_valid(std::slice::from_ref(&binding))?; Ok(binding)
    }
    #[cfg(all(test, windows, feature = "qualification"))]
    pub(crate) fn local_remove_desktop(&self, binding: &DesktopBinding) -> Result<(), RuntimeError> {
        bindings_valid(std::slice::from_ref(binding))?;
        let runtime = self.runtime()?; let profile = runtime.profile.read().map_err(|_| "PROFILE_STATE_UNAVAILABLE")?;
        if rank(*profile) < rank(DesktopProfile::FullControl) { return Err("PROFILE_FULL_CONTROL_REQUIRED".into()); }
        let _operation = runtime.operations.lock().map_err(|_| "AGENT_DESKTOP_STATE_UNAVAILABLE")?;
        if runtime.leases.lock().map_err(|_| "AGENT_DESKTOP_STATE_UNAVAILABLE")?.values().any(|record| record.lease.desktop == *binding) {
            return Err("AGENT_DESKTOP_OCCUPIED".into());
        }
        runtime.client.call("remove_desktop", serde_json::to_value(binding)?, Duration::from_secs(3)).map(|_| ())
    }
}
impl DesktopRuntime {
    fn actual_desktops(&self) -> Result<(Vec<DesktopBinding>, String), RuntimeError> {
        let value = self.client.call("desktops", json!({}), Duration::from_secs(2))?;
        let mut items: Vec<DesktopBinding> = serde_json::from_value(value["desktops"].clone())?;
        let current = value["current_desktop_id"].as_str().ok_or("NATIVE_DESKTOP_LIST_INVALID")?.to_ascii_lowercase();
        for item in &mut items { item.desktop_id.make_ascii_lowercase(); }
        let mut ids = BTreeSet::new();
        if items.len() > 128 || items.iter().enumerate().any(|(index, item)| {
            item.desktop_number as usize != index + 1 || !bundle::valid_uuid(&item.desktop_id)
                || !ids.insert(item.desktop_id.as_str())
        }) || !ids.contains(current.as_str()) {
            return Err("NATIVE_DESKTOP_LIST_INVALID".into());
        }
        Ok((items, current))
    }
    fn stop(&self, id: &str) -> Result<(), RuntimeError> {
        let record = self.leases.lock().unwrap_or_else(|error| error.into_inner())
            .remove(id).ok_or("AGENT_DESKTOP_LEASE_EXPIRED")?;
        if record.lease.connection != self.client.epoch() { return Err("AGENT_DESKTOP_CONNECTION_CHANGED".into()); }
        let reply = self.client.call("stop_lease", json!({"lease_id":id}), Duration::from_secs(2))?;
        if reply["stopped"] != true { return Err("AGENT_DESKTOP_STOP_UNCONFIRMED".into()); }
        Ok(())
    }
    fn verify(&self, id: &str) -> Result<DesktopLease, RuntimeError> {
        if self.closed.load(Ordering::Acquire) { return Err("AGENT_DESKTOP_CLOSED".into()); }
        let record = self.leases.lock().map_err(|_| "AGENT_DESKTOP_STATE_UNAVAILABLE")?.get(id).cloned().ok_or("AGENT_DESKTOP_LEASE_EXPIRED")?;
        if !record.ready || record.lease.connection != self.client.epoch() || !self.client.fresh() {
            let reason=if record.lease.connection!=self.client.epoch(){"AGENT_DESKTOP_CONNECTION_CHANGED"}else if !self.client.fresh(){"AGENT_DESKTOP_HEARTBEAT_EXPIRED"}else{"AGENT_DESKTOP_NOT_READY"};
            let _ = self.stop(id); return Err(reason.into());
        }
        if let Some((task_id, handle)) = &record.task {
            if (self.validator)(task_id, handle).is_err() {
                let _ = self.stop(id);
                return Err("AGENT_DESKTOP_TASK_BINDING_INVALID".into());
            }
        }
        let value = match self.client.call("lease_status", json!({"lease_id":id}), Duration::from_secs(2)) {
            Ok(value) => value, Err(error) => { let _ = self.stop(id); return Err(error); }
        };
        if !record.lease.matches(&value) || record.lease.connection != self.client.epoch() || !self.client.fresh() {
            let reason=self.client.revocation_reason(id).unwrap_or_else(||"LEASE_STATE_CHANGED".to_owned());
            let _ = self.stop(id); return Err(format!("AGENT_DESKTOP_REVOKED_{reason}").into());
        }
        let mut records = self.leases.lock().map_err(|_| "AGENT_DESKTOP_STATE_UNAVAILABLE")?;
        self.client.retain_current(&mut records)?;
        if !records.get(id).is_some_and(|current| Arc::ptr_eq(&current.lease.authority, &record.lease.authority)) { return Err("AGENT_DESKTOP_LEASE_EXPIRED".into()); }
        Ok(record.lease)
    }
    fn status(&self, own: Option<&str>) -> Result<Value, RuntimeError> {
        let (actual, current) = self.actual_desktops()?;
        let leases: Vec<_> = self.leases.lock().map_err(|_| "AGENT_DESKTOP_STATE_UNAVAILABLE")?
            .values().map(|record| record.lease.clone()).collect();
        for lease in leases {
            if actual.contains(&lease.desktop) { let _ = self.verify(&lease.id); }
            else { let _ = self.stop(&lease.id); }
        }
        let mut records = self.leases.lock().map_err(|_| "AGENT_DESKTOP_STATE_UNAVAILABLE")?;
        self.client.retain_current(&mut records)?;
        let mut available = Vec::new(); let mut desktops = Vec::new();
        for binding in &self.config.desktops {
            let status = if !actual.contains(binding) { "unavailable" }
                else if records.values().any(|record| record.lease.desktop == *binding) { "occupied" }
                else { available.push(binding.desktop_number); "free" };
            desktops.push(json!({"desktop_number":binding.desktop_number,"status":status}));
        }
        let mut result = json!({"configured":!self.config.desktops.is_empty(),"desktops":desktops,"available_desktops":available});
        if let Some(record) = own.and_then(|id| records.get(id)) {
            result["control"] = json!({"lease_id":record.lease.id,"desktop_number":record.lease.desktop.desktop_number,
                "hud_ready":true,"hud_visible":current == record.lease.desktop.desktop_id});
        }
        Ok(result)
    }
    fn dispatch(&self, args: Map<String, Value>) -> Result<Value, RuntimeError> {
        let profile = self.profile.read().map_err(|_| "PROFILE_STATE_UNAVAILABLE")?;
        if rank(*profile) < rank(DesktopProfile::FullControl) { return Err("PROFILE_FULL_CONTROL_REQUIRED".into()); }
        if self.closed.load(Ordering::Acquire) { return Err("AGENT_DESKTOP_CLOSED".into()); }
        let _operation = self.operations.lock().map_err(|_| "AGENT_DESKTOP_STATE_UNAVAILABLE")?;
        match args.get("action").and_then(Value::as_str) {
            Some("status") => self.status(args.get("lease_id").and_then(Value::as_str)),
            Some("stop") => {
                let id = args.get("lease_id").and_then(Value::as_str).ok_or("AGENT_DESKTOP_LEASE_REQUIRED")?;
                self.verify(id)?;
                self.stop(id)?;
                let mut value = self.status(None)?; value["stopped"] = json!(true); Ok(value)
            }
            Some("start") => {
                let number = args.get("desktop_number").and_then(Value::as_u64).ok_or("AGENT_DESKTOP_SELECTION_REQUIRED")?;
                let binding = self.config.desktops.iter().find(|item| item.desktop_number as u64 == number).ok_or("AGENT_DESKTOP_NOT_CONFIGURED")?.clone();
                let task = match (args.get("task_id").and_then(Value::as_str), args.get("context_handle").and_then(Value::as_str)) {
                    (None, None) => None,
                    (Some(task), Some(handle)) if !task.is_empty() && !handle.is_empty() => { (self.validator)(task, handle)?; Some((task.to_owned(), handle.to_owned())) },
                    _ => return Err("AGENT_DESKTOP_TASK_BINDING_REQUIRED".into()),
                };
                if !self.actual_desktops()?.0.contains(&binding) { return Err("AGENT_DESKTOP_BINDING_CHANGED".into()); }
                if !self.client.fresh() { self.client.qualify()?; }
                let previous: Vec<_> = self.leases.lock().map_err(|_| "AGENT_DESKTOP_STATE_UNAVAILABLE")?.values()
                    .filter(|record| record.lease.desktop == binding).map(|record|record.lease.id.clone()).collect();
                for id in previous { let _ = self.verify(&id); }
                let occupied = self.leases.lock().map_err(|_| "AGENT_DESKTOP_STATE_UNAVAILABLE")?.values().any(|record| record.lease.desktop == binding);
                if occupied { return Err("AGENT_DESKTOP_OCCUPIED".into()); }
                let generation = self.generation.fetch_add(1, Ordering::AcqRel);
                if generation == u64::MAX { self.closed.store(true, Ordering::Release); return Err("AGENT_DESKTOP_GENERATION_EXHAUSTED".into()); }
                let lease = DesktopLease { id: bundle::uuid()?, generation, connection: self.client.epoch(), desktop: binding, authority: Arc::new(()) };
                let label = args.get("task_label").and_then(Value::as_str).map(str::to_owned)
                    .unwrap_or_else(|| task.as_ref().map(|(id,_)| format!("Task {id}")).unwrap_or_else(|| "Agent Bridge".to_owned()));
                self.leases.lock().map_err(|_| "AGENT_DESKTOP_STATE_UNAVAILABLE")?.insert(lease.id.clone(), LeaseRecord { lease: lease.clone(), ready: false, task });
                let ready = self.client.call("start_lease", json!({"lease_id":lease.id,"generation":lease.generation,
                    "desktop_id":lease.desktop.desktop_id,"desktop_number":lease.desktop.desktop_number,"task_label":label}), Duration::from_millis(3500));
                let result = (|| {
                    if !ready.is_ok_and(|reply| lease.matches(&reply)) || lease.connection != self.client.epoch() || !self.client.fresh() {
                        return Err("AGENT_DESKTOP_HUD_NOT_READY".into());
                    }
                    self.leases.lock().map_err(|_| "AGENT_DESKTOP_STATE_UNAVAILABLE")?.get_mut(&lease.id)
                        .ok_or("AGENT_DESKTOP_LEASE_EXPIRED")?.ready = true;
                    let state = self.status(Some(&lease.id))?;
                    if state["control"]["lease_id"] != lease.id { return Err("AGENT_DESKTOP_LEASE_EXPIRED".into()); }
                    Ok(state)
                })();
                if result.is_err() { let _ = self.stop(&lease.id); }
                result
            }
            _ => Err("AGENT_DESKTOP_ACTION_INVALID".into()),
        }
    }
    fn close(&self, final_close: bool) -> Result<(), RuntimeError> {
        if final_close { self.closed.store(true, Ordering::Release); }
        self.leases.lock().unwrap_or_else(|error| error.into_inner()).clear(); self.client.close(final_close)
    }
}

pub(crate) fn attach(mut config: AgentDesktopConfig, profile: ProfileControl, binding_validator: TaskBindingValidator,
    catalog: &mut Vec<ToolDefinition>, handlers: &mut ToolMapHandler) -> Result<(AgentDesktopHandle, ProviderOwner), RuntimeError> {
    bindings_valid(&config.desktops)?;
    for item in &mut config.desktops { item.desktop_id.make_ascii_lowercase(); }
    let resources = Arc::new(Resources::verify(&config.bundle_root, &config.manifest_sha256)?);
    let client = NativeClient::new(resources, &config.state_root)?;
    let runtime = Arc::new(DesktopRuntime { client: client.clone(), config, profile: profile.shared(), validator: binding_validator,
        leases: Mutex::new(BTreeMap::new()), operations: Mutex::new(()), generation: AtomicU64::new(1), closed: AtomicBool::new(false) });
    let revoke = runtime.clone(); let shutdown = runtime.clone();
    let owner = ProviderOwner::new(Arc::new(move || revoke.close(false)), Arc::new(move || shutdown.close(true)));
    client.start_monitor()?; client.qualify()?;
    let definition = windows_tools::definitions(false)?.into_iter().find(|item| item.name == "desktop_agent_desktop").ok_or("NATIVE_CONTRACT_MISSING")?;
    let handler = runtime.clone(); let schema=definition.input_schema.clone();
    handlers.register(definition.name.clone(), move |args| {
        let args=windows_tools::validate_arguments(&schema,args)?;
        handler.dispatch(args).map(|value|ToolCallResult::text(value.to_string())).map_err(|error|ToolDispatchError::tool_error(error.to_string()))
    });
    catalog.push(definition);
    Ok((AgentDesktopHandle { runtime: Some(runtime) }, owner))
}
