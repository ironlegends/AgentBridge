use super::{bundle::{self, Resources}, runner::Runner, WindowsToolsConfig};
use super::process_pin::ProcessPin;
use crate::agent_desktop::{AgentDesktopHandle, DesktopLease, NativeWindow};
use crate::provider_owner::ProviderOwner;
use crate::runtime::RuntimeError;
use crate::session_profile::{rank, ProfileControl};
use agent_bridge_desktop::DesktopProfile;
use agent_bridge_gateway::{ToolDefinition, ToolMapHandler, ToolCallResult, ToolContent, ToolDispatchError};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const WINDOW_TTL: Duration = Duration::from_secs(300);
const OBSERVATION_TTL: Duration = Duration::from_secs(30);
const VIRTUAL_LEASE_MUTATION_UNAVAILABLE:&str="CUA_VIRTUAL_DESKTOP_PASSIVE_ROUTE_UNAVAILABLE";

#[derive(Clone)]
struct WindowRecord { native: NativeWindow, app: String, observed: Instant, process: Arc<ProcessPin> }
#[derive(Clone)]
struct Observation { window_id: String, window: NativeWindow, epoch: u64, created: Instant, lease: Option<(String, DesktopLease)>,stamp:crate::session_profile::ReviewStamp, drag_bounds: Option<[i32;2]>, foreground:bool }
struct State { epoch: u64, windows: BTreeMap<String, WindowRecord>, observations: BTreeMap<String, Observation> }
struct Runtime { runner: Runner, desktops: AgentDesktopHandle, profile: ProfileControl, state: Mutex<State>, serial: Mutex<()>,
    interactive_app: Option<std::path::PathBuf>, interactive_foreground:bool,effects:crate::operation_admission::OperationAdmission }
pub(super) struct InteractiveApp {pub(super) target: crate::cua_driver::Target, dialogs: Vec<u64>,pub(super) foreground:bool}
use crate::cua_driver::{Effect,WorkstationEffect,Options as Capture};
struct Action { name: String, wait: Duration, effect: Option<(String,WorkstationEffect)> }

fn string<'a>(args: &'a Map<String, Value>, key: &str) -> Result<&'a str, RuntimeError> {
    args.get(key).and_then(Value::as_str).filter(|value| !value.contains('\0')).ok_or_else(|| format!("UI_ARGUMENT_REQUIRED_{key}").into())
}
fn flag(args: &Map<String, Value>, key: &str, fallback: bool) -> bool { args.get(key).and_then(Value::as_bool).unwrap_or(fallback) }
fn number(args: &Map<String, Value>, key: &str, fallback: u64) -> u64 { args.get(key).and_then(Value::as_u64).unwrap_or(fallback) }
fn reject_hud(window: &NativeWindow) -> Result<(), RuntimeError> {
    if window.is_hud || window.title.starts_with("Agent Bridge Agent Desktop") || window.title.starts_with("DeskMCP Agent Desktop") { return Err("UI_SAFETY_HUD_REFUSED".into()); }
    Ok(())
}
fn public_window(id: &str, record: &WindowRecord) -> Value {
    json!({"window_id":id,"app":record.app,"title":record.native.title,"class_name":record.native.class_name,
        "width":record.native.width,"height":record.native.height,"foreground":record.native.foreground})
}
fn code(error: &RuntimeError) -> String {
    let text = error.to_string();
    if text.len() <= 160 && text.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')) { text }
    else { "UI_BACKEND_FAILED".to_owned() }
}
fn partial(action: &str, error: &RuntimeError, succeeded: bool) -> ToolCallResult {
    let attempted=action!="wait";
    let mut result = ToolCallResult::text(json!({"action":action,"succeeded":succeeded,"attempted":attempted,
        "error_code":code(error),"observation_required_before_next_action":true}).to_string());
    result.is_error = true; result
}
// The backend returned, but the target could not be re-attested. Do not
// turn a vanished/recycled window into a successful UI effect receipt.
fn uncertain_action(action:&str,error:&RuntimeError)->ToolCallResult{
    let mut result=ToolCallResult::text(json!({"action":action,"succeeded":false,"attempted":action!="wait",
        "effect_dispatched":"unknown","outcome_uncertain":true,
        "error_code":code(error),"observation_required_before_next_action":true,
        "window_id_invalidated":true}).to_string());
    result.is_error=true;result
}
fn timestamp() -> Result<String, RuntimeError> {
    let time = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let seconds = time.as_secs(); let days = (seconds / 86400) as i64 + 719468;
    let era = days / 146097; let doe = days - era * 146097;
    let yoe = (doe - doe/1460 + doe/36524 - doe/146096) / 365;
    let mut year = yoe + era * 400; let doy = doe - (365*yoe + yoe/4 - yoe/100);
    let mp = (5*doy + 2)/153; let day = doy - (153*mp + 2)/5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 }; year += i64::from(month <= 2);
    Ok(format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z", seconds/3600%24, seconds/60%60, seconds%60, time.subsec_millis()))
}
fn observed_action_target(observed:&NativeWindow,current:&NativeWindow,physical:bool)->bool{
    observed.same_target(current) && (!physical || (
        observed.visible && current.visible && observed.foreground && current.foreground
        && observed.left==current.left && observed.top==current.top
        && observed.width==current.width && observed.height==current.height
    ))
}
impl Runtime {
    fn state_epoch(&self) -> Result<u64, RuntimeError> {
        let epoch = self.runner.epoch(); self.runner.admitted(epoch)?;
        let mut state = self.state.lock().map_err(|_| "UI_STATE_UNAVAILABLE")?;
        if state.epoch != epoch { state.epoch = epoch; state.windows.clear(); state.observations.clear(); }
        state.windows.retain(|_, record| record.observed.elapsed() <= WINDOW_TTL);
        let valid: Vec<_> = state.windows.keys().cloned().collect();
        state.observations.retain(|_, observation| observation.created.elapsed() <= OBSERVATION_TTL && valid.contains(&observation.window_id));
        Ok(epoch)
    }
    fn issue_window(&self, record: WindowRecord) -> Result<String, RuntimeError> {
        let mut state = self.state.lock().map_err(|_| "UI_STATE_UNAVAILABLE")?;
        if let Some(id) = state.windows.iter().find(|(_, old)| old.native.same_target(&record.native)).map(|(id,_)| id.clone()) {
            state.windows.insert(id.clone(), record); return Ok(id);
        }
        if state.windows.len() >= 1024 {
            let oldest = state.windows.iter().min_by_key(|(_, record)| record.observed).map(|(id,_)| id.clone()).ok_or("UI_STATE_UNAVAILABLE")?;
            state.windows.remove(&oldest); state.observations.retain(|_, observation| observation.window_id != oldest);
        }
        let id = bundle::uuid()?; state.windows.insert(id.clone(), record); Ok(id)
    }
    fn lease(&self, args: &Map<String, Value>) -> Result<Option<(String, DesktopLease)>, RuntimeError> {
        args.get("agent_desktop_lease_id").and_then(Value::as_str).map(|id| self.desktops.verify_lease(id).map(|lease| (id.to_owned(), lease))).transpose()
    }
    fn target_safe(&self, window: &NativeWindow, lease: Option<&(String, DesktopLease)>) -> Result<(), RuntimeError> {
        reject_hud(window)?;
        if let Some((_, lease)) = lease { self.desktops.assert_window(window, lease)?; }
        Ok(())
    }
    fn list(&self, app: Option<&str>, untitled: bool, lease: Option<&(String, DesktopLease)>) -> Result<Vec<WindowRecord>, RuntimeError> {
        let mut results = Vec::new();
        for (hwnd, pid) in self.desktops.window_candidates()? {
            if app.is_some_and(|a|!ProcessPin::matches_app(pid,a)){continue;}
            let window = match self.desktops.window(hwnd) { Ok(window) => window,
                Err(error) if error.to_string().starts_with("WINDOW_") || error.to_string()=="NATIVE_OPERATION_FAILED" => continue,
                Err(error) => return Err(error) };
            if window.pid != pid || !window.visible || window.width < 32 || window.height < 24 || self.target_safe(&window, lease).is_err()
                || (!untitled && window.title.trim().is_empty() && !window.foreground) { continue; }
            let Some(executable) = std::path::Path::new(&window.image).file_name().and_then(|v| v.to_str()) else {continue};
            let process_name = executable.strip_suffix(".exe").unwrap_or(executable);
            if app.is_some_and(|expected| ![window.image.as_str(), executable, process_name].iter().any(|name| name.eq_ignore_ascii_case(expected))) {continue;}
            let app = process_name.to_owned();
            let process = match ProcessPin::open(&window) { Ok(pin) => Arc::new(pin), Err(_) => continue };
            results.push(WindowRecord { native: window, app, observed: Instant::now(), process });
        }
        results.sort_by_key(|record| (!record.native.foreground, -(record.native.width as i64 * record.native.height as i64)));
        results.truncate(100);
        if let Some((id,_)) = lease { self.desktops.verify_lease(id)?; }
        Ok(results)
    }
    fn resolve(&self, id: &str, lease: Option<&(String, DesktopLease)>) -> Result<WindowRecord, RuntimeError> {
        let record = self.state.lock().map_err(|_| "UI_STATE_UNAVAILABLE")?.windows.get(id).cloned().ok_or("UI_WINDOW_CAPABILITY_EXPIRED")?;
        if record.observed.elapsed() > WINDOW_TTL { return Err("UI_WINDOW_CAPABILITY_EXPIRED".into()); }
        let native=match self.desktops.window(record.native.hwnd){
            Ok(window)=>window,
            Err(error)=>{self.invalidate_window(id)?;return Err(error);}
        };
        if !record.native.same_target(&native) {
            self.invalidate_window(id)?;
            return Err("UI_WINDOW_IDENTITY_CHANGED".into());
        }
        if let Err(error)=record.process.verify(&native){self.invalidate_window(id)?;return Err(error);}
        self.target_safe(&native, lease)?;
        Ok(WindowRecord { native, app: record.app, observed: Instant::now(), process:record.process })
    }
    fn invalidate_window(&self,id:&str)->Result<(),RuntimeError>{
        let mut state=self.state.lock().map_err(|_|"UI_STATE_UNAVAILABLE")?;
        state.windows.remove(id);
        state.observations.retain(|_,observation|observation.window_id!=id);
        Ok(())
    }
    fn recheck_capture(&self,record:&WindowRecord,lease:Option<&(String,DesktopLease)>,epoch:u64,current_desktop:&str)
        ->Result<NativeWindow,RuntimeError>{
        self.runner.admitted(epoch)?;
        let window=self.desktops.window(record.native.hwnd)?;
        if !record.native.same_target(&window) {return Err("UI_WINDOW_IDENTITY_CHANGED".into());}
        record.process.verify(&window)?;
        self.target_safe(&window,lease)?;
        if self.desktops.current_desktop()?!=current_desktop {return Err("UI_DESKTOP_CHANGED_DURING_CAPTURE".into());}
        Ok(window)
    }
    fn interactive_scope(&self, record:&WindowRecord, lease:Option<&(String,DesktopLease)>) -> Result<InteractiveApp,RuntimeError>{
        let root=&record.native;
        if let Some((_,lease))=lease{
            self.desktops.assert_window(root,lease)?;
        }else{
            if !self.interactive_app.as_ref().and_then(|p|p.to_str()).is_some_and(|p|p.replace('/',"\\").eq_ignore_ascii_case(&root.image)){
                return Err("CUA_INTERACTIVE_APP_APPROVAL_REQUIRED".into());
            }
            if !root.visible||self.desktops.current_desktop()?!=root.desktop_id{
                return Err("CUA_APPROVED_APP_MUST_BE_ON_ACTIVE_DESKTOP".into());
            }
        }
        let mut dialogs=Vec::new();
        for (hwnd,pid) in self.desktops.window_candidates()? {
            if !super::process_pin::directly_owned(hwnd,root.hwnd){continue;}
            if pid!=root.pid {return Err("CUA_FOREIGN_OWNED_WINDOW".into());}
            let dialog=self.desktops.window(hwnd)?;
            if dialog.pid!=root.pid || dialog.birth!=root.birth || dialog.desktop_id!=root.desktop_id || dialog.is_hud
                || reject_hud(&dialog).is_err() || !super::process_pin::directly_owned(hwnd,root.hwnd){
                return Err("CUA_FOREIGN_OWNED_WINDOW".into());
            }
            record.process.verify(&dialog)?;
            self.target_safe(&dialog,lease)?;
            dialogs.push(hwnd);
        }
        let foreground=lease.is_none()&&self.interactive_foreground&&root.foreground&&dialogs.is_empty()
            &&*self.profile.read()?==DesktopProfile::FullyUnlocked
            &&std::path::Path::new(&root.image).file_name().and_then(|v|v.to_str()).is_some_and(|name|
                !["consent.exe","credentialuibroker.exe","logonui.exe","credentialdialoghost.exe","lockapp.exe","lsass.exe","winlogon.exe"]
                    .iter().any(|blocked|name.eq_ignore_ascii_case(blocked)));
        Ok(InteractiveApp{target:crate::cua_driver::Target{
            pid:root.pid.try_into().map_err(|_|"CUA_TARGET_REQUIRED")?,window:root.hwnd.try_into().map_err(|_|"CUA_TARGET_REQUIRED")?,
        },dialogs,foreground})
    }
    fn capture(&self, id: &str, record: &WindowRecord, options: Capture, lease: Option<(String, DesktopLease)>, epoch: u64, allowed:&dyn Fn()->bool) -> Result<ToolCallResult, RuntimeError> {
        let result=self.capture_verified(id,record,options,lease,epoch,allowed);
        if result.is_err(){self.invalidate_window(id)?;}
        result
    }
    fn capture_verified(&self, id: &str, record: &WindowRecord, options: Capture, lease: Option<(String, DesktopLease)>, epoch: u64, allowed:&dyn Fn()->bool) -> Result<ToolCallResult, RuntimeError> {
        if !allowed(){return Err("CUA_REVOKED".into());}
        let current_desktop=self.desktops.current_desktop()?;
        self.recheck_capture(record,lease.as_ref(),epoch,&current_desktop)?;
        let observation=bundle::uuid()?;
        let stamp=self.profile.review_authority().stamp();
        let view = if options.tree || options.screenshot {
            let scope=self.interactive_scope(record,lease.as_ref())?;
            let scoped=||allowed()&&self.recheck_capture(record,lease.as_ref(),epoch,&current_desktop).is_ok();
            let (view,worker)=self.runner.cua_view(&scope,&options,epoch,&scoped)?;
            let native=self.recheck_capture(record,lease.as_ref(),epoch,&current_desktop)?;
            let updated=self.interactive_scope(&WindowRecord{native,..record.clone()},lease.as_ref())?;
            if view.owned_windows.iter().any(|id|!scope.dialogs.contains(id)||!updated.dialogs.contains(id)){
                return Err("CUA_OWNED_WINDOW_CHANGED".into());
            }
            if options.tree && lease.is_none() { self.runner.remember(&observation,worker,epoch)?; }
            Some(view)
        } else { None };
        let refreshed = self.recheck_capture(record,lease.as_ref(),epoch,&current_desktop)?;
        if !allowed(){return Err("CUA_REVOKED".into());}
        let observed_record=WindowRecord{native:refreshed.clone(),app:record.app.clone(),observed:Instant::now(),process:record.process.clone()};
        let mut metadata = json!({"screenshot_capability":view.is_some(),"computer_observation_id":observation,"captured_at":timestamp()?,"window":public_window(id, &observed_record)});
        if view.is_some() {
            metadata["backend"] = json!("cua-driver");
            metadata["scope"] = json!(if lease.is_some(){"leased-desktop-exact-window"}else{"interactive-app-with-owned-dialogs"});
        }
        let drag_bounds=if lease.is_none()&&*self.profile.read()?==DesktopProfile::FullyUnlocked {
            view.as_ref().and_then(|v|v.drag_bounds)
        } else {None};
        let foreground=lease.is_none()&&view.as_ref().and_then(|view|view.tree.as_ref()).is_some_and(|tree|tree["foreground_scope"]==true)
            &&observed_action_target(&record.native,&refreshed,true);
        if foreground {
            metadata["foreground_actions"]=json!(["click","hover","drag","send_keys","scroll"]);
            metadata["foreground_requires_explicit_delivery"]=json!(true);
            metadata["foreground_coordinates"]=json!({"space":"screen_pixels","left":refreshed.left,"top":refreshed.top,"width":refreshed.width,"height":refreshed.height});
        }
        if let Some(tree) = view.as_ref().and_then(|view|view.tree.as_ref()) {
            metadata["semantic_tree_status"] = json!(if tree["degraded"] == true {"limited"} else {"available"});
            let actions=tree["elements"].as_array().into_iter().flatten().flat_map(|row|row["actions"].as_array().into_iter().flatten()).collect::<Vec<_>>();
            let mut supported=["wait","invoke","click","set_value","scroll","send_keys"].into_iter().filter(|action|*action=="wait" || actions.iter().any(|v|*v==*action)).collect::<Vec<_>>();
            if let Some([width,height])=drag_bounds {
                supported.push("drag");
                metadata["drag_scope"]=json!({"mode":"app-opt-in-window","coordinates":"client_pixels","width":width,"height":height});
            }
            metadata["supported_actions"] = json!(supported);
            metadata["action_capability"] = json!(supported.len()>1||foreground);
            metadata["elements_truncated"] = tree["truncated"].clone();
            metadata["elements"] = tree["elements"].clone();
        }
        if lease.is_some(){
            // Task View is not a separate input desktop. UIA handlers can activate
            // their window; no mutation has been qualified to remain passive here.
            metadata["scope"]=json!("leased-desktop-exact-window");
            metadata["supported_actions"]=json!(["wait"]);
            metadata["action_capability"]=json!(false);
            metadata["mutation_unavailable_reason"]=json!(VIRTUAL_LEASE_MUTATION_UNAVAILABLE);
            if let Some(rows)=metadata.get_mut("elements").and_then(Value::as_array_mut){
                for row in rows.iter_mut().filter_map(Value::as_object_mut){
                    for key in ["selector","actions","foreground_point"]{row.remove(key);}
                }
            }
        }
        {
            let mut state = self.state.lock().map_err(|_| "UI_STATE_UNAVAILABLE")?;
            if state.observations.len() >= 1024 {
                if let Some(oldest) = state.observations.iter().min_by_key(|(_, item)| item.created).map(|(id,_)| id.clone()) { state.observations.remove(&oldest); }
            }
            state.observations.insert(observation, Observation { window_id:id.to_owned(), window:refreshed, epoch, created:Instant::now(), lease,stamp,drag_bounds,foreground });
            if let Some(window) = state.windows.get_mut(id) { window.observed = Instant::now(); }
        }
        if !allowed() {return Err("CUA_REVOKED".into());}
        let png=view.and_then(|view|view.png);
        if let Some((_,width,height))=&png {
            metadata["screenshot"] = json!({"scope":"window","mime_type":"image/png","width":width,"height":height});
        }
        let mut result=ToolCallResult::text(metadata.to_string());
        if let Some((data,_,_))=png {result.content.push(ToolContent::Image{data,mime_type:"image/png".to_owned()});}
        Ok(result)
    }
    fn snapshot(&self, args: &Map<String,Value>, epoch: u64, allowed:&dyn Fn()->bool) -> Result<ToolCallResult,RuntimeError> {
        let lease = self.lease(args)?;
        let (id, record) = if let Some(id) = args.get("window_id").and_then(Value::as_str) {
            (id.to_owned(), self.resolve(id, lease.as_ref())?)
        } else {
            let candidates = self.list(args.get("app").and_then(Value::as_str), false, lease.as_ref())?;
            let target = if candidates.len() == 1 { candidates[0].clone() }
                else if flag(args,"include_screenshot",false) {return Err("UI_WINDOW_SELECTION_REQUIRED".into());}
                else { candidates.iter().find(|record| record.native.foreground).cloned().ok_or("UI_WINDOW_SELECTION_REQUIRED")? };
            (self.issue_window(target.clone())?, target)
        };
        self.capture(&id, &record, Capture { tree:flag(args,"include_tree",true), screenshot:flag(args,"include_screenshot",false),
            interactive:flag(args,"interactive_only",true), maximum:number(args,"max_elements",80) as usize }, lease, epoch, allowed)
    }
    fn action(&self, args: &Map<String,Value>, epoch: u64, profile: DesktopProfile,allowed:&dyn Fn()->bool) -> Result<ToolCallResult,RuntimeError> {
        let id = string(args,"window_id")?; let observation_id = string(args,"computer_observation_id")?;
        let observation = self.state.lock().map_err(|_| "UI_STATE_UNAVAILABLE")?.observations.remove(observation_id).ok_or("UI_OBSERVATION_EXPIRED_OR_CONSUMED")?;
        let authority=self.profile.review_authority();
        if observation.window_id != id || observation.epoch != epoch || observation.created.elapsed() > OBSERVATION_TTL
            || authority.stop_changed(observation.stamp) || authority.profile_changed(observation.stamp) {
            return Err("UI_OBSERVATION_EXPIRED_OR_CONSUMED".into());
        }
        if let Some(requested) = args.get("agent_desktop_lease_id").and_then(Value::as_str) {
            if observation.lease.as_ref().map(|(id,_)| id.as_str()) != Some(requested) { return Err("UI_OBSERVATION_LEASE_MISMATCH".into()); }
        }
        let lease = observation.lease;
        let record = self.resolve(id, lease.as_ref())?;
        if lease.is_some()&&args.get("action").and_then(Value::as_str)!=Some("wait"){
            return Err(VIRTUAL_LEASE_MUTATION_UNAVAILABLE.into());
        }
        let action = parse_action(args,profile,&observation.window)?;
        let physical=action.effect.as_ref().is_some_and(|(_,effect)|effect.foreground());
        if physical&&(!observation.foreground||lease.is_some()||!self.interactive_foreground
            ||profile!=DesktopProfile::FullyUnlocked){return Err("CUA_FOREGROUND_APP_APPROVAL_REQUIRED".into());}
        if let Some((_,WorkstationEffect::Shared(Effect::Drag((x,y),(end_x,end_y)))))=action.effect.as_ref() {
            let [width,height]=observation.drag_bounds.ok_or("CUA_WINDOW_DRAG_UNAVAILABLE")?;
            if [(*x,*y),(*end_x,*end_y)].into_iter().any(|(a,b)|a<0||b<0||i32::from(a)>=width||i32::from(b)>=height)
                || (i32::from(*x)-i32::from(*end_x)).abs().max((i32::from(*y)-i32::from(*end_y)).abs())<12 {
                return Err("CUA_WINDOW_DRAG_BOUNDS".into());
            }
        }
        if !observed_action_target(&observation.window,&record.native,physical) {
            self.invalidate_window(id)?;
            return Err("UI_OBSERVATION_TARGET_CHANGED".into());
        }
        {
            let mut state = self.state.lock().map_err(|_| "UI_STATE_UNAVAILABLE")?;
            state.observations.retain(|_, observation| observation.window_id != id);
        }
        let before=match self.desktops.window(record.native.hwnd){
            Ok(window)=>window,
            Err(error)=>{self.invalidate_window(id)?;return Err(error);}
        };
        if !observed_action_target(&observation.window,&before,physical)
            || record.native.foreground!=before.foreground {
            self.invalidate_window(id)?;
            return Err("UI_WINDOW_IDENTITY_CHANGED".into());
        }
        if let Err(error)=record.process.verify(&before){self.invalidate_window(id)?;return Err(error);}
        self.target_safe(&before, lease.as_ref())?;
        self.runner.admitted(epoch)?;
        let confirmed=if let Some((selector,effect))=&action.effect{
            let current=WindowRecord{native:before.clone(),..record.clone()};
            let scope=self.interactive_scope(&current,lease.as_ref())?;
            if physical&&!scope.foreground{return Err("CUA_FOREGROUND_APP_APPROVAL_REQUIRED".into());}
            let desktop=self.desktops.current_desktop()?;
            let scoped=||allowed()&&self.recheck_capture(&current,lease.as_ref(),epoch,&desktop).is_ok_and(|window|
                observed_action_target(&observation.window,&window,physical));
            let result=self.runner.effect(observation_id,selector,effect,epoch,&scoped);
            match result {
                Ok(confirmed)=>confirmed,
                Err(error)=>{
                    self.invalidate_window(id)?;
                    return Ok(uncertain_action(&action.name,&error));
                }
            }
        }else{
            if let Err(error)=self.pause(action.wait,epoch,allowed){return Ok(partial(&action.name,&error,false));}
            true
        };
        let verified=(||->Result<NativeWindow,RuntimeError>{
            let window=self.desktops.window(record.native.hwnd)?;
            if !record.native.same_target(&window){return Err("UI_WINDOW_IDENTITY_CHANGED".into());}
            record.process.verify(&window)?;
            self.target_safe(&window,lease.as_ref())?;
            self.runner.admitted(epoch)?;
            if !allowed()||!observed_action_target(&observation.window,&window,physical){return Err("CUA_REVOKED_OR_TARGET_CHANGED".into());}
            Ok(window)
        })();
        let refreshed=match verified{
            Ok(window)=>window,
            Err(error)=>{self.invalidate_window(id)?;return Ok(uncertain_action(&action.name,&error));}
        };
        let mode = args.get("observe_after").and_then(Value::as_str).unwrap_or("tree");
        let receipt=|state:Option<Value>|json!({"action":action.name,"succeeded":confirmed,"attempted":true,
            "effect":if confirmed{"confirmed"}else{"unverifiable"},"delivery_mode":if physical{"foreground"}else{"background"},"state":state,"observation_required_before_next_action":!confirmed || state.is_none()});
        if mode == "none" { return Ok(ToolCallResult::text(receipt(None).to_string())); }
        let refreshed = WindowRecord { native:refreshed, app:record.app, observed:Instant::now(), process:record.process };
        let mut result = match self.capture(id,&refreshed,Capture {tree:matches!(mode,"tree"|"both"),screenshot:matches!(mode,"screenshot"|"both"),interactive:true,maximum:80},lease,epoch,allowed) {
            Ok(result) => result, Err(error) => return Ok(partial(&action.name,&error,confirmed)),
        };
        if let Some(ToolContent::Text {text}) = result.content.first_mut() {
            let state: Value = serde_json::from_str(text)?; *text = receipt(Some(state)).to_string();
        }
        Ok(result)
    }
    fn pause(&self, duration: Duration, epoch: u64, allowed:&dyn Fn()->bool) -> Result<(),RuntimeError> {
        let deadline = Instant::now() + duration;
        loop { self.runner.admitted(epoch)?; if !allowed(){return Err("CUA_REVOKED".into());} let now = Instant::now(); if now >= deadline { return Ok(()); } std::thread::sleep((deadline-now).min(Duration::from_millis(20))); }
    }
    fn dispatch(&self, name: &str, args: Map<String,Value>) -> Result<ToolCallResult,RuntimeError> {
        let _operation = self.serial.lock().map_err(|_| "UI_STATE_UNAVAILABLE")?;
        let authority=self.profile.review_authority();
        let stamp=authority.stamp();
        let allowed=||self.effects.is_open()&&!authority.stop_changed(stamp) && !authority.profile_changed(stamp);
        let profile = *self.profile.read()?;
        if rank(profile) < rank(DesktopProfile::FullControl) { return Err("PROFILE_FULL_CONTROL_REQUIRED".into()); }
        if !allowed(){return Err("CUA_REVOKED".into());}
        let epoch = self.state_epoch()?;
        match name {
            "desktop_ui_windows" => {
                let lease = self.lease(&args)?; let records = self.list(args.get("app").and_then(Value::as_str),flag(&args,"include_untitled",false),lease.as_ref())?;
                let mut windows = Vec::new(); for record in records { let id = self.issue_window(record.clone())?; windows.push(public_window(&id,&record)); }
                self.runner.admitted(epoch)?; if !allowed(){return Err("CUA_REVOKED".into());}
                Ok(ToolCallResult::text(json!(windows).to_string()))
            }
            "desktop_ui_snapshot" => self.snapshot(&args,epoch,&allowed),
            "desktop_ui_action" => self.action(&args,epoch,profile,&allowed),
            _ => Err("UI_TOOL_UNKNOWN".into()),
        }
    }
}

fn parse_action(args:&Map<String,Value>,profile:DesktopProfile,window:&NativeWindow)->Result<Action,RuntimeError>{
    let name=string(args,"action")?.to_owned();
    if args.get("delivery_mode").and_then(Value::as_str)==Some("foreground"){
        if profile!=DesktopProfile::FullyUnlocked||flag(args,"allow_system_keys",false)
            ||args.get("transport").is_some_and(|v|v!="send-input"){return Err("CUA_FOREGROUND_APP_APPROVAL_REQUIRED".into());}
        let point=|key:&str|->Result<String,RuntimeError>{
            let value=string(args,key)?;
            if value.strip_prefix("cua:").is_some_and(|n|n.parse::<usize>().is_ok_and(|i|i<200)){
                return Ok(value.to_owned());
            }
            let (x,y)=value.split_once(',').ok_or("CUA_COORDINATES_INVALID")?;
            let x=x.trim().parse::<i32>().map_err(|_|"CUA_COORDINATES_INVALID")?;
            let y=y.trim().parse::<i32>().map_err(|_|"CUA_COORDINATES_INVALID")?;
            if x<window.left||y<window.top||i64::from(x)>=i64::from(window.left)+i64::from(window.width)
                ||i64::from(y)>=i64::from(window.top)+i64::from(window.height){return Err("CUA_COORDINATES_INVALID".into());}
            Ok(format!("{x},{y}"))
        };
        let (selector,effect)=if name=="send_keys"{
            if args.keys().any(|key|matches!(key.as_str(),"button"|"double"|"direction"|"to"|"wheel"|"from"|"drag_to"|"hold_ms"|"dwell_ms"|"value"|"wait_ms")){
                return Err("CUA_ACTION_ROUTE_UNQUALIFIED".into());
            }
            let selector=string(args,"selector")?;
            let keys=string(args,"keys")?;
            if keys.is_empty()||keys.encode_utf16().count()>4096||!selector.starts_with("cua:"){return Err("CUA_EDIT_TEXT_INVALID".into());}
            (selector.to_owned(),WorkstationEffect::ForegroundKeys{keys:keys.to_owned(),verbatim:flag(args,"verbatim",false)})
        }else{
            if !matches!(name.as_str(),"click"|"hover"|"drag"|"scroll")||args.keys().any(|key|matches!(key.as_str(),"direction"|"to"|"keys"|"verbatim"|"value"|"wait_ms"))
                ||(name!="drag"&&(args.contains_key("from")||args.contains_key("drag_to")||args.contains_key("hold_ms")))
                ||(name=="drag"&&args.contains_key("selector"))||(name!="click"&&args.contains_key("double"))
                ||(name!="scroll"&&args.contains_key("wheel"))||(name!="hover"&&name!="drag"&&args.contains_key("dwell_ms"))
                ||(name!="click"&&name!="drag"&&args.contains_key("button")){return Err("CUA_ACTION_ROUTE_UNQUALIFIED".into());}
            let selector=point(if name=="drag"{"from"}else{"selector"})?;
            let to=if name=="drag"{Some(point("drag_to")?)}else{None};
            let button=args.get("button").and_then(Value::as_str).unwrap_or("left");
            if !matches!(button,"left"|"right"){return Err("CUA_ACTION_ROUTE_UNQUALIFIED".into());}
            let hold=number(args,"hold_ms",0);let dwell=number(args,"dwell_ms",0);
            if hold>1000||dwell>1000{return Err("CUA_FOREGROUND_DURATION_INVALID".into());}
            let wheel=if name=="scroll" {
                args.get("wheel").and_then(Value::as_i64).and_then(|n|i32::try_from(n).ok())
                    .filter(|n|(1..=100).contains(&n.unsigned_abs())).ok_or("CUA_SCROLL_DIRECTION_REQUIRED")?
            }else{0};
            let kind=if name=="scroll"{"wheel"}else{&name}.to_owned();
            (selector,WorkstationEffect::ForegroundPointer{kind,to,button:button.to_owned(),count:if flag(args,"double",false){2}else{1},hold,dwell,wheel})
        };
        return Ok(Action{name,wait:Duration::ZERO,effect:Some((selector,effect))});
    }
    if flag(args,"allow_system_keys",false) && profile!=DesktopProfile::FullyUnlocked {return Err("UI_SYSTEM_KEYS_REQUIRE_UNLOCK".into());}
    if args.get("transport").is_some() || flag(args,"allow_system_keys",false) {return Err("CUA_ACTION_ROUTE_UNQUALIFIED".into());}
    match name.as_str(){
        "wait"=>Ok(Action{name, wait:Duration::from_millis(number(args,"wait_ms",800)),effect:None}),
        "set_value"|"invoke"|"click"|"scroll"=>{
            if args.get("button").is_some_and(|v|v!="left") || flag(args,"double",false)
                || args.contains_key("keys") || flag(args,"verbatim",false) || args.contains_key("from") || args.contains_key("drag_to")
                || args.contains_key("wheel") || (name!="scroll" && (args.contains_key("direction")||args.contains_key("to"))) {
                return Err("CUA_ACTION_ROUTE_UNQUALIFIED".into());
            }
            let selector=string(args,"selector")?;
            if !selector.strip_prefix("cua:").is_some_and(|n| n.parse::<usize>().is_ok_and(|i|i<200)){
                return Err("CUA_UNKNOWN_SELECTOR".into());
            }
            let effect=if name=="set_value" {
                let value=string(args,"value")?;
                if value.encode_utf16().count()>32767 || value.chars().any(|c|c.is_control()&&!matches!(c,'\r'|'\n'|'\t')){return Err("CUA_EDIT_TEXT_INVALID".into());}
                WorkstationEffect::Shared(Effect::Edit(value.to_owned()))
            }else{
                if args.contains_key("value"){return Err("CUA_ACTION_ROUTE_UNQUALIFIED".into());}
                if name=="scroll" {
                    if args.contains_key("button"){return Err("CUA_ACTION_ROUTE_UNQUALIFIED".into());}
                    match (args.get("direction"),args.get("to")){
                        (Some(v),None)=>WorkstationEffect::Shared(Effect::Scroll(v.as_str().ok_or("UI_SCROLL_DIRECTION_REQUIRED")?.to_owned())),
                        (None,Some(v))=>WorkstationEffect::ScrollTo(v.as_str().ok_or("UI_SCROLL_DIRECTION_REQUIRED")?.to_owned()),
                        _=>return Err("UI_SCROLL_DIRECTION_REQUIRED".into()),
                    }
                } else {WorkstationEffect::Shared(Effect::Invoke)}
            };
            Ok(Action{name,wait:Duration::ZERO,effect:Some((selector.to_owned(),effect))})
        }
        "drag" if profile==DesktopProfile::FullyUnlocked && args.keys().all(|key|matches!(key.as_str(),
            "action"|"window_id"|"computer_observation_id"|"from"|"drag_to"|"observe_after"|"delivery_mode"))=>{
            let point=|key|->Option<(i16,i16)>{
                let (x,y)=args.get(key)?.as_str()?.split_once(',')?;
                Some((x.parse().ok()?,y.parse().ok()?))
            };
            let (Some(from),Some(to))=(point("from"),point("drag_to")) else {return Err("CUA_WINDOW_DRAG_BOUNDS".into())};
            Ok(Action{name,wait:Duration::ZERO,effect:Some((String::new(),WorkstationEffect::Shared(Effect::Drag(from,to))))})
        }
        "send_keys"=>{
            if args.keys().any(|key|matches!(key.as_str(),"button"|"double"|"direction"|"to"|"wheel"|"from"|"drag_to"|"hold_ms"|"dwell_ms"|"value"|"wait_ms")){
                return Err("CUA_ACTION_ROUTE_UNQUALIFIED".into());
            }
            let selector=string(args,"selector")?;
            let keys=string(args,"keys")?;
            if keys.encode_utf16().count()>4096||keys.is_empty()||keys.chars().any(|c|c.is_control()&&!matches!(c,'\r'|'\n'|'\t'))
                ||(!flag(args,"verbatim",false)&&(keys.contains('{')||keys.contains('}'))){
                return Err("CUA_EDIT_TEXT_INVALID".into());
            }
            Ok(Action{name,wait:Duration::ZERO,effect:Some((selector.to_owned(),WorkstationEffect::Insert(keys.to_owned())))})
        }
        "hover"|"drag"=>Err("CUA_ACTION_ROUTE_UNQUALIFIED".into()),
        _=>Err("UI_ACTION_INVALID".into())
    }
}

pub(super) fn attach(config: WindowsToolsConfig, profile: ProfileControl, desktops: AgentDesktopHandle,
    effects:crate::operation_admission::OperationAdmission,catalog: &mut Vec<ToolDefinition>, handlers: &mut ToolMapHandler) -> Result<ProviderOwner,RuntimeError> {
    let resources = Arc::new(Resources::verify(&config.bundle_root,&config.manifest_sha256)?);
    let runner = Runner::new(resources,&config.state_root)?;
    let runtime = Arc::new(Runtime { runner,desktops,profile,interactive_app:config.interactive_app,interactive_foreground:config.interactive_foreground,effects,state:Mutex::new(State {epoch:1,windows:BTreeMap::new(),observations:BTreeMap::new()}),serial:Mutex::new(()) });
    let revoke = runtime.clone(); let shutdown = runtime.clone();
    let owner = ProviderOwner::new(Arc::new(move||revoke.runner.close(false)),Arc::new(move||shutdown.runner.close(true)));
    for definition in super::definitions(runtime.interactive_foreground)?.into_iter().filter(|definition| definition.name.starts_with("desktop_ui_")) {
        let provider = runtime.clone(); let name = definition.name.clone(); let schema=definition.input_schema.clone();
        handlers.register(definition.name.clone(),move|args| {
            let args=super::validate_arguments(&schema,args)?;
            provider.dispatch(&name,args).map_err(|error|ToolDispatchError::tool_error(code(&error)))
        });
        catalog.push(definition);
    }
    Ok(owner)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn target()->NativeWindow {NativeWindow{hwnd:1,pid:2,tid:3,birth:4,image:"fixture.exe".to_owned(),class_name:"Fixture".to_owned(),title:"fixture".to_owned(),
        left:100,top:100,width:400,height:300,foreground:true,desktop_id:"11111111-1111-4111-8111-111111111111".to_owned(),desktop_number:2,visible:true,is_hud:false}}
    fn parse(value:Value,_background:bool,profile:DesktopProfile)->Result<Action,RuntimeError>{parse_action(value.as_object().unwrap(),profile,&target())}
    #[test]
    fn hud_flag_and_title_each_block_capture_and_input() {
        let mut window = target();
        reject_hud(&window).unwrap();
        for (flag, title) in [(true, "fixture"), (false, "Agent Bridge Agent Desktop 2")] {
            window.is_hud = flag;
            window.title = title.into();
            assert_eq!(reject_hud(&window).unwrap_err().to_string(), "UI_SAFETY_HUD_REFUSED");
        }
    }
    #[test]fn physical_and_unqualified_routes_fail_before_dispatch(){
        for name in ["set_value","invoke","click","hover","drag","scroll","send_keys"] {
            for background in [true,false]{
                assert!(parse(json!({"action":name}),background,DesktopProfile::FullyUnlocked).is_err());
            }
        }
        for value in [json!({"action":"wait"})] {
            assert!(parse(value,true,DesktopProfile::FullControl).is_ok());
        }
        assert!(parse(json!({"action":"invoke","selector":"42,99"}),false,DesktopProfile::FullyUnlocked).is_err());
        for args in [
            json!({"action":"click","selector":"101,101","button":"right","double":true}),
            json!({"action":"hover","selector":"cua:1","dwell_ms":200}),
            json!({"action":"drag","from":"101,101","drag_to":"202,202"}),
            json!({"action":"scroll","selector":"cua:2","wheel":-1}),
            json!({"action":"send_keys","selector":"cua:3","keys":"{ENTER}"}),
        ]{
            let mut args=args;args["delivery_mode"]=json!("foreground");
            assert!(parse(args.clone(),false,DesktopProfile::FullControl).is_err());
            assert!(parse(args,false,DesktopProfile::FullyUnlocked).unwrap().effect.unwrap().1.foreground());
        }
        assert!(parse(json!({"action":"click","selector":"99,101","delivery_mode":"foreground"}),false,DesktopProfile::FullyUnlocked).is_err());
    }
    #[test]fn physical_action_cannot_reuse_observation_after_geometry_or_focus_changes(){
        let native=target();
        let mut moved=native.clone();moved.left+=1;
        assert!(!observed_action_target(&native,&moved,true));
        assert!(observed_action_target(&native,&moved,false),"semantic selector is not a screen coordinate");
        let mut blurred=native.clone();blurred.foreground=false;
        assert!(!observed_action_target(&native,&blurred,true));
        let mut reused=native.clone();reused.birth+=1;
        assert!(!observed_action_target(&native,&reused,false));
    }
    #[test]fn lost_post_effect_identity_is_not_a_success_or_window_close_receipt(){
        for error in ["WINDOW_GONE","WINDOW_PROCESS_UNAVAILABLE","UI_WINDOW_IDENTITY_CHANGED"] {
            let result=uncertain_action("invoke",&error.into());
            assert!(result.is_error);
            let value=serde_json::to_value(result).unwrap();
            let meta:Value=serde_json::from_str(value["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(meta["succeeded"],false);
            assert_eq!(meta["effect_dispatched"],"unknown");
            assert_eq!(meta["outcome_uncertain"],true);
            assert_eq!(meta["window_id_invalidated"],true);
            assert!(meta.get("window_closed").is_none());
        }
    }
}
