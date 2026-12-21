//! Pinned Cua 0.81.1 private-worker protocol. No public socket or generic RPC.
//! Only the host supplies the process/window pair from its prevalidated lease.
use serde_json::{json, Value};
use crate::extensions::stdio_child::ContainedLauncher;
use agent_bridge_extensions::stdio::{StdioChild, StdioLaunch, StdioLauncher};
use std::{collections::BTreeMap, ffi::OsString, io};
use std::num::{NonZeroU32, NonZeroU64};
use std::path::Path;
use std::sync::{Arc,Mutex};
use std::time::{Duration, Instant};

const VERSION: &str = "0.81.1";
const HOST: &str = "org.agentbridge.desktop";
const LIMIT: u64 = 4 * 1024 * 1024;
const MAX_PNG_EDGE: u64 = 768;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

pub(crate) struct Options {
    pub tree:bool, pub screenshot:bool, pub interactive:bool, pub maximum:usize,
}
pub(crate) struct View {
    pub tree:Option<Value>, pub png:Option<(String,u64,u64)>, pub owned_windows:Vec<u64>,
    pub drag_bounds:Option<[i32;2]>,
}
pub(crate) enum Effect { Invoke, Edit(String), Scroll(String), Drag((i16,i16),(i16,i16)) }
#[derive(Debug,PartialEq,Eq)]
struct Selector {token:String, click:bool, edit:bool, scroll:bool}
type Selectors = BTreeMap<String,Selector>;
type DragOffer = (u32,[i32;2]);
fn refused(s: &'static str) -> io::Error { io::Error::other(s) }

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Target { pub pid: NonZeroU32, pub window: NonZeroU64 }

/// Verified immutable image, companions, and parent held while servicing a client.
pub(crate) struct Image { executable:std::path::PathBuf, _pins:Vec<std::fs::File> }
impl Image {
    pub(crate) fn verify(root:&Path)->io::Result<Self>{
        use std::io::Read;
        use sha2::{Digest,Sha256};
        #[cfg(all(target_os="windows",target_arch="x86_64"))]
        const FILES:&[(&str,&str)]=&[("cua-driver.exe","d951e841c009e4cde0b720afa45af8e595a6216f9ec4a1a00387bb1180748f46"),
                                 ("cua-driver-uia.exe","d0b1812ef18b8216fc840f5c387eb450add40758a5c09884b5737be221e1746b")];
        #[cfg(all(target_os="linux",target_arch="x86_64"))]
        const FILES:&[(&str,&str)]=&[("cua-driver","5e915115c1609e9da62d5cb4afbf314695d4d49d4a564e1aed54ab2aeaefd7cd")];
        #[cfg(all(target_os="linux",target_arch="aarch64"))]
        const FILES:&[(&str,&str)]=&[("cua-driver","ba4704a671f69f9b97bd23cc622f9d671c2af11eef9a59811dc149a45e2e24b2")];
        #[cfg(target_os="macos")]
        const FILES:&[(&str,&str)]=&[("cua-driver","ac5b528fca6bb68f48549f5c26e2fb59b3576f67e558e87ccc0a2ce71e7cee2b")];
        #[cfg(not(any(all(target_os="windows",target_arch="x86_64"),all(target_os="linux",any(target_arch="x86_64",target_arch="aarch64")),target_os="macos")))]
        const FILES:&[(&str,&str)]=&[];
        let Some((executable,_))=FILES.first() else{return Err(refused("CUA_UNSUPPORTED_ARCH"))};
        if !root.is_absolute() {return Err(refused("CUA_RESOURCE_PATH"));}
        let pin=|p:&Path,dir:bool|crate::windows_tools::bundle::pin(p,dir).map_err(|_|refused("CUA_RESOURCE_PIN_FAILED"));
        let mut pins=Vec::new();
        for parent in root.ancestors().filter(|p|p.parent().is_some()).collect::<Vec<_>>().into_iter().rev() {
            pins.push(if parent==root {pin(parent,true)?} else {crate::windows_tools::bundle::pin_ancestor(parent).map_err(|_|refused("CUA_RESOURCE_PIN_FAILED"))?});
        }
        #[allow(unused_mut)] let mut executable_path=root.join(executable);

        for entry in std::fs::read_dir(root)? {
            let name=entry?.file_name();
            if !FILES.iter().any(|(n,_)|name.to_str()==Some(*n)){return Err(refused("CUA_UNEXPECTED_RESOURCE"));}
        }
        for (name,digest) in FILES {
            let mut file=pin(&root.join(name),false)?;let mut hash=Sha256::new();
            let mut buf=[0;65536];
            if file.metadata()?.len()>256*1024*1024{return Err(refused("CUA_IMAGE_SIZE"));}
            #[cfg(target_os="linux")]
            let mut sealed = {
                use std::os::fd::FromRawFd;
                // Keep the verified bytes themselves, not just a path to the inode.
                let fd=unsafe{libc::memfd_create(c"agentbridge-cua".as_ptr(),libc::MFD_ALLOW_SEALING|libc::MFD_CLOEXEC)};
                if fd<0{return Err(io::Error::last_os_error());}
                unsafe{std::fs::File::from_raw_fd(fd)}
            };
            loop{let n=file.read(&mut buf)?;if n==0{break}hash.update(&buf[..n]);
                #[cfg(target_os="linux")] std::io::Write::write_all(&mut sealed,&buf[..n])?;
            }
            if hex::encode(hash.finalize())!=*digest{return Err(refused("CUA_RESOURCE_PIN_FAILED"));}pins.push(file);
            #[cfg(target_os="linux")]{
                use std::os::fd::AsRawFd;
                let fd=sealed.as_raw_fd();
                if unsafe{libc::fcntl(fd,libc::F_ADD_SEALS,libc::F_SEAL_SHRINK|libc::F_SEAL_GROW|libc::F_SEAL_WRITE|libc::F_SEAL_SEAL)}<0{return Err(io::Error::last_os_error());}
                executable_path=format!("/proc/self/fd/{fd}").into();pins.push(sealed);
            }
        }
        #[cfg(target_os="macos")] {
            use std::os::unix::fs::MetadataExt;
            // Root-owned immutable-for-the-worker install; never launch from mutable paths.
            if unsafe {libc::geteuid()}==0 || pins.iter().any(|f|f.metadata().map_or(true,|m|m.uid()!=0 || m.mode()&0o022!=0)) {
                return Err(refused("CUA_IMMUTABLE_INSTALL_REQUIRED"));
            }
        }
        Ok(Self{executable:executable_path,_pins:pins})
    }
    pub(crate) fn observe(&self,state:&Path,target:Target,options:&Options,control:Control,allowed:&dyn Fn()->bool)->io::Result<(View,Worker)>{
        let mut worker=Worker::open(&self.executable,state,target,control,None,allowed)?;
        Ok((worker.snapshot(options,allowed)?,worker))
    }
    #[cfg(target_os="linux")]
    pub(crate) fn x11_worker(&self,scope:X11Binding<'_>,target:Target)->io::Result<X11Worker>{
        use std::os::unix::fs::{DirBuilderExt,MetadataExt};
        if !cfg!(target_arch="x86_64") {return Err(refused("CUA_X11_ARCH_UNQUALIFIED"));}
        let unique=crate::windows_tools::bundle::uuid().map_err(|_|refused("CUA_RANDOM_FAILURE"))?;
        let path=std::env::temp_dir().join(format!("agent-bridge-cua-{unique}"));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        let state=X11State(path);
        let metadata=std::fs::symlink_metadata(&state.0)?;
        if !metadata.is_dir() || metadata.uid()!=unsafe{libc::geteuid()} || metadata.mode()&0o077!=0 {
            return Err(refused("CUA_PRIVATE_STATE_REQUIRED"));
        }
        let worker=Worker::open(&self.executable,&state.0,target,Control::default(),Some(scope),&||true)?;
        Ok(X11Worker{worker,_state:state})
    }
}
pub(crate) struct X11Binding<'a> {
    pub display:&'a str, pub server_pid:u32, pub birth:u64, pub title:&'a str, pub class:&'a str,
    pub image:&'a Path, pub image_stamp:&'a str,
}
#[cfg(target_os="linux")]
struct X11State(std::path::PathBuf);
#[cfg(target_os="linux")]
impl Drop for X11State {
    fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}
}
#[cfg(target_os="linux")]
pub(crate) struct X11Worker { worker:Worker, _state:X11State }
#[cfg(target_os="linux")]
impl X11Worker {
    pub(crate) fn capture(&mut self)->io::Result<Value>{
        let target=self.worker.target;
        let opts=Options{tree:false,screenshot:true,interactive:false,maximum:1};
        let reply=self.worker.exchange("call",Some("get_window_state"),json!({
            "pid":target.pid,"window_id":target.window,"include_accessibility_tree":false,"include_screenshot":true,"max_image_dimension":360
        }),&||true)?;
        if reply["structuredContent"]["agent_bridge_capture"]!="x11-composite-exact"{
            return Err(refused("CUA_EXACT_CAPTURE_REQUIRED"));
        }
        let (data,width,height)=read_view(&reply,target,&opts,&mut self.worker.selectors)?.png.ok_or_else(||refused("CUA_WINDOW_IMAGE_UNAVAILABLE"))?;
        Ok(json!({"mime_type":"image/png","data_base64":data,"width":width,"height":height,
            "scope":"selected_window","source":"cua_x11_composite_exact"}))
    }
    pub(crate) fn tree(&mut self,maximum:usize)->io::Result<(Vec<Value>,bool,Option<(u16,u16)>)>{
        let target=self.worker.target;
        let reply=self.worker.exchange("call",Some("get_window_state"),json!({
            "pid":target.pid,"window_id":target.window,"include_accessibility_tree":true,"include_screenshot":false,"max_elements":maximum
        }),&||true)?;
        let frame=&reply["structuredContent"];
        if frame["agent_bridge_tree"]!="x11-window-owned-controls" || frame["pid"]!=target.pid.get() || frame["window_id"]!=target.window.get() {
            return Err(refused("CUA_EXACT_TREE_REQUIRED"));
        }
        let controls=frame["elements"].as_array().filter(|rows|rows.len()<=maximum).ok_or_else(||refused("CUA_ELEMENT_LIMIT"))?;
        if controls.iter().enumerate().any(|(i,row)|row["ref"]!=format!("control:{}",i+1) || row.get("parent").is_some()){
            return Err(refused("CUA_UNEXPECTED_CONTENT"));
        }
        let bounds=if frame["agent_bridge_drag"].is_null(){None}else{
            let (w,h):(u16,u16)=serde_json::from_value(frame["agent_bridge_drag"].clone())
                .map_err(|_|refused("CUA_INVALID_DRAG_OFFER"))?;
            if !(1..=4096).contains(&w)||!(1..=4096).contains(&h){return Err(refused("CUA_INVALID_DRAG_OFFER"));}
            Some((w,h))
        };
        Ok((controls.clone(),frame["truncated"]==true,bounds))
    }
    pub(crate) fn keep(&mut self)->io::Result<()>{
        self.worker.bound_idle(Duration::from_secs(30))
    }
    fn effect_deadline()->io::Result<u64>{
        let mut ts:libc::timespec=unsafe{std::mem::zeroed()};
        if unsafe{libc::clock_gettime(libc::CLOCK_MONOTONIC,&mut ts)}!=0{return Err(io::Error::last_os_error());}
        Ok(ts.tv_sec as u64*1000+ts.tv_nsec as u64/1_000_000+650)
    }
    #[cfg(test)]
    pub(crate) fn test_control(&self)->Control {self.worker.process.clone()}
    pub(crate) fn drag(&mut self,from:(i16,i16),to:(i16,i16))->io::Result<Value>{
        let target=self.worker.target;
        let reply=self.worker.exchange("call",Some("drag"),json!({"pid":target.pid,"window_id":target.window,
            "from_x":from.0,"from_y":from.1,"to_x":to.0,"to_y":to.1,
            "delivery_mode":"background","agent_bridge_deadline_ms":Self::effect_deadline()?}),&||true)
            .map_err(|_|refused("WINDOW_ACTION_OUTCOME_UNCERTAIN"))?;
        let receipt=&reply["structuredContent"];
        if receipt["effect"]!="unverifiable" || receipt["route"]!="synthetic_events"
            || receipt["delivery"]["mode"]!="background" || receipt["summary"]!="Agent Bridge queued one app-opted X11 window gesture" {
            return Err(refused("WINDOW_ACTION_OUTCOME_UNCERTAIN"));
        }
        Ok(json!({"dispatched":true,"effect_verified":false,"transport":"cua_x11_app_window_drag"}))
    }
    pub(crate) fn effect(&mut self,selector:&str,key:Option<&str>,direction:Option<&str>)->io::Result<Value>{
        let target=self.worker.target;
        let until=Self::effect_deadline()?;
        let mut args=json!({"pid":target.pid,"window_id":target.window,"element_token":selector,
            "delivery_mode":"background","agent_bridge_deadline_ms":until});
        let name=match (key,direction) {
            (Some(key),None)=>{args["key"]=json!(key);"press_key"}
            (None,Some(direction))=>{args["direction"]=json!(direction);"scroll"}
            (None,None)=>"click",
            _=>return Err(refused("CUA_UNEXPECTED_INPUT")),
        };
        let reply=self.worker.exchange("call",Some(name),args,&||true).map_err(|_|refused("WINDOW_ACTION_OUTCOME_UNCERTAIN"))?;
        let receipt=&reply["structuredContent"];
        if receipt["effect"]!="unverifiable" || receipt["route"]!="synthetic_events"
            || receipt["delivery"]["mode"]!="background" || receipt["summary"]!="Agent Bridge dispatched one scoped X11 effect"{
            return Err(refused("WINDOW_ACTION_OUTCOME_UNCERTAIN"));
        }
        Ok(json!({"dispatched":true,"effect_verified":false,"transport":"cua_x11_send_event_exact_window",
            "synthetic_events_may_be_ignored":true}))
    }
}
/// Shared with the provider before spawning. Revocation serializes only with a
/// single nonblocking pipe operation, not an entire observation or action.
// One private event lets revocation reach a worker busy inside drag.
#[cfg(windows)]
struct DragStop(usize);

#[cfg(windows)]
impl DragStop {
    fn new(name:&str)->io::Result<Self>{
        use windows_sys::Win32::Foundation::{CloseHandle,GetLastError,ERROR_ALREADY_EXISTS};
        use windows_sys::Win32::System::Threading::CreateEventW;
        let name=name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let event=unsafe{CreateEventW(std::ptr::null(),1,0,name.as_ptr())};
        if event.is_null(){return Err(io::Error::last_os_error());}
        if unsafe{GetLastError()}==ERROR_ALREADY_EXISTS{
            unsafe{CloseHandle(event)};
            return Err(refused("CUA_DRAG_STOP_EVENT_EXISTS"));
        }
        Ok(Self(event as usize))
    }
    fn signal(&self){
        unsafe{windows_sys::Win32::System::Threading::SetEvent(self.0 as _)};
    }
}

#[cfg(windows)]
impl Drop for DragStop {
    fn drop(&mut self){unsafe{windows_sys::Win32::Foundation::CloseHandle(self.0 as _)};}
}

#[derive(Clone,Default)]
pub(crate) struct Control(
    Arc<Mutex<(bool,Option<Box<dyn StdioChild>>,bool)>>,
    #[cfg(windows)]
    Arc<std::sync::OnceLock<DragStop>>,
);
impl Control {
    fn signal_drag_stop(&self){
        #[cfg(windows)]
        if let Some(event)=self.1.get(){event.signal();}
    }
    pub(crate) fn cancel(&self)->io::Result<()>{
        self.signal_drag_stop();
        let mut state=self.0.lock().map_err(|_|refused("CUA_STATE_UNAVAILABLE"))?;
        state.0=true;
        let effect=state.2;
        if let Some(child)=state.1.as_mut(){child.close_stdin();if !effect{child.terminate()?;}}
        Ok(())
    }
}
pub(crate) struct Worker {
    process: Control,
    generation: String,
    next: u64,
    target: Target,
    selectors: Selectors,
    drag_offer: Option<DragOffer>,
    strict_x11: bool,
    idle: Option<(std::sync::mpsc::Sender<()>,std::thread::JoinHandle<()>)>,
}
impl Drop for Worker {
    fn drop(&mut self) {
        if let Some((wake,thread))=self.idle.take(){let _=wake.send(());let _=thread.join();}
        let _=self.process.cancel();
        let Some(mut child)=self.process.0.lock().unwrap_or_else(|e|e.into_inner()).1.take() else{return};
        let end=Instant::now()+Duration::from_secs(2);
        while Instant::now()<end {if child.finish().unwrap_or(false){return;}std::thread::sleep(Duration::from_millis(5));}
        let _=child.terminate();
    }
}
impl Worker {
    fn open(executable: &Path, state: &Path, target: Target, control:Control, x11_display:Option<X11Binding<'_>>, allowed:&dyn Fn()->bool) -> io::Result<Self> {
        let generation = crate::windows_tools::bundle::uuid().map_err(|_|refused("CUA_RANDOM_FAILURE"))?;
        let mut environment=BTreeMap::<OsString,OsString>::new();
        for key in ["SystemRoot","WINDIR","DISPLAY","WAYLAND_DISPLAY","XAUTHORITY","XDG_RUNTIME_DIR","DBUS_SESSION_BUS_ADDRESS","LANG"] {
            if let Some(value)=std::env::var_os(key) {environment.insert(key.into(),value);}
        }
        if let Some(X11Binding{display,server_pid,birth,title,class,image,image_stamp})=x11_display {
            environment.insert("CUA_AGENT_BRIDGE_X11_TITLE".into(),title.into());
            environment.insert("CUA_AGENT_BRIDGE_X11_CLASS".into(),class.into());
            environment.insert("CUA_AGENT_BRIDGE_X11_BIRTH".into(),birth.to_string().into());
            environment.insert("CUA_AGENT_BRIDGE_X11_IMAGE".into(),image.into());
            environment.insert("CUA_AGENT_BRIDGE_X11_IMAGE_STAMP".into(),image_stamp.into());
            environment.insert("CUA_AGENT_BRIDGE_X11_SERVER".into(),server_pid.to_string().into());
            environment.insert("NO_AT_BRIDGE".into(),"1".into());
            environment.remove(std::ffi::OsStr::new("WAYLAND_DISPLAY"));
            environment.insert("DISPLAY".into(),display.into());
            if !environment.contains_key(std::ffi::OsStr::new("XAUTHORITY")) {
                if let Some(home)=std::env::var_os("HOME") {
                    environment.insert("XAUTHORITY".into(),std::path::PathBuf::from(home).join(".Xauthority").into_os_string());
                }
            }
        }
        for key in ["APPDATA","LOCALAPPDATA","HOME","XDG_CONFIG_HOME","XDG_STATE_HOME","TMP","TEMP","TMPDIR"] {environment.insert(key.into(),state.into());}
        for (key,val) in [("DO_NOT_TRACK","1"),("CUA_DRIVER_RS_DISABLE_A11Y_ADVERTISE","1"),("CUA_DRIVER_RS_TELEMETRY_ENABLED","false"),("CUA_TELEMETRY","0"),("CUA_DRIVER_DISABLE_RUN_SCRIPT","1"),("CUA_AGENT_BRIDGE_SEMANTIC_ONLY","1")] {
            environment.insert(key.into(),val.into());
        }
        #[cfg(windows)]
        {
            let name=format!(r"Local\AgentBridge-Cua-Stop-{generation}");
            control.1.set(DragStop::new(&name)?).map_err(|_|refused("CUA_DRAG_STOP_EVENT_EXISTS"))?;
            environment.insert("CUA_AGENT_BRIDGE_DRAG_STOP".into(),name.into());
        }
        let arguments=["__private-worker".into(),"--generation".into(),generation.clone()];
        {
            let mut state_guard=control.0.lock().map_err(|_|refused("CUA_STATE_UNAVAILABLE"))?;
            if state_guard.0 || state_guard.1.is_some() || !allowed(){return Err(refused("CUA_REVOKED"));}
            state_guard.1=Some(ContainedLauncher.launch(&StdioLaunch{executable,arguments:&arguments,cwd:state,environment:&environment})?);
        }
        let process=control;
        let mut worker = Self { process,generation,next:0,target,selectors:BTreeMap::new(),drag_offer:None,strict_x11:x11_display.is_some(),idle:None };
        let ready=worker.exchange("initialize", None, json!({"host_bundle_id":HOST,"configured_driver":{
            "claude_code_compatibility":false,"authorization":{"allowed_modes":["standard"],"compatibility_mode":"standard",
            "unrestricted_acknowledged":false,"max_session_ttl_seconds":60,"max_idle_ttl_seconds":30}}}),allowed)?;
        if ready["ready"] != true || ready["pid"].as_u64().is_none_or(|v| v==0) || ready["pid"]!=ready["metadata"]["pid"] || ready["host_bundle_id"] != HOST ||
            ready["metadata"]["driver_version"] != VERSION {return Err(refused("CUA_HANDSHAKE_MISMATCH"));}
        Ok(worker)
    }
    fn exchange(&mut self, operation:&str, name:Option<&str>, arguments:Value, allowed:&dyn Fn()->bool) -> io::Result<Value> {
        let id=self.next; self.next+=1;
        let mut request=json!({"protocol_version":1,"request_id":id,"generation":self.generation,
                                "operation":operation,"arguments":arguments});
        if let Some(tool)=name { request["name"]=json!(tool); }
        let mut bytes=serde_json::to_vec(&request)?;bytes.push(b'\n');
        let mut written=0;let mut response_bytes=Vec::new();let mut diagnostics=0usize;
        let mut chunk=[0;8192];
        let budget=if self.strict_x11 && matches!(name,Some("get_window_state"|"click"|"press_key"|"scroll"|"drag")){Duration::from_millis(750)}else{Duration::from_secs(6)};
        let deadline=Instant::now()+budget;
        loop {
            if Instant::now()>=deadline{return Err(refused("CUA_TIMEOUT"));}
            let mut slot=self.process.0.lock().map_err(|_|refused("CUA_STATE_UNAVAILABLE"))?;
            if slot.0 || !allowed() {self.process.signal_drag_stop();return Err(refused("CUA_REVOKED"));}
            if written==0 && matches!(name,Some("click"|"set_value"|"scroll"|"drag"|"press_key")) {slot.2=true;}
            let process=slot.1.as_deref_mut().ok_or_else(||refused("CUA_REVOKED"))?;
            if written<bytes.len() { match process.write_stdin(&bytes[written..]) {
                Ok(0)=>return Err(refused("CUA_PIPE_CLOSED")),Ok(n)=>written+=n,
                Err(e) if e.kind()==io::ErrorKind::WouldBlock=>(),Err(e)=>return Err(e),
            }}
            if let Ok(n)=process.read_stderr(&mut chunk){diagnostics+=n;if diagnostics>65536{return Err(refused("CUA_DIAGNOSTICS_LIMIT"));}}
            match process.read_stdout(&mut chunk){
                Ok(0)=>return Err(refused("CUA_PIPE_CLOSED")),
                Ok(n)=>{response_bytes.extend_from_slice(&chunk[..n]);if response_bytes.len() as u64>LIMIT{return Err(refused("CUA_RESPONSE_LIMIT"));}
                        if response_bytes.contains(&b'\n'){break}},
                Err(e) if e.kind()==io::ErrorKind::WouldBlock=>(),
                Err(e)=>return Err(e),
            }
            drop(slot);std::thread::sleep(Duration::from_millis(5));
        }
        if written!=bytes.len() || response_bytes.last()!=Some(&b'\n') {return Err(refused("CUA_INVALID_FRAME"));}
        let mut response:Value=serde_json::from_slice(&response_bytes)?;
        if response["protocol_version"] != 1 || response["generation"] != self.generation || response["request_id"] != id
            || response["ok"]!=true || response["completion"]!="completed" || response["result"]["isError"]==true {
            return Err(refused("CUA_OPERATION_REFUSED"));
        }
        Ok(response["result"].take())
    }
    fn snapshot(&mut self, options:&Options,allowed:&dyn Fn()->bool) -> io::Result<View> {
        let target=self.target;
        if !(1..=200).contains(&options.maximum) {return Err(refused("CUA_ELEMENT_LIMIT"));}
        let reply=self.exchange("call",Some("get_window_state"),json!({"pid":target.pid,"window_id":target.window,
            "tree_format":"elements","include_accessibility_tree":options.tree,"include_screenshot":options.screenshot,
            "max_image_dimension":MAX_PNG_EDGE,"max_elements":options.maximum,"timeout_ms":1200}),allowed)?;
        let offer=if cfg!(windows) && options.tree {drag_offer(&reply["structuredContent"])} else {None};
        let mut view=read_view(&reply,target,options,&mut self.selectors)?;
        self.drag_offer=offer;
        view.drag_bounds=offer.map(|(_,bounds)|bounds);
        Ok(view)
    }
    pub(crate) fn bound_idle(&mut self,ttl:Duration)->io::Result<()> {
        let (wake,wait)=std::sync::mpsc::channel();
        let control=self.process.clone();
        let reaper=std::thread::Builder::new().name("cua-idle".into()).spawn(move||{
            if wait.recv_timeout(ttl)==Err(std::sync::mpsc::RecvTimeoutError::Timeout){let _=control.cancel();}
        })?;
        self.idle=Some((wake,reaper));Ok(())
    }
    pub(crate) fn effect(&mut self, selector:&str, effect:&Effect, allowed:&dyn Fn()->bool)->io::Result<bool>{
        if let Effect::Drag((x,y),(end_x,end_y))=effect {
            let offer=self.drag_offer.take().ok_or_else(||refused("CUA_WINDOW_DRAG_UNAVAILABLE"))?;
            let reply=self.exchange("call",Some("drag"),json!({"pid":self.target.pid,"window_id":self.target.window,
                "from_x":x,"from_y":y,"to_x":end_x,"to_y":end_y,"delivery_mode":"background","agent_bridge_drag_offer":offer}),allowed)?;
            let receipt=&reply["structuredContent"];
            if receipt["summary"]!="Agent Bridge queued one window-scoped gesture" || receipt["effect"]!="unverifiable" {
                return Err(refused("CUA_WINDOW_DRAG_RECEIPT"));
            }
            return Ok(false);
        }
        let selected=self.selectors.remove(selector).ok_or_else(||refused("CUA_UNKNOWN_SELECTOR"))?;
        let mut args=json!({"pid":self.target.pid,"window_id":self.target.window,"element_token":selected.token,"delivery_mode":"background"});
        let tool=match effect {
            Effect::Invoke if selected.click=>"click",
            Effect::Edit(value) if selected.edit=>{args["value"]=json!(value);"set_value"},
            Effect::Scroll(direction) if selected.scroll=>{args["direction"]=json!(direction);"scroll"},
            _=>return Err(refused("CUA_SELECTOR_ACTION_UNSUPPORTED")),
        };
        let reply=self.exchange("call",Some(tool),args,allowed)?;
        let receipt=&reply["structuredContent"];
        if receipt["route"]!="accessibility" || receipt["summary"]!="Agent Bridge submitted one scoped semantic effect" || !matches!(receipt["effect"].as_str(),Some("confirmed"|"unverifiable")){
            return Err(refused("CUA_EFFECT_UNVERIFIED"));
        }
        Ok(receipt["effect"]=="confirmed")
    }
}

fn drag_offer(frame:&Value)->Option<DragOffer>{
    let offer:DragOffer=serde_json::from_value(frame.get("agent_bridge_drag_offer")?.clone()).ok()?;
    ((1..=0x3fff_ffff).contains(&offer.0) && offer.1.into_iter().all(|n|(1..=32768).contains(&n))).then_some(offer)
}

fn read_view(reply:&Value,target:Target,opts:&Options,selectors:&mut Selectors)->io::Result<View>{
    let frame=&reply["structuredContent"];
    let id=frame["window_id"].as_u64().or_else(||frame["window_id"].as_str()?.parse().ok());
    if frame["pid"]!=target.pid.get() || id!=Some(target.window.get()) {return Err(refused("CUA_WINDOW_CHANGED"));}
    let parts=reply["content"].as_array().ok_or_else(||refused("CUA_UNEXPECTED_CONTENT"))?;
    let mut png=None;
    for part in parts {
        if part["type"]=="text" { continue; }
        if !opts.screenshot || png.is_some() || part["type"]!="image" {return Err(refused("CUA_UNEXPECTED_CONTENT"));}
        png=Some(window_png(frame,part)?);
    }
    if opts.screenshot && png.is_none(){return Err(refused("CUA_WINDOW_IMAGE_UNAVAILABLE"));}
    let owned_windows=match frame.get("owned_windows"){
        None=>Vec::new(),
        Some(rows)=>rows.as_array().filter(|rows|rows.len()<=200).ok_or_else(||refused("CUA_INVALID_OWNED_WINDOWS"))?
            .iter().map(|row|row["window_id"].as_u64().filter(|id|*id>0).ok_or_else(||refused("CUA_INVALID_OWNED_WINDOWS")))
            .collect::<io::Result<Vec<_>>>()?,
    };
    let tree=if opts.tree {Some(project_tree(frame,opts.maximum,opts.interactive,selectors)?)}else{None};
    Ok(View{tree,png,owned_windows,drag_bounds:None})
}

fn window_png(frame:&Value,part:&Value)->io::Result<(String,u64,u64)>{
    let bad=||refused("CUA_INVALID_WINDOW_IMAGE");
    if frame["screenshot_frame_valid"]!=true || !matches!(frame.get("screenshot_composited"),None|Some(Value::Bool(false)))
        || frame.get("screenshot_error").is_some() || frame.get("screenshot_file_path").is_some()
        || frame["screenshot_mime_type"]!="image/png" || part["mimeType"]!="image/png" {return Err(bad());}
    let dimension=|key:&str|frame[key].as_u64().filter(|d|(1..=MAX_PNG_EDGE).contains(d)).ok_or_else(bad);
    let (width,height)=(dimension("screenshot_width")?,dimension("screenshot_height")?);
    let data=part["data"].as_str().filter(|s|s.len() as u64<=LIMIT).ok_or_else(bad)?;
    let bytes=B64.decode(data).map_err(|_|bad())?;
    if bytes.len()<45 || &bytes[..16]!=b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR" ||
        u64::from(u32::from_be_bytes(bytes[16..20].try_into().map_err(|_|bad())?))!=width ||
        u64::from(u32::from_be_bytes(bytes[20..24].try_into().map_err(|_|bad())?))!=height {
        return Err(bad());
    }
    Ok((data.to_owned(),width,height))
}

fn project_tree(frame:&Value,maximum:usize,interactive:bool,selectors:&mut Selectors)->io::Result<Value>{
    let rows=frame["elements"].as_array().filter(|rows|rows.len()<=maximum).ok_or_else(||refused("CUA_ELEMENT_LIMIT"))?;
    let mut elements=Vec::with_capacity(rows.len());
    for row in rows {
        let actions=row["actions"].as_array();
        if interactive && !actions.is_some_and(|a|!a.is_empty()){continue;}
        let mut projected=serde_json::Map::new();
        for (source,dest) in [("role","type"),("automation_id","automationId"),("enabled","isEnabled")] {
            if let Some(value)=row.get(source){if value.is_string()||value.is_boolean(){ projected.insert(dest.into(),value.clone());}}
        }
        if row["is_password"]!=true {
            if let Some(name)=row["agent_bridge_uia_name"].as_str().filter(|name|name.len()<=256&&!name.is_empty()&&!name.chars().any(char::is_control)){
                projected.insert("name".into(),json!(name));
            }
        }
        if row["enabled"]==true {
            let role=row["role"].as_str().unwrap_or("");
            let offers=|kind:&str|actions.is_some_and(|actions|actions.iter().any(|action|action==kind));
            let click=row["is_password"]!=true && match role {
                "MenuItem"=>offers("invoke"),
                "Button"|"CheckBox"|"Hyperlink"=>offers("invoke")||offers("toggle"),
                _=>false,
            };
            let edit=role=="Edit" && row["is_password"]==false && offers("set_value");
            let scroll=row["is_password"]!=true && (offers("scroll") || (role=="ScrollBar" && offers("set_value")));
            if let Some(token)=row["element_token"].as_str().filter(|token|(click||edit||scroll)&&token.len()<=80){
                let selector=format!("cua:{}",elements.len());
                selectors.insert(selector.clone(),Selector{token:token.to_owned(),click,edit,scroll});
                projected.insert("selector".into(),json!(selector));
                let actions=[("invoke",click),("click",click),("set_value",edit),("scroll",scroll)];
                projected.insert("actions".into(),json!(actions.into_iter().filter_map(|(name,yes)|yes.then_some(name)).collect::<Vec<_>>()));
            }
        }
        // No opaque Cua tokens, password values, raw tool advice or sibling windows cross the bridge.
        elements.push(Value::Object(projected));
    }
    Ok(json!({"elements":elements,"truncated":frame["truncated"].as_bool().unwrap_or(true),
        "degraded":frame["degraded"]==true || frame["elements_complete"]==false}))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn window_png_is_only_from_the_approved_non_composited_target(){
        let target=Target{pid:3.try_into().unwrap(),window:4.try_into().unwrap()};
        let opts=Options{tree:false,screenshot:true,interactive:false,maximum:1};
        let png="iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIHWP4z8DwHwAFgAI/ScLbtAAAAABJRU5ErkJggg==";
        let mut r=json!({"content":[{"type":"image","mimeType":"image/png","data":png}],"structuredContent":{
            "pid":3,"window_id":4,"screenshot_mime_type":"image/png","screenshot_frame_valid":true,"screenshot_width":1,"screenshot_height":1}});
        let mut selectors=BTreeMap::new();
        assert_eq!(read_view(&r,target,&opts,&mut selectors).unwrap().png.unwrap(),(png.into(),1,1));
        r["structuredContent"]["screenshot_width"]=json!(2);
        assert!(read_view(&r,target,&opts,&mut selectors).is_err());
        r["structuredContent"]["screenshot_width"]=json!(1);
        r["structuredContent"]["screenshot_composited"]=json!(true);
        assert!(read_view(&r,target,&opts,&mut selectors).is_err());
    }
    #[test] fn only_approved_window_and_projection(){
        let t=Target{pid:3.try_into().unwrap(),window:4.try_into().unwrap()};
        let mut reply=json!({"content":[{"type":"text","text":"ignored"}],"structuredContent":{
            "pid":3,"window_id":"4","elements":[
                {"role":"Edit","label":"secret","value":"secret","agent_bridge_uia_name":"secret","element_token":"private","is_password":true,"enabled":true,"actions":["set_value","invoke"]},
                {"role":"MenuItem","label":"untrusted label","agent_bridge_uia_name":"command","element_token":"menu","enabled":true,"actions":["invoke"]},
                {"role":"MenuItem","label":"other","element_token":"toggle","enabled":true,"actions":["toggle"]},
                {"role":"ScrollBar","enabled":true,"element_token":"range","actions":["set_value"]},
                {"role":"Slider","enabled":true,"element_token":"slider","actions":["set_value"]}]}});
        let mut selectors=BTreeMap::new();
        let opts=Options{tree:true,screenshot:false,interactive:false,maximum:5};
        assert_eq!(read_view(&reply,t,&opts,&mut selectors).unwrap().tree.unwrap()["elements"],json!([
            {"type":"Edit","isEnabled":true},{"type":"MenuItem","isEnabled":true,"name":"command","selector":"cua:1","actions":["invoke","click"]},{"type":"MenuItem","isEnabled":true},
            {"type":"ScrollBar","isEnabled":true,"selector":"cua:3","actions":["scroll"]},{"type":"Slider","isEnabled":true}]));
        assert_eq!(selectors,BTreeMap::from([("cua:1".into(),Selector{token:"menu".into(),click:true,edit:false,scroll:false}),
            ("cua:3".into(),Selector{token:"range".into(),click:false,edit:false,scroll:true})]));
        reply["structuredContent"]["window_id"]=json!(7);assert!(read_view(&reply,t,&opts,&mut BTreeMap::new()).is_err());
        reply["structuredContent"]["window_id"]=json!(4);reply["content"][0]["type"]=json!("image");
        assert!(read_view(&reply,t,&opts,&mut BTreeMap::new()).is_err());
    }
}
