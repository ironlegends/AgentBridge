//! Pinned Cua 0.88.0 private-worker protocol. No public socket or generic RPC.
//! Only the host supplies the process/window pair from its prevalidated lease.
use serde_json::{json, Value};
use crate::extensions::stdio_child::ContainedLauncher;
use agent_bridge_extensions::stdio::{StdioChild, StdioLaunch, StdioLauncher};
use std::{collections::BTreeMap, ffi::OsString, io};
use std::num::{NonZeroU32, NonZeroU64};
use std::path::Path;
use std::sync::{Arc,Mutex};
use std::time::{Duration, Instant};

#[cfg(target_os="macos")]
mod macos_install;

// One reviewed driver/API pair. Binary provenance and hashes are checked separately.
const DRIVER_VERSION: &str = "0.88.0";
const CONTRACT_VERSION: &str = "0.12.0";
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
pub(crate) enum WorkstationEffect{
    Shared(Effect),ScrollTo(String),Insert(String),
    ForegroundPointer{kind:String,to:Option<String>,button:String,count:u8,hold:u64,dwell:u64,wheel:i32},
    ForegroundKeys{keys:String,verbatim:bool}
}
impl WorkstationEffect{
    pub(crate) fn foreground(&self)->bool{
        matches!(self,Self::ForegroundPointer{..}|Self::ForegroundKeys{..})
    }
}


#[derive(Debug,PartialEq,Eq)]
struct Selector {token:String, click:bool, edit:bool, scroll:bool, keys:bool,pointer:bool}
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
        const FILES:&[(&str,&str)]=&[("cua-driver.exe",crate::windows_tools::bundle::CUA_SEMANTIC_SHA256),
                                 ("cua-driver-uia.exe",crate::windows_tools::bundle::CUA_UIA_SHA256)];
        #[cfg(all(target_os="linux",target_arch="x86_64"))]
        const FILES:&[(&str,&str)]=&[("cua-driver",
            include_str!("../../../native/cua-patches/cua-driver-linux-x64.sha256").trim_ascii())];
        #[cfg(all(target_os="macos",target_arch="aarch64"))]
        const FILES:&[(&str,&str)]=match option_env!("AGENT_BRIDGE_CUA_MAC_ARM64_SHA256") {
            Some(expected)=>&[("cua-driver",expected)], None=>&[],
        };
        #[cfg(not(any(all(target_arch="x86_64",any(target_os="windows",target_os="linux")),all(target_arch="aarch64",target_os="macos"))))]
        const FILES:&[(&str,&str)]=&[];
        let Some((executable,_))=FILES.first() else{
            return Err(refused(if cfg!(target_os="macos") {"CUA_MACOS_ARTIFACT_UNQUALIFIED"} else {"CUA_UNSUPPORTED_ARCH"}));
        };
        if !root.is_absolute() {return Err(refused("CUA_RESOURCE_PATH"));}
        let pin=|p:&Path,dir:bool|crate::windows_tools::bundle::pin(p,dir).map_err(|_|refused("CUA_RESOURCE_PIN_FAILED"));
        let mut pins=Vec::new();
        for parent in root.ancestors().filter(|p|cfg!(target_os="macos") || p.parent().is_some()).collect::<Vec<_>>().into_iter().rev() {
            let dir=if parent==root {pin(parent,true)?} else {crate::windows_tools::bundle::pin_ancestor(parent).map_err(|_|refused("CUA_RESOURCE_PIN_FAILED"))?};
            // Authorize the directory before using it to reach the next path component.
            #[cfg(target_os="macos")] macos_install::immutable(&dir)?;
            pins.push(dir);
        }
        #[allow(unused_mut)] let mut executable_path=root.join(executable);

        for entry in std::fs::read_dir(root)? {
            let name=entry?.file_name();
            if !FILES.iter().any(|(n,_)|name.to_str()==Some(*n)){return Err(refused("CUA_UNEXPECTED_RESOURCE"));}
        }
        for (name,digest) in FILES {
            let mut file=pin(&root.join(name),false)?;
            #[cfg(target_os="macos")] macos_install::immutable(&file)?;
            let mut hash=Sha256::new();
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
        Ok(Self{executable:executable_path,_pins:pins})
    }
    pub(crate) fn observe(&self,state:&Path,target:Target,options:&Options,control:Control,foreground:bool,allowed:&dyn Fn()->bool)->io::Result<(View,Worker)>{
        let mut worker=Worker::open(&self.executable,state,target,control,Binding::Workstation{foreground},allowed)?;
        Ok((worker.snapshot(options,allowed)?,worker))
    }
    #[cfg(target_os="linux")]
    pub(crate) fn x11_worker(&self,scope:X11Binding<'_>,target:Target)->io::Result<UnixWorker>{
        self.local_worker(Binding::X11(scope),target)
    }
    // No caller can select Mac screenshots through the existing AX-only grant.
    #[cfg(target_os="macos")]
    pub(crate) fn mac_worker(&self,scope:MacBinding<'_>,target:Target)->io::Result<UnixWorker>{
        self.local_worker(Binding::Mac(scope),target)
    }
    #[cfg(any(target_os="linux",target_os="macos"))]
    fn local_worker(&self,scope:Binding<'_>,target:Target)->io::Result<UnixWorker>{
        use std::os::unix::fs::{DirBuilderExt,MetadataExt};
        let unique=crate::windows_tools::bundle::uuid().map_err(|_|refused("CUA_RANDOM_FAILURE"))?;
        let path=std::env::temp_dir().join(format!("agent-bridge-cua-{unique}"));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        let state=LocalState(path);
        let metadata=std::fs::symlink_metadata(&state.0)?;
        if !metadata.is_dir() || metadata.uid()!=unsafe{libc::geteuid()} || metadata.mode()&0o077!=0 {
            return Err(refused("CUA_PRIVATE_STATE_REQUIRED"));
        }
        let worker=Worker::open(&self.executable,&state.0,target,Control::default(),scope,&||true)?;
        Ok(UnixWorker{worker,_state:state})
    }
}
#[derive(Clone,Copy)]
pub(crate) struct X11Binding<'a> {
    pub display:&'a str, pub server_pid:u32, pub birth:u64, pub title:&'a str, pub class:&'a str,
    pub image:&'a Path, pub image_stamp:&'a str,
}
#[cfg(target_os="macos")]
#[derive(Clone,Copy)]
pub(crate) struct MacBinding<'a> {
    pub title:&'a str, pub image:&'a Path, pub birth:(u64,u64), pub image_stamp:&'a str,
    pub capture:bool, pub interactive:bool, pub foreground:bool,
}
#[cfg(target_os="macos")]
impl MacBinding<'_>{
    fn environment(self,target:Target)->[(OsString,OsString);6]{
        [
            ("CUA_AGENT_BRIDGE_MAC_PID",target.pid.to_string().into()),
            ("CUA_AGENT_BRIDGE_MAC_WINDOW",target.window.to_string().into()),
            ("CUA_AGENT_BRIDGE_MAC_TITLE",self.title.into()),
            ("CUA_AGENT_BRIDGE_MAC_START",format!("{}:{}",self.birth.0,self.birth.1).into()),
            ("CUA_AGENT_BRIDGE_MAC_EXE",self.image.into()),
            ("CUA_AGENT_BRIDGE_MAC_IMAGE",self.image_stamp.into()),
        ].map(|(key,value)|(key.into(),value))
    }
}
#[derive(Clone,Copy)]
enum Binding<'a>{
    Workstation{foreground:bool},
    #[cfg(windows)]
    NamedDesktop(&'a str),
    #[cfg_attr(not(target_os="linux"),allow(dead_code))]
    X11(X11Binding<'a>),
    #[cfg(target_os="macos")]
    Mac(MacBinding<'a>),
}
#[cfg(any(windows,target_os="linux",target_os="macos"))]
struct LocalState(std::path::PathBuf);
#[cfg(any(windows,target_os="linux",target_os="macos"))]
impl Drop for LocalState {
    fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}
}
#[cfg(any(target_os="linux",target_os="macos"))]
pub(crate) struct UnixWorker {worker:Worker,_state:LocalState}
#[cfg(target_os="linux")]
pub(crate) type X11Worker=UnixWorker;
#[cfg(any(target_os="linux",target_os="macos"))]
impl UnixWorker {
    pub(crate) fn keep(&mut self)->io::Result<()>{
        self.worker.bound_idle(Duration::from_secs(30))
    }
    fn effect_deadline()->io::Result<u64>{
        let mut ts:libc::timespec=unsafe{std::mem::zeroed()};
        if unsafe{libc::clock_gettime(libc::CLOCK_MONOTONIC,&mut ts)}!=0{return Err(io::Error::last_os_error());}
        Ok(ts.tv_sec as u64*1000+ts.tv_nsec as u64/1_000_000+650)
    }
}
#[cfg(target_os="linux")]
#[derive(Default)]
pub(crate) struct X11Offers {pub drag:Option<(u16,u16)>,pub edit:bool}
#[cfg(target_os="linux")]
pub(crate) enum X11Effect<'a>{Click(usize),Key(usize,&'a str),Scroll(usize,&'a str),Drag((i16,i16),(i16,i16)),Edit(&'a str)}
#[cfg(target_os="linux")]
impl UnixWorker {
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
    pub(crate) fn tree(&mut self,maximum:usize)->io::Result<(Vec<Value>,bool,X11Offers)>{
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
        Ok((controls.clone(),frame["truncated"]==true,X11Offers{drag:bounds,edit:frame["agent_bridge_edit"]==true}))
    }
    #[cfg(test)]
    pub(crate) fn test_control(&self)->Control {self.worker.process.clone()}
    pub(crate) fn effect(&mut self,effect:X11Effect<'_>,allowed:&dyn Fn()->bool)->io::Result<Value>{
        let target=self.worker.target;
        let mut args=json!({"pid":target.pid,"window_id":target.window,"delivery_mode":"background",
            "agent_bridge_deadline_ms":Self::effect_deadline()?});
        let element=|i|json!(format!("control:{i}"));
        let (name,transport,summary)=match effect {
            X11Effect::Drag((x,y),(end_x,end_y))=>{
                args["from_x"]=json!(x);args["from_y"]=json!(y);args["to_x"]=json!(end_x);args["to_y"]=json!(end_y);
                ("drag","cua_x11_app_window_drag","Agent Bridge queued one app-opted X11 window gesture")
            },
            X11Effect::Edit(value)=>{
                args["value"]=json!(value);
                ("set_value","cua_x11_app_window_edit","Agent Bridge submitted one app-opted X11 text edit")
            },
            input=>{
                let (name,index)=match input{
                    X11Effect::Click(i)=>("click",i),
                    X11Effect::Key(i,key)=>{args["key"]=json!(key);("press_key",i)},
                    X11Effect::Scroll(i,direction)=>{args["direction"]=json!(direction);("scroll",i)},
                    _=>unreachable!("covered"),
                };
                args["element_token"]=element(index);
                (name,"cua_x11_send_event_exact_window","Agent Bridge dispatched one scoped X11 effect")
            },
        };
        let reply=self.worker.exchange("call",Some(name),args,allowed).map_err(|_|refused("WINDOW_ACTION_OUTCOME_UNCERTAIN"))?;
        let receipt=&reply["structuredContent"];
        let edit=name=="set_value";
        let verified=edit&&receipt["effect"]=="confirmed";
        if !verified&&receipt["effect"]!="unverifiable"
            || receipt["route"]!=if edit{"system_api"}else{"synthetic_events"}
            || receipt["delivery"]["mode"]!="background" || receipt["summary"]!=summary{
            return Err(refused("WINDOW_ACTION_OUTCOME_UNCERTAIN"));
        }
        let mut result=json!({"dispatched":true,"effect_verified":verified,"transport":transport});
        if transport=="cua_x11_send_event_exact_window"{result["synthetic_events_may_be_ignored"]=json!(true);}
        Ok(result)
    }
}
#[cfg(target_os="macos")]
pub(crate) enum MacForeground<'a>{Drag((i16,i16),(i16,i16)),Key(&'a str,&'a str)}
#[cfg(target_os="macos")]
impl UnixWorker {
    pub(crate) fn mac_tree(&mut self,max:usize)->io::Result<(Vec<Value>,bool)>{
        let target=self.worker.target;
        let reply=self.worker.exchange("call",Some("get_window_state"),json!({"pid":target.pid,"window_id":target.window,
            "include_accessibility_tree":true,"include_screenshot":false,"max_elements":max}),&||true)?;
        self.worker.drag_offer=drag_offer(exact_frame(&reply,target)?);
        mac_rows(&reply,target,max,&mut self.worker.selectors)
    }
    pub(crate) fn mac_capture(&mut self)->io::Result<Value>{
        let target=self.worker.target;
        let reply=self.worker.exchange("call",Some("get_window_state"),json!({"pid":target.pid,"window_id":target.window,
            "include_accessibility_tree":false,"include_screenshot":true,"max_image_dimension":360}),&||true)?;
        if exact_frame(&reply,target)?["agent_bridge_capture"]!="macos-sck-exact"{return Err(refused("CUA_EXACT_CAPTURE_REQUIRED"));}
        let opts=Options{tree:false,screenshot:true,interactive:false,maximum:1};
        let(data,width,height)=read_view(&reply,target,&opts,&mut self.worker.selectors)?.png.ok_or_else(||refused("CUA_WINDOW_IMAGE_UNAVAILABLE"))?;
        Ok(json!({"mime_type":"image/png","data_base64":data,"width":width,"height":height,"scope":"selected_window","source":"cua_macos_sck_exact"}))
    }
    pub(crate) fn mac_limit_refs(&mut self,visible:usize){
        self.worker.selectors.retain(|token,_|token.strip_prefix("control:").and_then(|s|s.parse::<usize>().ok()).is_some_and(|n|n<=visible));
    }
    pub(crate) fn mac_foreground_bounds(&self)->Option<(u16,u16)>{
        let (_, [w,h])=self.worker.drag_offer?;
        ((1..=4096).contains(&w)&&(1..=4096).contains(&h)).then_some((w as u16,h as u16))
    }
    pub(crate) fn mac_foreground_key(&self)->bool{
        self.worker.selectors.values().any(|s|s.keys)
    }
    pub(crate) fn mac_foreground_gesture(&mut self,gesture:MacForeground<'_>,allowed:&dyn Fn()->bool)->io::Result<Value>{
        let target=self.worker.target;
        let mut args=json!({"pid":target.pid,"window_id":target.window,"delivery_mode":"foreground",
            "agent_bridge_deadline_ms":Self::effect_deadline()?});
        let tool=match gesture{
            MacForeground::Drag(from,to)=>{
                let offer=self.worker.drag_offer.take().ok_or_else(||refused("CUA_WINDOW_DRAG_UNAVAILABLE"))?;
                let [w,h]=offer.1;
                if from==to||[from,to].into_iter().any(|(x,y)| x<0||y<0||i32::from(x)>=w||i32::from(y)>=h){
                    return Err(refused("CUA_WINDOW_DRAG_BOUNDS"));
                }
                args["from_x"]=json!(from.0);args["from_y"]=json!(from.1);
                args["to_x"]=json!(to.0);args["to_y"]=json!(to.1);
                args["agent_bridge_drag_offer"]=json!(offer);
                "drag"
            },
            MacForeground::Key(selector,key)=>{
                let selected=self.worker.selectors.get(selector).filter(|s|s.keys)
                    .ok_or_else(||refused("CUA_FOREGROUND_KEY_UNAVAILABLE"))?;
                if !matches!(key,"Enter"|"Escape"|"Tab"|"ArrowUp"|"ArrowDown"|"ArrowLeft"|"ArrowRight"){
                    return Err(refused("CUA_FOREGROUND_KEY_INVALID"));
                }
                args["element_token"]=json!(selected.token);args["key"]=json!(key);
                "press_key"
            }
        };
        let reply=self.worker.exchange("call",Some(tool),args,allowed)
            .map_err(|_|refused("WINDOW_ACTION_OUTCOME_UNCERTAIN"))?;
        if !mac_foreground_receipt(&reply["structuredContent"]){
            return Err(refused("WINDOW_ACTION_OUTCOME_UNCERTAIN"));
        }
        Ok(json!({"dispatched":true,"effect_verified":false,"transport":"cua_macos_foreground"}))
    }
    pub(crate) fn mac_effect(&mut self,selector:&str,effect:&Effect,allowed:&dyn Fn()->bool)->io::Result<bool>{
        self.worker.effect(selector,effect,allowed).map_err(|_|refused("WINDOW_ACTION_OUTCOME_UNCERTAIN"))
    }
}

#[cfg(any(target_os="macos",test))]
fn mac_foreground_receipt(receipt:&Value)->bool{
    // Cua 0.88 classifies the already consented HID route as global input.
    receipt["effect"]=="unverifiable" && receipt["route"]=="global_input"
        && receipt["delivery"]["mode"]=="foreground"
        && receipt["summary"]=="Agent Bridge dispatched one scoped foreground Mac effect"
}

#[cfg(any(target_os="macos",test))]
fn mac_rows(reply:&Value,target:Target,maximum:usize,selectors:&mut Selectors)->io::Result<(Vec<Value>,bool)>{
    let bad=||refused("CUA_EXACT_WINDOW_TREE_REQUIRED");
    let frame=exact_frame(reply,target)?;
    if frame["agent_bridge_mac_tree"]!=true || reply["content"].as_array().is_none_or(|r|r.iter().any(|p|p["type"]!="text")){return Err(bad());}
    let cap=maximum.min(200);let truncated=frame["truncated"].as_bool().ok_or_else(bad)?;
    let rows=frame["elements"].as_array().filter(|r|r.len()<=cap).ok_or_else(bad)?;
    let mut verified=Selectors::new();let mut out=Vec::with_capacity(rows.len());
    for(idx,row) in rows.iter().enumerate(){
        let token=format!("control:{}",idx+1);
        let text=|key:&str|->io::Result<String>{row[key].as_str().filter(|s|s.len()<=512&&!s.chars().any(char::is_control)).map(str::to_owned).ok_or_else(bad)};
        let flag=|key:&str|row[key].as_bool().ok_or_else(bad);
        let (role,name)=(text("role")?,text("name")?);
        let (click,edit,up,down)=(flag("supports_invoke")?,flag("supports_set_value")?,flag("scroll_up")?,flag("scroll_down")?);
        if row["element_token"].as_str()!=Some(token.as_str())||!role.starts_with("AX")||edit&&!matches!(role.as_str(),"AXTextField"|"AXTextArea"){return Err(bad());}
        let foreground_key=match row.get("supports_foreground_key"){
            None=>false,Some(value)=>value.as_bool().ok_or_else(bad)?,
        };
        out.push(json!({"ref":token,"role":role,"name":name,"supports_invoke":click,"supports_click":click,
            "supports_set_value":edit,"supports_scroll":up||down,"scroll_up":up,"scroll_down":down,
            "supports_foreground_key":foreground_key}));
        verified.insert(token.clone(),Selector{token,click,edit,scroll:up||down,keys:foreground_key,pointer:false});
    }
    *selectors=verified;Ok((out,truncated))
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
    #[cfg(target_os="macos")]
    Arc<std::sync::OnceLock<std::path::PathBuf>>,
);
impl Control {
    fn signal_drag_stop(&self){
        #[cfg(windows)]
        if let Some(event)=self.1.get(){event.signal();}
        #[cfg(target_os="macos")]
        if let Some(lease)=self.1.get(){let _=std::fs::remove_file(lease);}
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
    foreground:bool,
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
fn validate_ready(ready: &Value) -> io::Result<()> {
    if ready["ready"] != true || ready["pid"].as_u64().is_none_or(|v| v == 0)
        || ready["pid"] != ready["metadata"]["pid"] || ready["host_bundle_id"] != HOST
        || ready["metadata"]["driver_version"] != DRIVER_VERSION
        || ready["metadata"]["contract_version"] != CONTRACT_VERSION
    {
        return Err(refused("CUA_HANDSHAKE_MISMATCH"));
    }
    Ok(())
}

fn worker_result(bytes: &[u8], generation: &str, id: u64) -> io::Result<Value> {
    let mut response: Value = serde_json::from_slice(bytes)?;
    if response["protocol_version"] != 1 || response["generation"] != generation
        || response["request_id"] != id || response["ok"] != true
        || response["completion"] != "completed" || response["result"]["isError"] == true
    {
        return Err(refused("CUA_OPERATION_REFUSED"));
    }
    Ok(response["result"].take())
}

impl Worker {
    fn open(executable: &Path, state: &Path, target: Target, control:Control, binding:Binding<'_>, allowed:&dyn Fn()->bool) -> io::Result<Self> {
        let generation = crate::windows_tools::bundle::uuid().map_err(|_|refused("CUA_RANDOM_FAILURE"))?;
        let mut environment=BTreeMap::<OsString,OsString>::new();
        let foreground=cfg!(windows)&&matches!(binding,Binding::Workstation{foreground:true});
        if foreground{environment.insert("CUA_AGENT_BRIDGE_FOREGROUND".into(),"1".into());}

        #[cfg(windows)]
        let named=if let Binding::NamedDesktop(name)=&binding{
            environment.insert("CUA_AGENT_BRIDGE_NAMED_DESKTOP".into(),(*name).into());Some(*name)
        }else{None};

        for key in ["SystemRoot","WINDIR","DISPLAY","WAYLAND_DISPLAY","XAUTHORITY","XDG_RUNTIME_DIR","DBUS_SESSION_BUS_ADDRESS","LANG"] {
            if let Some(value)=std::env::var_os(key) {environment.insert(key.into(),value);}
        }
        if let Binding::X11(X11Binding{display,server_pid,birth,title,class,image,image_stamp})=binding {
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
        #[cfg(target_os="macos")]
        if let Binding::Mac(scope)=binding {
            environment.extend(scope.environment(target));
            environment.insert("CUA_AGENT_BRIDGE_MAC_INTERACTIVE".into(),if scope.interactive{"1"}else{"0"}.into());
            if scope.capture{environment.insert("CUA_AGENT_BRIDGE_MAC_CAPTURE_WINDOW".into(),format!("{}:{}",target.pid,target.window).into());}
            use std::os::unix::fs::OpenOptionsExt;
            let lease=state.join("mac-owner-lease");
            std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&lease)?;
            control.1.set(lease.clone()).map_err(|_|refused("CUA_MAC_LEASE_EXISTS"))?;
            environment.insert("CUA_AGENT_BRIDGE_MAC_LEASE".into(),lease.into_os_string());
            if scope.foreground{environment.insert("CUA_AGENT_BRIDGE_FOREGROUND".into(),"1".into());}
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
            #[cfg(windows)]
            let child=if let Some(desktop)=named {
                let named_arguments:Vec<OsString>=arguments.iter().map(OsString::from).collect();
                Box::new(crate::owned_children::OwnedChild::spawn_with_desktop(executable,&named_arguments,state,&environment,desktop)?) as Box<dyn StdioChild>
            }else{ContainedLauncher.launch(&StdioLaunch{executable,arguments:&arguments,cwd:state,environment:&environment})?};
            #[cfg(not(windows))]
            let child=ContainedLauncher.launch(&StdioLaunch{executable,arguments:&arguments,cwd:state,environment:&environment})?;
            state_guard.1=Some(child);
        }
        let process=control;
        let mut worker = Self { process,generation,next:0,target,selectors:BTreeMap::new(),drag_offer:None,strict_x11:matches!(binding,Binding::X11(_)),foreground,idle:None };
        let ready=worker.exchange("initialize", None, json!({"host_bundle_id":HOST,"configured_driver":{
            "claude_code_compatibility":false,"authorization":{"allowed_modes":["standard"],"compatibility_mode":"standard",
            "unrestricted_acknowledged":false,"max_session_ttl_seconds":60,"max_idle_ttl_seconds":30}}}),allowed)?;
        validate_ready(&ready)?;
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
        let budget=if self.strict_x11 && matches!(name,Some("get_window_state"|"click"|"press_key"|"scroll"|"drag"|"set_value")){Duration::from_millis(750)}else{Duration::from_secs(6)};
        let deadline=Instant::now()+budget;
        loop {
            if Instant::now()>=deadline{return Err(refused("CUA_TIMEOUT"));}
            let mut slot=self.process.0.lock().map_err(|_|refused("CUA_STATE_UNAVAILABLE"))?;
            if slot.0 || !allowed() {
                self.process.signal_drag_stop();
                slot.0=true;
                if let Some(process)=slot.1.as_mut(){process.close_stdin();}
                return Err(refused("CUA_REVOKED"));
            }
            if written==0 && matches!(name,Some("click"|"set_value"|"scroll"|"drag"|"press_key"|"type_text")) {slot.2=true;}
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
        worker_result(&response_bytes, &self.generation, id)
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
    pub(crate) fn workstation_effect(&mut self,selector:&str,effect:&WorkstationEffect,allowed:&dyn Fn()->bool)->io::Result<bool>{
        if let WorkstationEffect::Shared(effect)=effect{return self.effect(selector,effect,allowed);}
        if effect.foreground(){
            if !self.foreground{return Err(refused("CUA_FOREGROUND_APP_APPROVAL_REQUIRED"));}
            let mut args=json!({"pid":self.target.pid,"window_id":self.target.window,"delivery_mode":"foreground"});
            let point=|selector:&str,end:bool,args:&mut Value|->io::Result<()>{
                if let Some(selected)=self.selectors.get(selector).filter(|s|s.pointer){
                    args[if end{"agent_bridge_end_token"}else{"element_token"}]=json!(selected.token);
                }else{
                    let (x,y)=selector.split_once(',').ok_or_else(||refused("CUA_UNKNOWN_SELECTOR"))?;
                    let x=x.trim().parse::<i32>().map_err(|_|refused("CUA_COORDINATES_INVALID"))?;
                    let y=y.trim().parse::<i32>().map_err(|_|refused("CUA_COORDINATES_INVALID"))?;
                    args[if end{"agent_bridge_end"}else{"agent_bridge_point"}]=json!([x,y]);
                }
                Ok(())
            };
            let tool=match effect{
                WorkstationEffect::ForegroundPointer{kind,to,button,count,hold,dwell,wheel}=>{
                    point(selector,false,&mut args)?;
                    if let Some(to)=to{point(to,true,&mut args)?;}
                    args["agent_bridge_gesture"]=json!(kind);
                    args["button"]=json!(button);args["count"]=json!(count);
                    args["agent_bridge_hold"]=json!(hold);args["agent_bridge_dwell"]=json!(dwell);
                    if kind=="wheel"{args["agent_bridge_wheel"]=json!(wheel);}
                    "click"
                },
                WorkstationEffect::ForegroundKeys{keys,verbatim}=>{
                    let selected=self.selectors.get(selector).filter(|s|s.keys).ok_or_else(||refused("CUA_UNKNOWN_SELECTOR"))?;
                    args["element_token"]=json!(selected.token);args["text"]=json!(keys);args["literal"]=json!(verbatim);
                    "type_text"
                },
                _=>return Err(refused("CUA_SELECTOR_ACTION_UNSUPPORTED")),
            };
            self.selectors.clear();
            let reply=self.exchange("call",Some(tool),args,allowed)?;
            let receipt=&reply["structuredContent"];
            if receipt["route"]!="global_input"||receipt["effect"]!="unverifiable"
                ||receipt["summary"]!="Agent Bridge submitted approved foreground input"||receipt["delivery"]["mode"]!="foreground"{
                return Err(refused("CUA_FOREGROUND_RECEIPT"));
            }
            return Ok(false);
        }
        let selected=self.selectors.remove(selector).ok_or_else(||refused("CUA_UNKNOWN_SELECTOR"))?;
        let mut args=json!({"pid":self.target.pid,"window_id":self.target.window,"element_token":selected.token,"delivery_mode":"background"});
        let tool=match effect{
            WorkstationEffect::Insert(text) if selected.keys=>{args["text"]=json!(text);args["literal"]=json!(true);"type_text"},
            WorkstationEffect::ScrollTo(to) if selected.scroll=>{
                args["direction"]=json!(if to=="top"{"up"}else{"down"});
                args["agent_bridge_to"]=json!(to);"scroll"
            },
            _=>return Err(refused("CUA_SELECTOR_ACTION_UNSUPPORTED")),
        };
        let reply=self.exchange("call",Some(tool),args,allowed)?;
        let receipt=&reply["structuredContent"];
        if receipt["route"]!="accessibility"||receipt["summary"]!="Agent Bridge submitted one scoped semantic effect"
            ||!matches!(receipt["effect"].as_str(),Some("confirmed"|"unverifiable")){
            return Err(refused("CUA_EFFECT_UNVERIFIED"));
        }
        Ok(receipt["effect"]=="confirmed")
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
        #[cfg(target_os="macos")]
        {args["agent_bridge_deadline_ms"]=json!(UnixWorker::effect_deadline()?);}
        let tool=match effect {
            Effect::Invoke if selected.click=>"click",
            Effect::Edit(value) if selected.edit=>{args["value"]=json!(value);"set_value"},
            Effect::Scroll(direction) if selected.scroll=>{args["direction"]=json!(direction);"scroll"},
            _=>return Err(refused("CUA_SELECTOR_ACTION_UNSUPPORTED")),
        };
        let reply=self.exchange("call",Some(tool),args,allowed)?;
        let receipt=&reply["structuredContent"];
        let summary="Agent Bridge submitted one scoped semantic effect";
        if receipt["route"]!="accessibility" || receipt["summary"]!=summary || !matches!(receipt["effect"].as_str(),Some("confirmed"|"unverifiable")){
            return Err(refused("CUA_EFFECT_UNVERIFIED"));
        }
        let verified=receipt["effect"]=="confirmed";
        if cfg!(target_os="macos") &&
            (receipt["delivery"]["mode"]!="background" || (verified && !matches!(effect,Effect::Edit(_))))
        {return Err(refused("CUA_EFFECT_UNVERIFIED"));}
        Ok(verified)
    }
}

fn drag_offer(frame:&Value)->Option<DragOffer>{
    let offer:DragOffer=serde_json::from_value(frame.get("agent_bridge_drag_offer")?.clone()).ok()?;
    ((1..=0x3fff_ffff).contains(&offer.0) && offer.1.into_iter().all(|n|(1..=32768).contains(&n))).then_some(offer)
}

fn exact_frame(reply:&Value,target:Target)->io::Result<&Value>{
    let frame=&reply["structuredContent"];
    let id=frame["window_id"].as_u64().or_else(||frame["window_id"].as_str()?.parse().ok());
    if frame["pid"]!=target.pid.get() || id!=Some(target.window.get()) {return Err(refused("CUA_WINDOW_CHANGED"));}
    Ok(frame)
}
fn read_view(reply:&Value,target:Target,opts:&Options,selectors:&mut Selectors)->io::Result<View>{
    let frame=exact_frame(reply,target)?;
    let parts=reply["content"].as_array().ok_or_else(||refused("CUA_UNEXPECTED_CONTENT"))?;
    let mut png=None;
    for part in parts {
        if part["type"]=="text" { continue; }
        if !opts.screenshot || png.is_some() || part["type"]!="image" {return Err(refused("CUA_UNEXPECTED_CONTENT"));}
        png=Some(window_png(frame,part)?);
    }
    if opts.screenshot && png.is_none(){return Err(refused("CUA_WINDOW_IMAGE_UNAVAILABLE"));}
    let owned_windows=match frame.get("owned_windows"){
        None if cfg!(windows)=>return Err(refused("CUA_INVALID_OWNED_WINDOWS")),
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
            let named=frame["agent_bridge_named_desktop"]==true;
            let scroll=row["is_password"]!=true && (if named{offers("agent_bridge_named_scroll")}else{offers("scroll") || (role=="ScrollBar" && offers("set_value"))});
            let keys=if named{role=="Edit"&&row["is_password"]==false&&offers("agent_bridge_named_keys")}else{cfg!(windows)&&edit};
            let pointer=cfg!(windows)&&frame["agent_bridge_foreground_scope"]==true
                &&row["is_password"]!=true&&offers("agent_bridge_foreground_point");
            if let Some(token)=row["element_token"].as_str().filter(|token|(click||edit||scroll||keys||pointer)&&token.len()<=80){
                let selector=format!("cua:{}",elements.len());
                selectors.insert(selector.clone(),Selector{token:token.to_owned(),click,edit,scroll,keys,pointer});
                projected.insert("selector".into(),json!(selector));
                if pointer{projected.insert("foreground_point".into(),json!(true));}
                let actions=[("invoke",click),("click",click&&!named),("set_value",edit),("scroll",scroll),("send_keys",keys)];
                projected.insert("actions".into(),json!(actions.into_iter().filter_map(|(name,yes)|yes.then_some(name)).collect::<Vec<_>>()));
            }
        }
        // No opaque Cua tokens, password values, raw tool advice or sibling windows cross the bridge.
        elements.push(Value::Object(projected));
    }
    Ok(json!({"elements":elements,"truncated":frame["truncated"].as_bool().unwrap_or(true),
        "degraded":frame["degraded"]==true || frame["elements_complete"]==false, "foreground_scope":frame["agent_bridge_foreground_scope"]==true}))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_worker_contract() {
        let fixture = json!({
            "protocol_version":1, "generation":"fixture", "request_id":0,
            "ok":true, "completion":"completed",
            "result":{"ready":true, "pid":42, "host_bundle_id":"org.agentbridge.desktop",
                      "metadata":{"pid":42, "driver_version":"0.88.0", "contract_version":"0.12.0"}}
        });
        let check = |frame: &Value| {
            let ready = worker_result(&serde_json::to_vec(frame)?, "fixture", 0)?;
            validate_ready(&ready)
        };
        check(&fixture).unwrap();
        for version in ["0.84.0", "0.85.0", "0.85.1", "0.86.0", "0.87.0", "0.88.1", "0.89.0",
                        "0.88.0-rc.1", "0.88.0+other", ""] {
            let mut frame = fixture.clone();
            frame["result"]["metadata"]["driver_version"] = json!(version);
            assert_eq!(check(&frame).unwrap_err().to_string(), "CUA_HANDSHAKE_MISMATCH", "{version}");
        }
        for (driver, api) in [("0.85.0", "0.9.0"), ("0.85.1", "0.9.0"), ("0.86.0", "0.10.0")] {
            let mut frame = fixture.clone();
            frame["result"]["metadata"]["driver_version"] = json!(driver);
            frame["result"]["metadata"]["contract_version"] = json!(api);
            assert_eq!(check(&frame).unwrap_err().to_string(), "CUA_HANDSHAKE_MISMATCH", "{driver}/{api}");
        }
        for (path, value) in [
            ("/result/metadata/driver_version", Value::Null), ("/result/metadata/driver_version", json!(88)),
            ("/result/metadata/contract_version", Value::Null),
            ("/result/metadata/contract_version", json!("0.9.0")),
            ("/result/metadata/contract_version", json!("0.10.0")),
            ("/result/metadata/contract_version", json!("0.12.1")),
            ("/result/metadata/contract_version", json!("0.12.0+other")),
            ("/result/ready", json!(false)), ("/result/metadata/pid", json!(43)),
            ("/result/host_bundle_id", json!("org.example.other")),
        ] {
            let mut frame = fixture.clone();
            *frame.pointer_mut(path).unwrap() = value;
            assert_eq!(check(&frame).unwrap_err().to_string(), "CUA_HANDSHAKE_MISMATCH", "{path}");
        }
        for key in ["driver_version", "contract_version"] {
            let mut missing = fixture.clone();
            missing["result"]["metadata"].as_object_mut().unwrap().remove(key);
            assert_eq!(check(&missing).unwrap_err().to_string(), "CUA_HANDSHAKE_MISMATCH", "{key}");
        }
        let mut zero = fixture.clone();
        zero["result"]["pid"] = json!(0);
        zero["result"]["metadata"]["pid"] = json!(0);
        assert_eq!(check(&zero).unwrap_err().to_string(), "CUA_HANDSHAKE_MISMATCH");
        for (field, value) in [
            ("protocol_version", json!(2)), ("protocol_version", json!("1")),
            ("generation", json!("stale")), ("request_id", json!(1)),
            ("ok", json!(false)), ("completion", json!("pending")),
        ] {
            let mut frame = fixture.clone();
            frame[field] = value;
            assert_eq!(check(&frame).unwrap_err().to_string(), "CUA_OPERATION_REFUSED", "{field}");
        }
        let mut error = fixture;
        error["result"]["isError"] = json!(true);
        assert_eq!(check(&error).unwrap_err().to_string(), "CUA_OPERATION_REFUSED");
    }

    #[test]
    fn worker_revocation_closes_stdin_before_another_pipe_write() {
        use crate::operation_admission::OperationAdmission;
        use std::sync::atomic::{AtomicUsize,Ordering};
        struct Child {effects:OperationAdmission,writes:Arc<AtomicUsize>,closed:Arc<AtomicUsize>}
        impl StdioChild for Child {
            fn read_stdout(&mut self,_:&mut [u8])->io::Result<usize>{Err(io::ErrorKind::WouldBlock.into())}
            fn read_stderr(&mut self,_:&mut [u8])->io::Result<usize>{Err(io::ErrorKind::WouldBlock.into())}
            fn write_stdin(&mut self,bytes:&[u8])->io::Result<usize>{
                self.writes.fetch_add(1,Ordering::SeqCst);
                self.effects.close();
                Ok(bytes.len().min(1)) // request never completed
            }
            fn close_stdin(&mut self){self.closed.store(1,Ordering::SeqCst);}
            fn terminate(&mut self)->io::Result<()>{Ok(())}
            fn finish(&mut self)->io::Result<bool>{Ok(true)}
        }
        let effects=OperationAdmission::default();
        let writes=Arc::new(AtomicUsize::new(0));
        let closed=Arc::new(AtomicUsize::new(0));
        let control=Control::default();
        control.0.lock().unwrap().1=Some(Box::new(Child{effects:effects.clone(),writes:writes.clone(),closed:closed.clone()}));
        let mut worker=Worker{process:control.clone(),generation:"fixture".into(),next:0,
            target:Target{pid:3.try_into().unwrap(),window:4.try_into().unwrap()},selectors:BTreeMap::new(),
            drag_offer:None,strict_x11:false,foreground:false,idle:None};
        assert_eq!(worker.exchange("call",Some("click"),json!({}),&||effects.is_open()).unwrap_err().to_string(),"CUA_REVOKED");
        assert_eq!(writes.load(Ordering::SeqCst),1);
        assert_eq!(closed.load(Ordering::SeqCst),1);
        assert!(control.0.lock().unwrap().0);
    }

    #[test] fn mac_foreground_receipt_requires_the_hid_route_and_explicit_delivery(){
        let receipt=json!({"route":"global_input","delivery":{"mode":"foreground"},"effect":"unverifiable",
            "summary":"Agent Bridge dispatched one scoped foreground Mac effect"});
        assert!(mac_foreground_receipt(&receipt));
        for (path,value) in [("/route","synthetic_events"),("/delivery/mode","background"),
                             ("/effect","confirmed"),("/summary","unrelated")] {
            let mut other=receipt.clone();
            *other.pointer_mut(path).unwrap()=json!(value);
            assert!(!mac_foreground_receipt(&other));
        }
    }
    #[test] fn mac_tree_is_not_focus_only_and_never_accepts_a_foreign_window_or_stale_token(){
        let target=Target{pid:3.try_into().unwrap(),window:4.try_into().unwrap()};
        let row=|token:&str|json!({"role":"AXButton","name":"Save","element_token":token,"supports_invoke":true,"supports_set_value":false,"scroll_up":false,"scroll_down":false});
        let mut reply=json!({"content":[{"type":"text"}],"structuredContent":{"pid":3,"window_id":4,
            "agent_bridge_mac_tree":true,"truncated":false,"elements":[row("control:1"),row("control:2")]}});
        let mut selectors=Selectors::new();
        assert_eq!(mac_rows(&reply,target,2,&mut selectors).unwrap().0.len(),2);
        reply["structuredContent"]["window_id"]=json!(5);assert!(mac_rows(&reply,target,2,&mut selectors).is_err());
        reply["structuredContent"]["window_id"]=json!(4);reply["structuredContent"]["elements"][1]["element_token"]=json!("control:1");
        assert!(mac_rows(&reply,target,2,&mut selectors).is_err());
    }
    #[test] fn window_png_is_only_from_the_approved_non_composited_target(){
        let target=Target{pid:3.try_into().unwrap(),window:4.try_into().unwrap()};
        let opts=Options{tree:false,screenshot:true,interactive:false,maximum:1};
        let png="iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIHWP4z8DwHwAFgAI/ScLbtAAAAABJRU5ErkJggg==";
        let mut r=json!({"content":[{"type":"image","mimeType":"image/png","data":png}],"structuredContent":{
            "pid":3,"window_id":4,"owned_windows":[],"screenshot_mime_type":"image/png","screenshot_frame_valid":true,"screenshot_width":1,"screenshot_height":1}});
        let mut selectors=BTreeMap::new();
        assert_eq!(read_view(&r,target,&opts,&mut selectors).unwrap().png.unwrap(),(png.into(),1,1));
        r["structuredContent"]["screenshot_width"]=json!(2);
        assert!(read_view(&r,target,&opts,&mut selectors).is_err());
        r["structuredContent"]["screenshot_width"]=json!(1);
        r["structuredContent"]["screenshot_composited"]=json!(true);
        assert!(read_view(&r,target,&opts,&mut selectors).is_err());
    }
    #[test] fn named_window_projects_only_private_observed_actions(){
        let frame=json!({"agent_bridge_named_desktop":true,"elements":[
            {"role":"Edit","enabled":true,"is_password":false,"element_token":"first","actions":["set_value","agent_bridge_named_keys","agent_bridge_named_scroll"]},
            {"role":"Edit","enabled":true,"is_password":true,"element_token":"secret","actions":["agent_bridge_named_keys"]},
            {"role":"Button","enabled":true,"element_token":"button","actions":["invoke"]},
            {"role":"Edit","enabled":true,"is_password":false,"element_token":"other","actions":[]}]});
        let mut selectors=BTreeMap::new();
        let tree=project_tree(&frame,4,false,&mut selectors).unwrap();
        assert_eq!(tree["elements"][0]["actions"],json!(["set_value","scroll","send_keys"]));
        assert!(tree["elements"][1].get("selector").is_none());
        assert_eq!(tree["elements"][2]["actions"],json!(["invoke"]));
        assert!(tree["elements"][3].get("selector").is_none());
        assert_eq!(selectors.len(),2);
    }
    #[test] fn only_approved_window_and_projection(){
        let t=Target{pid:3.try_into().unwrap(),window:4.try_into().unwrap()};
        let mut reply=json!({"content":[{"type":"text","text":"ignored"}],"structuredContent":{
            "pid":3,"window_id":"4","owned_windows":[{"window_id":8}],"elements":[
                {"role":"Edit","label":"secret","value":"secret","agent_bridge_uia_name":"secret","element_token":"private","is_password":true,"enabled":true,"actions":["set_value","invoke"]},
                {"role":"MenuItem","label":"untrusted label","agent_bridge_uia_name":"command","element_token":"menu","enabled":true,"actions":["invoke"]},
                {"role":"MenuItem","label":"other","element_token":"toggle","enabled":true,"actions":["toggle"]},
                {"role":"ScrollBar","enabled":true,"element_token":"range","actions":["set_value"]},
                {"role":"Slider","enabled":true,"element_token":"slider","actions":["set_value"]}]}});
        let mut selectors=BTreeMap::new();
        let opts=Options{tree:true,screenshot:false,interactive:false,maximum:5};
        let view=read_view(&reply,t,&opts,&mut selectors).unwrap();
        assert_eq!(view.owned_windows,vec![8]);
        #[cfg(windows)]
        {
            let mut missing=reply.clone();
            missing["structuredContent"].as_object_mut().unwrap().remove("owned_windows");
            assert_eq!(read_view(&missing,t,&opts,&mut BTreeMap::new()).err().unwrap().to_string(),"CUA_INVALID_OWNED_WINDOWS");
        }
        assert_eq!(view.tree.unwrap()["elements"],json!([
            {"type":"Edit","isEnabled":true},{"type":"MenuItem","isEnabled":true,"name":"command","selector":"cua:1","actions":["invoke","click"]},{"type":"MenuItem","isEnabled":true},
            {"type":"ScrollBar","isEnabled":true,"selector":"cua:3","actions":["scroll"]},{"type":"Slider","isEnabled":true}]));
        assert_eq!(selectors,BTreeMap::from([("cua:1".into(),Selector{token:"menu".into(),click:true,edit:false,scroll:false,keys:false,pointer:false}),
            ("cua:3".into(),Selector{token:"range".into(),click:false,edit:false,scroll:true,keys:false,pointer:false})]));
        reply["structuredContent"]["window_id"]=json!(7);assert!(read_view(&reply,t,&opts,&mut BTreeMap::new()).is_err());
        reply["structuredContent"]["window_id"]=json!(4);reply["content"][0]["type"]=json!("image");
        assert!(read_view(&reply,t,&opts,&mut BTreeMap::new()).is_err());
    }
}

#[cfg(windows)]
pub(crate) struct NamedDesktopWorker {
    worker:Worker,
    _pins:Vec<std::fs::File>,
    _image:Image,
    _state:LocalState,
}
#[cfg(windows)]
impl NamedDesktopWorker{
    pub(crate) fn open(desktop:&str,target:Target,allowed:&dyn Fn()->bool)->io::Result<Self>{
        if !allowed(){return Err(refused("CUA_REVOKED"))}
        let exe=std::env::current_exe()?;
        let parent=exe.parent().ok_or_else(||refused("CUA_RESOURCE_PATH"))?;
        let portable=parent.join("cua-runtime");
        let workstation=parent.join("resources/automation/native/cua-runtime");
        let exists=|path:&Path|match std::fs::symlink_metadata(path){
            Ok(_)=>Ok(true),Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e),
        };
        let image_root=match(exists(&portable)?,exists(&workstation)?){
            (true,false)=>portable,(false,true)=>workstation,
            _=>return Err(refused("CUA_SINGLE_RUNTIME_REQUIRED")),
        };
        let image=Image::verify(&crate::windows_tools::bundle::ordinary(&image_root).map_err(|_|refused("CUA_RESOURCE_PATH"))?)?;
        let path=std::env::temp_dir().join(format!("agent-bridge-named-cua-{}",crate::windows_tools::bundle::uuid().map_err(|_|refused("CUA_RANDOM_FAILURE"))?));
        std::fs::create_dir(&path)?;
        let cleanup=LocalState(path.clone());
        let (state,pins)=crate::windows_tools::bundle::private_directory(&path).map_err(|_|refused("CUA_PRIVATE_STATE_REQUIRED"))?;
        let worker=Worker::open(&image.executable,&state,target,Control::default(),Binding::NamedDesktop(desktop),allowed)?;
        Ok(Self{worker,_pins:pins,_image:image,_state:cleanup})
    }
    pub(crate) fn snapshot(&mut self,options:&Options,allowed:&dyn Fn()->bool)->io::Result<View>{
        let target=self.worker.target;
        if !options.tree&&!options.screenshot {
            self.worker.bound_idle(Duration::from_secs(30))?;
            return Ok(View{tree:None,png:None,owned_windows:Vec::new(),drag_bounds:None});
        }
        let reply=self.worker.exchange("call",Some("get_window_state"),json!({"pid":target.pid,"window_id":target.window,
            "tree_format":"elements","include_accessibility_tree":options.tree,"include_screenshot":options.screenshot,
            "max_image_dimension":MAX_PNG_EDGE,"max_elements":options.maximum,"timeout_ms":1200}),allowed)?;
        let frame=&reply["structuredContent"];
        if frame["agent_bridge_named_desktop"]!=true{return Err(refused("CUA_NAMED_SCOPE_REQUIRED"))}
        let reduced=Options{tree:options.tree,interactive:options.interactive,maximum:options.maximum,
            screenshot:options.screenshot&&frame.get("screenshot_error").is_none()};
        let view=read_view(&reply,target,&reduced,&mut self.worker.selectors)?;
        if !view.owned_windows.is_empty(){return Err(refused("CUA_NAMED_WINDOW_HAS_POPUP"));}
        self.worker.bound_idle(Duration::from_secs(30))?;
        Ok(view)
    }
    pub(crate) fn effect(&mut self,selector:&str,effect:&Effect,allowed:&dyn Fn()->bool)->io::Result<bool>{
        self.worker.effect(selector,effect,allowed)
    }
    pub(crate) fn keys_or_scroll(&mut self,selector:Option<&str>,keys:Option<(&str,bool)>,
        direction:Option<&str>,to:Option<&str>,allowed:&dyn Fn()->bool)->io::Result<bool>{
        let target=self.worker.target;
        let mut args=json!({"pid":target.pid,"window_id":target.window,"delivery_mode":"background"});
        if let Some(selector)=selector{
            let sel=self.worker.selectors.remove(selector).ok_or_else(||refused("CUA_UNKNOWN_SELECTOR"))?;
            if if keys.is_some(){!sel.keys}else{!sel.scroll}{return Err(refused("CUA_SELECTOR_ACTION_UNSUPPORTED"));}
            args["element_token"]=json!(sel.token);
        }else if keys.is_some(){return Err(refused("CUA_UNKNOWN_SELECTOR"));}
        let (tool,summary)=if let Some((text,literal))=keys{
            args["text"]=json!(text);args["literal"]=json!(literal);
            ("type_text","Agent Bridge submitted scoped Edit keys")
        }else{
            args["direction"]=json!(direction.unwrap_or(if to==Some("top"){"up"}else{"down"}));
            if let Some(to)=to{args["agent_bridge_to"]=json!(to);}
            ("scroll","Agent Bridge submitted scoped window scroll")
        };
        let reply=self.worker.exchange("call",Some(tool),args,allowed)?;
        let receipt=&reply["structuredContent"];
        if receipt["route"]!="synthetic_events"||receipt["effect"]!="unverifiable"||receipt["summary"]!=summary{
            return Err(refused("CUA_NAMED_RECEIPT"));
        }
        Ok(false)
    }
}
