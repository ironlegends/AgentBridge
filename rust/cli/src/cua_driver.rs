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
const LIMIT: u64 = 2 * 1024 * 1024;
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
        const FILES:&[(&str,&str)]=&[("cua-driver.exe","f7f26df9753d20ecec0f606a895db9055110ad4a8b73d5667d2ac96f1b81d1c7"),
                                 ("cua-driver-uia.exe","d0b1812ef18b8216fc840f5c387eb450add40758a5c09884b5737be221e1746b")];
        #[cfg(all(target_os="linux",target_arch="x86_64"))]
        const FILES:&[(&str,&str)]=&[("cua-driver","583e9f3eb54a9b8bb583fbfab919dd27fb008dff38aa2e6529479fef2c6fc6ce")];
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
    pub(crate) fn observe(&self,state:&Path,target:Target,limit:usize,interactive:bool,control:Control,allowed:&dyn Fn()->bool)->io::Result<(Value,Worker)>{
        let mut worker=Worker::open(&self.executable,state,target,control,allowed)?;
        Ok((worker.tree(limit,interactive,allowed)?,worker))
    }
}
/// Shared with the provider before spawning. Revocation serializes only with a
/// single nonblocking pipe operation, not an entire observation or action.
#[derive(Clone,Default)]
pub(crate) struct Control(Arc<Mutex<(bool,Option<Box<dyn StdioChild>>,bool)>>);
impl Control {
    pub(crate) fn cancel(&self)->io::Result<()>{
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
    selectors: BTreeMap<String,(String,bool,bool)>,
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
    fn open(executable: &Path, state: &Path, target: Target, control:Control, allowed:&dyn Fn()->bool) -> io::Result<Self> {
        let generation = crate::windows_tools::bundle::uuid().map_err(|_|refused("CUA_RANDOM_FAILURE"))?;
        let mut environment=BTreeMap::<OsString,OsString>::new();
        for key in ["SystemRoot","WINDIR","DISPLAY","WAYLAND_DISPLAY","XAUTHORITY","XDG_RUNTIME_DIR","DBUS_SESSION_BUS_ADDRESS","LANG"] {
            if let Some(value)=std::env::var_os(key) {environment.insert(key.into(),value);}
        }
        for key in ["APPDATA","LOCALAPPDATA","HOME","XDG_CONFIG_HOME","XDG_STATE_HOME","TMP","TEMP","TMPDIR"] {environment.insert(key.into(),state.into());}
        for (key,val) in [("DO_NOT_TRACK","1"),("CUA_DRIVER_RS_DISABLE_A11Y_ADVERTISE","1"),("CUA_DRIVER_RS_TELEMETRY_ENABLED","false"),("CUA_TELEMETRY","0"),("CUA_DRIVER_DISABLE_RUN_SCRIPT","1"),("CUA_AGENT_BRIDGE_SEMANTIC_ONLY","1")] {
            environment.insert(key.into(),val.into());
        }
        let arguments=["__private-worker".into(),"--generation".into(),generation.clone()];
        {
            let mut state_guard=control.0.lock().map_err(|_|refused("CUA_STATE_UNAVAILABLE"))?;
            if state_guard.0 || state_guard.1.is_some() || !allowed(){return Err(refused("CUA_REVOKED"));}
            state_guard.1=Some(ContainedLauncher.launch(&StdioLaunch{executable,arguments:&arguments,cwd:state,environment:&environment})?);
        }
        let process=control;
        let mut worker = Self { process,generation,next:0,target,selectors:BTreeMap::new(),idle:None };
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
        let mut chunk=[0;8192];let deadline=Instant::now()+Duration::from_secs(6);
        loop {
            if Instant::now()>=deadline{return Err(refused("CUA_TIMEOUT"));}
            let mut slot=self.process.0.lock().map_err(|_|refused("CUA_STATE_UNAVAILABLE"))?;
            if slot.0 || !allowed() {return Err(refused("CUA_REVOKED"));}
            if written==0 && matches!(name,Some("click"|"set_value")) {slot.2=true;}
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
    fn tree(&mut self, maximum: usize,interactive:bool,allowed:&dyn Fn()->bool) -> io::Result<Value> {
        let target=self.target;
        if !(1..=200).contains(&maximum) {return Err(refused("CUA_ELEMENT_LIMIT"));}
        let reply=self.exchange("call",Some("get_window_state"),json!({"pid":target.pid,"window_id":target.window,
            "tree_format":"elements","include_screenshot":false,"max_elements":maximum,"timeout_ms":1200}),allowed)?;
        project_tree(&reply,target,maximum,interactive,&mut self.selectors)
    }
    pub(crate) fn bound_idle(&mut self,ttl:Duration)->io::Result<()> {
        let (wake,wait)=std::sync::mpsc::channel();
        let control=self.process.clone();
        let reaper=std::thread::Builder::new().name("cua-idle".into()).spawn(move||{
            if wait.recv_timeout(ttl)==Err(std::sync::mpsc::RecvTimeoutError::Timeout){let _=control.cancel();}
        })?;
        self.idle=Some((wake,reaper));Ok(())
    }
    pub(crate) fn effect(&mut self, selector:&str, value:Option<&str>, allowed:&dyn Fn()->bool)->io::Result<bool>{
        let (token,click,edit)=self.selectors.remove(selector).ok_or_else(||refused("CUA_UNKNOWN_SELECTOR"))?;
        if !if value.is_some(){edit}else{click} {return Err(refused("CUA_SELECTOR_ACTION_UNSUPPORTED"));}
        let mut args=json!({"pid":self.target.pid,"window_id":self.target.window,"element_token":token,"delivery_mode":"background"});
        let tool=if let Some(value)=value{args["value"]=json!(value);"set_value"}else{"click"};
        let reply=self.exchange("call",Some(tool),args,allowed)?;
        let receipt=&reply["structuredContent"];
        if receipt["route"]!="accessibility" || receipt["summary"]!="Agent Bridge submitted one scoped semantic effect" || !matches!(receipt["effect"].as_str(),Some("confirmed"|"unverifiable")){
            return Err(refused("CUA_EFFECT_UNVERIFIED"));
        }
        Ok(receipt["effect"]=="confirmed")
    }
}

fn project_tree(reply:&Value,target:Target,maximum:usize,interactive:bool,selectors:&mut BTreeMap<String,(String,bool,bool)>)->io::Result<Value>{
    if reply["content"].as_array().is_none_or(|parts| parts.iter().any(|part|part["type"]!="text")) {
        return Err(refused("CUA_UNEXPECTED_CONTENT"));
    }
    let frame=&reply["structuredContent"];
    let id=frame["window_id"].as_u64().or_else(||frame["window_id"].as_str()?.parse().ok());
    if frame["pid"]!=target.pid.get() || id!=Some(target.window.get()) {
        return Err(refused("CUA_WINDOW_CHANGED"));
    }
    let rows=frame["elements"].as_array().filter(|rows|rows.len()<=maximum).ok_or_else(||refused("CUA_ELEMENT_LIMIT"))?;
    let mut elements=Vec::with_capacity(rows.len());
    for row in rows {
        let actions=row["actions"].as_array();
        if interactive && !actions.is_some_and(|a|!a.is_empty()){continue;}
        let mut projected=serde_json::Map::new();
        for (source,dest) in [("role","type"),("label","name"),("automation_id","automationId"),("enabled","isEnabled")] {
            if source=="label" && row["is_password"]!=false {continue;}
            if let Some(value)=row.get(source){if value.is_string()||value.is_boolean(){ projected.insert(dest.into(),value.clone());}}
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
            if let Some(token)=row["element_token"].as_str().filter(|token|(click||edit)&&token.len()<=80){
                let selector=format!("cua:{}",elements.len());
                selectors.insert(selector.clone(),(token.to_owned(),click,edit));
                projected.insert("selector".into(),json!(selector));
            }
        }
        // No opaque Cua tokens, password values, raw tool advice or sibling windows cross the bridge.
        elements.push(Value::Object(projected));
    }
    let owned_windows=match frame.get("owned_windows"){
        None=>Vec::new(),
        Some(rows)=>rows.as_array().filter(|rows|rows.len()<=200).ok_or_else(||refused("CUA_INVALID_OWNED_WINDOWS"))?
            .iter().map(|row|row["window_id"].as_u64().filter(|id|*id>0).ok_or_else(||refused("CUA_INVALID_OWNED_WINDOWS")))
            .collect::<io::Result<Vec<_>>>()?,
    };
    Ok(json!({"elements":elements,"truncated":frame["truncated"].as_bool().unwrap_or(true),
        "degraded":frame["degraded"]==true || frame["elements_complete"]==false,"owned_windows":owned_windows}))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn only_approved_window_and_projection(){
        let t=Target{pid:3.try_into().unwrap(),window:4.try_into().unwrap()};
        let mut reply=json!({"content":[{"type":"text","text":"ignored"}],"structuredContent":{
            "pid":3,"window_id":"4","elements":[
                {"role":"Edit","label":"secret","value":"secret","element_token":"private","is_password":true,"enabled":true,"actions":["set_value","invoke"]},
                {"role":"MenuItem","label":"command","element_token":"menu","enabled":true,"actions":["invoke"]},
                {"role":"MenuItem","label":"other","element_token":"toggle","enabled":true,"actions":["toggle"]}]}});
        let mut selectors=BTreeMap::new();
        assert_eq!(project_tree(&reply,t,3,false,&mut selectors).unwrap()["elements"],json!([
            {"type":"Edit","isEnabled":true},{"type":"MenuItem","isEnabled":true,"selector":"cua:1"},{"type":"MenuItem","isEnabled":true}]));
        assert_eq!(selectors,BTreeMap::from([("cua:1".into(),("menu".into(),true,false))]));
        reply["structuredContent"]["window_id"]=json!(7);assert!(project_tree(&reply,t,3,false,&mut BTreeMap::new()).is_err());
        reply["structuredContent"]["window_id"]=json!(4);reply["content"][0]["type"]=json!("image");
        assert!(project_tree(&reply,t,3,false,&mut BTreeMap::new()).is_err());
    }
}
