use super::bundle::{self, Resources};
use crate::runtime::RuntimeError;
use serde_json::{json, Value};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub(super) struct Runner {
    resources: Arc<Resources>, cua:std::sync::OnceLock<crate::cua_driver::Image>, pub root: PathBuf, _pins: Vec<File>,
    log: Mutex<()>, active:Mutex<Option<crate::cua_driver::Control>>,
    view: Mutex<Option<(String,crate::cua_driver::Worker)>>,
    closed: AtomicBool, epoch: AtomicU64,
}
impl Runner {
    pub(super) fn new(resources: Arc<Resources>, root: &Path) -> Result<Self, RuntimeError> {
        let (root, pins) = bundle::private_directory(root)?;
        Ok(Self { resources,cua:std::sync::OnceLock::new(), root, _pins: pins, log: Mutex::new(()),active:Mutex::new(None),
            closed: AtomicBool::new(false), epoch: AtomicU64::new(1),view:Mutex::new(None) })
    }
    pub(super) fn cua_view(&self,scope:&super::provider::InteractiveApp,options:&crate::cua_driver::Options,epoch:u64,allowed:&dyn Fn()->bool)->Result<(crate::cua_driver::View,crate::cua_driver::Worker),RuntimeError>{
        self.admitted(epoch)?;
        self.view.lock().map_err(|_|"CUA_STATE_UNAVAILABLE")?.take();
        let control=crate::cua_driver::Control::default();
        {
            let mut active=self.active.lock().map_err(|_|"CUA_STATE_UNAVAILABLE")?;
            self.admitted(epoch)?;
            if let Some(old)=active.replace(control.clone()){old.cancel()?;}
        }
        if self.cua.get().is_none(){
            let root=self.resources.root.join("cua-runtime");
            let _=self.cua.set(crate::cua_driver::Image::verify(&root)?);
        }
        let target=scope.target;
        let id=bundle::uuid()?;self.record(json!({"id":id,"phase":"start","operation":"cua_view"}))?;
        let result=self.cua.get().ok_or("CUA_RESOURCE_PATH")?.observe(&self.root,target,options,control,scope.foreground,&||self.admitted(epoch).is_ok() && allowed());
        self.record(json!({"id":id,"phase":"end","operation":"cua_view","succeeded":result.is_ok()}))?;
        self.admitted(epoch)?;
        Ok(result?)
    }
    pub(super) fn remember(&self,id:&str,mut worker:crate::cua_driver::Worker,epoch:u64)->Result<(),RuntimeError>{
        let mut slot=self.view.lock().map_err(|_|"CUA_STATE_UNAVAILABLE")?;
        self.admitted(epoch)?;
        worker.bound_idle(std::time::Duration::from_secs(30))?;
        *slot=Some((id.to_owned(),worker));Ok(())
    }
    pub(super) fn effect(&self,id:&str,selector:&str,effect:&crate::cua_driver::WorkstationEffect,epoch:u64,allowed:&dyn Fn()->bool)->Result<bool,RuntimeError>{
        let mut worker={
            let mut slot=self.view.lock().map_err(|_|"CUA_STATE_UNAVAILABLE")?;
            self.admitted(epoch)?;
            if slot.as_ref().is_none_or(|(view_id,_)|view_id!=id){return Err("CUA_VIEW_EXPIRED".into());}
            slot.take().ok_or("CUA_VIEW_EXPIRED")?.1
        };
        use crate::cua_driver::{Effect,WorkstationEffect::*};
        let operation=match effect{
            Shared(Effect::Edit(_))=>"cua_edit",Shared(Effect::Invoke)=>"cua_invoke",
            Shared(Effect::Scroll(_))|ScrollTo(_)=>"cua_scroll",
            Shared(Effect::Drag(..))=>"cua_window_drag",Insert(_)=>"cua_literal_insert",
            ForegroundPointer{..}=>"cua_foreground_pointer",ForegroundKeys{..}=>"cua_foreground_keys",
        };
        let trace=bundle::uuid()?;
        self.record(json!({"id":trace,"phase":"start","operation":operation}))?;
        let result=worker.workstation_effect(selector,effect,&||self.admitted(epoch).is_ok() && allowed());
        self.record(json!({"id":trace,"phase":"end","operation":operation,"confirmed":matches!(result,Ok(true))}))?;
        self.admitted(epoch)?;
        Ok(result?)
    }
    pub(super) fn epoch(&self) -> u64 { self.epoch.load(Ordering::Acquire) }
    pub(super) fn admitted(&self, epoch: u64) -> Result<(), RuntimeError> {
        if self.closed.load(Ordering::Acquire) || epoch != self.epoch() { Err("UI_PROVIDER_REVOKED".into()) } else { Ok(()) }
    }
    fn record(&self, value: Value) -> Result<(), RuntimeError> {
        let _log = self.log.lock().map_err(|_| "UI_DIAGNOSTIC_UNAVAILABLE")?;
        let path = self.root.join("diagnostics.jsonl");
        if path.exists() {
            bundle::check_physical(&path)?;
            if std::fs::metadata(&path)?.len() > 1024 * 1024 {
                let previous = self.root.join("diagnostics.previous.jsonl");
                if previous.exists() { bundle::check_physical(&previous)?; std::fs::remove_file(&previous)?; }
                std::fs::rename(&path, previous)?;
            }
        }
        let mut options = OpenOptions::new(); options.create(true).append(true);
        #[cfg(windows)] { use std::os::windows::fs::OpenOptionsExt; options.share_mode(1).custom_flags(0x00200000); }
        let mut file = options.open(&path)?;
        if !file.metadata()?.is_file() { return Err("UI_DIAGNOSTIC_TYPE_INVALID".into()); }
        writeln!(file, "{value}")?; file.flush()?; Ok(())
    }
    pub(super) fn close(&self, final_close: bool) -> Result<(), RuntimeError> {
        if final_close { self.closed.store(true, Ordering::Release); }
        self.epoch.fetch_add(1, Ordering::AcqRel);
        if let Some(control)=self.active.lock().unwrap_or_else(|e|e.into_inner()).take(){control.cancel()?;}
        self.view.lock().map_err(|_|"CUA_STATE_UNAVAILABLE")?.take();
        Ok(())
    }
}
