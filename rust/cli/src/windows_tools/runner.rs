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
    closed: AtomicBool, epoch: AtomicU64,
}
impl Runner {
    pub(super) fn new(resources: Arc<Resources>, root: &Path) -> Result<Self, RuntimeError> {
        let (root, pins) = bundle::private_directory(root)?;
        Ok(Self { resources,cua:std::sync::OnceLock::new(), root, _pins: pins, log: Mutex::new(()),active:Mutex::new(None),
            closed: AtomicBool::new(false), epoch: AtomicU64::new(1) })
    }
    pub(super) fn cua_tree(&self,pid:u32,hwnd:u64,limit:usize,interactive:bool,epoch:u64)->Result<Value,RuntimeError>{
        // Stock Cua 0.81.1 includes owned-dialog elements in a parent HWND
        // tree; no flag guarantees root-only traversal. Only our owned synthetic
        // fixture may exercise this transport, never an installed host.
        if !cfg!(all(test,feature="qualification")){return Err("CUA_STRICT_WINDOW_SCOPE_UNQUALIFIED".into());}
        self.admitted(epoch)?;
        let control=crate::cua_driver::Control::default();
        {
            let mut active=self.active.lock().map_err(|_|"CUA_STATE_UNAVAILABLE")?;
            self.admitted(epoch)?;
            if let Some(old)=active.replace(control.clone()){old.cancel()?;}
        }
        if self.cua.get().is_none(){
            let root=self.resources.root.parent().ok_or("CUA_RESOURCE_PATH")?.join("cua-runtime");
            let _=self.cua.set(crate::cua_driver::Image::verify(&root)?);
        }
        let target=crate::cua_driver::Target{pid:pid.try_into().map_err(|_|"CUA_TARGET_REQUIRED")?,
            window:hwnd.try_into().map_err(|_|"CUA_TARGET_REQUIRED")?};
        let id=bundle::uuid()?;self.record(json!({"id":id,"phase":"start","operation":"cua_tree"}))?;
        let result=self.cua.get().ok_or("CUA_RESOURCE_PATH")?.observe(&self.root,target,limit,interactive,control);
        self.record(json!({"id":id,"phase":"end","operation":"cua_tree","succeeded":result.is_ok()}))?;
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
        Ok(())
    }
}
