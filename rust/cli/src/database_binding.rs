//! The unified manifest pins and verifies the actual SQLite owner.
use crate::runtime::{RuntimeError,SharedCoreDatabase};
use agent_bridge_core::{CoreDatabase,physical_file_identity};
use serde_json::{json,Value};
use std::fs::File;
use std::path::{Path,PathBuf};
use std::sync::{Arc,Mutex};

pub(crate) struct DatabaseBinding {
    path:PathBuf,
    scope:Value,
    identity:String,
    #[cfg(not(any(target_os="linux",target_os="macos")))]
    file:File,
    #[cfg(any(target_os="linux",target_os="macos"))]
    file:agent_bridge_core::UnixDatabasePin,
    /// Proven SQLite owner. Kept so a router with no database slot still owns it.
    owner:std::sync::OnceLock<SharedCoreDatabase>,
    #[cfg(windows)]
    _parent:Mutex<agent_bridge_lifecycle::workspace_access::PinnedProjectDirectory>,
}
fn refuse()->RuntimeError {"DATABASE_AUTHORITY_CHANGED".into()}
impl DatabaseBinding {
    pub(crate) fn open(scope:&Value)->Result<Self,RuntimeError> {
        let path=PathBuf::from(scope["selected_path"].as_str().ok_or_else(refuse)?);
        if scope["present"]!=true || crate::gemini::scope_file(&path)?!=*scope {
            return Err(refuse());
        }
        #[cfg(windows)]
        let parent=agent_bridge_lifecycle::workspace_access::PinnedProjectDirectory::open(
            path.parent().ok_or_else(refuse)?)?;
        #[cfg(not(any(target_os="linux",target_os="macos")))]
        let file=open_pin(&path)?;
        #[cfg(not(any(target_os="linux",target_os="macos")))]
        let identity=physical_file_identity(&file)?;
        #[cfg(any(target_os="linux",target_os="macos"))]
        let file=agent_bridge_core::UnixDatabasePin::open(&path)?;
        #[cfg(any(target_os="linux",target_os="macos"))]
        let identity=file.identity()?;
        if crate::gemini::scope_file(&path)?!=*scope {return Err(refuse());}
        let bound=Self {path,scope:scope.clone(),identity,file,owner:std::sync::OnceLock::new(),
            #[cfg(windows)] _parent:Mutex::new(parent)};
        bound.verify()?;
        Ok(bound)
    }
    pub(crate) fn authority(&self)->Value {
        json!({"selected_file":self.scope,"opened_file_identity":self.identity})
    }
    pub(crate) fn verify(&self)->Result<(),RuntimeError> {
        if crate::gemini::scope_file(&self.path)?!=self.scope {return Err(refuse());}
        #[cfg(not(any(target_os="linux",target_os="macos")))]
        if physical_file_identity(&open_pin(&self.path)?)?!=self.identity
            || physical_file_identity(&self.file)?!=self.identity {
            return Err(refuse());
        }
        #[cfg(any(target_os="linux",target_os="macos"))]
        {
            let selected=&self.scope["file_identity"];
            if self.identity!=format!("unix:{}:{}",selected["device"],selected["inode"])
                || self.file.identity()?!=self.identity {return Err(refuse());}
            if let Some(owner)=self.owner.get() {self.verify_owner(owner)?;}
        }
        Ok(())
    }
    #[cfg(any(target_os="linux",target_os="macos"))]
    fn verify_owner(&self,owner:&SharedCoreDatabase)->Result<(),RuntimeError> {
        let mut core=owner.lock().map_err(|_|"CORE_UNAVAILABLE")?;
        if core.path()!=self.path {return Err(refuse());}
        core.bind_unix_pin(&self.file)?;
        Ok(())
    }
    pub(crate) fn acquire(&self,path:&Path,shared:Option<SharedCoreDatabase>)
        ->Result<SharedCoreDatabase,RuntimeError>
    {
        #[cfg(any(target_os="linux",target_os="macos"))]
        if path!=self.path {return Err(refuse());}
        if std::fs::canonicalize(path)?!=std::fs::canonicalize(&self.path)? {
            return Err(refuse());
        }
        self.verify()?;
        let owner=match shared.or_else(||self.proven_owner()) {
            Some(owner)=>owner,
            None=>Arc::new(Mutex::new(CoreDatabase::open_existing(path)?)),
        };
        #[cfg(not(any(target_os="linux",target_os="macos")))]
        {
            let mut core=owner.lock().map_err(|_|"CORE_UNAVAILABLE")?;
            if std::fs::canonicalize(core.path())?!=std::fs::canonicalize(&self.path)? {
                return Err(refuse());
            }
            core.bind_authority_file(&self.file)?;
        }
        #[cfg(any(target_os="linux",target_os="macos"))]
        {
            self.verify_owner(&owner)?;
            if !Arc::ptr_eq(self.owner.get_or_init(||owner.clone()),&owner) {
                return Err(refuse());
            }
        }
        self.verify()?;
        Ok(owner)
    }

    /// Compare `pin` with the configured file. Windows keeps a no-delete
    /// share. The caller handle is not adopted. Path text is not compared.
    /// `acquire` is the SQLite VFS proof and returns the owner to retain.
    pub(crate) fn guard_configured_pin(path:&Path,pin:&File)->Result<Self,RuntimeError> {
        let scope=crate::gemini::scope_file(path)?;
        let binding=Self::open(&scope)?;
        if physical_file_identity(pin)?!=binding.identity {return Err(refuse());}
        Ok(binding)
    }

    pub(crate) fn proven_owner(&self)->Option<SharedCoreDatabase> {self.owner.get().cloned()}

    /// Keep the connection already proven with `acquire`.
    pub(crate) fn retain(&mut self,owner:SharedCoreDatabase) {
        self.owner.get_or_init(||owner);
    }
}

#[cfg(not(any(target_os="linux",target_os="macos")))]
fn open_pin(path:&Path)->Result<File,RuntimeError> {
    let mut options=std::fs::OpenOptions::new(); options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0x00000001|0x00000002).custom_flags(0x00200000);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file=options.open(path)?;
    let metadata=file.metadata()?;
    if !metadata.is_file() {return Err(refuse());}
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes()&0x400!=0 {return Err(refuse());}
    }
    Ok(file)
}
