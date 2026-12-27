//! Instance-scoped, bounded, single-use file observations and mutations.
//! cap-std directory handles only. Portable locking serializes this instance,
//! not external processes: no global cross-process compare-and-swap is claimed.

use super::*;
use std::io::Write;
use std::collections::{HashMap, VecDeque};

const OBS_TTL: Duration = Duration::from_secs(300);
const MAX_OBS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Identity { volume: u64, number: u128 }

#[derive(Debug)]
struct Snapshot { identity: Identity, data: Vec<u8>, hash: [u8;32], mode: u32 }

impl Snapshot {
    fn new(identity: Identity, data: Vec<u8>, mode: u32) -> Self {
        let mut hash=[0u8;32];
        hash.copy_from_slice(&Sha256::digest(&data));
        Self { identity, data, hash, mode }
    }
}
#[derive(Debug)]
struct Observation { path: String, identity: Identity, hash: [u8;32], len: usize, expires: Instant }
impl Observation {
    fn agrees(&self, snapshot: &Snapshot) -> bool {
        self.identity == snapshot.identity && self.hash == snapshot.hash && self.len == snapshot.data.len()
    }
}

pub(super) struct ObservationStore {
    records: HashMap<String, Observation>,
    order: VecDeque<String>,
}
impl ObservationStore {
    pub(super) fn new() -> Self {
        Self { records: HashMap::new(), order: VecDeque::new() }
    }
    pub(super) fn prune(&mut self) {
        let now = Instant::now();
        while let Some(first) = self.order.front() {
            let expired = self.records.get(first).map_or(true, |v| v.expires <= now);
            if !expired && self.records.len() <= MAX_OBS { break; }
            if let Some(id) = self.order.pop_front() { self.records.remove(&id); }
        }
    }
    fn issue(&mut self, path: String, snapshot: &Snapshot) -> String {
        self.prune();
        while self.records.len() >= MAX_OBS {
            if let Some(id) = self.order.pop_front() { self.records.remove(&id); }
            else { break; }
        }
        let id = Uuid::new_v4().to_string();
        self.records.insert(id.clone(), Observation {
            path, identity: snapshot.identity, hash: snapshot.hash,
            len: snapshot.data.len(), expires: Instant::now() + OBS_TTL,
        });
        self.order.push_back(id.clone());
        id
    }
    fn consume(&mut self, raw: &str, path: &str) -> Result<Observation> {
        let key = Uuid::parse_str(raw)
            .map_err(|_| DesktopError::new("INVALID_OBSERVATION","Observation must be a UUID"))?
            .to_string();
        self.prune();
        let token = self.records.remove(&key)
            .ok_or_else(|| DesktopError::new("OBSERVATION_UNAVAILABLE",
                "Observation unknown, expired, consumed or issued by another instance"))?;
        self.order.retain(|id| id != &key);
        if token.path != path {
            return Err(DesktopError::new("OBSERVATION_PATH_MISMATCH",
                "Observation was issued for another relative path"));
        }
        if token.expires <= Instant::now() {
            return Err(DesktopError::new("OBSERVATION_EXPIRED","Observation expired"));
        }
        Ok(token)
    }
}

fn optional_observation<'a>(a: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>> {
    match a.get(key) {
        None => Ok(None),
        Some(Value::String(s)) if s.len() <= 64 && !s.is_empty() => Ok(Some(s)),
        _ => Err(DesktopError::new("INVALID_OBSERVATION","Expected UUID string")),
    }
}
fn required_observation<'a>(a: &'a Map<String, Value>, key: &str) -> Result<&'a str> {
    optional_observation(a,key)?.ok_or_else(|| DesktopError::new(
        "OBSERVATION_REQUIRED", format!("{key} must come from a fresh desktop_read_file")))
}
fn stale(why: &str) -> DesktopError { DesktopError::new("STALE_OBSERVATION",why) }
fn uncertain(why: impl Into<String>) -> DesktopError {
    DesktopError::new("UNCERTAIN_RESULT",
        format!("{}; do not retry automatically; inspect both paths first",why.into()))
}
fn check(token: &Observation, current: &Snapshot) -> Result<()> {
    if token.agrees(current) { Ok(()) } else {
        Err(stale("Identity, length, or SHA-256 differs from the consumed observation"))
    }
}

#[cfg(unix)]
pub(super) fn identity(file: &File, links: u64) -> Result<Identity> {
    use cap_std::fs::MetadataExt;
    let md=file.metadata()?;
    if md.nlink()!=links { return Err(DesktopError::new("UNSAFE_HARD_LINK","Unexpected link count")); }
    Ok(Identity { volume:md.dev(),number:u128::from(md.ino()) })
}

#[cfg(windows)]
pub(super) fn identity(file: &File, links: u64) -> Result<Identity> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION,FILE_ID_INFO,FileIdInfo,
        GetFileInformationByHandle,GetFileInformationByHandleEx,
    };
    let handle=file.as_raw_handle();
    let mut basic=BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: borrowed live file HANDLE and an ABI-matching, initialized output.
    if unsafe { GetFileInformationByHandle(handle,&mut basic) } == 0 {
        return Err(DesktopError::new("IDENTITY_UNAVAILABLE",io::Error::last_os_error().to_string()));
    }
    if u64::from(basic.nNumberOfLinks)!=links {
        return Err(DesktopError::new("UNSAFE_HARD_LINK","Unexpected link count"));
    }
    let mut extended=FILE_ID_INFO::default();
    // SAFETY: initialized output pointer, exact structure size; handle remains live.
    let success=unsafe { GetFileInformationByHandleEx(handle,FileIdInfo,
        &mut extended as *mut _ as *mut std::ffi::c_void,
        std::mem::size_of::<FILE_ID_INFO>() as u32) };
    if success!=0 {
        let number=u128::from_le_bytes(extended.FileId.Identifier);
        if number==0 { return Err(DesktopError::new("IDENTITY_UNAVAILABLE","Zero file ID")); }
        return Ok(Identity { volume:extended.VolumeSerialNumber,number });
    }
    let failure=io::Error::last_os_error();
    if !matches!(failure.raw_os_error(),Some(50)|Some(87)) {
        return Err(DesktopError::new("IDENTITY_UNAVAILABLE",failure.to_string()));
    }
    // Conservative legacy fallback for volumes without 128-bit FileIdInfo.
    let n=(u64::from(basic.nFileIndexHigh)<<32)|u64::from(basic.nFileIndexLow);
    if n==0 { return Err(DesktopError::new("IDENTITY_UNAVAILABLE","Zero legacy file index")); }
    Ok(Identity { volume:u64::from(basic.dwVolumeSerialNumber),number:u128::from(n) })
}
#[cfg(not(any(unix,windows)))]
pub(super) fn identity(_file:&File,_links:u64)->Result<Identity>{
    Err(DesktopError::new("UNSUPPORTED_PLATFORM","Windows/Unix only"))
}

#[cfg(unix)]
pub(super) fn dir_identity(dir:&Dir)->Result<Identity>{
    use cap_std::fs::MetadataExt;
    let md=dir.dir_metadata()?;
    ensure_directory(&md)?;
    Ok(Identity { volume:md.dev(),number:u128::from(md.ino()) })
}
#[cfg(windows)]
pub(super) fn dir_identity(dir:&Dir)->Result<Identity>{
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ID_INFO,FileIdInfo,GetFileInformationByHandleEx,
    };
    let mut value=FILE_ID_INFO::default();
    // SAFETY: borrowed directory HANDLE, initialized output, matching Win32 ABI.
    let ok=unsafe { GetFileInformationByHandleEx(dir.as_raw_handle(),FileIdInfo,
        &mut value as *mut _ as *mut std::ffi::c_void,
        std::mem::size_of::<FILE_ID_INFO>() as u32) };
    if ok==0 { return Err(DesktopError::new("IDENTITY_UNAVAILABLE",
        "Cannot identify parent directory; mutation refused")); }
    let number=u128::from_le_bytes(value.FileId.Identifier);
    if number==0 { return Err(DesktopError::new("IDENTITY_UNAVAILABLE","Zero directory ID")); }
    Ok(Identity { volume:value.VolumeSerialNumber,number })
}
#[cfg(not(any(unix,windows)))]
pub(super) fn dir_identity(_dir:&Dir)->Result<Identity>{
    Err(DesktopError::new("UNSUPPORTED_PLATFORM","Windows/Unix only"))
}

pub(super) fn ensure_single_hard_link(file: &File) -> Result<()> {
    file_kind(&file.metadata()?, 1)?;
    identity(file, 1).map(|_| ())
}

pub(super) fn same_volume(left: &Dir, right: &Dir) -> Result<bool> {
    Ok(dir_identity(left)?.volume == dir_identity(right)?.volume)
}

fn file_kind(md:&Metadata,links:u64)->Result<()> {
    if !md.is_file() || md.is_symlink() || is_reparse(md) {
        return Err(DesktopError::new("UNSAFE_FILE","Linked, reparse, or non-regular file"));
    }
    #[cfg(unix)] {
        use cap_std::fs::MetadataExt;
        if md.nlink()!=links { return Err(DesktopError::new("UNSAFE_HARD_LINK","Unexpected link count")); }
    }
    #[cfg(not(unix))] let _=links;
    Ok(())
}

#[cfg(unix)]
fn restore_mode(md: &Metadata) -> u32 {
    use cap_std::fs::PermissionsExt;
    md.permissions().mode() & 0o7777
}
#[cfg(not(unix))]
fn restore_mode(md: &Metadata) -> u32 {
    u32::from(md.permissions().readonly())
}

fn snapshot(parent:&Dir,name:&str,links:u64)->Result<Snapshot>{
    snapshot_bounded(parent, name, links, MAX_FILE_BYTES, true)
}

// The Git restore adapter uses these same no-follow, single-link and identity
// checks for regular binary as well as text blobs. The existing tool limits
// and UTF-8 contract remain unchanged.
fn snapshot_bounded(parent:&Dir,name:&str,links:u64,limit:usize,text_only:bool)->Result<Snapshot>{
    validate_segment(name)?;
    let before=parent.symlink_metadata(name)?;
    file_kind(&before,links)?;
    if before.len()>limit as u64 {
        return Err(DesktopError::new("FILE_LIMIT_EXCEEDED","File exceeds the operation byte limit"));
    }
    let mut options=OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    let mut file=parent.open_with(name,&options)?;
    let opened=file.metadata()?;
    file_kind(&opened,links)?;
    if !same_file(&before,&opened) || restore_mode(&before)!=restore_mode(&opened) { return Err(stale("File changed during open")); }
    let file_key=identity(&file,links)?;
    let mut data=Vec::new();
    (&mut file).take((limit+1) as u64).read_to_end(&mut data)?;
    if data.len()>limit { return Err(DesktopError::new("FILE_LIMIT_EXCEEDED","File grew")); }
    let after=file.metadata()?;
    file_kind(&after,links)?;
    if !same_file(&opened,&after) || restore_mode(&opened)!=restore_mode(&after) || after.len()!=data.len() as u64 {
        return Err(stale("File changed during read"));
    }
    let by_path=parent.symlink_metadata(name)?;
    file_kind(&by_path,links)?;
    if !same_file(&after,&by_path) || restore_mode(&after)!=restore_mode(&by_path) { return Err(stale("Path changed during read")); }
    let verified=parent.open_with(name,&options)?;
    if identity(&verified,links)?!=file_key || restore_mode(&verified.metadata()?)!=restore_mode(&after) { return Err(stale("Path identity changed")); }
    if text_only && (data.contains(&0) || std::str::from_utf8(&data).is_err()) {
        return Err(DesktopError::new("TEXT_UTF8_REQUIRED","UTF-8 text without NUL required"));
    }
    Ok(Snapshot::new(file_key,data,restore_mode(&after)))
}

/// Read-only helper reused by search; rejects Windows and Unix hard-links.
pub(super) fn verified_contents(parent: &Dir, name: &str) -> Result<Vec<u8>> {
    Ok(snapshot(parent,name,1)?.data)
}

/// Efficient metadata-only file screening for listings and file-info queries.
/// Uses handle identity rather than assuming Windows Metadata exposes nlink.
pub(super) fn verify_regular_entry(parent: &Dir, name: &str) -> Result<()> {
    validate_segment(name)?;
    let before=parent.symlink_metadata(name)?;
    file_kind(&before,1)?;
    let mut options=OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    let file=parent.open_with(name,&options)?;
    let opened=file.metadata()?;
    file_kind(&opened,1)?;
    if !same_file(&before,&opened) {
        return Err(stale("Entry changed while opening for metadata verification"));
    }
    let _key=identity(&file,1)?;
    Ok(())
}

pub(super) fn is_absent(parent:&Dir,name:&str)->Result<bool>{
    match parent.symlink_metadata(name) {
        Ok(_)=>Ok(false),
        Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(true),
        Err(e)=>Err(e.into()),
    }
}

#[cfg(unix)]
fn sync_directory(dir:&Dir)->Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // On Linux, cap-std opens Dir handles with O_PATH, which returns EBADF on
    // fsync(). Reopen "." relative to the pinned Dir handle with O_RDONLY |
    // O_DIRECTORY | O_CLOEXEC so fsync operates on a real directory descriptor.
    let handle = dir.try_clone()?.into_std_file();
    let raw = unsafe {
        libc::openat(
            handle.as_raw_fd(),
            b".\0".as_ptr().cast(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let real_dir = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw) });
    real_dir.sync_all()?;
    Ok(())
}
#[cfg(not(unix))]
fn sync_directory(_dir:&Dir)->Result<()> {
    // Windows directory handles do not reliably support FlushFileBuffers.
    Ok(())
}

struct Staged<'a>{ parent:&'a Dir,name:String,armed:bool }
impl<'a> Staged<'a>{
    fn new(parent:&'a Dir,data:&[u8])->Result<Self>{
        Self::new_bounded(parent,data,MAX_FILE_BYTES,None)
    }
    fn new_bounded(parent:&'a Dir,data:&[u8],limit:usize,executable:Option<bool>)->Result<Self>{
        if data.len()>limit { return Err(DesktopError::new("FILE_LIMIT_EXCEEDED","Output too large")); }
        let name=format!("{}{}",TEMP_PREFIX,Uuid::new_v4());
        let mut options=OpenOptions::new();
        options.write(true).create_new(true).follow(FollowSymlinks::No);
        #[cfg(unix)]{
            use cap_std::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file=parent.open_with(&name,&options)?;
        let staged=Self { parent,name,armed:true };
        let result=file.write_all(data).and_then(|()| {
            #[cfg(unix)]
            if let Some(executable)=executable {
                use cap_std::fs::PermissionsExt;
                file.set_permissions(cap_std::fs::Permissions::from_mode(if executable {0o755} else {0o644}))?;
            }
            #[cfg(not(unix))]
            let _=executable;
            file.sync_all()
        });
        drop(file);
        result?;
        Ok(staged)
    }
    fn disarm(&mut self){self.armed=false;}
    fn cleanup(&mut self)->Result<()> {
        if self.armed { self.parent.remove_file(&self.name)?;self.disarm(); }
        Ok(())
    }
}
impl Drop for Staged<'_>{
    fn drop(&mut self){if self.armed {let _=self.parent.remove_file(&self.name);}}
}

type PreGitEffect = Box<dyn Fn(&Path) -> std::result::Result<(), String>>;
thread_local! {
    static PRE_GIT_EFFECT: std::cell::RefCell<Option<PreGitEffect>> = const { std::cell::RefCell::new(None) };
}

impl DesktopFiles {
    /// Request-local callback, supplied by the authenticated workstation host.
    /// It is not a tool parameter or an independent permission grant.
    pub fn with_pre_git_effect<T>(hook: impl Fn(&Path) -> std::result::Result<(), String> + 'static, dispatch: impl FnOnce() -> T) -> T {
        struct Reset(Option<PreGitEffect>);
        impl Drop for Reset {
            fn drop(&mut self) { PRE_GIT_EFFECT.with(|slot| { slot.replace(self.0.take()); }); }
        }
        let _reset = Reset(PRE_GIT_EFFECT.with(|slot| slot.replace(Some(Box::new(hook)))));
        dispatch()
    }

    /// Call after all authoritative permission/path checks, before the first
    /// effect (including temporary file creation or directory creation).
    pub fn before_workspace_mutation(&self) -> Result<()> {
        PRE_GIT_EFFECT.with(|slot| match slot.borrow().as_ref() {
            Some(hook) => {
                let verify_root = || -> Result<()> {
                    let selected = open_filesystem_root(&self.workspace, true)?;
                    if dir_identity(&selected)? != dir_identity(&self.root)? {
                        return Err(stale("Workspace root changed before mutation"));
                    }
                    Ok(())
                };
                verify_root()?;
                hook(&self.workspace).map_err(|message| DesktopError::new("PRE_AGENT_CHECKPOINT_FAILED", message))?;
                verify_root()
            },
            None => Ok(()),
        })
    }
}

impl DesktopFiles {
    pub(super) fn checked_parent(&self,parts:&[String])->Result<(Dir,String,Vec<String>)>{
        self.check_parts(parts)?;
        let (name,ancestors)=parts.split_last().ok_or_else(||DesktopError::new("INVALID_PATH","Path is root"))?;
        Ok((self.open_dir_parts(ancestors)?,name.clone(),ancestors.to_vec()))
    }
    pub(super) fn check_parent(&self,ancestors:&[String],parent:&Dir)->Result<()>{
        let current=self.open_dir_parts(ancestors)?;
        if dir_identity(&current)?!=dir_identity(parent)? {
            return Err(stale("Parent directory identity changed"));
        }
        Ok(())
    }
    pub(super) fn observed_read(&self,args:&Value,state:&mut ObservationStore)->Result<Value>{
        let a=object(args,&["path","offset","length"])?;
        let parts=relative_parts(required_string(a,"path",MAX_PATH_BYTES)?,false)?;
        let offset=int_in(a,"offset",0,-MAX_SAFE_INTEGER,MAX_SAFE_INTEGER)?;
        let length=int_in(a,"length",1000,1,MAX_LINE_WINDOW as i64)? as usize;
        let (parent,name)=self.parent_and_name(&parts)?;
        let view=snapshot(&parent,&name,1)?;
        let text=std::str::from_utf8(&view.data)
            .map_err(|_|DesktopError::new("TEXT_UTF8_REQUIRED","Invalid UTF-8"))?;
        let lines: Vec<_> = text.lines().collect();
        let total=lines.len();
        let start=if offset<0 {
            total.saturating_sub(usize::try_from(offset.unsigned_abs()).unwrap_or(usize::MAX))
        } else {
            usize::try_from(offset).unwrap_or(usize::MAX).min(total)
        };
        let end=start.saturating_add(length).min(total);
        let path=display_parts(&parts);
        let hash: String = view.hash.iter().map(|b| format!("{b:02x}")).collect();
        let observation_id=state.issue(path.clone(),&view);
        Ok(json!({"path":path,"offset":start,"length":end-start,"total_lines":total,
            "truncated":start!=0 || end!=total,"content":lines[start..end].join("\n"),
            "sha256":hash,"observation_id":observation_id,
            "observation_ttl_seconds":OBS_TTL.as_secs()}))
    }

    pub(super) fn observed_write(&self,args:&Value,state:&mut ObservationStore)->Result<Value>{
        let a=object(args,&["path","content","mode","observation_id"])?;
        let parts=relative_parts(required_string(a,"path",MAX_PATH_BYTES)?,false)?;
        let content=required_string(a,"content",MAX_FILE_BYTES)?;
        if content.contains('\0') {return Err(DesktopError::new("INVALID_TEXT","NUL refused"));}
        let mode=required_string(a,"mode",32)?;
        if mode!="rewrite" && mode!="append" {
            return Err(DesktopError::new("INVALID_ARGUMENT","mode must be rewrite or append"));
        }
        if mode=="append" && !self.workspace_write {
            return Err(DesktopError::new("UNSUPPORTED_MUTATION",
                "Append requires allow_workspace_write"));
        }
        let path=display_parts(&parts);
        let observation=optional_observation(a,"observation_id")?
            .map(|id|state.consume(id,&path)).transpose()?;
        let (parent,name,ancestors)=self.checked_parent(&parts)?;
        if is_absent(&parent,&name)? {
            if observation.is_some() {return Err(stale("Previously observed file disappeared"));}
            self.check_parent(&ancestors,&parent)?;
            if !is_absent(&parent,&name)? {return Err(stale("Destination appeared"));}
            self.before_workspace_mutation()?;
            let mut stage=Staged::new(&parent,content.as_bytes())?;
            self.check_parent(&ancestors,&parent)?;
            if !is_absent(&parent,&name)? {return Err(stale("Destination appeared"));}
            if let Err(e)=parent.hard_link(&stage.name,&parent,&name) {
                return Err(uncertain(format!("No-clobber create returned an error: {e}")));
            }
            if let Err(e)=stage.cleanup() {
                return Err(uncertain(format!("File created, temp cleanup failed: {e}")));
            }
            if let Err(e)=sync_directory(&parent) {
                return Err(uncertain(format!("File created, directory sync failed: {e}")));
            }
            return Ok(json!({"path":path,"created":true,"mode":mode,"bytes":content.len(),
                "sha256":hex_hash(content.as_bytes()),"publication":"atomic-no-clobber-create"}));
        }
        if !self.workspace_write {
            return Err(DesktopError::new("UNSUPPORTED_MUTATION",
                "Existing-file mutation requires allow_workspace_write"));
        }
        let observed=observation.ok_or_else(||DesktopError::new("OBSERVATION_REQUIRED",
            "Existing file requires a fresh observation_id"))?;
        let before=snapshot(&parent,&name,1)?;
        check(&observed,&before)?;
        let new=if mode=="rewrite" {content.as_bytes().to_vec()} else {
            if before.data.len().saturating_add(content.len())>MAX_FILE_BYTES {
                return Err(DesktopError::new("FILE_LIMIT_EXCEEDED","Append exceeds one MiB"));
            }
            let mut data=before.data;
            data.extend_from_slice(content.as_bytes());
            data
        };
        self.replace_existing(&parent,&name,&ancestors,&observed,&new)?;
        Ok(json!({"path":path,"created":false,"mode":mode,"bytes":new.len(),
            "sha256":hex_hash(&new),"publication":"staged-rename-replace","atomicity":"filesystem-dependent"}))
    }

    pub(super) fn observed_edit(&self,args:&Value,state:&mut ObservationStore)->Result<Value>{
        let a=object(args,&["path","old_string","new_string","expected_replacements","observation_id"])?;
        let parts=relative_parts(required_string(a,"path",MAX_PATH_BYTES)?,false)?;
        let old=required_string(a,"old_string",131_072)?;
        let new=match a.get("new_string") {
            Some(Value::String(value)) => value.as_str(),
            _ => return Err(DesktopError::new("INVALID_ARGUMENT",
                "new_string is a required string (empty is allowed)")),
        };
        if new.len()>131_072 || old.contains('\0') || new.contains('\0'){
            return Err(DesktopError::new("INVALID_TEXT","Unsafe or oversized edit string"));
        }
        let expected=int_in(a,"expected_replacements",1,1,100)? as usize;
        let path=display_parts(&parts);
        let observed=state.consume(required_observation(a,"observation_id")?,&path)?;
        let (parent,name,ancestors)=self.checked_parent(&parts)?;
        let before=snapshot(&parent,&name,1)?;
        check(&observed,&before)?;
        let text=std::str::from_utf8(&before.data)
            .map_err(|_|DesktopError::new("TEXT_UTF8_REQUIRED","Not UTF-8"))?;
        let count=text.matches(old).count();
        if count!=expected {
            return Err(DesktopError::new("REPLACEMENT_COUNT_MISMATCH",
                format!("Expected {expected} replacements, found {count}")));
        }
        let modified=text.replace(old,new);
        if modified.len()>MAX_FILE_BYTES {return Err(DesktopError::new("FILE_LIMIT_EXCEEDED","Edit exceeds one MiB"));}
        self.replace_existing(&parent,&name,&ancestors,&observed,modified.as_bytes())?;
        Ok(json!({"path":path,"replacements":count,"bytes":modified.len(),
            "sha256":hex_hash(modified.as_bytes()),"publication":"staged-rename-replace","atomicity":"filesystem-dependent"}))
    }

    fn replace_existing(&self,parent:&Dir,name:&str,ancestors:&[String],
                        observed:&Observation,new:&[u8])->Result<()> {
        self.check_parent(ancestors,parent)?;
        check(observed,&snapshot(parent,name,1)?)?;
        self.before_workspace_mutation()?;
        let mut staged=Staged::new(parent,new)?;
        self.check_parent(ancestors,parent)?;
        check(observed,&snapshot(parent,name,1)?)?;
        // A failed rename may have committed: never retry or delete original.
        if let Err(e)=parent.rename(&staged.name,parent,name) {
            return Err(uncertain(format!("Replacement rename failed: {e}")));
        }
        staged.disarm();
        if let Err(e)=sync_directory(parent) {
            return Err(uncertain(format!("Replacement committed, directory sync failed: {e}")));
        }
        let published=snapshot(parent,name,1)
            .map_err(|e|uncertain(format!("Replacement committed, verification failed: {e}")))?;
        if published.data!=new {return Err(uncertain("Published bytes do not match input"));}
        Ok(())
    }

    pub(super) fn observed_move(&self,args:&Value,state:&mut ObservationStore)->Result<Value>{
        self.observed_move_to(self, args, state)
    }

    pub(super) fn observed_move_to(&self,destination_root:&Self,args:&Value,state:&mut ObservationStore)->Result<Value>{
        let a=object(args,&["source","destination","source_observation_id"])?;
        let source=relative_parts(required_string(a,"source",MAX_PATH_BYTES)?,false)?;
        let destination=relative_parts(required_string(a,"destination",MAX_PATH_BYTES)?,false)?;
        if std::ptr::eq(self,destination_root) && source==destination {
            return Err(DesktopError::new("INVALID_ARGUMENT","Same source and destination"));
        }
        let src_path=display_parts(&source);
        let dst_path=display_parts(&destination);
        let observed=state.consume(required_observation(a,"source_observation_id")?,&src_path)?;
        let (from,src,src_ancestors)=self.checked_parent(&source)?;
        let (to,dst,dst_ancestors)=destination_root.checked_parent(&destination)?;
        check(&observed,&snapshot(&from,&src,1)?)?;
        if !is_absent(&to,&dst)? {return Err(DesktopError::new("DESTINATION_EXISTS","Destination must be new"));}
        self.check_parent(&src_ancestors,&from)?;
        destination_root.check_parent(&dst_ancestors,&to)?;
        check(&observed,&snapshot(&from,&src,1)?)?;
        if !is_absent(&to,&dst)? {return Err(DesktopError::new("DESTINATION_EXISTS","Destination appeared"));}
        self.before_workspace_mutation()?;
        if !std::ptr::eq(self, destination_root) {
            destination_root.before_workspace_mutation()?;
        }
        self.check_parent(&src_ancestors,&from)?;
        destination_root.check_parent(&dst_ancestors,&to)?;
        check(&observed,&snapshot(&from,&src,1)?)?;
        if !is_absent(&to,&dst)? {return Err(stale("Destination appeared"));}
        // Rename may overwrite a new destination. A hard link is no-clobber,
        // but source removal is a SECOND step; no atomic-move claim.
        if let Err(e)=from.hard_link(&src,&to,&dst) {
            return Err(uncertain(format!("No-clobber source link returned an error: {e}")));
        }
        let linked_source=snapshot(&from,&src,2)
            .map_err(|e|uncertain(format!("Destination linked, source recheck failed: {e}")))?;
        let linked_target=snapshot(&to,&dst,2)
            .map_err(|e|uncertain(format!("Destination linked, target recheck failed: {e}")))?;
        check(&observed,&linked_source)
            .map_err(|e|uncertain(format!("Destination linked, source changed: {e}")))?;
        check(&observed,&linked_target)
            .map_err(|e|uncertain(format!("Destination linked, target differs: {e}")))?;
        self.check_parent(&src_ancestors,&from)
            .map_err(|e|uncertain(format!("Destination linked, source parent changed: {e}")))?;
        destination_root.check_parent(&dst_ancestors,&to)
            .map_err(|e|uncertain(format!("Destination linked, target parent changed: {e}")))?;
        from.remove_file(&src)
            .map_err(|e|uncertain(format!("Destination linked, source unlink failed: {e}")))?;
        sync_directory(&from)
            .map_err(|e|uncertain(format!("Source unlinked, source directory sync failed: {e}")))?;
        sync_directory(&to)
            .map_err(|e|uncertain(format!("Source unlinked, destination directory sync failed: {e}")))?;
        if !is_absent(&from,&src)
            .map_err(|e|uncertain(format!("Source removal verification failed: {e}")))? {
            return Err(uncertain("Source name reappeared after removal"));
        }
        let after=snapshot(&to,&dst,1)
            .map_err(|e|uncertain(format!("Source unlinked, destination verify failed: {e}")))?;
        check(&observed,&after)
            .map_err(|e|uncertain(format!("Destination differs after move: {e}")))?;
        Ok(json!({"source":src_path,"destination":dst_path,"moved":true,
            "bytes":after.data.len(),"sha256":hex_hash(&after.data),
            "publication":"no-clobber-link-then-unlink","atomic_move":false}))
    }
}

// Internal operator-only Git restore boundary. Not part of the MCP catalogue.
// The expected state is produced by an actual bounded read, not by Git status
// or a caller-supplied list of filenames. Root, parent and leaf identity are
// all included; unsupported file types and unproven platforms fail closed.
const MAX_RESTORE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GitRestoreState {
    root: String,
    parent: String,
    missing_ancestors: usize,
    pub sha256: Option<String>,
    pub executable: bool,
    identity: Option<String>,
    mode: Option<u32>,
}

/// Identities of directories created by this restore only. Kept in memory
/// for its lifetime; never accepted from operator requests.
#[derive(Default)]
pub struct GitRestoreCreatedParents {
    identities: HashMap<String, Identity>,
}

fn identity_text(id: Identity) -> String {
    format!("{:016x}:{:032x}",id.volume,id.number)
}

fn state_from_snapshot(root:&Dir,parent:&Dir,missing_ancestors:usize,
                       file:Option<&Snapshot>)->Result<GitRestoreState>{
    let mode=file.map(|v|v.mode);
    Ok(GitRestoreState{
        root:identity_text(dir_identity(root)?),
        parent:identity_text(dir_identity(parent)?),
        missing_ancestors,
        sha256:file.map(|v|hex_hash(&v.data)),
        #[cfg(unix)]
        executable:mode.is_some_and(|m|m&0o111!=0),
        #[cfg(not(unix))]
        executable:false,
        identity:file.map(|v|identity_text(v.identity)),
        mode,
    })
}

// Existing-file restore is deliberately narrower than ordinary workspace
// writes. On Windows we require local fixed NTFS and an exclusive no-follow
// handle. No path-based rename/replace or unlink may follow the final check.
// Other platforms have no proven mandatory exclusion in this adapter.
pub const GIT_RESTORE_EXISTING_MUTATIONS_SUPPORTED: bool = cfg!(windows);

fn existing_restore_unsupported()->DesktopError {
    DesktopError::new("RESTORE_EXISTING_MUTATION_UNSUPPORTED",
        "Replacing or deleting an existing file requires verified exclusive ownership on local Windows NTFS; create-only restore remains available")
}

#[cfg(windows)]
fn require_local_ntfs(file:&File)->Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetDriveTypeW,GetFinalPathNameByHandleW,GetVolumeInformationByHandleW,VOLUME_NAME_GUID,
    };
    let handle=file.as_raw_handle();
    let mut filesystem=[0u16;32];
    // SAFETY: live borrowed HANDLE; optional outputs are null, filesystem
    // output is an initialized buffer of the supplied length.
    let ok=unsafe{GetVolumeInformationByHandleW(handle,std::ptr::null_mut(),0,
        std::ptr::null_mut(),std::ptr::null_mut(),std::ptr::null_mut(),
        filesystem.as_mut_ptr(),filesystem.len() as u32)};
    let end=filesystem.iter().position(|v|*v==0).unwrap_or(filesystem.len());
    if ok==0 || String::from_utf16(&filesystem[..end]).ok().as_deref()!=Some("NTFS") {
        return Err(existing_restore_unsupported());
    }
    // A volume-GUID path is unavailable for a network share. Do not infer
    // local storage from a DOS drive letter or from the filesystem name.
    let mut path=vec![0u16;32768];
    let length=unsafe{GetFinalPathNameByHandleW(handle,path.as_mut_ptr(),path.len() as u32,VOLUME_NAME_GUID)} as usize;
    if length==0 || length>=path.len(){return Err(existing_restore_unsupported());}
    let path=String::from_utf16(&path[..length]).map_err(|_|existing_restore_unsupported())?;
    if !path.starts_with(r"\\?\Volume{"){return Err(existing_restore_unsupported());}
    let end=path.find("}\\").ok_or_else(existing_restore_unsupported)?+2;
    let root=path[..end].encode_utf16().chain(std::iter::once(0)).collect::<Vec<_>>();
    // DRIVE_FIXED = 3. Fail closed for remote, removable, unknown volumes.
    if unsafe{GetDriveTypeW(root.as_ptr())}!=3{return Err(existing_restore_unsupported());}
    Ok(())
}

#[cfg(windows)]
fn open_exclusive_restore(parent:&Dir,name:&str,replace:bool)->Result<File>{
    use cap_std::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{DELETE,FILE_GENERIC_READ};
    validate_segment(name)?;
    file_kind(&parent.symlink_metadata(name)?,1)?;
    let mut options=OpenOptions::new();
    // No truncate, create, or sharing. In particular an existing writer or
    // writable mapping is incompatible with the denied write share; no new
    // data writer/deleter can be admitted while our handle is live.
    options.read(true).follow(FollowSymlinks::No).share_mode(0);
    if replace {options.write(true);} else {options.access_mode(FILE_GENERIC_READ|DELETE);}
    let file=parent.open_with(name,&options).map_err(|e|{
        DesktopError::new("RESTORE_EXCLUSIVE_OWNERSHIP_REFUSED",
            format!("Cannot exclusively open the existing restore target; close editors and preview again ({e})"))
    })?;
    require_local_ntfs(&file)?;
    ensure_single_hard_link(&file)?;
    Ok(file)
}

#[cfg(windows)]
fn exclusive_restore_snapshot(file:&mut File)->Result<Snapshot>{
    use std::io::{Seek,SeekFrom};
    let before=file.metadata()?;
    file_kind(&before,1)?;
    if before.len()>MAX_RESTORE_BYTES as u64{return Err(DesktopError::new("FILE_LIMIT_EXCEEDED","Restore target too large"));}
    let key=identity(file,1)?;
    file.seek(SeekFrom::Start(0))?;
    let mut data=Vec::new();
    (&mut *file).take((MAX_RESTORE_BYTES+1) as u64).read_to_end(&mut data)?;
    let after=file.metadata()?;
    file_kind(&after,1)?;
    if data.len()>MAX_RESTORE_BYTES || after.len()!=data.len() as u64
        || !same_file(&before,&after) || restore_mode(&before)!=restore_mode(&after)
        || identity(file,1)?!=key {
        return Err(stale("Exclusive restore target changed during read"));
    }
    Ok(Snapshot::new(key,data,restore_mode(&after)))
}

#[cfg(windows)]
fn write_exclusive_restore(file:&mut File,data:&[u8],key:Identity)->Result<()>{
    use std::io::{Seek,SeekFrom};
    // The caller has a verified pre-restore Git backup of these original
    // bytes. This is an in-place exact-object write, not an atomic replace
    // or crash transaction. Do not retry or re-open by name on failure.
    file.seek(SeekFrom::Start(0)).and_then(|_|file.write_all(data))
        .and_then(|_|file.set_len(data.len() as u64)).and_then(|_|file.sync_all())
        .map_err(|e|uncertain(format!("Exclusive restore write may be incomplete; recover from the verified pre-restore checkpoint ({e})")))?;
    let published=exclusive_restore_snapshot(file)
        .map_err(|e|uncertain(format!("Exclusive restore readback failed: {e}")))?;
    if published.identity!=key || published.data!=data{
        return Err(uncertain("Exclusive restore readback differs; retain the pre-restore checkpoint"));
    }
    Ok(())
}

#[cfg(windows)]
fn delete_exclusive_restore(file:&File)->Result<()>{
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        SetFileInformationByHandle,FileDispositionInfo,FILE_DISPOSITION_INFO,
    };
    // Mark this exact open object for removal on close. No POSIX/force
    // flags, no readonly override, and no path-based removal fallback.
    let info=FILE_DISPOSITION_INFO{DeleteFile:1};
    let ok=unsafe{SetFileInformationByHandle(file.as_raw_handle(),FileDispositionInfo,
        (&info as *const FILE_DISPOSITION_INFO).cast(),std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32)};
    if ok==0{return Err(uncertain(format!("Exact restore deletion was not confirmed: {}",io::Error::last_os_error())));}
    Ok(())
}

impl DesktopFiles {
    fn verify_restore_root(&self)->Result<()>{
        let selected=open_workspace(&self.workspace)?;
        if dir_identity(&self.root)?!=dir_identity(&selected)? {
            return Err(stale("Selected project root changed"));
        }
        Ok(())
    }

    /// Read only the index in a qualified Git administration directory.
    /// The caller derives this directory from Git's selected worktree, not
    /// from user input. A missing index remains missing.
    pub fn git_checkpoint_index_bytes(&self)->Result<Option<Vec<u8>>>{
        self.verify_restore_root()?;
        let index=if is_absent(&self.root,"index")? {
            None
        } else {
            Some(snapshot_bounded(&self.root,"index",1,64 * 1024 * 1024,false)?.data)
        };
        self.verify_restore_root()?;
        Ok(index)
    }

    fn restore_parts(&self,path:&str)->Result<Vec<String>>{
        if !cfg!(any(unix,windows)) {
            return Err(DesktopError::new("UNSUPPORTED_PLATFORM","Git restore requires verified Windows/Unix directory capabilities"));
        }
        let parts=relative_parts(path,false)?;
        if parts.iter().any(|p|p.eq_ignore_ascii_case(".git")) {
            return Err(DesktopError::new("INVALID_PATH","Git metadata is not a restore target"));
        }
        self.check_parts(&parts)?;
        self.verify_restore_root()?;
        Ok(parts)
    }

    // A missing parent is absence, not permission to follow a link or replace
    // a file with a directory. Keep the nearest real directory identity.
    fn restore_parent_state(&self,parts:&[String])->Result<(Dir,usize)>{
        let (_,ancestors)=parts.split_last().ok_or_else(||stale("Missing restore path"))?;
        let mut dir=self.root.try_clone()?;
        for (i,part) in ancestors.iter().enumerate(){
            match dir.symlink_metadata(part) {
                Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok((dir,ancestors.len()-i)),
                Err(e)=>return Err(e.into()),
                Ok(md)=>ensure_directory(&md)?,
            }
            dir=open_child_dir(&dir,part)?;
            if !same_volume(&self.root,&dir)? {
                return Err(DesktopError::new("UNSAFE_DIRECTORY","Cross-volume restore is refused"));
            }
            if let Some(policy)=&self.protected {policy.check_directory(&dir)?;}
        }
        Ok((dir,0))
    }

    pub fn git_restore_state(&self,path:&str)->Result<GitRestoreState>{
        let parts=self.restore_parts(path)?;
        let (parent,missing)=self.restore_parent_state(&parts)?;
        let name=parts.last().ok_or_else(||stale("Missing restore target"))?;
        let leaf=if missing!=0 || is_absent(&parent,name)? {
            None
        } else {
            Some(snapshot_bounded(&parent,name,1,MAX_RESTORE_BYTES,false)?)
        };
        // Reopen through the selected capability before reporting a state;
        // an ancestor change must not look like the old state.
        self.verify_restore_root()?;
        let (current_parent,current_missing)=self.restore_parent_state(&parts)?;
        if current_missing!=missing || dir_identity(&parent)?!=dir_identity(&current_parent)? {
            return Err(stale("Restore parent changed during inspection"));
        }
        state_from_snapshot(&self.root,&parent,missing,leaf.as_ref())
    }

    /// Apply an already confirmed expected file state using existing relative
    /// directory primitives. No fallback to ambient paths, recursive removal,
    /// or unsupported object types. Existing Windows NTFS files are mutated
    /// only through an exclusive exact-object handle; other platforms refuse.
    /// The caller must first verify the pre-restore backup. Not a multi-file
    /// transaction or an atomic/crash-safe replacement of existing bytes.
    pub fn git_restore_file(&self,path:&str,expected:&GitRestoreState,
                            replacement:Option<(&[u8],bool)>,
                            created:&mut GitRestoreCreatedParents)->Result<()>{
        if !self.workspace_write {
            return Err(DesktopError::new("WRITE_PROFILE_REQUIRED","Git restore requires workspace write"));
        }
        if expected.sha256.is_some() && !GIT_RESTORE_EXISTING_MUTATIONS_SUPPORTED {
            return Err(existing_restore_unsupported());
        }
        if replacement.is_some_and(|(data,_)|data.len()>MAX_RESTORE_BYTES){
            return Err(DesktopError::new("FILE_LIMIT_EXCEEDED","Restore output too large"));
        }
        let _guard=self.operations.lock().map_err(|_|stale("Workspace lock unavailable"))?;
        let parts=self.restore_parts(path)?;
        let (name,ancestors)=parts.split_last().ok_or_else(||stale("Missing restore path"))?;
        let observed=self.git_restore_state(path)?;
        if &observed!=expected {
            // The only permitted difference is that this same restore has
            // created previously absent parent directories for another file.
            // Check the original ancestor AND each newly present directory.
            if replacement.is_none() || expected.sha256.is_some() || observed.sha256.is_some()
                || observed.root!=expected.root || observed.missing_ancestors>=expected.missing_ancestors {
                return Err(stale("Restore target changed since preview"));
            }
            let original=ancestors.len()-expected.missing_ancestors;
            let now=ancestors.len()-observed.missing_ancestors;
            let original_parent=self.open_dir_parts(&ancestors[..original])?;
            if identity_text(dir_identity(&original_parent)?)!=expected.parent {
                return Err(stale("Original restore ancestor changed"));
            }
            for depth in original+1..=now {
                let relative=ancestors[..depth].join("/");
                let directory=self.open_dir_parts(&ancestors[..depth])?;
                if created.identities.get(&relative)!=Some(&dir_identity(&directory)?) {
                    return Err(stale("An unapproved restore parent appeared"));
                }
            }
        }
        let (mut parent,missing)=self.restore_parent_state(&parts)?;
        if missing!=observed.missing_ancestors || identity_text(dir_identity(&parent)?)!=observed.parent {
            return Err(stale("Restore parent changed before directory preparation"));
        }
        if missing!=0 {
            if replacement.is_none() || observed.sha256.is_some() {
                return Err(stale("Restore parent disappeared"));
            }
            for depth in ancestors.len()-missing..ancestors.len() {
                self.verify_restore_root()?;
                self.check_parent(&ancestors[..depth],&parent)?;
                // Create only an absent directory. No clobber or followed link.
                parent.create_dir(&ancestors[depth])?;
                parent=open_child_dir(&parent,&ancestors[depth])?;
                if !same_volume(&self.root,&parent)? {
                    return Err(DesktopError::new("UNSAFE_DIRECTORY","Cross-volume restore is refused"));
                }
                let relative=ancestors[..=depth].join("/");
                created.identities.insert(relative,dir_identity(&parent)?);
            }
        }
        self.verify_restore_root()?;
        self.check_parent(ancestors,&parent)?;
        if expected.sha256.is_some(){
            #[cfg(not(windows))]
            return Err(existing_restore_unsupported());
            #[cfg(windows)]
            {
                // Acquire exclusion AFTER backup verification, and compare the
                // actual bytes again while exclusion is held. This closes the
                // final comparison/mutation gap for an ordinary concurrent
                // editor, including editors which save by rename.
                let mut file=open_exclusive_restore(&parent,name,replacement.is_some())?;
                self.verify_restore_root()?;
                self.check_parent(ancestors,&parent)?;
                let locked=exclusive_restore_snapshot(&mut file)?;
                if state_from_snapshot(&self.root,&parent,0,Some(&locked))?!=*expected {
                    return Err(stale("Restore target changed before exclusive mutation"));
                }
                self.check_parent(ancestors,&parent)?;
                ensure_single_hard_link(&file)?;
                match replacement {
                    Some((data,_))=>write_exclusive_restore(&mut file,data,locked.identity)?,
                    None=>delete_exclusive_restore(&file)?,
                }
                // Verify the same parent before releasing exclusion. The
                // exact object has already been written/marked for deletion.
                self.verify_restore_root().map_err(|e|uncertain(format!("Restore effect dispatched; root changed: {e}")))?;
                self.check_parent(ancestors,&parent).map_err(|e|uncertain(format!("Restore effect dispatched; parent changed: {e}")))?;
                drop(file);
                if replacement.is_none() && !is_absent(&parent,name)
                    .map_err(|e|uncertain(format!("Restore deletion verification failed: {e}")))? {
                    return Err(uncertain("Restore deletion name remains or reappeared; no further removal attempted"));
                }
                return Ok(());
            }
        }

        // Creation is unchanged: stage bounded bytes, then atomically link
        // the stage to an absent target. Never fall back to replacement.
        if !is_absent(&parent,name)? {
            return Err(stale("Restore create target appeared"));
        }
        let actual=state_from_snapshot(&self.root,&parent,0,None)?;
        if (missing==0 && actual!=observed) ||
            (missing!=0 && actual.root!=expected.root) {
            return Err(stale("Restore create parent changed before publication"));
        }
        let (data,executable)=replacement.ok_or_else(||stale("Restore delete target absent"))?;
        let mut staged=Staged::new_bounded(&parent,data,MAX_RESTORE_BYTES,Some(executable))?;
        self.verify_restore_root()?;
        self.check_parent(ancestors,&parent)?;
        if !is_absent(&parent,name)? {
            return Err(stale("Restore create target appeared"));
        }
        parent.hard_link(&staged.name,&parent,name)
            .map_err(|e|uncertain(format!("Restore create returned an error: {e}")))?;
        staged.cleanup().map_err(|e|uncertain(format!("Restore create cleanup failed: {e}")))?;
        sync_directory(&parent).map_err(|e|uncertain(format!("Restore directory sync failed: {e}")))?;
        let published=snapshot_bounded(&parent,name,1,MAX_RESTORE_BYTES,false)
            .map_err(|e|uncertain(format!("Restore verification failed: {e}")))?;
        if published.data!=data {
            return Err(uncertain("Published restore bytes differ"));
        }
        #[cfg(unix)]
        if (published.mode&0o111!=0)!=executable {
            return Err(uncertain("Published restore executable mode differs"));
        }
        self.verify_restore_root()?;
        Ok(())
    }
}


#[cfg(all(test,any(unix,windows)))]
mod restore_ownership_tests {
    use super::*;

    struct TemporaryProject(PathBuf);
    impl TemporaryProject {
        fn new()->Self {
            let base=std::env::temp_dir();
            #[cfg(unix)]
            let base=std::fs::canonicalize(base).unwrap();
            let root=base.join(format!("ab-restore-ownership-{}",Uuid::new_v4()));
            std::fs::create_dir(&root).unwrap();
            Self(root)
        }
        fn files(&self)->DesktopFiles {
            DesktopFiles::open(DesktopConfig::new(&self.0).allow_workspace_write()).unwrap()
        }
    }
    impl Drop for TemporaryProject {
        fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}
    }

    #[test]
    fn pre_git_effect_runs_only_at_approved_create_boundary_and_failure_is_retryable() {
        use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
        let project = TemporaryProject::new();
        let files = project.files();
        let read_only = DesktopFiles::open(DesktopConfig::new(&project.0)).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        std::fs::create_dir(project.0.join("existing")).unwrap();
        let witness = calls.clone();
        let root = project.0.clone();
        DesktopFiles::with_pre_git_effect(move |workspace| {
            assert_eq!(workspace, root.as_path());
            assert!(!root.join("new-dir").exists());
            assert!(!root.join("new.txt").exists());
            witness.fetch_add(1, Ordering::SeqCst);
            Err("fixture checkpoint unavailable".into())
        }, || {
            assert_eq!(read_only.dispatch("desktop_create_directory", &json!({"path":"new-dir"}))["isError"], true);
            assert_eq!(files.dispatch("desktop_create_directory", &json!({"path":"existing"}))["isError"], true);
            assert_eq!(files.dispatch("desktop_create_directory", &json!({"path":"missing/child"}))["isError"], true);
            assert_eq!(files.dispatch("desktop_write_file", &json!({"path":"new.txt","content":"fixture","mode":"invalid"}))["isError"], true);
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            for (tool, args) in [
                ("desktop_create_directory", json!({"path":"new-dir"})),
                ("desktop_write_file", json!({"path":"new.txt","content":"fixture","mode":"rewrite"})),
            ] {
                let reply = files.dispatch(tool, &args);
                assert_eq!(reply["isError"], true);
                assert!(reply.to_string().contains("PRE_AGENT_CHECKPOINT_FAILED"));
            }
        });
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(std::fs::read_dir(&project.0).unwrap().count(), 1);
        let witness = calls.clone();
        DesktopFiles::with_pre_git_effect(move |_| { witness.fetch_add(1, Ordering::SeqCst); Ok(()) }, || {
            assert_ne!(files.dispatch("desktop_create_directory", &json!({"path":"new-dir"}))["isError"], true);
            assert_ne!(files.dispatch("desktop_write_file", &json!({"path":"new.txt","content":"fixture","mode":"rewrite"}))["isError"], true);
        });
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        assert!(project.0.join("new-dir").is_dir());
        assert_eq!(std::fs::read(project.0.join("new.txt")).unwrap(), b"fixture");
    }

    #[test]
    fn pre_git_effect_checks_destination_root_before_cross_root_move() {
        let source = TemporaryProject::new();
        let destination = TemporaryProject::new();
        let from = source.files();
        let to = destination.files();
        std::fs::write(source.0.join("source.txt"), b"fixture").unwrap();
        let mut observations = from.operations.lock().unwrap();
        let observed = from.observed_read(&json!({"path":"source.txt"}), &mut observations).unwrap();
        let target_root = destination.0.clone();
        let outcome = DesktopFiles::with_pre_git_effect(move |workspace| {
            if workspace == target_root.as_path() {
                assert!(!target_root.join("target.txt").exists());
                Err("fixture destination checkpoint unavailable".into())
            } else { Ok(()) }
        }, || from.observed_move_to(&to, &json!({
            "source":"source.txt", "destination":"target.txt",
            "source_observation_id":observed["observation_id"]
        }), &mut observations));
        assert_eq!(outcome.unwrap_err().code, "PRE_AGENT_CHECKPOINT_FAILED");
        assert_eq!(std::fs::read(source.0.join("source.txt")).unwrap(), b"fixture");
        assert!(!destination.0.join("target.txt").exists());
    }

    #[cfg(windows)]
    #[test]
    fn ordinary_editor_share_conflict_preserves_existing_bytes_for_both_effects(){
        use std::os::windows::fs::OpenOptionsExt;
        let project=TemporaryProject::new();
        let path=project.0.join("editor.txt");
        std::fs::write(&path,b"editor original").unwrap();
        let files=project.files();
        let expected=files.git_restore_state("editor.txt").unwrap();
        // A normal editable file handle which allows sharing with Git reads.
        // Keep it open across both requested restore effects.
        let mut editor=std::fs::OpenOptions::new().read(true).write(true).share_mode(7).open(&path).unwrap();
        let mut created=GitRestoreCreatedParents::default();
        for replacement in [Some((&b"checkpoint"[..],false)),None] {
            let error=files.git_restore_file("editor.txt",&expected,replacement,&mut created).unwrap_err();
            assert_eq!(error.code,"RESTORE_EXCLUSIVE_OWNERSHIP_REFUSED","{error}");
            assert_eq!(std::fs::read(&path).unwrap(),b"editor original");
        }
        editor.write_all(b"editor later").unwrap();
        editor.set_len(12).unwrap();
        editor.sync_all().unwrap();
        drop(editor);
        for replacement in [Some((&b"checkpoint"[..],false)),None] {
            assert_eq!(files.git_restore_file("editor.txt",&expected,replacement,&mut created).unwrap_err().code,
                "STALE_OBSERVATION");
        }
        assert_eq!(std::fs::read(&path).unwrap(),b"editor later");
    }

    #[cfg(windows)]
    #[test]
    fn exclusive_exact_handle_rejects_ordinary_writer_and_rename_until_released(){
        use std::os::windows::fs::OpenOptionsExt;
        let project=TemporaryProject::new();
        let path=project.0.join("owned.txt");
        let new_name=project.0.join("renamed.txt");
        std::fs::write(&path,b"before").unwrap();
        let files=project.files();
        let parent=files.root.try_clone().unwrap();
        let mut file=open_exclusive_restore(&parent,"owned.txt",true).unwrap();
        let initial=exclusive_restore_snapshot(&mut file).unwrap();
        assert_eq!(initial.data,b"before");
        let competing=std::fs::OpenOptions::new().write(true).share_mode(7).open(&path);
        assert!(competing.is_err(),"exclusive owner admitted a competing writer");
        assert!(std::fs::rename(&path,&new_name).is_err(),"exclusive owner admitted a competing rename");
        write_exclusive_restore(&mut file,b"after",initial.identity).unwrap();
        assert!(std::fs::OpenOptions::new().write(true).share_mode(7).open(&path).is_err());
        drop(file);
        assert_eq!(std::fs::read(&path).unwrap(),b"after");
        assert_eq!(files.git_restore_state("owned.txt").unwrap().identity,
            Some(identity_text(initial.identity)));
        assert!(!new_name.exists());

        let expected=files.git_restore_state("owned.txt").unwrap();
        files.git_restore_file("owned.txt",&expected,None,&mut GitRestoreCreatedParents::default()).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn creation_remains_no_clobber_and_unproven_existing_mutations_refuse(){
        let project=TemporaryProject::new();
        let files=project.files();
        let mut created=GitRestoreCreatedParents::default();
        let missing=files.git_restore_state("new.txt").unwrap();
        files.git_restore_file("new.txt",&missing,Some((b"created",false)),&mut created).unwrap();
        assert_eq!(std::fs::read(project.0.join("new.txt")).unwrap(),b"created");
        // The previously absent target must never be overwritten by a replay.
        assert!(files.git_restore_file("new.txt",&missing,Some((b"not allowed",false)),&mut created).is_err());
        assert_eq!(std::fs::read(project.0.join("new.txt")).unwrap(),b"created");
        #[cfg(not(windows))]
        {
            let expected=files.git_restore_state("new.txt").unwrap();
            for replacement in [Some((&b"not allowed"[..],false)),None]{
                let error=files.git_restore_file("new.txt",&expected,replacement,&mut created).unwrap_err();
                assert_eq!(error.code,"RESTORE_EXISTING_MUTATION_UNSUPPORTED");
            }
            assert_eq!(std::fs::read(project.0.join("new.txt")).unwrap(),b"created");
        }
    }
}
