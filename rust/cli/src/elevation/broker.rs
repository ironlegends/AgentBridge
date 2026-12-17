//! Windows UAC broker and elevated helper for one unified-terminal command.
//!
//! The unprivileged broker pins the helper image, the target image and the
//! working directory, then asks UAC to start this same pinned image as the
//! helper with the runas verb. The consent prompt on the secure desktop shows
//! the helper parameters: the request and target image digests, the working
//! directory and the exact command line. Nothing else approves a command.
//! The elevated helper authenticates its broker, recomputes the request
//! digest, rebuilds the parameters it was started with, runs the command with
//! the machine environment in a kill-on-close Job and relays receipts, stdout
//! and stderr over the pipe. The broker accepts the pipe client only when the
//! token Windows captured for it is the elevated token of this account in this
//! session. Closing the pipe is the only cancel: the helper then ends its Job.
use super::protocol::{self, HelperFields, Payload, Progress, Receipt, Request, MAX_REQUEST};
use crate::runtime::RuntimeError;
use agent_bridge_lifecycle::workspace_access::PinnedProjectDirectory;
use crate::windows_tools::bundle;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, ffi::OsString, fs::File, io::{self, Read, Write}, mem::size_of, path::{Path, PathBuf}, ptr};
use std::os::windows::{ffi::{OsStrExt, OsStringExt}, io::{AsRawHandle, FromRawHandle, OwnedHandle}};
use std::sync::{atomic::{AtomicBool, Ordering}, mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING,
        FILETIME, WAIT_OBJECT_0, WAIT_TIMEOUT, LocalFree},
    Security::{SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER,
        TokenElevation, TokenSessionId, TokenUser, EqualSid, GetTokenInformation, RevertToSelf},
    Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
    Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile},
    System::{Pipes::{CreateNamedPipeW, ConnectNamedPipe, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
        ImpersonateNamedPipeClient, PeekNamedPipe, PIPE_NOWAIT, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE},
        Threading::{GetCurrentProcess, GetCurrentThread, GetProcessId, GetProcessTimes, OpenProcess,
            OpenProcessToken, OpenThreadToken, QueryFullProcessImageNameW, WaitForSingleObject,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE}},
};
#[link(name = "kernel32")]
extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn GetSystemWindowsDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn SetDefaultDllDirectories(flags: u32) -> i32;
}

const IMAGE_LIMIT: u64 = 512 * 1024 * 1024;
// The helper hashes its own image before it connects.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const CONTROL_INTERVAL: Duration = Duration::from_millis(100);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const RELAY_TICK: Duration = Duration::from_millis(10);
// Per stream. Reading pauses until the terminal drains, which backpressures the helper.
const RELAY_BUFFER: usize = 4 * protocol::MAX_OUTPUT;
const HELPER_ARGUMENTS_REFUSED: &str = "ELEVATION_HELPER_ARGUMENTS_REFUSED";

fn wide(value: &std::ffi::OsStr) -> Vec<u16> {
    value.encode_wide().chain(Some(0)).collect()
}
fn path_units(value: &[u16]) -> PathBuf {
    PathBuf::from(std::ffi::OsString::from_wide(value))
}
fn digest(bytes: &[u8]) -> String { hex::encode(Sha256::digest(bytes)) }
fn os_handle(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE { return Err(io::Error::last_os_error()); }
    // SAFETY: newly returned Win32 handle, transferred exactly once.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}
fn process_token(process: HANDLE) -> io::Result<OwnedHandle> {
    let mut token = ptr::null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 { return Err(io::Error::last_os_error()); }
    os_handle(token)
}
// Only for fixed-size, plain-data classes such as TokenElevation and TokenSessionId.
fn token_value<T: Default>(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> io::Result<T> {
    let mut value = T::default();
    let mut bytes = 0u32;
    if unsafe { GetTokenInformation(token, class, (&mut value as *mut T).cast(), size_of::<T>() as u32, &mut bytes) } == 0
        || bytes != size_of::<T>() as u32 {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}
fn token_elevated(token: HANDLE) -> io::Result<bool> {
    Ok(token_value::<TOKEN_ELEVATION>(token, TokenElevation)?.TokenIsElevated != 0)
}
fn elevated(process: HANDLE) -> io::Result<bool> {
    token_elevated(process_token(process)?.as_raw_handle())
}
// Aligned storage for TOKEN_USER, whose SID pointer refers into the same buffer.
fn token_user(token: HANDLE) -> io::Result<Vec<usize>> {
    let mut needed = 0u32;
    unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed) };
    if needed < size_of::<TOKEN_USER>() as u32 || needed > 4096 { return Err(io::Error::last_os_error()); }
    let mut storage = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    if unsafe { GetTokenInformation(token, TokenUser, storage.as_mut_ptr().cast(), needed, &mut needed) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(storage)
}
fn same_user(first: HANDLE, second: HANDLE) -> io::Result<bool> {
    let (first, second) = (token_user(first)?, token_user(second)?);
    // SAFETY: each buffer holds a TOKEN_USER whose SID lives in that buffer.
    let sid = |storage: &[usize]| unsafe { (*storage.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    Ok(unsafe { EqualSid(sid(&first), sid(&second)) } != 0)
}
fn system_path(read: unsafe extern "system" fn(*mut u16, u32) -> u32) -> io::Result<PathBuf> {
    let mut units = vec![0u16; 32_768];
    let length = unsafe { read(units.as_mut_ptr(), units.len() as u32) } as usize;
    if length == 0 || length >= units.len() { return Err(io::Error::last_os_error()); }
    Ok(path_units(&units[..length]))
}
/// The Windows system directory (System32).
pub(crate) fn system_directory() -> io::Result<PathBuf> { system_path(GetSystemDirectoryW) }

/// The machine environment: the system variables that Windows builds without
/// a user token, so no variable from the account's registry or this process.
fn machine_environment() -> io::Result<Vec<(String, String)>> {
    use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
    const LIMIT: usize = 1 << 20;
    let mut block = ptr::null_mut();
    // SAFETY: a null token and no inheritance select the system variables only.
    if unsafe { CreateEnvironmentBlock(&mut block, ptr::null_mut(), 0) } == 0 || block.is_null() {
        return Err(io::Error::last_os_error());
    }
    let units = block.cast::<u16>();
    let mut length = 0usize;
    // SAFETY: the block ends with two NUL units; a second unit is read only after a NUL.
    while length < LIMIT && unsafe { *units.add(length) != 0 || *units.add(length + 1) != 0 } { length += 1; }
    let entries = (length < LIMIT)
        .then(|| protocol::environment_entries(unsafe { std::slice::from_raw_parts(units, length + 2) }))
        .flatten();
    unsafe { DestroyEnvironmentBlock(block) };
    entries.ok_or_else(|| io::Error::other("ELEVATION_MACHINE_ENVIRONMENT_INVALID"))
}

/// Absolute directories of the machine PATH, in order.
pub(crate) fn machine_path() -> io::Result<Vec<PathBuf>> {
    let machine = machine_environment()?;
    let value = machine.iter().find(|(name, _)| name.eq_ignore_ascii_case("Path")).map_or("", |(_, value)| value.as_str());
    Ok(protocol::path_directories(value).into_iter().map(PathBuf::from).collect())
}

/// The elevated command's whole environment. The helper's own variables are
/// the user's, which UAC does not display, so none of them is inherited.
fn command_environment() -> io::Result<BTreeMap<OsString, OsString>> {
    // The shared Windows directory, never a per-user Terminal Services copy.
    let windows = system_path(GetSystemWindowsDirectoryW)?.into_os_string().into_string()
        .map_err(|_| io::Error::other("ELEVATION_WINDOWS_DIRECTORY_INVALID"))?;
    Ok(protocol::command_environment(machine_environment()?, &windows).into_iter()
        .map(|(name, value)| (OsString::from(name), OsString::from(value))).collect())
}
fn image_path(process: HANDLE) -> io::Result<PathBuf> {
    let mut units = vec![0u16; 32_768];
    let mut length = units.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process, 0, units.as_mut_ptr(), &mut length) } == 0
        || length == 0 || length as usize >= units.len() { return Err(io::Error::last_os_error()); }
    Ok(path_units(&units[..length as usize]))
}
fn last_error() -> Option<u32> {
    io::Error::last_os_error().raw_os_error().map(|code| code as u32)
}
fn running(process: HANDLE) -> bool {
    (unsafe { WaitForSingleObject(process, 0) }) == WAIT_TIMEOUT
}
// FILETIME units, comparable with process creation times.
fn filetime_now() -> u64 {
    const UNIX_EPOCH_AS_FILETIME: u64 = 116_444_736_000_000_000;
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    UNIX_EPOCH_AS_FILETIME + since.as_secs() * 10_000_000 + u64::from(since.subsec_nanos() / 100)
}
// CreateProcessW resolves the displayed spelling, so it must name the pinned
// object itself: a junction or link in it could be retargeted after the pin.
fn same_spelling(displayed: &[u16], pinned: &Path) -> bool {
    String::from_utf16(displayed).is_ok_and(|text| pinned.to_str().is_some_and(|path| path.eq_ignore_ascii_case(&text)))
}

struct ImagePin {
    path: PathBuf,
    file: File,
    identity: String,
    sha256: String,
    _parent: PinnedProjectDirectory,
}
impl ImagePin {
    fn open(path: &Path) -> Result<Self, RuntimeError> {
        let path = bundle::ordinary(path)?;
        if !path.extension().and_then(|p| p.to_str()).is_some_and(|s|s.eq_ignore_ascii_case("exe")) {
            return Err("ELEVATION_EXECUTABLE_NOT_EXE".into());
        }
        let parent = PinnedProjectDirectory::open(path.parent().ok_or("ELEVATION_IMAGE_PARENT")?)?;
        let mut file = bundle::pin(&path, false)?;
        let identity = agent_bridge_core::physical_file_identity(&file)?;
        let metadata = file.metadata()?;
        if metadata.len() == 0 || metadata.len() > IMAGE_LIMIT { return Err("ELEVATION_IMAGE_SIZE".into()); }
        let mut hash = Sha256::new();
        let mut buffer = [0; 65536]; let mut count = 0u64;
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {break;}
            count += n as u64;
            if count > IMAGE_LIMIT {return Err("ELEVATION_IMAGE_SIZE".into());}
            hash.update(&buffer[..n]);
        }
        if count != metadata.len() {return Err("ELEVATION_IMAGE_CHANGED".into());}
        Ok(Self {path, file, identity, sha256:hex::encode(hash.finalize()), _parent:parent})
    }
    /// A second holder of the same pinned file, opened while this pin holds it.
    fn share(&self) -> Result<Self, RuntimeError> {
        let parent = PinnedProjectDirectory::open(self.path.parent().ok_or("ELEVATION_IMAGE_PARENT")?)?;
        let file = bundle::pin(&self.path, false)?;
        if agent_bridge_core::physical_file_identity(&file)? != self.identity { return Err("ELEVATION_IMAGE_CHANGED".into()); }
        self.verify()?;
        Ok(Self {path:self.path.clone(), file, identity:self.identity.clone(), sha256:self.sha256.clone(), _parent:parent})
    }
    fn verify(&self) -> Result<(), RuntimeError> {
        if agent_bridge_core::physical_file_identity(&self.file)? != self.identity
            || agent_bridge_core::physical_file_identity(&bundle::pin(&self.path, false)?)? != self.identity {
            return Err("ELEVATION_IMAGE_CHANGED".into());
        }
        Ok(())
    }
    fn matches_process(&self, process: HANDLE) -> Result<(),RuntimeError> {
        self.verify()?;
        if agent_bridge_core::physical_file_identity(&bundle::pin(&image_path(process)?,false)?)? != self.identity {
            return Err("ELEVATION_PEER_IMAGE_MISMATCH".into());
        }
        Ok(())
    }
}

struct LocalPipe { handle: OwnedHandle, name: String }
impl LocalPipe {
    fn create(nonce: &str) -> Result<Self, RuntimeError> {
        if !protocol::valid_nonce(nonce) {return Err("ELEVATION_INVALID_NONCE".into());}
        let name = format!(r"\\.\pipe\AgentBridge.Elevation.{nonce}");
        // Use the existing verified, non-elevated interactive user SID.
        // Explicit local user + SYSTEM DACL, no inherited or Everyone ACE.
        let sddl = agent_bridge_lifecycle::private_directory_sddl()?.replace(";OICI;",";;");
        let mut descriptor = ptr::null_mut();
        let encoded = wide(std::ffi::OsStr::new(&sddl));
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(encoded.as_ptr(),1,&mut descriptor,ptr::null_mut()) } == 0
            || descriptor.is_null() {return Err(io::Error::last_os_error().into());}
        let attrs = SECURITY_ATTRIBUTES {nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor:descriptor,bInheritHandle:0};
        let path = wide(std::ffi::OsStr::new(&name));
        let raw = unsafe { CreateNamedPipeW(path.as_ptr(), PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,1,
            64*1024,64*1024,0,&attrs) };
        // Capture last error before freeing descriptor.
        let result = os_handle(raw);
        unsafe {LocalFree(descriptor.cast());}
        Ok(Self {handle:result?,name})
    }
    fn peer_pid(&self) -> Result<Option<u32>, RuntimeError> {
        let raw = self.handle.as_raw_handle();
        if unsafe {ConnectNamedPipe(raw,ptr::null_mut())} == 0 {
            match io::Error::last_os_error().raw_os_error().map(|n|n as u32) {
                Some(ERROR_PIPE_LISTENING) => return Ok(None),
                Some(ERROR_PIPE_CONNECTED) => {},
                _ => return Err(io::Error::last_os_error().into()),
            }
        }
        let mut pid=0;
        if unsafe {GetNamedPipeClientProcessId(raw,&mut pid)}==0 || pid==0 {
            return Err("ELEVATION_PIPE_PEER_UNAVAILABLE".into());
        }
        Ok(Some(pid))
    }
}

struct PreparedBroker {
    payload: Vec<u8>,
    payload_sha256: String,
    nonce: String,
    helper: ImagePin,
    server_identity: PeerIdentity,
    target: ImagePin,
    cwd_path: PathBuf,
    cwd_pin: PinnedProjectDirectory,
    cwd_identity: String,
    pipe: LocalPipe,
    parameters: String,
}
impl PreparedBroker {
    /// No prompt, process creation, network, credential read, or elevation.
    fn prepare(mut payload:Payload) -> Result<Self,RuntimeError> {
        if elevated(unsafe {GetCurrentProcess()})? {return Err("ELEVATION_ALREADY_ELEVATED_REFUSED".into());}
        // The helper gives the command the machine environment; nothing is injected.
        if payload.environment != [0, 0] {return Err("ELEVATION_ENVIRONMENT_UNSUPPORTED".into());}
        let mut entropy = [0u8; 16];
        getrandom::fill(&mut entropy).map_err(|_| "ELEVATION_NONCE_UNAVAILABLE")?;
        let nonce = hex::encode(entropy);
        payload.request.nonce=nonce.clone();
        payload.validate(&nonce)?;
        let helper=ImagePin::open(&std::env::current_exe()?)?;
        let server_identity=observe_peer(unsafe{GetCurrentProcess()},&helper)?;
        let target=ImagePin::open(&path_units(&payload.request.executable))?;
        let cwd_path=bundle::ordinary(&path_units(&payload.request.cwd))?;
        if !same_spelling(&payload.request.executable,&target.path) || !same_spelling(&payload.request.cwd,&cwd_path) {
            return Err("ELEVATION_PATH_NOT_CANONICAL".into());
        }
        let cwd_pin=PinnedProjectDirectory::open(&cwd_path)?;
        let cwd_identity=agent_bridge_core::physical_file_identity(&bundle::pin(&cwd_path,true)?)?;
        let payload_bytes=protocol::frame(&payload,MAX_REQUEST)?;
        let payload_sha256=digest(&payload_bytes);
        // UAC shows exactly these parameters. Their printable ASCII form is
        // checked and never truncated; an unsafe display refuses the request.
        let parameters=protocol::helper_parameters(&HelperFields{nonce:nonce.clone(),
            broker_pid:server_identity.pid,broker_birth:server_identity.birth,
            request_sha256:payload_sha256.clone(),image_sha256:target.sha256.clone(),
            visible:payload.request.visible},&payload.request)?;
        let pipe=LocalPipe::create(&nonce)?;
        Ok(Self{payload:payload_bytes,payload_sha256,nonce,helper,server_identity,target,cwd_path,cwd_pin,cwd_identity,pipe,parameters})
    }
    fn verify(&self)->Result<(),RuntimeError>{
        self.helper.verify()?;self.target.verify()?;
        if observe_peer(unsafe{GetCurrentProcess()},&self.helper)?!=self.server_identity {
            return Err("ELEVATION_SERVER_INCARNATION_MISMATCH".into());
        }
        let _held=&self.cwd_pin;
        if agent_bridge_core::physical_file_identity(&bundle::pin(&self.cwd_path,true)?)?!=self.cwd_identity
            || digest(&self.payload)!=self.payload_sha256 {
            return Err("ELEVATION_REQUEST_CHANGED".into());
        }
        Ok(())
    }
}

// The expected incarnation is captured by an existing trusted process owner,
// not accepted as authority from an incoming client message or a PID alone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct PeerIdentity {
    pid: u32,
    birth: u64,
    image_identity: String,
    image_sha256: String,
    elevated: bool,
}
fn process_birth(handle: HANDLE) -> io::Result<u64> {
    let mut birth=FILETIME::default(); let mut exit=FILETIME::default();
    let mut kernel=FILETIME::default(); let mut user=FILETIME::default();
    if unsafe { GetProcessTimes(handle,&mut birth,&mut exit,&mut kernel,&mut user) }==0 {
        return Err(io::Error::last_os_error());
    }
    Ok((u64::from(birth.dwHighDateTime)<<32)|u64::from(birth.dwLowDateTime))
}
fn observe_peer(process: HANDLE, image: &ImagePin) -> Result<PeerIdentity,RuntimeError> {
    if unsafe {WaitForSingleObject(process,0)}!=WAIT_TIMEOUT {return Err("ELEVATION_PEER_NOT_RUNNING".into());}
    let pid=unsafe{GetProcessId(process)};
    let birth=process_birth(process)?;
    if pid==0 || birth==0 {return Err("ELEVATION_PEER_IDENTITY_UNAVAILABLE".into());}
    image.matches_process(process)?;
    let identity=PeerIdentity {pid,birth,image_identity:image.identity.clone(),image_sha256:image.sha256.clone(),elevated:elevated(process)?};
    if unsafe {WaitForSingleObject(process,0)}!=WAIT_TIMEOUT {return Err("ELEVATION_PEER_NOT_RUNNING".into());}
    Ok(identity)
}
struct PeerPin { process:OwnedHandle, expected:PeerIdentity, image:ImagePin }
impl PeerPin {
    fn open(expected:PeerIdentity, image:ImagePin) -> Result<Self,RuntimeError> {
        let process=os_handle(unsafe {OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|PROCESS_SYNCHRONIZE,0,expected.pid)})?;
        let pin=Self{process,expected,image};
        pin.verify()?;
        Ok(pin)
    }
    fn verify(&self)->Result<(),RuntimeError>{
        if observe_peer(self.process.as_raw_handle(),&self.image)?!=self.expected {
            return Err("ELEVATION_PEER_INCARNATION_MISMATCH".into());
        }
        Ok(())
    }
    fn verify_endpoint(&self, handle:HANDLE, server:bool)->Result<(),RuntimeError>{
        let endpoint_pid=||->Result<u32,RuntimeError>{
            let mut pid=0;
            let ok=unsafe {if server {GetNamedPipeServerProcessId(handle,&mut pid)}
                else {GetNamedPipeClientProcessId(handle,&mut pid)}};
            if ok==0||pid==0{return Err("ELEVATION_PIPE_PEER_UNAVAILABLE".into());}
            Ok(pid)
        };
        if endpoint_pid()?!=self.expected.pid{return Err("ELEVATION_PIPE_PEER_MISMATCH".into());}
        self.verify()?;
        if endpoint_pid()?!=self.expected.pid{return Err("ELEVATION_PIPE_PEER_MISMATCH".into());}
        Ok(())
    }
}

/// Retains the server process incarnation and the connected channel. A live
/// server PID alone or a syntactically valid nonce cannot authorize a command.
pub(super) struct AuthenticatedServer { pipe:File, pin:PeerPin }
impl AuthenticatedServer {
    fn connect(nonce:&str, expected:PeerIdentity, image:ImagePin)->Result<Self,RuntimeError>{
        use std::os::windows::fs::OpenOptionsExt;
        if !protocol::valid_nonce(nonce){return Err("ELEVATION_INVALID_NONCE".into());}
        let name=format!(r"\\.\pipe\AgentBridge.Elevation.{nonce}");
        // Identification-only SQOS prevents the server from impersonating
        // this client with its token. Connection is local, no WaitNamedPipe.
        let pipe=std::fs::OpenOptions::new().read(true).write(true)
            .security_qos_flags(0x0001_0000).open(name)?;
        let pin=PeerPin::open(expected,image)?;
        let mut owner=Self{pipe,pin};
        owner.available()?;
        // The broker reads these bytes before it checks the token Windows
        // captured for this client, and only then writes the one request.
        owner.send(nonce.as_bytes())?;
        Ok(owner)
    }
    fn available(&self)->Result<u32,RuntimeError>{
        let handle=self.pipe.as_raw_handle();
        self.pin.verify_endpoint(handle,true)?;
        let mut available=0;
        if unsafe{PeekNamedPipe(handle,ptr::null_mut(),0,ptr::null_mut(),&mut available,ptr::null_mut())}==0 {
            return Err("ELEVATION_CONTROL_CHANNEL_LOST".into());
        }
        Ok(available)
    }
    pub(super) fn verify(&self)->Result<(),RuntimeError>{
        // After the single request, the connected server channel is only a
        // lifetime witness. Any byte is unexpected, never consent, input or
        // a command.
        if self.available()?!=0{return Err("ELEVATION_UNEXPECTED_CONTROL_DATA".into());}
        Ok(())
    }
    /// The one framed request, read without blocking past its deadline.
    fn read_request(&mut self)->Result<Vec<u8>,RuntimeError>{
        let deadline=Instant::now()+REQUEST_TIMEOUT;
        let (mut framed,mut expected)=(Vec::new(),4usize);
        while framed.len()<expected {
            let available=self.available()? as usize;
            if available==0 {
                if Instant::now()>=deadline {return Err("ELEVATION_REQUEST_TIMEOUT".into());}
                std::thread::sleep(RELAY_TICK);
                continue;
            }
            let mut chunk=vec![0u8;available.min(expected-framed.len())];
            let read=self.pipe.read(&mut chunk)?;
            if read==0 {return Err("ELEVATION_CONTROL_CHANNEL_LOST".into());}
            framed.extend_from_slice(&chunk[..read]);
            if framed.len()==4 {
                let size=u32::from_be_bytes(framed[..4].try_into().expect("four-byte length")) as usize;
                if size==0 || size>MAX_REQUEST {return Err("ELEVATION_REQUEST_SIZE".into());}
                expected=4+size;
            }
        }
        Ok(framed)
    }
    fn send(&mut self, frame:&[u8])->Result<(),RuntimeError>{
        self.pipe.write_all(frame)?;
        Ok(())
    }
}

// Helper-side command ownership. The command is created by OwnedChild's
// atomic JOB_LIST launch, never adopted by a supplied PID. A relay loop must
// call poll_control before effects and at bounded intervals.
struct RelayState {
    control: Option<AuthenticatedServer>,
    child: Option<crate::owned_children::OwnedChild>,
    closed: bool,
    exit: Option<crate::owned_children::ChildExit>,
}
impl RelayState {
    fn cleanup(&mut self)->Result<(),RuntimeError>{
        self.closed=true;
        self.control.take(); // revoke the channel before draining the Job
        let Some(child)=self.child.as_mut() else{return Ok(());};
        child.close_stdin();
        child.terminate()?;
        let until=std::time::Instant::now()+std::time::Duration::from_secs(2);
        loop {
            // Cancellation discards bounded output; it is not a receipt
            // for a completed output stream or successful command.
            let mut buffer=[0u8;8192];
            let _=child.read_stdout(&mut buffer);
            let _=child.read_stderr(&mut buffer);
            if let Some(exit)=child.finish()? {
                self.exit=Some(exit);
                self.child.take();
                return Ok(());
            }
            if std::time::Instant::now()>=until {
                return Err("ELEVATION_JOB_CLEANUP_PENDING".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}
struct RelayOwner {
    state: std::sync::Arc<std::sync::Mutex<RelayState>>,
    lifecycle: crate::provider_owner::ProviderOwner,
}
impl RelayOwner {
    fn new(child:crate::owned_children::OwnedChild,control:AuthenticatedServer)->Self {
        let state=std::sync::Arc::new(std::sync::Mutex::new(RelayState{
            control:Some(control),child:Some(child),closed:false,exit:None,
        }));
        let cleanup=state.clone();
        let hook:crate::provider_owner::Cleanup=std::sync::Arc::new(move||
            cleanup.lock().unwrap_or_else(|error|error.into_inner()).cleanup());
        Self{state,lifecycle:crate::provider_owner::ProviderOwner::new(hook.clone(),hook)}
    }
    fn poll_control(&mut self)->Result<(),RuntimeError>{
        let result=match self.state.lock(){
            Ok(state) if !state.closed=>match state.control.as_ref(){
                Some(control)=>control.verify(),
                None=>Err("ELEVATION_CONTROL_CHANNEL_LOST".into()),
            },
            Ok(_)=>Err("ELEVATION_RELAY_CLOSED".into()),
            Err(_)=>Err("ELEVATION_RELAY_STATE_UNAVAILABLE".into()),
        };
        if let Err(error)=result {
            // Keep the real cause when cancellation succeeds. If cleanup
            // cannot be proved, retain the Job owner and report that failure.
            self.lifecycle.shutdown()?;
            return Err(error);
        }
        Ok(())
    }
    fn cancel(&mut self)->Result<(),RuntimeError>{self.lifecycle.shutdown()}
}

// Relays the started command until it exits, then reports its exit code.
fn relay_command(relay:&mut RelayOwner, nonce:&str)->Result<(),RuntimeError>{
    let mut buffer=vec![0u8;protocol::MAX_OUTPUT];
    let mut ended=[false;2];
    let mut root_exit=None;
    let mut next_control=Instant::now();
    loop {
        if Instant::now()>=next_control {
            relay.poll_control()?;
            next_control=Instant::now()+CONTROL_INTERVAL;
        }
        let mut state=relay.state.lock().map_err(|_| "ELEVATION_RELAY_STATE_UNAVAILABLE")?;
        let RelayState{control,child,..}=&mut *state;
        let (Some(control),Some(child))=(control.as_mut(),child.as_mut()) else {
            return Err("ELEVATION_RELAY_CLOSED".into());
        };
        for (index,stdout) in [(0,true),(1,false)] {
            for _ in 0..16 {
                if ended[index] {break;}
                let read=if stdout {child.read_stdout(&mut buffer)} else {child.read_stderr(&mut buffer)};
                match read {
                    Ok(0)=>ended[index]=true,
                    Ok(count)=>control.send(&if stdout {protocol::output_frame(&buffer[..count])?}
                        else {protocol::error_frame(&buffer[..count])?})?,
                    Err(error) if error.kind()==io::ErrorKind::WouldBlock=>break,
                    Err(error) if error.kind()==io::ErrorKind::Interrupted=>{},
                    Err(error)=>return Err(error.into()),
                }
            }
        }
        if root_exit.is_none() {
            if let Some(exit)=child.try_exit()? {
                // The command ends with its root program; descendants stop too.
                child.terminate()?;
                root_exit=Some((exit.code,Instant::now()+DRAIN_TIMEOUT));
            }
        }
        if let Some((exit_code,drain_until))=root_exit {
            let drained=ended==[true,true];
            let finished=drained && child.finish()?.is_some();
            if finished || Instant::now()>=drain_until {
                let error=if !drained {Some("OUTPUT_INCOMPLETE")} else if !finished {Some("JOB_CLEANUP_PENDING")}
                    else if exit_code.is_none() {Some("EXIT_CODE_UNAVAILABLE")} else {None};
                let receipt=Receipt::Completed{version:1,nonce:nonce.to_owned(),command_pid:child.root_pid(),
                    exit_code,error:error.map(str::to_owned),win32_error:None};
                return control.send(&protocol::receipt_frame(&receipt)?);
            }
        }
        drop(state);
        std::thread::sleep(RELAY_TICK);
    }
}

/// The digest-verified request a helper may start, with its pins held.
struct Admitted { request: Request, _target: ImagePin, _cwd: PinnedProjectDirectory }

// Every refusal here happens before a process exists, so it is reported as a
// failure to start. The stage names what did not match the UAC display.
fn admit_request(channel:&mut AuthenticatedServer, fields:&HelperFields, parameters:&str)
    ->Result<Admitted,&'static str>
{
    let framed=channel.read_request().map_err(|_| "REQUEST_READ")?;
    if digest(&framed)!=fields.request_sha256 {return Err("REQUEST_DIGEST_MISMATCH");}
    let payload:Payload=serde_json::from_slice(&framed[4..]).map_err(|_| "REQUEST_MALFORMED")?;
    payload.validate(&fields.nonce).map_err(|_| "REQUEST_INVALID")?;
    if payload.environment!=[0,0] {return Err("REQUEST_ENVIRONMENT");}
    if protocol::helper_parameters(fields,&payload.request).ok().as_deref()!=Some(parameters) {
        return Err("REQUEST_DISPLAY_MISMATCH");
    }
    let target=ImagePin::open(&path_units(&payload.request.executable)).map_err(|_| "TARGET_PIN")?;
    if target.sha256!=fields.image_sha256 {return Err("TARGET_IMAGE_MISMATCH");}
    let cwd=bundle::ordinary(&path_units(&payload.request.cwd)).map_err(|_| "CWD_PIN")?;
    if !same_spelling(&payload.request.executable,&target.path) || !same_spelling(&payload.request.cwd,&cwd) {
        return Err("PATH_NOT_CANONICAL");
    }
    let cwd=PinnedProjectDirectory::open(&cwd).map_err(|_| "CWD_PIN")?;
    Ok(Admitted{request:payload.request,_target:target,_cwd:cwd})
}

fn own_command_line()->Result<String,RuntimeError>{
    use windows_sys::Win32::System::Environment::GetCommandLineW;
    // SAFETY: the process command line is NUL-terminated and lives as long as the process.
    let raw=unsafe{GetCommandLineW()};
    if raw.is_null() {return Err(HELPER_ARGUMENTS_REFUSED.into());}
    let mut length=0usize;
    while length<32_768 && unsafe{*raw.add(length)}!=0 {length+=1;}
    let units=unsafe{std::slice::from_raw_parts(raw,length)};
    String::from_utf16(units).map_err(|_| HELPER_ARGUMENTS_REFUSED.into())
}

/// Elevated helper entry. It runs only the request whose digests and exact
/// text UAC displayed as its own parameters, for its authenticated broker.
pub(crate) fn serve_helper()->Result<i32,RuntimeError>{
    // First, so that no later library load searches the application, current
    // or PATH directories: only System32 and explicitly named files remain.
    const LOAD_LIBRARY_SEARCH_SYSTEM32:u32=0x0800;
    if unsafe{SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)}==0 {
        return Err("ELEVATION_HELPER_DLL_SEARCH".into());
    }
    let line=own_command_line()?;
    let parameters=protocol::parameters_after_program(&line).ok_or(HELPER_ARGUMENTS_REFUSED)?;
    let fields=protocol::parse_helper_fields(parameters).map_err(|_| HELPER_ARGUMENTS_REFUSED)?;
    if !elevated(unsafe{GetCurrentProcess()})? {return Err("ELEVATION_HELPER_NOT_ELEVATED".into());}
    let image=ImagePin::open(&std::env::current_exe()?)?;
    let broker=PeerIdentity{pid:fields.broker_pid,birth:fields.broker_birth,
        image_identity:image.identity.clone(),image_sha256:image.sha256.clone(),elevated:false};
    let mut channel=AuthenticatedServer::connect(&fields.nonce,broker,image)?;
    let failed=|stage:&str,win32_error:Option<u32>| protocol::receipt_frame(&Receipt::Failed{version:1,
        nonce:fields.nonce.clone(),stage:stage.to_owned(),win32_error});
    let admitted=match admit_request(&mut channel,&fields,parameters) {
        Ok(admitted)=>admitted,
        Err(stage)=>{ let _=channel.send(&failed(stage,None)?); return Err(stage.into()); }
    };
    let environment=match command_environment() {
        Ok(environment)=>environment,
        Err(error)=>{
            let _=channel.send(&failed("COMMAND_ENVIRONMENT",error.raw_os_error().map(|code| code as u32))?);
            return Err(error.into());
        }
    };
    channel.verify()?;
    let request=&admitted.request;
    let mut command=request.command.clone();
    let child=crate::owned_children::OwnedChild::spawn_terminal_exact(&path_units(&request.executable),
        &mut command,&path_units(&request.cwd),&environment,request.visible);
    let mut child=match child {
        Ok(child)=>child,
        Err(error)=>{
            let code=error.raw_os_error().map(|code| code as u32);
            let _=channel.send(&failed("COMMAND_CREATE",code)?);
            return Err(error.into());
        }
    };
    // The elevated command may now rename or delete its image and directory.
    drop(admitted);
    child.close_stdin();
    let started=protocol::receipt_frame(&Receipt::Started{version:1,nonce:fields.nonce.clone(),
        command_pid:child.root_pid(),elevated:true})?;
    let sent=channel.send(&started);
    let mut relay=RelayOwner::new(child,channel);
    let result=sent.and_then(|()| relay_command(&mut relay,&fields.nonce));
    // Closing the channel and the Job happens on every path.
    let cleanup=relay.cancel();
    result.and(cleanup).map(|()| 0)
}

/// The token Windows captured when the client opened its end of the pipe.
/// The helper opens it with static tracking, so this is the opener's token
/// even if the handle later moves to another process. Impersonation is per
/// thread and exists only on this short thread, which ends even if the
/// revert fails.
fn pipe_client_token(pipe:&OwnedHandle)->io::Result<OwnedHandle>{
    std::thread::scope(|scope| {
        let worker=std::thread::Builder::new().name("agent-bridge-pipe-client-token".into()).spawn_scoped(scope,|| {
            // SAFETY: the borrowed pipe handle outlives this scoped thread.
            if unsafe{ImpersonateNamedPipeClient(pipe.as_raw_handle())}==0 {return Err(io::Error::last_os_error());}
            let mut raw=ptr::null_mut();
            // OpenAsSelf: an identification-level token cannot open objects itself.
            let opened=unsafe{OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,1,&mut raw)}!=0;
            let token=if opened {os_handle(raw)} else {Err(io::Error::last_os_error())};
            if unsafe{RevertToSelf()}==0 {return Err(io::Error::last_os_error());}
            token
        })?;
        worker.join().unwrap_or_else(|_| Err(io::Error::other("ELEVATION_PIPE_TOKEN_THREAD")))
    })
}

/// Only the elevated token of this account, in this Windows session, may hold
/// the helper's end of the pipe. A credential prompt that names another
/// account yields another user SID and is refused here.
fn helper_token_admitted(pipe:&OwnedHandle)->io::Result<bool>{
    let client=pipe_client_token(pipe)?;
    let own=process_token(unsafe{GetCurrentProcess()})?;
    let (client,own)=(client.as_raw_handle(),own.as_raw_handle());
    Ok(token_elevated(client)? && same_user(client,own)?
        && token_value::<u32>(client,TokenSessionId)?==token_value::<u32>(own,TokenSessionId)?)
}

/// Collects the helper's first bytes, which repeat the nonce. Windows lets a
/// pipe server inspect its client's token only after reading from it.
fn read_hello(pipe:&LocalPipe, nonce:&str, hello:&mut Vec<u8>)->Result<bool,(&'static str,Option<u32>)>{
    let handle=pipe.handle.as_raw_handle();
    let mut available=0u32;
    if unsafe{PeekNamedPipe(handle,ptr::null_mut(),0,ptr::null_mut(),&mut available,ptr::null_mut())}==0 {
        return Err(("HELPER_HELLO",last_error()));
    }
    let wanted=nonce.len().saturating_sub(hello.len());
    if available>0 && wanted>0 {
        let mut chunk=vec![0u8;wanted.min(available as usize)];
        let mut read=0u32;
        // SAFETY: a live buffer and the owned nonblocking pipe.
        if unsafe{ReadFile(handle,chunk.as_mut_ptr(),chunk.len() as u32,&mut read,ptr::null_mut())}==0 || read==0 {
            return Err(("HELPER_HELLO",last_error()));
        }
        hello.extend_from_slice(&chunk[..read as usize]);
    }
    if !nonce.as_bytes().starts_with(hello) {return Err(("HELPER_HELLO_MISMATCH",None));}
    Ok(hello.len()==nonce.len())
}

/// One pending UAC prompt per process. Its launch thread blocks until the
/// operator answers, and further administrator requests are refused meanwhile.
static CONSENT_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
struct ConsentSlot;
impl ConsentSlot {
    fn claim()->io::Result<Self>{
        CONSENT_IN_FLIGHT.compare_exchange(false,true,Ordering::AcqRel,Ordering::Acquire).map(|_| Self)
            .map_err(|_| io::Error::other("PROCESS_ADMIN_CONSENT_BUSY: another administrator request is awaiting UAC consent"))
    }
}
impl Drop for ConsentSlot {
    fn drop(&mut self){ CONSENT_IN_FLIGHT.store(false,Ordering::Release); }
}

/// The operator's UAC answer: the elevated helper process, or a Win32 error.
type Consent=Result<OwnedHandle,Option<u32>>;

fn request_consent(helper:&Path, directory:&Path, parameters:&str)->Consent{
    use windows_sys::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE};
    use windows_sys::Win32::UI::Shell::{SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    let verb=wide(std::ffi::OsStr::new("runas"));
    let file=wide(helper.as_os_str());
    let parameters=wide(std::ffi::OsStr::new(parameters));
    // The helper starts in System32, which only administrators can change.
    let directory=wide(directory.as_os_str());
    // nShow stays 0 (SW_HIDE): the helper owns no window.
    let mut info=SHELLEXECUTEINFOW{cbSize:size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask:SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NOASYNC|SEE_MASK_FLAG_NO_UI,
        lpVerb:verb.as_ptr(),lpFile:file.as_ptr(),lpParameters:parameters.as_ptr(),
        lpDirectory:directory.as_ptr(),..Default::default()};
    // Shell execution may load COM extensions; this thread owns its apartment.
    let apartment=unsafe{CoInitializeEx(ptr::null(),(COINIT_APARTMENTTHREADED|COINIT_DISABLE_OLE1DDE) as u32)}>=0;
    // SAFETY: every pointer refers to a live NUL-terminated buffer above.
    let launched=unsafe{windows_sys::Win32::UI::Shell::ShellExecuteExW(&mut info)}!=0;
    let error=last_error();
    if apartment {unsafe{CoUninitialize()};}
    if !launched {return Err(error);}
    os_handle(info.hProcess).map_err(|error| error.raw_os_error().map(|code| code as u32))
}

/// Broker side of one elevated command, driven by the terminal worker. A
/// PID grants nothing here: cancel closes the pipe, and the helper then ends
/// the Job that holds the command and its descendants.
pub(crate) struct ElevatedRelay {
    status: Arc<Mutex<serde_json::Value>>,
    decoder: protocol::Decoder,
    nonce: String,
    request_sha256: String,
    parameters: String,
    prepared: Option<PreparedBroker>,
    pipe: Option<LocalPipe>,
    consent: Option<mpsc::Receiver<Consent>>,
    helper: Option<OwnedHandle>,
    helper_pid: u32,
    connected_at: Option<u64>,
    connect_until: Option<Instant>,
    hello: Vec<u8>,
    helper_token: fn(&OwnedHandle)->io::Result<bool>,
    authenticated: bool,
    written: usize,
    delivered: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}
impl ElevatedRelay {
    /// Refuses unless the UAC preflight passes, then requests consent on a
    /// detached thread. The terminal never blocks on the prompt.
    pub(crate) fn start(executable:&Path, command:Vec<u16>, cwd:&Path, visible:bool,
        status:Arc<Mutex<serde_json::Value>>)->io::Result<Self>
    {
        super::policy::preflight()
            .map_err(|reason| io::Error::other(format!("PROCESS_ADMIN_UAC_POLICY_REFUSED: {reason}")))?;
        let slot=ConsentSlot::claim()?;
        let refused=|error:RuntimeError| io::Error::other(format!("PROCESS_ADMIN_REQUEST_REFUSED: {error}"));
        let request=Request{version:1,nonce:String::new(),executable:executable.as_os_str().encode_wide().collect(),
            command,cwd:cwd.as_os_str().encode_wide().collect(),visible};
        let prepared=PreparedBroker::prepare(Payload{request,environment:vec![0,0]}).map_err(refused)?;
        // UAC shows the image digests, not the libraries Windows loads beside
        // them. The pins held by `prepared` keep both paths in place meanwhile.
        for (role,image) in [("Agent Bridge",&prepared.helper.path),("the target program",&prepared.target.path)] {
            super::policy::require_admin_only(image).map_err(|reason| io::Error::other(format!(
                "PROCESS_ADMIN_INSTALL_WRITABLE: {role}: {reason}; install it in a directory that only administrators can change, such as under C:\\Program Files")))?;
        }
        let directory=system_directory()?;
        // The launch thread keeps the helper image pinned until UAC answers,
        // even if this relay is cancelled and dropped meanwhile.
        let launch=prepared.helper.share().map_err(refused)?;
        prepared.verify().map_err(refused)?;
        let shown=prepared.parameters.clone();
        let (sender,consent)=mpsc::sync_channel(1);
        let relay=Self::open(prepared,status,consent)?;
        std::thread::Builder::new().name("agent-bridge-uac-consent".into()).spawn(move||{
            let _slot=slot;
            let answer=request_consent(&launch.path,&directory,&shown);
            drop(launch);
            let _=sender.send(answer);
        })?;
        Ok(relay)
    }

    fn open(prepared:PreparedBroker, status:Arc<Mutex<serde_json::Value>>,
        consent:mpsc::Receiver<Consent>)->io::Result<Self>
    {
        let mut decoder=protocol::Decoder::new(prepared.nonce.clone())?;
        decoder.feed(&protocol::receipt_frame(&Receipt::ConsentPending{version:1,nonce:prepared.nonce.clone()})?)?;
        let relay=Self{status,decoder,nonce:prepared.nonce.clone(),request_sha256:prepared.payload_sha256.clone(),
            parameters:prepared.parameters.clone(),prepared:Some(prepared),pipe:None,
            consent:Some(consent),helper:None,helper_pid:0,connected_at:None,connect_until:None,
            hello:Vec::new(),helper_token:helper_token_admitted,
            authenticated:false,written:0,delivered:false,stdout:Vec::new(),stderr:Vec::new()};
        relay.publish();
        Ok(relay)
    }

    fn closed(&self)->bool { self.prepared.is_none() && self.pipe.is_none() }
    fn terminal(&self)->bool {
        matches!(self.decoder.progress, Progress::Completed{..} | Progress::Failed{..} | Progress::Incomplete{..})
    }
    fn close(&mut self) { self.prepared=None; self.pipe=None; self.consent=None; }

    // Before the whole request reaches the pipe the helper cannot start it,
    // so this is a failure to start. Afterwards the outcome is uncertain.
    fn fail(&mut self, stage:&str, win32_error:Option<u32>) {
        let receipt=Receipt::Failed{version:1,nonce:self.nonce.clone(),stage:stage.to_owned(),win32_error};
        if self.delivered || protocol::receipt_frame(&receipt).and_then(|frame| self.decoder.feed(&frame)).is_err() {
            let _=self.decoder.eof();
        }
        self.close();
    }

    fn pump(&mut self) {
        if !self.closed() {
            if let Err((stage,win32_error))=self.advance() { self.fail(stage,win32_error); }
            // A terminal receipt ends the relay; frames before it are buffered.
            if self.terminal() { self.close(); }
        }
        self.publish();
    }

    fn advance(&mut self)->Result<(),(&'static str,Option<u32>)> {
        if let Some(consent)=&self.consent {
            match consent.try_recv() {
                Ok(Ok(helper))=>{
                    self.helper_pid=unsafe{GetProcessId(helper.as_raw_handle())};
                    self.helper=Some(helper);
                    self.consent=None;
                    self.connect_until=Some(Instant::now()+CONNECT_TIMEOUT);
                    if self.helper_pid==0 {return Err(("HELPER_IDENTITY",last_error()));}
                }
                Ok(Err(error))=>{ self.consent=None; return Err(("UAC_REQUEST",error)); }
                Err(mpsc::TryRecvError::Empty)=>{}
                Err(mpsc::TryRecvError::Disconnected)=>{ self.consent=None; return Err(("UAC_REQUEST",None)); }
            }
        }
        if !self.delivered && self.connect_until.is_some_and(|until| Instant::now()>=until) {
            return Err(("HELPER_CONNECT_TIMEOUT",None));
        }
        if !self.authenticated { return self.authenticate(); }
        if !self.delivered { return self.deliver(); }
        self.receive();
        Ok(())
    }

    fn authenticate(&mut self)->Result<(),(&'static str,Option<u32>)> {
        let Some(prepared)=&self.prepared else {return Ok(());};
        if let Some(pid)=prepared.pipe.peer_pid().map_err(|_| ("HELPER_CONNECT",None))? {
            // A connection already present before the helper process existed
            // cannot be the helper, even if a later process reuses its PID.
            let connected_at=*self.connected_at.get_or_insert_with(filetime_now);
            let Some(helper)=&self.helper else {return Ok(());};
            let raw=helper.as_raw_handle();
            let born=process_birth(raw).map_err(|error| ("HELPER_IDENTITY",error.raw_os_error().map(|code| code as u32)))?;
            if pid!=self.helper_pid || !running(raw) || connected_at<born || prepared.helper.matches_process(raw).is_err() {
                return Err(("HELPER_PEER_MISMATCH",None));
            }
            if !read_hello(&prepared.pipe,&prepared.nonce,&mut self.hello)? {return Ok(());}
            // The PID names whoever opened the client end. The token Windows
            // captured at that open decides whether it is the elevated helper.
            let admitted=(self.helper_token)(&prepared.pipe.handle)
                .map_err(|error| ("HELPER_TOKEN_UNAVAILABLE",error.raw_os_error().map(|code| code as u32)))?;
            if !admitted {return Err(("HELPER_TOKEN_MISMATCH",None));}
            prepared.verify().map_err(|_| ("BROKER_REQUEST_CHANGED",None))?;
            self.authenticated=true;
            return Ok(());
        }
        if self.helper.as_ref().is_some_and(|helper| !running(helper.as_raw_handle())) {
            return Err(("HELPER_EXITED_BEFORE_CONNECT",None));
        }
        Ok(())
    }

    fn deliver(&mut self)->Result<(),(&'static str,Option<u32>)> {
        let Some(prepared)=&self.prepared else {return Ok(());};
        let remaining=&prepared.payload[self.written..];
        let mut count=0u32;
        // SAFETY: a live buffer and the owned nonblocking pipe; partial writes are expected.
        if unsafe{WriteFile(prepared.pipe.handle.as_raw_handle(),remaining.as_ptr(),
            remaining.len().min(protocol::MAX_OUTPUT) as u32,&mut count,ptr::null_mut())}==0 {
            return Err(("REQUEST_WRITE",last_error()));
        }
        self.written+=count as usize;
        if self.written==prepared.payload.len() {
            // From here the command may run. Keep only the pipe: the helper
            // re-pins the request, and the command may change those files.
            let PreparedBroker{pipe,..}=self.prepared.take().expect("prepared broker");
            self.pipe=Some(pipe);
            self.delivered=true;
        }
        Ok(())
    }

    fn receive(&mut self) {
        let Some(pipe)=&self.pipe else {return;};
        let handle=pipe.handle.as_raw_handle();
        for _ in 0..16 {
            if self.stdout.len()>=RELAY_BUFFER || self.stderr.len()>=RELAY_BUFFER {return;}
            let mut available=0u32;
            if unsafe{PeekNamedPipe(handle,ptr::null_mut(),0,ptr::null_mut(),&mut available,ptr::null_mut())}==0 {
                // The helper closed its end: only a terminal receipt completes the stream.
                let _=self.decoder.eof();
                self.close();
                return;
            }
            if available==0 {return;}
            let mut buffer=vec![0u8;(available as usize).min(protocol::MAX_OUTPUT)];
            let mut read=0u32;
            if unsafe{ReadFile(handle,buffer.as_mut_ptr(),buffer.len() as u32,&mut read,ptr::null_mut())}==0 || read==0 {
                let _=self.decoder.eof();
                self.close();
                return;
            }
            match self.decoder.feed(&buffer[..read as usize]) {
                Ok(output)=>{ self.stdout.extend(output.stdout); self.stderr.extend(output.stderr); }
                Err(_)=>{ self.close(); return; }
            }
        }
    }

    fn publish(&self) {
        let state=match &self.decoder.progress {
            Progress::Preparing=>"preparing",
            Progress::AwaitingConsent if self.helper.is_some()=>"consent_approved",
            Progress::AwaitingConsent=>"consent_pending",
            Progress::Started{..}=>"started",
            Progress::Completed{error:None,..}=>"completed",
            Progress::Completed{..}=>"completed_with_relay_error",
            Progress::Failed{stage,win32_error:Some(1223)} if stage=="UAC_REQUEST"=>"consent_declined",
            Progress::Failed{..}=>"not_started",
            Progress::Incomplete{..}=>"incomplete",
        };
        let may_have_run=self.delivered && !matches!(self.decoder.progress, Progress::Failed{..});
        let value=serde_json::json!({"state":state,"request_sha256":self.request_sha256,
            "uac_parameters":self.parameters,"command_may_have_run":may_have_run,
            "progress":self.decoder.progress});
        *self.status.lock().unwrap_or_else(|error| error.into_inner())=value;
    }

    fn outcome(&self)->String {
        match &self.decoder.progress {
            Progress::Completed{error:Some(error),..}=>format!(
                "PROCESS_ADMIN_OUTPUT_INCOMPLETE: the elevated command exited but its relay reported {error}"),
            Progress::Failed{stage,win32_error:Some(1223)} if stage=="UAC_REQUEST"=>
                "PROCESS_ADMIN_CONSENT_DECLINED: UAC consent was declined or cancelled (Win32 error 1223); no command ran".into(),
            Progress::Failed{stage,win32_error}=>format!("PROCESS_ADMIN_NOT_STARTED: stage={stage}, win32_error={}; no command ran",
                win32_error.map_or_else(|| "none".to_owned(),|code| code.to_string())),
            Progress::Incomplete{command_pid:Some(_)}=>"PROCESS_ADMIN_RELAY_INCOMPLETE: the elevated command started but its relay ended without a completion receipt; its result is unknown and it will not be retried".into(),
            _=>"PROCESS_ADMIN_RELAY_INCOMPLETE: the elevated command may have run; its result is unknown and it will not be retried".into(),
        }
    }

    fn read(&mut self, stdout:bool, buffer:&mut [u8])->io::Result<usize> {
        if self.pipe.is_some() { self.pump(); }
        let source=if stdout {&mut self.stdout} else {&mut self.stderr};
        if !source.is_empty() {
            let count=buffer.len().min(source.len());
            buffer[..count].copy_from_slice(&source[..count]);
            source.drain(..count);
            return Ok(count);
        }
        if !self.closed() && !self.terminal() {return Err(io::ErrorKind::WouldBlock.into());}
        match self.decoder.progress {
            // Only a verified completion receipt ends a complete stream.
            Progress::Completed{error:None,..}=>Ok(0),
            _=>Err(io::Error::other(self.outcome())),
        }
    }
    pub(crate) fn read_stdout(&mut self, buffer:&mut [u8])->io::Result<usize> { self.read(true,buffer) }
    pub(crate) fn read_stderr(&mut self, buffer:&mut [u8])->io::Result<usize> { self.read(false,buffer) }

    pub(crate) fn try_exit(&mut self)->io::Result<Option<Option<i32>>> {
        self.pump();
        match &self.decoder.progress {
            Progress::Completed{exit_code,error:None,..}=>Ok(Some(*exit_code)),
            Progress::Preparing | Progress::AwaitingConsent | Progress::Started{..}=>Ok(None),
            _=>Err(io::Error::other(self.outcome())),
        }
    }

    /// Never retries and never stops a process by PID: it closes the pipe.
    pub(crate) fn terminate(&mut self)->io::Result<()> {
        if !self.closed() {
            if !self.terminal() { self.fail("CANCELLED_BEFORE_START",None); }
            self.close();
            self.publish();
        }
        Ok(())
    }

    /// Confirms cleanup only after the helper exited, which closes its Job.
    pub(crate) fn finish(&mut self)->io::Result<Option<Option<i32>>> {
        if !self.closed() {return Ok(None);}
        if let Some(helper)=&self.helper {
            match unsafe{WaitForSingleObject(helper.as_raw_handle(),0)} {
                WAIT_OBJECT_0=>{}
                WAIT_TIMEOUT=>return Ok(None),
                _=>return Err(io::Error::last_os_error()),
            }
        }
        Ok(Some(match self.decoder.progress { Progress::Completed{exit_code,..}=>exit_code, _=>None }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request()->Payload{
        let path=bundle::ordinary(&std::env::current_exe().unwrap()).unwrap();
        let cwd=path.parent().unwrap().to_path_buf();
        Payload{request:Request{version:1,nonce:"0".repeat(32),
            executable:path.as_os_str().encode_wide().collect(),
            command:wide(std::ffi::OsStr::new(&format!("\"{}\" --help",path.display()))),
            cwd:cwd.as_os_str().encode_wide().collect(),visible:false},environment:vec![0,0]}
    }
    #[test]
    fn broker_preparation_pins_exact_bytes_without_consent_or_launch(){
        let prepared=PreparedBroker::prepare(request()).unwrap();
        assert_eq!(prepared.payload_sha256,digest(&prepared.payload));
        // UAC displays the digests and the broker incarnation the helper checks.
        let fields=protocol::parse_helper_fields(&prepared.parameters).unwrap();
        assert_eq!((fields.request_sha256.as_str(),fields.image_sha256.as_str(),fields.nonce.as_str()),
            (prepared.payload_sha256.as_str(),prepared.target.sha256.as_str(),prepared.nonce.as_str()));
        assert_eq!((fields.broker_pid,fields.broker_birth),(prepared.server_identity.pid,prepared.server_identity.birth));
        assert!(prepared.parameters.ends_with(" --help"));
        assert!(prepared.pipe.name.ends_with(&prepared.nonce));
        assert_eq!(prepared.pipe.peer_pid().unwrap(),None);
        prepared.verify().unwrap();
    }

    fn server_image()->ImagePin {ImagePin::open(&std::env::current_exe().unwrap()).unwrap()}
    fn connect(server:&PreparedBroker)->AuthenticatedServer {
        let channel=AuthenticatedServer::connect(&server.nonce,server.server_identity.clone(),server_image()).unwrap();
        assert_eq!(server.pipe.peer_pid().unwrap(),Some(std::process::id()));
        let client=PeerPin::open(server.server_identity.clone(),server_image()).unwrap();
        client.verify_endpoint(server.pipe.handle.as_raw_handle(),false).unwrap();
        channel
    }
    #[test]
    fn real_pipe_requires_expected_server_incarnation_and_image() {
        let server=PreparedBroker::prepare(request()).unwrap();
        let channel=connect(&server);
        channel.verify().unwrap();
        for field in ["birth","pid","image","sha256","elevation"] {
            let mut wrong=server.server_identity.clone();
            match field {
                "birth"=>wrong.birth^=1,
                "pid"=>wrong.pid=0,
                "image"=>wrong.image_identity.push_str("-wrong"),
                "sha256"=>wrong.image_sha256="0".repeat(64),
                "elevation"=>wrong.elevated=true,
                _=>unreachable!(),
            }
            assert!(PeerPin::open(wrong,server_image()).is_err(),"{field}");
        }
        drop(server);
        assert!(channel.verify().is_err(),"closed server must not retain authority");
    }
    fn until_output(child:&mut crate::owned_children::OwnedChild,needle:&str)->String{
        let until=std::time::Instant::now()+std::time::Duration::from_secs(5);
        let mut data=Vec::new();
        loop {
            let mut buffer=[0u8;4096];
            match child.read_stdout(&mut buffer) {
                Ok(n)=>data.extend_from_slice(&buffer[..n]),
                Err(e) if e.kind()==io::ErrorKind::WouldBlock=>{},
                Err(e)=>panic!("{e}"),
            }
            assert!(data.len()<=64*1024,"fixture output bound");
            let text=String::from_utf8_lossy(&data);
            if text.split_once(needle).is_some_and(|(_,rest)|rest.contains('\n')) {return text.into_owned();}
            assert!(std::time::Instant::now()<until,"fixture did not emit {needle}");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    fn normal_child() -> crate::owned_children::OwnedChild {
        use crate::owned_children::{ChildSpec,OwnedChild};
        let exe=crate::test_process_fixture::program();
        let mut child=OwnedChild::spawn(&ChildSpec{
            cwd:exe.parent().unwrap().to_path_buf(),executable:exe,
            arguments:crate::test_process_fixture::args("owned_children::tests::protocol_fixture",&[])
                .into_iter().map(Into::into).collect(),env_overrides:Default::default(),
        }).unwrap();
        until_output(&mut child,"fixture-ready");
        assert!(child.owns_process(child.root_pid()).unwrap());
        child
    }

    fn assert_drained(relay: &RelayOwner) {
        let state = relay.state.lock().unwrap();
        assert!(state.closed && state.control.is_none() && state.child.is_none() && state.exit.is_some());
    }

    #[test]
    fn relay_revocation_preserves_a_neighbor_and_direct_cancel_is_idempotent() {
        let server = PreparedBroker::prepare(request()).unwrap();
        let other = PreparedBroker::prepare(request()).unwrap();
        let mut relay = RelayOwner::new(normal_child(), connect(&server));
        let mut neighbor = RelayOwner::new(normal_child(), connect(&other));
        relay.poll_control().unwrap();
        relay.lifecycle.revoker()().unwrap();
        assert_drained(&relay);
        assert_eq!(relay.poll_control().unwrap_err().to_string(), "ELEVATION_RELAY_CLOSED");
        neighbor.poll_control().unwrap();
        assert!(neighbor.state.lock().unwrap().child.as_mut().unwrap().try_exit().unwrap().is_none());
        neighbor.cancel().unwrap();
        neighbor.cancel().unwrap();
        assert_drained(&neighbor);
    }

    #[test]
    fn relay_channel_loss_cancels_real_normal_token_job_including_descendants() {
        use std::time::{Duration,Instant};
        let server=PreparedBroker::prepare(request()).unwrap();
        let control=connect(&server);
        let mut child = normal_child();
        let heartbeat=std::env::temp_dir().join(format!("ab-relay-heartbeat-{}-{}",std::process::id(),child.root_pid()));
        assert!(!heartbeat.exists());
        let mut message=serde_json::to_vec(&serde_json::json!({"action":"spawn","path":heartbeat})).unwrap();
        message.push(b'\n');
        let mut sent=0;let until=Instant::now()+Duration::from_secs(5);
        while sent<message.len() {
            match child.write_stdin(&message[sent..]) {
                Ok(n)=>sent+=n,
                Err(e) if e.kind()==io::ErrorKind::WouldBlock=>{},
                Err(e)=>panic!("{e}"),
            }
            assert!(Instant::now()<until);
            std::thread::sleep(Duration::from_millis(2));
        }
        let out=until_output(&mut child,"descendant:");
        let pid=out.lines().find_map(|line|line.split_once("descendant:").map(|(_,s)|s.parse::<u32>().unwrap())).unwrap();
        assert!(child.owns_process(pid).unwrap());
        while std::fs::metadata(&heartbeat).map(|m|m.len()).unwrap_or(0)<3 {
            assert!(Instant::now()<until);
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut relay=RelayOwner::new(child,control);
        relay.poll_control().unwrap();
        drop(server);
        assert!(relay.poll_control().is_err());
        assert_drained(&relay);
        relay.cancel().unwrap();
        let len=std::fs::metadata(&heartbeat).unwrap().len();
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(std::fs::metadata(&heartbeat).unwrap().len(),len);
        std::fs::remove_file(heartbeat).unwrap();
    }

    #[test]
    fn relay_refuses_unsolicited_control_bytes_before_any_effect() {
        use windows_sys::Win32::Storage::FileSystem::WriteFile;
        let server=PreparedBroker::prepare(request()).unwrap();
        let control=connect(&server);
        control.verify().unwrap();
        // This byte is malformed input, not simulated consent or a command.
        let bytes=[0xffu8];let mut written=0;
        assert_ne!(unsafe{WriteFile(server.pipe.handle.as_raw_handle(),bytes.as_ptr(),1,&mut written,ptr::null_mut())},0);
        assert_eq!(written,1);
        assert_eq!(control.verify().unwrap_err().to_string(),"ELEVATION_UNEXPECTED_CONTROL_DATA");
        // The same malformed channel must also cancel a real ordinary-token
        // Job. No elevated token, local confirmation or helper role is used.
        let mut relay=RelayOwner::new(normal_child(),control);
        assert_eq!(relay.poll_control().unwrap_err().to_string(),"ELEVATION_UNEXPECTED_CONTROL_DATA");
        assert_drained(&relay);
    }

    #[test]
    fn broker_refuses_ambiguous_or_injected_environment_before_prompt(){
        let mut p=request();
        p.environment="PATH=C:\\untrusted\0\0".encode_utf16().collect();
        assert!(PreparedBroker::prepare(p).is_err());
        let mut p=request();
        p.environment="TMP=C:\\a\0tmp=C:\\b\0\0".encode_utf16().collect();
        assert!(PreparedBroker::prepare(p).is_err());
        let mut p=request();
        p.environment="TEMP=C:\\a\0".encode_utf16().collect();
        assert!(PreparedBroker::prepare(p).is_err());
        let mut p=request();
        p.environment="SystemRoot=C:\\Windows\0TEMP=C:\\temp\0\0".encode_utf16().collect();
        assert!(p.validate(&p.request.nonce).is_ok());
        // Even an approved block is refused: the helper gives the command
        // the machine environment and UAC does not display one.
        assert_eq!(PreparedBroker::prepare(p).err().unwrap().to_string(),"ELEVATION_ENVIRONMENT_UNSUPPORTED");
    }


    fn delivered(server:&PreparedBroker)->AuthenticatedServer {
        let channel=connect(server);
        let mut written=0;
        assert_ne!(unsafe{WriteFile(server.pipe.handle.as_raw_handle(),server.payload.as_ptr(),
            server.payload.len() as u32,&mut written,ptr::null_mut())},0);
        assert_eq!(written as usize,server.payload.len());
        channel
    }

    #[test]
    fn helper_admits_only_the_request_uac_displayed() {
        let server=PreparedBroker::prepare(request()).unwrap();
        let fields=protocol::parse_helper_fields(&server.parameters).unwrap();
        let admitted=admit_request(&mut delivered(&server),&fields,&server.parameters).unwrap();
        assert_eq!(admitted.request.command,request().request.command);

        let server=PreparedBroker::prepare(request()).unwrap();
        let mut wrong=protocol::parse_helper_fields(&server.parameters).unwrap();
        wrong.request_sha256="0".repeat(64);
        assert_eq!(admit_request(&mut delivered(&server),&wrong,&server.parameters).err(),Some("REQUEST_DIGEST_MISMATCH"));

        let server=PreparedBroker::prepare(request()).unwrap();
        let fields=protocol::parse_helper_fields(&server.parameters).unwrap();
        let shown=server.parameters.replace(" --help"," --version");
        assert_eq!(admit_request(&mut delivered(&server),&fields,&shown).err(),Some("REQUEST_DISPLAY_MISMATCH"));

        // A consistent display that names another image digest.
        let server=PreparedBroker::prepare(request()).unwrap();
        let mut fields=protocol::parse_helper_fields(&server.parameters).unwrap();
        fields.image_sha256="0".repeat(64);
        let payload:Payload=serde_json::from_slice(&server.payload[4..]).unwrap();
        let shown=protocol::helper_parameters(&fields,&payload.request).unwrap();
        assert_eq!(admit_request(&mut delivered(&server),&fields,&shown).err(),Some("TARGET_IMAGE_MISMATCH"));
    }

    fn pending_relay(prepared:PreparedBroker)->(ElevatedRelay,mpsc::SyncSender<Consent>,Arc<Mutex<serde_json::Value>>) {
        let status=Arc::new(Mutex::new(serde_json::Value::Null));
        let (sender,consent)=mpsc::sync_channel(1);
        let relay=ElevatedRelay::open(prepared,Arc::clone(&status),consent).unwrap();
        assert_eq!(status.lock().unwrap()["state"],"consent_pending");
        (relay,sender,status)
    }
    fn process(pid:u32)->OwnedHandle {
        os_handle(unsafe{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|PROCESS_SYNCHRONIZE,0,pid)}).unwrap()
    }

    #[test]
    fn declined_consent_keeps_win32_1223_and_runs_nothing() {
        let (mut relay,sender,status)=pending_relay(PreparedBroker::prepare(request()).unwrap());
        assert_eq!(relay.try_exit().unwrap(),None,"pending consent is not an exit");
        let mut buffer=[0u8;16];
        assert_eq!(relay.read_stdout(&mut buffer).unwrap_err().kind(),io::ErrorKind::WouldBlock);
        sender.send(Err(Some(1223))).unwrap();
        let error=relay.try_exit().unwrap_err().to_string();
        assert!(error.starts_with("PROCESS_ADMIN_CONSENT_DECLINED") && error.contains("1223"),"{error}");
        assert_eq!(relay.read_stderr(&mut buffer).unwrap_err().to_string(),error,"no stream is complete");
        assert_eq!(relay.finish().unwrap(),Some(None));
        let status=status.lock().unwrap();
        assert_eq!((status["state"].as_str(),status["command_may_have_run"].as_bool()),(Some("consent_declined"),Some(false)));
        assert_eq!(status["progress"]["win32_error"],1223);
    }

    #[test]
    fn cancel_while_consent_is_pending_starts_nothing() {
        let (mut relay,sender,status)=pending_relay(PreparedBroker::prepare(request()).unwrap());
        // Draining output and stopping must never consume a pending consent result.
        sender.send(Err(None)).unwrap();
        assert_eq!(relay.read_stdout(&mut [0]).unwrap_err().kind(),io::ErrorKind::WouldBlock);
        assert_eq!(relay.finish().unwrap(),None);
        relay.terminate().unwrap();
        relay.terminate().unwrap();
        let error=relay.try_exit().unwrap_err().to_string();
        assert!(error.contains("stage=CANCELLED_BEFORE_START") && error.ends_with("no command ran"),"{error}");
        assert_eq!(relay.finish().unwrap(),Some(None));
        assert_eq!(status.lock().unwrap()["command_may_have_run"],false);
        // A later approval finds no relay and no pipe to deliver a request.
        assert!(sender.send(Err(None)).is_err());
    }

    #[test]
    fn helper_identity_must_match_the_pipe_client() {
        let mut other=normal_child();
        let server=PreparedBroker::prepare(request()).unwrap();
        let _client=connect(&server);
        let (mut relay,sender,status)=pending_relay(server);
        sender.send(Ok(process(other.root_pid()))).unwrap();
        let error=relay.try_exit().unwrap_err().to_string();
        assert!(error.contains("stage=HELPER_PEER_MISMATCH"),"{error}");
        assert!(!relay.delivered);
        assert_eq!(status.lock().unwrap()["command_may_have_run"],false);
        other.terminate().unwrap();
    }

    #[test]
    fn elevated_command_environment_holds_machine_variables_only() {
        // Cargo sets this for the test process; the machine block never holds it.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        let environment=command_environment().unwrap();
        let value=|name:&str| environment.iter().find(|(key,_)| key.eq_ignore_ascii_case(name)).map(|(_,value)| value.clone());
        assert_eq!(value("CARGO_MANIFEST_DIR"),None);
        assert_eq!(value("USERPROFILE"),None);
        assert_eq!(value("NoDefaultCurrentDirectoryInExePath"),Some("1".into()));
        let windows=system_path(GetSystemWindowsDirectoryW).unwrap();
        for temp in ["TEMP","TMP"] { assert_eq!(value(temp),Some(windows.join("Temp").into_os_string())); }
        assert!(value("Path").is_some() && value("windir").is_some());
    }

    #[test]
    fn helper_hello_must_repeat_the_nonce() {
        let server=PreparedBroker::prepare(request()).unwrap();
        let mut client=std::fs::OpenOptions::new().read(true).write(true).open(&server.pipe.name).unwrap();
        assert_eq!(server.pipe.peer_pid().unwrap(),Some(std::process::id()));
        let mut hello=Vec::new();
        assert_eq!(read_hello(&server.pipe,&server.nonce,&mut hello),Ok(false),"nothing written yet");
        client.write_all(&server.nonce.as_bytes()[..5]).unwrap();
        assert_eq!(read_hello(&server.pipe,&server.nonce,&mut hello),Ok(false));
        client.write_all(b"g").unwrap();
        assert_eq!(read_hello(&server.pipe,&server.nonce,&mut hello).unwrap_err().0,"HELPER_HELLO_MISMATCH");
    }

    #[test]
    fn pipe_token_check_reads_the_opener_token_after_its_hello() {
        let server=PreparedBroker::prepare(request()).unwrap();
        let _client=connect(&server);
        assert_eq!(read_hello(&server.pipe,&server.nonce,&mut Vec::new()),Ok(true));
        let client=pipe_client_token(&server.pipe.handle).unwrap();
        let own=process_token(unsafe{GetCurrentProcess()}).unwrap();
        // This test process is the client: the same account and session, not elevated.
        assert!(same_user(client.as_raw_handle(),own.as_raw_handle()).unwrap());
        assert!(!token_elevated(client.as_raw_handle()).unwrap());
        assert!(!helper_token_admitted(&server.pipe.handle).unwrap());
    }

    #[test]
    fn a_pipe_client_without_the_elevated_token_receives_no_request() {
        let server=PreparedBroker::prepare(request()).unwrap();
        // Same PID, image and account as the expected helper, but not elevated.
        let _client=connect(&server);
        let (mut relay,sender,status)=pending_relay(server);
        sender.send(Ok(process(std::process::id()))).unwrap();
        let error=relay.try_exit().unwrap_err().to_string();
        assert!(error.contains("stage=HELPER_TOKEN_MISMATCH"),"{error}");
        assert!(!relay.delivered && relay.written==0);
        assert_eq!(status.lock().unwrap()["command_may_have_run"],false);
    }

    #[test]
    fn verified_relay_keeps_streams_apart_and_reports_the_exit_code() {
        let server=PreparedBroker::prepare(request()).unwrap();
        let parameters=server.parameters.clone();
        let fields=protocol::parse_helper_fields(&parameters).unwrap();
        // This test process stands in for the helper: it is the pipe client.
        // Its token is not elevated; the token check has its own tests.
        let mut channel=connect(&server);
        let (mut relay,sender,status)=pending_relay(server);
        relay.helper_token=|_| Ok(true);
        sender.send(Ok(process(std::process::id()))).unwrap();
        for _ in 0..3 { assert_eq!(relay.try_exit().unwrap(),None); }
        assert!(relay.delivered && relay.prepared.is_none(),"only the pipe outlives delivery");
        assert_eq!(status.lock().unwrap()["state"],"consent_approved");
        assert_eq!(status.lock().unwrap()["command_may_have_run"],true);
        admit_request(&mut channel,&fields,&parameters).unwrap();
        let nonce=fields.nonce.clone();
        channel.send(&protocol::receipt_frame(&Receipt::Started{version:1,nonce:nonce.clone(),command_pid:42,elevated:true}).unwrap()).unwrap();
        channel.send(&protocol::output_frame(b"out").unwrap()).unwrap();
        channel.send(&protocol::error_frame(b"err").unwrap()).unwrap();
        assert_eq!(relay.try_exit().unwrap(),None);
        assert_eq!(status.lock().unwrap()["state"],"started");
        channel.send(&protocol::receipt_frame(&Receipt::Completed{version:1,nonce,command_pid:42,
            exit_code:Some(7),error:None,win32_error:None}).unwrap()).unwrap();
        assert_eq!(relay.try_exit().unwrap(),Some(Some(7)));
        let mut buffer=[0u8;16];
        let count=relay.read_stdout(&mut buffer).unwrap();
        assert_eq!(&buffer[..count],b"out");
        assert_eq!(relay.read_stdout(&mut buffer).unwrap(),0);
        let count=relay.read_stderr(&mut buffer).unwrap();
        assert_eq!(&buffer[..count],b"err");
        assert_eq!(relay.read_stderr(&mut buffer).unwrap(),0);
        assert_eq!(relay.finish().unwrap(),None,"cleanup waits for the helper to exit");
        assert_eq!(status.lock().unwrap()["state"],"completed");
    }

    #[test]
    fn relay_loss_after_delivery_is_incomplete_and_never_complete() {
        let server=PreparedBroker::prepare(request()).unwrap();
        let channel=connect(&server);
        let (mut relay,sender,status)=pending_relay(server);
        relay.helper_token=|_| Ok(true);
        sender.send(Ok(process(std::process::id()))).unwrap();
        for _ in 0..3 { assert_eq!(relay.try_exit().unwrap(),None); }
        assert!(relay.delivered);
        drop(channel);
        let error=relay.try_exit().unwrap_err().to_string();
        assert!(error.starts_with("PROCESS_ADMIN_RELAY_INCOMPLETE") && error.contains("will not be retried"),"{error}");
        let mut buffer=[0u8;16];
        assert!(relay.read_stdout(&mut buffer).is_err());
        let status=status.lock().unwrap();
        assert_eq!((status["state"].as_str(),status["command_may_have_run"].as_bool()),(Some("incomplete"),Some(true)));
    }
}
