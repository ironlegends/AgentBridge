//! Local X11 consent and identity. Cua observes and acts on the exact window.
use super::*;
use std::cell::Cell;
use std::fs;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use x11rb::connection::Connection;
use x11rb::protocol::{composite::ConnectionExt as _, res::{ClientIdMask, ClientIdSpec, ConnectionExt as _}, xproto::*, Event};
use x11rb::rust_connection::{DefaultStream, PollMode, RustConnection, Stream};
use x11rb::utils::RawFdContainer;
use x11rb::wrapper::ConnectionExt as _;

const REQUEST_BUDGET: Duration = Duration::from_secs(2);
fn unavailable<E>(_: E) -> io::Error { error("WINDOW_X11_UNAVAILABLE") }

/// A broken or stalled X server permanently revokes this connection. Closing
/// its socket also releases a server grab if the server stalled mid-operation.
struct BoundedStream { inner: DefaultStream, deadline: Mutex<Instant>, dead: Arc<AtomicBool> }
impl BoundedStream {
    fn budget(&self, duration: Duration) -> io::Result<()> {
        if self.dead.load(Ordering::SeqCst) { return Err(error("WINDOW_X11_CONNECTION_REVOKED")); }
        *self.deadline.lock().map_err(|_|unavailable(()))? = Instant::now() + duration;
        Ok(())
    }
    fn remaining(&self) -> io::Result<Duration> {
        let deadline = *self.deadline.lock().map_err(|_|unavailable(()))?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if self.dead.load(Ordering::SeqCst) || remaining.is_zero() {
            self.dead.store(true, Ordering::SeqCst);
            unsafe { libc::shutdown(self.inner.as_raw_fd(), libc::SHUT_RDWR); }
            Err(error("WINDOW_X11_TIMEOUT"))
        } else { Ok(remaining) }
    }
}
impl Stream for BoundedStream {
    fn poll(&self, mode: PollMode) -> io::Result<()> {
        loop {
            let remaining = self.remaining()?;
            let mut descriptor = libc::pollfd { fd: self.inner.as_raw_fd(), events: 0, revents: 0 };
            if mode.readable() { descriptor.events |= libc::POLLIN; }
            if mode.writable() { descriptor.events |= libc::POLLOUT; }
            let status = unsafe { libc::poll(&mut descriptor, 1, remaining.as_millis().max(1).min(2000) as i32) };
            if status > 0 { return Ok(()); }
            if status == 0 { continue; }
            let issue = io::Error::last_os_error();
            if issue.kind() != io::ErrorKind::Interrupted { return Err(issue); }
        }
    }
    fn read(&self, bytes: &mut [u8], fds: &mut Vec<RawFdContainer>) -> io::Result<usize> {
        self.remaining()?;
        self.inner.read(bytes, fds)
    }
    fn write(&self, bytes: &[u8], fds: &mut Vec<RawFdContainer>) -> io::Result<usize> {
        self.remaining()?;
        self.inner.write(bytes, fds)
    }
}
type XConnection = RustConnection<BoundedStream>;

#[derive(Debug, PartialEq, Eq)]
struct Display { number: u16, screen: usize }
fn display(value: &str) -> io::Result<Display> {
    let value = value.strip_prefix("x11:").ok_or_else(||error("WINDOW_PLATFORM_SELECTION_MISMATCH: use x11:0"))?;
    let mut parts = value.split('.');
    let number = parts.next().ok_or_else(invalid)?;
    let screen = parts.next().unwrap_or("0");
    if parts.next().is_some() || number.is_empty() || screen.is_empty()
        || number.len() > 5 || screen.len() > 2
        || !number.bytes().all(|b|b.is_ascii_digit()) || !screen.bytes().all(|b|b.is_ascii_digit())
        || (number.len() > 1 && number.starts_with('0'))
        || (screen.len() > 1 && screen.starts_with('0')) { return Err(invalid()); }
    Ok(Display { number: number.parse().map_err(|_|invalid())?, screen: screen.parse().map_err(|_|invalid())? })
}
fn wayland() -> io::Error {
    error("WINDOW_WAYLAND_UNSUPPORTED: use a locally consented native X11 session")
}
fn require_native_x11(connection: &impl Connection) -> io::Result<()> {
    if connection.query_extension(b"XWAYLAND").map_err(unavailable)?.reply().map_err(unavailable)?.present {
        return Err(wayland());
    }
    Ok(())
}
fn has_wayland_session(get: impl Fn(&str) -> Option<std::ffi::OsString>) -> bool {
    get("WAYLAND_SOCKET").is_some()
        || get("WAYLAND_DISPLAY").is_some_and(|value| !value.is_empty())
        || get("XDG_SESSION_TYPE").is_some_and(|value| value.eq_ignore_ascii_case("wayland"))
}
fn session_display(selection: &DedicatedWindow) -> io::Result<Display> {
    if has_wayland_session(|key| std::env::var_os(key)) { return Err(wayland()); }
    let wanted = display(&selection.desktop_name)?;
    let current = std::env::var("DISPLAY").map_err(|_|error("WINDOW_GRAPHICAL_SESSION_REQUIRED"))?;
    let current = current.strip_prefix(':').ok_or_else(||error("WINDOW_LOCAL_X11_REQUIRED"))?;
    if display(&format!("x11:{current}"))? != wanted { return Err(error("WINDOW_DISPLAY_MISMATCH")); }
    Ok(wanted)
}
fn local_stream(number: u16) -> io::Result<UnixStream> {
    let path = format!("/tmp/.X11-unix/X{number}");
    let metadata = fs::symlink_metadata(&path).map_err(|_|error("WINDOW_GRAPHICAL_SESSION_REQUIRED"))?;
    if !metadata.file_type().is_socket() || ![0, unsafe { libc::getuid() }].contains(&metadata.uid()) {
        return Err(error("WINDOW_LOCAL_X11_REQUIRED"));
    }
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) };
    if fd < 0 { return Err(unavailable(())); }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as _;
    for (slot, byte) in address.sun_path.iter_mut().zip(path.bytes()) { *slot = byte as _; }
    let length = (std::mem::size_of::<libc::sa_family_t>() + path.len() + 1) as libc::socklen_t;
    let status = unsafe { libc::connect(fd, (&address as *const libc::sockaddr_un).cast(), length) };
    if status != 0 {
        let issue = io::Error::last_os_error();
        if !matches!(issue.raw_os_error(), Some(libc::EINPROGRESS) | Some(libc::EAGAIN)) { return Err(unavailable(issue)); }
        let mut poll = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
        if unsafe { libc::poll(&mut poll, 1, 1000) } <= 0 { return Err(error("WINDOW_X11_TIMEOUT")); }
        let mut code = 0i32; let mut size = std::mem::size_of::<i32>() as libc::socklen_t;
        if unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_ERROR, (&mut code as *mut i32).cast(), &mut size) } != 0 || code != 0 {
            return Err(unavailable(()));
        }
    }
    Ok(stream)
}
fn connect(display: &Display) -> io::Result<XConnection> {
    let (stream, (family, address)) = DefaultStream::from_unix_stream(local_stream(display.number)?).map_err(unavailable)?;
    let auth = authority(family, &address, display.number)?;
    RustConnection::connect_to_stream_with_auth_info(BoundedStream {
        inner: stream, deadline: Mutex::new(Instant::now() + REQUEST_BUDGET), dead: Arc::new(AtomicBool::new(false)),
    }, display.screen, auth.0, auth.1).map_err(unavailable)
}
fn authority(family: x11rb::reexports::x11rb_protocol::xauth::Family, address: &[u8], number: u16) -> io::Result<(Vec<u8>,Vec<u8>)> {
    use x11rb::reexports::x11rb_protocol::xauth::Family;
    // Read one bounded regular-file handle. O_NONBLOCK prevents an authority
    // path replaced by a FIFO from hanging startup. Never log cookie bytes.
    let auth_path = std::env::var_os("XAUTHORITY").map(PathBuf::from).or_else(||
        std::env::var_os("HOME").map(|home|PathBuf::from(home).join(".Xauthority")));
    let Some(path) = auth_path else { return Ok((Vec::new(),Vec::new())); };
    let file = match fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK|libc::O_CLOEXEC).open(path) {
        Ok(file) => file,
        Err(issue) if issue.kind() == io::ErrorKind::NotFound => return Ok((Vec::new(),Vec::new())),
        Err(_) => return Err(error("WINDOW_X11_AUTHORITY_UNAVAILABLE")),
    };
    let metadata=file.metadata().map_err(|_|error("WINDOW_X11_AUTHORITY_UNAVAILABLE"))?;
    if !metadata.is_file() || metadata.len()>1024*1024 { return Err(error("WINDOW_X11_AUTHORITY_UNAVAILABLE")); }
    let mut bytes=Vec::new();
    file.take(1024*1024+1).read_to_end(&mut bytes).map_err(|_|error("WINDOW_X11_AUTHORITY_UNAVAILABLE"))?;
    if bytes.len()>1024*1024 { return Err(error("WINDOW_X11_AUTHORITY_UNAVAILABLE")); }
    fn word(input:&mut &[u8])->io::Result<u16>{
        if input.len()<2{return Err(error("WINDOW_X11_AUTHORITY_UNAVAILABLE"));}
        let value=u16::from_be_bytes([input[0],input[1]]);*input=&input[2..];Ok(value)
    }
    fn field<'a>(input:&mut &'a [u8])->io::Result<&'a [u8]>{
        let length=usize::from(word(input)?);
        if input.len()<length{return Err(error("WINDOW_X11_AUTHORITY_UNAVAILABLE"));}
        let (value,remaining)=input.split_at(length);*input=remaining;Ok(value)
    }
    let mut input=bytes.as_slice();let display=number.to_string();let mut count=0;
    while !input.is_empty(){
        count+=1;if count>4096{return Err(error("WINDOW_X11_AUTHORITY_UNAVAILABLE"));}
        let candidate=Family::from(word(&mut input)?);
        let host=field(&mut input)?;let screen=field(&mut input)?;
        let name=field(&mut input)?;let secret=field(&mut input)?;
        if (candidate==Family::WILD || (candidate==family&&host==address))
            &&(screen.is_empty()||screen==display.as_bytes())&&name==b"MIT-MAGIC-COOKIE-1" {
            if secret.len()!=16{return Err(error("WINDOW_X11_AUTHORITY_UNAVAILABLE"));}
            return Ok((name.to_vec(),secret.to_vec()));
        }
    }
    Ok((Vec::new(),Vec::new()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ProcessIdentity { pid: u32, started: u64, device: u64, inode: u64, size: u64, modified: (i64,i64) }
fn start_time(stat: &str) -> io::Result<u64> {
    // comm is parenthesized and may itself contain spaces or parentheses.
    let (_, rest) = stat.rsplit_once(')').ok_or_else(||error("WINDOW_PROCESS_UNAVAILABLE"))?;
    rest.split_whitespace().nth(19).and_then(|value|value.parse().ok()).ok_or_else(||error("WINDOW_PROCESS_UNAVAILABLE"))
}
fn read_limited(path: impl AsRef<std::path::Path>, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path).map_err(|_|error("WINDOW_PROCESS_UNAVAILABLE"))?.take((limit + 1) as u64).read_to_end(&mut bytes)
        .map_err(|_|error("WINDOW_PROCESS_UNAVAILABLE"))?;
    if bytes.len() > limit { return Err(error("WINDOW_PROCESS_UNAVAILABLE")); }
    Ok(bytes)
}
fn process_identity(pid: u32, selection: &DedicatedWindow) -> io::Result<ProcessIdentity> {
    if pid == 0 { return Err(error("WINDOW_PROCESS_UNAVAILABLE")); }
    let directory = PathBuf::from(format!("/proc/{pid}"));
    let stat = read_limited(directory.join("stat"), 8192)?;
    let started = start_time(std::str::from_utf8(&stat).map_err(|_|invalid())?)?;
    let status = read_limited(directory.join("status"), 65536)?;
    let status = std::str::from_utf8(&status).map_err(|_|invalid())?;
    let uid = unsafe { libc::getuid() };
    let uids = status.lines().find_map(|line|line.strip_prefix("Uid:")).ok_or_else(||error("WINDOW_PROCESS_OWNER_MISMATCH"))?
        .split_whitespace().map(str::parse::<u32>).collect::<Result<Vec<_>, _>>().map_err(|_|invalid())?;
    if uids.len() != 4 || uids.iter().any(|value|*value != uid) { return Err(error("WINDOW_PROCESS_OWNER_MISMATCH")); }
    let path = fs::read_link(directory.join("exe")).map_err(|_|error("WINDOW_PROCESS_UNAVAILABLE"))?;
    if path != selection.executable || fs::canonicalize(&selection.executable).ok().as_ref() != Some(&selection.executable) {
        return Err(error("WINDOW_EXECUTABLE_MISMATCH"));
    }
    let actual = fs::metadata(directory.join("exe")).map_err(|_|error("WINDOW_PROCESS_UNAVAILABLE"))?;
    if !actual.is_file() { return Err(error("WINDOW_PROCESS_CHANGED")); }
    let expected = fs::metadata(&selection.executable).map_err(|_|error("WINDOW_PROCESS_UNAVAILABLE"))?;
    if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) { return Err(error("WINDOW_PROCESS_CHANGED")); }
    let after = read_limited(directory.join("stat"), 8192)?;
    if start_time(std::str::from_utf8(&after).map_err(|_|invalid())?)? != started { return Err(error("WINDOW_PROCESS_CHANGED")); }
    Ok(ProcessIdentity { pid, started, device: actual.dev(), inode: actual.ino(), size: actual.len(), modified: (actual.mtime(), actual.mtime_nsec()) })
}
fn atom(connection: &XConnection, name: &[u8]) -> io::Result<Atom> {
    Ok(connection.intern_atom(false, name).map_err(unavailable)?.reply().map_err(unavailable)?.atom)
}
struct Atoms { name: Atom, utf8: Atom }
fn property(connection: &XConnection, window: Window, name: Atom, expected: Atom) -> io::Result<Option<Vec<u8>>> {
    let reply = connection.get_property(false, window, name, expected, 0, 257).map_err(unavailable)?.reply().map_err(unavailable)?;
    if reply.type_ == 0 { return Ok(None); }
    if reply.type_ != expected || reply.format != 8 || reply.bytes_after != 0 || reply.value.len() > 1024 {
        return Err(error("WINDOW_X11_PROPERTY_UNAVAILABLE"));
    }
    Ok(Some(reply.value))
}
fn title(connection: &XConnection, atoms: &Atoms, window: Window) -> io::Result<String> {
    let bytes = match property(connection, window, atoms.name, atoms.utf8)? {
        Some(bytes) => bytes,
        None => property(connection, window, AtomEnum::WM_NAME.into(), AtomEnum::STRING.into())?.unwrap_or_default(),
    };
    let value = String::from_utf8(bytes).map_err(|_|error("WINDOW_X11_PROPERTY_UNAVAILABLE"))?;
    if value.chars().any(char::is_control) { return Err(error("WINDOW_X11_PROPERTY_UNAVAILABLE")); }
    Ok(value)
}
fn class(connection: &XConnection, window: Window) -> io::Result<String> {
    let bytes = property(connection, window, AtomEnum::WM_CLASS.into(), AtomEnum::STRING.into())?.unwrap_or_default();
    if bytes.is_empty() { return Ok(String::new()); }
    let mut fields = bytes.split(|byte|*byte == 0);
    let _instance = fields.next().ok_or_else(invalid)?;
    let class = fields.next().ok_or_else(invalid)?;
    if fields.next() != Some(&[][..]) || fields.next().is_some() { return Err(error("WINDOW_X11_PROPERTY_UNAVAILABLE")); }
    let value = std::str::from_utf8(class).map_err(|_|invalid())?;
    if value.is_empty() || value.chars().any(char::is_control) { return Err(invalid()); }
    Ok(value.into())
}
fn owner(connection: &XConnection, window: Window) -> io::Result<u32> {
    // _NET_WM_PID is client-controlled and is deliberately never consulted.
    let specs = [ClientIdSpec { client: window, mask: ClientIdMask::LOCAL_CLIENT_PID }];
    let reply = connection.res_query_client_ids(&specs).map_err(unavailable)?.reply().map_err(unavailable)?;
    if reply.ids.len() != 1 || reply.ids[0].spec.mask != ClientIdMask::LOCAL_CLIENT_PID || reply.ids[0].value.len() != 1 {
        return Err(error("WINDOW_XRES_LOCAL_PROCESS_REQUIRED"));
    }
    let pid = reply.ids[0].value[0];
    if pid == 0 { Err(error("WINDOW_XRES_LOCAL_PROCESS_REQUIRED")) } else { Ok(pid) }
}
fn parent(connection: &XConnection, window: Window) -> io::Result<Window> {
    Ok(connection.query_tree(window).map_err(unavailable)?.reply().map_err(unavailable)?.parent)
}
pub(super) struct Native {
    selection: DedicatedWindow, connection: XConnection, root: Window, window: Window,
    process: ProcessIdentity, atoms: Atoms, revoked: Cell<bool>, composite: bool,
    cua: Option<crate::cua_driver::Image>, observation: Option<(crate::cua_driver::X11Worker,usize,crate::cua_driver::X11Offers)>,
}
impl Native {
    pub(super) fn connect(selection: &DedicatedWindow) -> io::Result<Self> {
        selection.validate()?;
        let display = session_display(selection)?;
        Self::connect_display(selection, &display)
    }
    fn connect_display(selection: &DedicatedWindow, display: &Display) -> io::Result<Self> {
        let connection = connect(display)?;
        Self::from_connection(selection, connection, display.screen)
    }
    fn from_connection(selection: &DedicatedWindow, connection: XConnection, screen: usize) -> io::Result<Self> {
        require_native_x11(&connection)?;
        let version = connection.res_query_version(1, 2).map_err(unavailable)?.reply().map_err(unavailable)?;
        if (version.server_major, version.server_minor) < (1, 2) { return Err(error("WINDOW_XRES_1_2_REQUIRED")); }
        let composite = connection.composite_query_version(0, 4).ok().and_then(|cookie|cookie.reply().ok())
            .is_some_and(|reply|(reply.major_version, reply.minor_version) >= (0, 2));
        let root = connection.setup().roots.get(screen).ok_or_else(invalid)?.root;
        let atoms = Atoms { name: atom(&connection, b"_NET_WM_NAME")?, utf8: atom(&connection, b"UTF8_STRING")? };
        let mut window = connection.get_input_focus().map_err(unavailable)?.reply().map_err(unavailable)?.focus;
        let mut matched = false;
        for _ in 0..32 {
            if window <= 1 || window == root { break; }
            if class(&connection, window)? == selection.class_name && title(&connection, &atoms, window)? == selection.title { matched = true; break; }
            window = parent(&connection, window)?;
        }
        if !matched { return Err(error("WINDOW_SELECTION_MISMATCH")); }
        let process = process_identity(owner(&connection, window)?, selection)?;
        connection.change_window_attributes(window, &ChangeWindowAttributesAux::new().event_mask(EventMask::STRUCTURE_NOTIFY))
            .map_err(unavailable)?.check().map_err(unavailable)?;
        let cua=if cfg!(target_arch="x86_64") {
            let root=std::env::current_exe().ok().and_then(|cli|Some(cli.parent()?.join("cua-runtime")));
            #[cfg(test)]
            let root=std::env::var_os("AGENT_BRIDGE_CUA_RUNTIME").map(PathBuf::from).or(root);
            root.and_then(|root|crate::cua_driver::Image::verify(&root).ok())
        } else {None};
        let mut native = Self { selection: selection.clone(), connection, root, window, process, atoms,
            revoked: Cell::new(false), composite, cua, observation:None };
        native.inspect()?;
        Ok(native)
    }
    fn drain(&self) -> io::Result<()> {
        let mut count = 0;
        while let Some(event) = self.connection.poll_for_event().map_err(unavailable)? {
            count += 1;
            if count > 1024 { self.revoked.set(true); break; }
            let changed = match event { Event::DestroyNotify(event) => Some(event.window), Event::ReparentNotify(event) => Some(event.window), _ => None };
            if changed==Some(self.window) { self.revoked.set(true); }
        }
        if self.revoked.get() { Err(error("WINDOW_IDENTITY_CHANGED")) } else { Ok(()) }
    }
    fn verify_x(&self) -> io::Result<NativeWindow> {
        if self.revoked.get() || owner(&self.connection, self.window)? != self.process.pid
            || process_identity(self.process.pid, &self.selection)? != self.process
            || class(&self.connection, self.window)? != self.selection.class_name
            || title(&self.connection, &self.atoms, self.window)? != self.selection.title { return Err(error("WINDOW_IDENTITY_CHANGED")); }
        let attributes = self.connection.get_window_attributes(self.window).map_err(unavailable)?.reply().map_err(unavailable)?;
        if attributes.class != WindowClass::INPUT_OUTPUT || attributes.map_state != MapState::VIEWABLE || attributes.override_redirect {
            return Err(error("WINDOW_VISIBLE_APPLICATION_REQUIRED"));
        }
        let mut focused = self.connection.get_input_focus().map_err(unavailable)?.reply().map_err(unavailable)?.focus;
        let mut matched = false;
        for _ in 0..32 {
            if focused == self.window { matched = true; break; }
            if focused <= 1 || focused == self.root || owner(&self.connection, focused)? != self.process.pid { break; }
            focused = parent(&self.connection, focused)?;
        }
        if !matched { return Err(error("WINDOW_FOREGROUND_REQUIRED")); }
        let geometry = self.connection.get_geometry(self.window).map_err(unavailable)?.reply().map_err(unavailable)?;
        let position = self.connection.translate_coordinates(self.window, self.root, 0, 0).map_err(unavailable)?.reply().map_err(unavailable)?;
        if geometry.width == 0 || geometry.height == 0 || geometry.width > 4096 || geometry.height > 4096 || !position.same_screen {
            return Err(error("WINDOW_GEOMETRY_UNSUPPORTED"));
        }
        Ok(NativeWindow { identity: format!("x11:{}:{}:{}", self.window, self.process.pid, self.process.started),
            x: position.dst_x.into(), y: position.dst_y.into(), width: geometry.width.into(), height: geometry.height.into(), enabled: true })
    }
    fn worker(&self) -> io::Result<crate::cua_driver::X11Worker> {
        let native_display=display(&self.selection.desktop_name)?;
        let display=format!(":{}.{}",native_display.number,native_display.screen);
        let target=crate::cua_driver::Target{
            pid:self.process.pid.try_into().map_err(|_|invalid())?,
            window:u64::from(self.window).try_into().map_err(|_|invalid())?,
        };
        // Bind the worker to the same server process as this retained socket,
        // even if X11's generic connector tries the abstract socket first.
        let mut peer:libc::ucred=unsafe{std::mem::zeroed()};
        let mut len=std::mem::size_of_val(&peer) as libc::socklen_t;
        let ok=unsafe{libc::getsockopt(self.connection.stream().inner.as_raw_fd(),libc::SOL_SOCKET,libc::SO_PEERCRED,
            (&mut peer as *mut libc::ucred).cast(),&mut len)};
        if ok!=0 || len as usize!=std::mem::size_of_val(&peer) || peer.pid<=0 {
            return Err(error("CUA_X11_SERVER_UNVERIFIED"));
        }
        let image_stamp=format!("{}:{}:{}:{}:{}",self.process.device,self.process.inode,
            self.process.size,self.process.modified.0,self.process.modified.1);
        self.cua.as_ref().ok_or_else(||error("CUA_RUNTIME_UNAVAILABLE"))?
            .x11_worker(crate::cua_driver::X11Binding{display:&display,server_pid:peer.pid as u32,
                birth:self.process.started,title:&self.selection.title,class:&self.selection.class_name,
                image:&self.selection.executable,image_stamp:&image_stamp},target)
    }
}

impl Backend for Native {
    fn inspect(&mut self) -> io::Result<NativeWindow> {
        self.connection.stream().budget(REQUEST_BUDGET)?;
        let current = self.verify_x()?;
        self.drain()?;
        Ok(current)
    }
    fn confirm(&mut self, selection: &DedicatedWindow) -> io::Result<()> { self.consent(selection) }
    fn capabilities(&self) -> Capabilities {
        let available=self.cua.is_some();
        Capabilities {backend:if available{"cua_x11_exact_window"}else{"x11_local_consent"},
            tree:if available{"x11_window_tree_not_accessibility"}else{"unsupported_cua_runtime_unavailable"},
            actions:if available{&["wait","click","send_keys","scroll"]}else{&["wait"]},
            screenshot:self.composite&&available}
    }
    fn can_offer_window_actions(&self)->bool{self.cua.is_some()}
    fn drag_client_bounds(&self)->Option<(u16,u16)>{self.observation.as_ref()?.2.drag}
    fn window_offers_edit(&self)->bool{self.observation.as_ref().is_some_and(|observation|observation.2.edit)}
    fn snapshot(&mut self, options: SnapshotOptions) -> io::Result<NativeSnapshot> {
        self.observation=None;
        let before=self.inspect()?;
        let mut worker=if self.cua.is_some() && (options.tree || options.screenshot&&self.composite) {Some(self.worker()?)} else {None};
        let (mut elements,mut truncated,offers)=match worker.as_mut(){
            Some(worker) if options.tree=>worker.tree(options.maximum)?,
            _=>(Vec::new(),false,Default::default()),
        };
        let (screenshot,screenshot_status)=if !options.screenshot {(None,"not_requested")}
            else if !self.composite {(None,"unsupported_xcomposite_missing")}
            else if let Some(worker)=worker.as_mut(){
                match worker.capture(){
                    Ok(captured)=>{
                        let count=elements.len();
                        image::bound_screenshot_tree(&mut elements);
                        truncated |= elements.len()<count;
                        (Some(captured),"captured_cua_selected_window")
                    },
                    Err(issue) if issue.to_string()=="CUA_OPERATION_REFUSED" =>(None,"unsupported_cua_exact_capture_refused"),
                    Err(issue)=>return Err(issue),
                }
            }else{(None,"unsupported_cua_runtime_unavailable")};
        let now=self.inspect()?;
        if (now.x,now.y,now.width,now.height)!=(before.x,before.y,before.width,before.height) {
            return Err(error("WINDOW_CHANGED_DURING_CAPTURE"));
        }
        if let Some(mut worker)=worker.filter(|_|options.tree){
            worker.keep()?;
            self.observation=Some((worker,elements.len(),offers));
        }
        Ok(NativeSnapshot { elements, truncated, screenshot, screenshot_status })
    }
    fn action(&mut self, action: &Action, allowed:&dyn Fn()->bool) -> io::Result<Value> {
        let observation=self.observation.take();
        self.inspect()?;
        let (mut worker,count,offers)=observation.ok_or_else(||error("WINDOW_CONTROL_STALE"))?;
        let selected=|selector:&str|selector.strip_prefix("control:").and_then(|v|v.parse::<usize>().ok())
            .filter(|i|(1..=count).contains(i)&&selector==format!("control:{i}")).ok_or_else(invalid);
        let result=match action{
            Action::Drag{from,to}=>{
                let (width,height)=offers.drag.ok_or_else(unsupported)?;
                let in_bounds=|(x,y):(i16,i16)|x>=0 && y>=0 && (x as u16)<width && (y as u16)<height;
                if !in_bounds(*from)||!in_bounds(*to){return Err(invalid());}
                worker.effect(crate::cua_driver::X11Effect::Drag(*from,*to),allowed)
            },
            Action::SetValue{selector,value} if offers.edit&&selector=="window:edit"=>{
                if value.len()>1024 || value.chars().any(char::is_control){return Err(invalid());}
                worker.effect(crate::cua_driver::X11Effect::Edit(value),allowed)
            },
            Action::Click{selector}=>worker.effect(crate::cua_driver::X11Effect::Click(selected(selector)?),allowed),
            Action::SendKeys{selector,keys}=>worker.effect(crate::cua_driver::X11Effect::Key(selected(selector)?,keys),allowed),
            Action::Scroll{selector,direction}=>worker.effect(crate::cua_driver::X11Effect::Scroll(selected(selector)?,direction),allowed),
            _=>return Err(unsupported()),
        }?;
        self.inspect().map_err(|_|error("WINDOW_ACTION_OUTCOME_UNCERTAIN"))?;
        Ok(result)
    }
}

#[path="x11_consent.rs"]
mod consent;
#[cfg(test)]
#[path="x11_tests.rs"]
mod tests;
