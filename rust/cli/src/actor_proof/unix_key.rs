//! Unix foreground stdio only. The launcher supplies a dedicated 32-byte
//! wrapping key on a private socket pair before handing stdin to the client.
use super::{denied, Result};
use ring::{aead, hkdf};
use std::{cell::RefCell, io::Read, os::{fd::{FromRawFd, OwnedFd, RawFd}, unix::net::UnixStream}};
use zeroize::Zeroizing;

type Key = Zeroizing<[u8; 32]>;
thread_local! {
    static KEY: RefCell<Option<Key>> = const { RefCell::new(None) };
}

pub(crate) struct Scope(std::marker::PhantomData<std::rc::Rc<()>>);
impl Drop for Scope {
    fn drop(&mut self) { KEY.with_borrow_mut(Option::take); }
}

pub(crate) fn enabled() -> bool { KEY.with_borrow(Option::is_some) }

fn identity(fd: RawFd) -> Result<(libc::dev_t, libc::ino_t)> {
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: fstat initializes the supplied structure on success.
    let stat = unsafe {
        if libc::fstat(fd, stat.as_mut_ptr()) != 0 { return Err(denied()); }
        stat.assume_init()
    };
    Ok((stat.st_dev, stat.st_ino))
}

pub(crate) fn receive(fd: RawFd) -> Result<Scope> {
    if fd < 3 || enabled() { return Err(denied()); }
    // SAFETY: fcntl validates the descriptor. Own only its new close-on-exec
    // duplicate. Never take ownership of an arbitrary caller-supplied number.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 { return Err(denied()); }
    // SAFETY: copy is a freshly allocated descriptor owned by this function.
    let owned = unsafe { OwnedFd::from_raw_fd(copy) };
    let mut kind: libc::c_int = 0;
    let mut len = std::mem::size_of_val(&kind) as libc::socklen_t;
    // SAFETY: kind and len are writable and describe exactly one integer.
    if unsafe { libc::getsockopt(copy, libc::SOL_SOCKET, libc::SO_TYPE,
        std::ptr::addr_of_mut!(kind).cast(), &mut len) } != 0 || kind != libc::SOCK_STREAM {
        return Err(denied());
    }
    // Different descriptor numbers can still refer to the same stream.
    let id = identity(copy)?;
    if id.1 == 0 || id == identity(0)? || id == identity(1)? || id == identity(2)? {
        return Err(denied());
    }
    let mut stream = UnixStream::from(owned);
    if !stream.local_addr().is_ok_and(|addr| addr.is_unnamed())
        || !stream.peer_addr().is_ok_and(|addr| addr.is_unnamed()) {
        return Err(denied());
    }
    // SAFETY: no pointer arguments. Do not pass the original to child programs.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 { return Err(denied()); }
    let mut key = Key::default();
    stream.set_nonblocking(true).map_err(|_| denied())?;
    stream.read_exact(&mut *key).map_err(|_| denied())?;
    if !matches!(stream.read(&mut [0]), Ok(0)) || key.iter().all(|b| *b == 0) { return Err(denied()); }
    KEY.with_borrow_mut(|slot| *slot = Some(key));
    Ok(Scope(std::marker::PhantomData))
}

// One AEAD key per envelope. The public 256-bit salt is fresh on every seal.
// Only one message is sealed under that derived key, so its nonce is fixed.
fn key(salt: &[u8], binding: &str) -> Result<aead::LessSafeKey> {
    KEY.with_borrow(|slot| {
        let secret = slot.as_ref().ok_or_else(denied)?;
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(&secret[..]);
        let info = [b"AgentBridge/actor-seal/v1".as_slice(), binding.as_bytes()];
        let material = prk.expand(&info, &aead::AES_256_GCM).map_err(|_| denied())?;
        Ok(aead::LessSafeKey::new(aead::UnboundKey::from(material)))
    })
}

pub(super) fn protect_mission_handle(binding: &str, handle: &[u8]) -> Result<Vec<u8>> {
    let mut envelope = vec![0; 32];
    getrandom::fill(&mut envelope).map_err(|_| denied())?;
    let mut data = handle.to_vec();
    key(&envelope, binding)?.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key([0; 12]),
        aead::Aad::from(binding.as_bytes()), &mut data).map_err(|_| denied())?;
    envelope.extend(data);
    Ok(envelope)
}

pub(super) fn unprotect_mission_handle(binding: &str, envelope: &[u8]) -> Result<Vec<u8>> {
    let (salt, ciphertext) = envelope.split_at_checked(32).ok_or_else(denied)?;
    let mut data = ciphertext.to_vec();
    let clear = key(salt, binding)?.open_in_place(aead::Nonce::assume_unique_for_key([0; 12]),
        aead::Aad::from(binding.as_bytes()), &mut data).map_err(|_| denied())?.len();
    data.truncate(clear);
    Ok(data)
}

#[cfg(test)]
pub(super) fn test_key() -> Scope {
    use std::{io::Write, os::fd::AsRawFd};
    let (mut writer, source) = UnixStream::pair().unwrap();
    writer.write_all(&[7; 32]).unwrap();
    writer.shutdown(std::net::Shutdown::Write).unwrap();
    receive(source.as_raw_fd()).unwrap()
}

#[test]
fn inherited_key_requires_a_complete_frame_and_is_scoped_to_its_dispatch_thread() {
    use std::{io::Write, os::fd::AsRawFd};
    for size in [0, 31, 32, 33] {
        let (mut writer, source) = UnixStream::pair().unwrap();
        writer.write_all(&vec![if size == 32 { 0 } else { 1 }; size]).unwrap();
        writer.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(receive(source.as_raw_fd()).is_err());
    }
    let (mut writer, source) = UnixStream::pair().unwrap();
    writer.write_all(&[1; 32]).unwrap();
    assert!(receive(source.as_raw_fd()).is_err(), "an open channel must never block startup");
    assert!(receive(0).is_err());
    assert!(!enabled());
    let guard = test_key();
    assert!(enabled());
    assert!(!std::thread::spawn(enabled).join().unwrap());
    let mut sealed = protect_mission_handle("a", b"original").unwrap();
    assert_ne!(sealed, protect_mission_handle("a", b"original").unwrap());
    assert!(unprotect_mission_handle("b", &sealed).is_err());
    assert!(unprotect_mission_handle("a", &sealed[..31]).is_err());
    sealed[0] ^= 1;
    assert!(unprotect_mission_handle("a", &sealed).is_err());
    drop(guard);
    assert!(!enabled());
    assert!(protect_mission_handle("a", b"original").is_err());
}
