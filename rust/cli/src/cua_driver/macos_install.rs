//! Validate the opened inode, never a second path lookup. Read-only; does not change ACLs.
use std::{ffi::c_void, fs::File, io, os::{fd::AsRawFd, unix::fs::MetadataExt}, ptr};

type Acl = *mut c_void;
// Darwin <sys/acl.h>: opaque handles, int entry/tag/ordinal, uint64_t permission mask.
unsafe extern "C" {
    fn acl_get_fd(fd: i32) -> Acl;
    fn acl_free(acl: Acl) -> i32;
    fn acl_get_entry(acl: Acl, ordinal: i32, entry: *mut Acl) -> i32;
    fn acl_get_tag_type(entry: Acl, tag: *mut i32) -> i32;
    fn acl_get_permset_mask_np(entry: Acl, mask: *mut u64) -> i32;
}

fn read_only_acl(fd: i32) -> bool {
    // Darwin Libc maps a missing FILESEC_ACL property to ENOENT, not ENOTSUP.
    let acl = unsafe { acl_get_fd(fd) };
    if acl.is_null() { return io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT); }
    let mut ordinal = 0; // ACL_FIRST_ENTRY; ACL_NEXT_ENTRY is -1.
    let ok = loop {
        let mut entry = ptr::null_mut();
        // On a valid Darwin ACL, exhaustion is -1/EINVAL (not the Linux ACL convention).
        if unsafe { acl_get_entry(acl, ordinal, &mut entry) } != 0 {
            break io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL);
        }
        let (mut tag, mut mask) = (0, 0);
        if entry.is_null() || unsafe { acl_get_tag_type(entry, &mut tag) } != 0 { break false; }
        // Read/list, execute/search, read attributes/xattrs/security, synchronize.
        const READ_ONLY: u64 = (1<<1) | (1<<3) | (1<<7) | (1<<9) | (1<<11) | (1<<20);
        match tag {
            2 => (), // ACL_EXTENDED_DENY grants no rights.
            1 if unsafe { acl_get_permset_mask_np(entry, &mut mask) } == 0 && mask & !READ_ONLY == 0 => (),
            _ => break false, // Unknown rights/entries or uninspectable grants.
        }
        ordinal = -1;
    };
    unsafe { acl_free(acl); }
    ok
}

pub(super) fn immutable(file: &File) -> io::Result<()> {
    let m = file.metadata()?;
    let fd = file.as_raw_fd();
    let mut fs = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(fd, fs.as_mut_ptr()) } != 0 { return Err(io::Error::last_os_error()); }
    let fs = unsafe { fs.assume_init() };
    if unsafe { libc::geteuid() } != 0 && m.uid() == 0 && m.nlink() != 0 && m.mode() & 0o022 == 0
        && fs.f_owner == 0 && (fs.f_flags as i32) & (libc::MNT_LOCAL | libc::MNT_IGNORE_OWNERSHIP) == libc::MNT_LOCAL
        && read_only_acl(fd) { Ok(()) } else { Err(super::refused("CUA_IMMUTABLE_INSTALL_REQUIRED")) }
}
