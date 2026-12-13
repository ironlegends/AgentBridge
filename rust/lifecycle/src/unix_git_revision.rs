// Copyright 2026 Agent Bridge contributors. Apache-2.0.
//! Resolve only a detached HEAD or a loose local branch in a physical .git.
//! All Git reads start at the supplied workspace descriptor. No Git process,
//! object lookup, linked worktree, packed-ref fallback or config includes.
use crate::git_head_format::{
    invalid, object_width, parse_oid, single_line, unsupported, valid_ref, CONFIG_MAX, HEAD_MAX,
};
use cap_std::fs::{Dir, MetadataExt as _};
use std::{
    ffi::CString,
    fs::{self, File},
    io::{self, Read},
    os::{fd::{AsRawFd, FromRawFd}, unix::fs::MetadataExt},
    path::Path,
};

#[derive(PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    len: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

fn stamp(file: &File) -> io::Result<Stamp> {
    let m = file.metadata()?;
    if m.ino() == 0 || m.nlink() == 0 || (!m.is_dir() && (!m.is_file() || m.nlink() != 1)) {
        return Err(invalid("Unqualified Git metadata handle"));
    }
    Ok(Stamp {
        dev: m.dev(), ino: m.ino(), len: m.len(),
        modified: (m.mtime(), m.mtime_nsec()),
        changed: (m.ctime(), m.ctime_nsec()),
    })
}

// Every name is a fixed literal or one already-validated ref component.
// A missing Linux openat2 or a blocked syscall must fail closed.
fn open_child(parent: &File, name: &str, directory: bool) -> io::Result<File> {
    let dir = Dir::from_std_file(parent.try_clone()?);
    let before = dir.symlink_metadata(name)?;
    if (directory && !before.is_dir()) || (!directory && (!before.is_file() || before.nlink() != 1))
        || before.dev() != parent.metadata()?.dev() {
        return Err(invalid("Git links, mounts and special files are refused"));
    }
    let component = CString::new(name)?;
    let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK |
        libc::O_NOCTTY | if directory { libc::O_DIRECTORY } else { 0 };
    // SAFETY: the parent and NUL-terminated component live through the call.
    // All fields of the kernel options are integers. Unused fields stay zero.
    #[cfg(target_os = "linux")]
    let fd = unsafe {
        let mut how: libc::open_how = std::mem::zeroed();
        how.flags = flags as u64;
        how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
        libc::syscall(libc::SYS_openat2, parent.as_raw_fd(), component.as_ptr(),
            &how, std::mem::size_of_val(&how)) as libc::c_int
    };
    #[cfg(target_os = "macos")]
    let fd = unsafe { libc::openat(parent.as_raw_fd(), component.as_ptr(), flags) };
    if fd < 0 { return Err(io::Error::last_os_error()); }
    // SAFETY: the successful open returned one new, exclusively owned FD.
    let file = unsafe { File::from_raw_fd(fd) };
    let actual = stamp(&file)?;
    if (before.dev(), before.ino()) != (actual.dev, actual.ino) {
        return Err(invalid("Git entry changed during open"));
    }
    Ok(file)
}

fn refuse_indirection(git: &File) -> io::Result<()> {
    let dir = Dir::from_std_file(git.try_clone()?);
    for name in ["commondir", "gitdir", "reftable", "config.worktree"] {
        match dir.symlink_metadata(name) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
            Ok(_) => return Err(unsupported("Unsupported Git layout")),
        }
    }
    Ok(())
}

struct Snapshot<'a> {
    private: &'a [(u64, u64)],
    pins: Vec<(File, Stamp)>,
    contents: Vec<Vec<u8>>,
}

impl<'a> Snapshot<'a> {
    fn child(&mut self, parent: usize, name: &str, limit: Option<usize>) -> io::Result<usize> {
        let file = open_child(&self.pins[parent].0, name, limit.is_none())?;
        let before = stamp(&file)?;
        if limit.is_none() && self.private.contains(&(before.dev, before.ino)) {
            return Err(invalid("Private state overlaps Git directory"));
        }
        if let Some(limit) = limit {
            let mut bytes = Vec::new();
            (&file).take(limit as u64 + 1).read_to_end(&mut bytes)?;
            if bytes.len() > limit || before.len != bytes.len() as u64 || stamp(&file)? != before {
                return Err(invalid("Git file oversized or changed during read"));
            }
            self.contents.push(bytes);
        }
        let index = self.pins.len();
        self.pins.push((file, before));
        Ok(index)
    }

    fn read(root: &File, private: &'a [(u64, u64)]) -> io::Result<Self> {
        let mut view = Self { private, pins: vec![(root.try_clone()?, stamp(root)?)], contents: Vec::new() };
        let git = view.child(0, ".git", None)?;
        refuse_indirection(&view.pins[git].0)?;
        view.child(git, "config", Some(CONFIG_MAX))?;
        object_width(&view.contents[0])?;
        view.child(git, "HEAD", Some(HEAD_MAX))?;
        if let Some(reference) = single_line(&view.contents[1], HEAD_MAX)?.strip_prefix("ref: ") {
            valid_ref(reference)?;
            let reference = reference.to_owned();
            let (parents, leaf) = reference.rsplit_once('/').ok_or_else(|| invalid("Invalid Git ref"))?;
            let mut parent = git;
            for part in parents.split('/') {
                parent = view.child(parent, part, None)?;
            }
            view.child(parent, leaf, Some(HEAD_MAX))?;
        }
        Ok(view)
    }
}

/// The caller must hold the live profile and consume the exact Git command
/// permit first. The selected path is only an identity and exclusion witness.
pub fn resolve(root: &File, path: &Path, private: &[&Path]) -> io::Result<String> {
    let check_root = || -> io::Result<Vec<(u64,u64)>> {
        let held = root.metadata()?;
        let selected = fs::symlink_metadata(path)?;
        if !held.is_dir() || !selected.is_dir() || path.canonicalize()? != path
            || (held.dev(), held.ino()) != (selected.dev(), selected.ino()) {
            return Err(invalid("Workspace binding changed"));
        }
        let mut identities = Vec::with_capacity(private.len());
        for &protected in private {
            let meta = fs::symlink_metadata(protected)?;
            let id = (meta.dev(), meta.ino());
            if !meta.is_dir() || protected.canonicalize()? != protected
                || protected.starts_with(path) || path.starts_with(protected)
                || id == (held.dev(), held.ino()) {
                return Err(invalid("Private state overlaps workspace"));
            }
            identities.push(id);
        }
        Ok(identities)
    };
    let exclusions = check_root()?;
    let first = Snapshot::read(root, &exclusions)?;
    let second = Snapshot::read(root, &exclusions)?;
    if first.contents != second.contents || first.pins.len() != second.pins.len() {
        return Err(invalid("Git inputs changed during verification"));
    }
    for ((file, before), (_, after)) in first.pins.iter().zip(&second.pins).rev() {
        if before != after || stamp(file)? != *before {
            return Err(invalid("Git binding changed during verification"));
        }
    }
    if check_root()? != exclusions {
        return Err(invalid("Private directory binding changed"));
    }
    let width = object_width(&first.contents[0])?;
    let oid = first.contents.last().ok_or_else(|| invalid("Missing Git revision"))?;
    parse_oid(single_line(oid, HEAD_MAX)?, width)
}

#[test]
fn a_private_directory_identity_stops_traversal_before_the_config_read() {
    let base = std::env::temp_dir().join(format!("git-pin-{}", std::process::id()));
    fs::create_dir(&base).unwrap();
    fs::create_dir(base.join(".git")).unwrap();
    let root = File::open(&base).unwrap();
    let private = base.join(".git").metadata().unwrap();
    let result = Snapshot::read(&root, &[(private.dev(), private.ino())]).err().unwrap();
    fs::remove_dir(base.join(".git")).unwrap();
    fs::remove_dir(base).unwrap();
    assert_eq!(result.kind(), io::ErrorKind::InvalidData);
}
