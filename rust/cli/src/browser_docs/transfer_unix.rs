//! Unix project transfers use retained descriptors. Only a verified private
//! copy reaches Chrome. Publish verified downloads with an exclusive rename.
use super::chrome::{native::DirectoryPin, random_id};
pub(super) use super::transfer_rules::*;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};

pub(super) fn unavailable() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "UNIX_PROJECT_BROWSER_TRANSFERS_UNAVAILABLE")
}
pub(super) struct ProjectInputPin {
    folder: DirectoryPin,
    file: File,
    pub(super) basename: String,
    pub(super) size: u64,
    pub(super) sha256: String,
}
impl ProjectInputPin {
    pub(super) fn open(project: &DirectoryPin, relative: &str) -> io::Result<Self> {
        if !safe_relative_file(relative) || !(relative.ends_with(".txt") || relative.ends_with(".md")) {
            return Err(transfer_refused());
        }
        let path = Path::new(relative);
        let folder = project.project_folder(path.parent().ok_or_else(transfer_refused)?)
            .map_err(|_| unavailable())?;
        let name = path.file_name().ok_or_else(transfer_refused)?;
        let mut file = folder.open_file(name, libc::O_RDONLY)?;
        let bytes = read_checked(&folder, name, &mut file, MAX_INPUT_BYTES)?;
        Ok(Self { folder, file, basename: name.to_str().ok_or_else(transfer_refused)?.into(),
            size: bytes.len() as u64, sha256: sha(&bytes) })
    }

    pub(super) fn verify(&mut self) -> io::Result<Vec<u8>> {
        let bytes = read_checked(&self.folder, OsStr::new(&self.basename), &mut self.file, MAX_INPUT_BYTES)?;
        if bytes.len() as u64 != self.size || sha(&bytes) != self.sha256 {
            return Err(transfer_refused());
        }
        Ok(bytes)
    }

    pub(super) fn stage<'a>(&mut self, root: &'a DirectoryPin) -> io::Result<PendingFile<'a>> {
        root.require_private()?;
        let bytes = self.verify()?;
        PendingFile::create(root, self.basename.clone(), &bytes)
    }
}

/// Discard uncommitted bytes on errors, cancellation or unwinding.
pub(super) struct PendingFile<'a> {
    folder: &'a DirectoryPin,
    name: String,
    file: File,
    pending: bool,
}
impl<'a> PendingFile<'a> {
    fn create(folder: &'a DirectoryPin, name: String, bytes: &[u8]) -> io::Result<Self> {
        let file = folder.create_pending(OsStr::new(&name)).map_err(|_| unavailable())?;
        let mut pending = Self { folder, name, file, pending: true };
        folder.require_project().map_err(|_| unavailable())?;
        folder.verify_file(OsStr::new(&pending.name), &pending.file)?;
        pending.file.write_all(bytes)?;
        pending.file.sync_all()?;
        Ok(pending)
    }
    pub(super) fn verify_upload(&mut self, expected: &str) -> io::Result<PathBuf> {
        self.folder.require_private()?;
        if sha(&read_checked(self.folder, OsStr::new(&self.name), &mut self.file, MAX_INPUT_BYTES)?) != expected {
            return Err(transfer_refused());
        }
        Ok(self.folder.path().join(&self.name))
    }
    pub(super) fn discard(&mut self) -> io::Result<()> {
        if self.pending {
            self.folder.unlink_owned(OsStr::new(&self.name), &self.file)?;
            self.pending = false;
        }
        Ok(())
    }
}
impl Drop for PendingFile<'_> {
    fn drop(&mut self) { let _ = self.discard(); }
}

pub(super) struct ProjectOutputPin {
    folder: DirectoryPin,
    relative: String,
}
impl ProjectOutputPin {
    pub(super) fn open(project: &DirectoryPin, relative: &str) -> io::Result<Self> {
        if !safe_relative_dir(relative) { return Err(transfer_refused()); }
        let folder = project.project_folder(Path::new(relative)).map_err(|_| unavailable())?;
        Ok(Self { folder, relative: relative.into() })
    }
    pub(super) fn verify(&self) -> io::Result<()> {
        self.folder.require_project().map_err(|_| unavailable())
    }
    pub(super) fn write_new(&self, filename: &str, bytes: &[u8]) -> io::Result<(String, u64, String)> {
        if !valid_download(filename, bytes) { return Err(transfer_refused()); }
        let name = format!(".agent-bridge-{}.tmp", random_id()?);
        let mut stage = PendingFile::create(&self.folder, name, bytes)?;
        let temporary = OsStr::new(&stage.name);
        if read_checked(&self.folder, temporary, &mut stage.file, MAX_DOWNLOAD_BYTES)? != bytes {
            return Err(transfer_refused());
        }
        let final_name = OsStr::new(filename);
        self.folder.publish_new(temporary, final_name, &stage.file)?;
        stage.name = filename.into();
        let readback = read_checked(&self.folder, final_name, &mut stage.file, MAX_DOWNLOAD_BYTES)?;
        let digest = sha(&readback);
        if digest != sha(bytes) { return Err(transfer_refused()); }
        stage.pending = false;
        Ok((format!("{}/{filename}", self.relative), readback.len() as u64, digest))
    }
}
fn transfer_refused() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "BRIDGE_PROJECT_TRANSFER_REFUSED")
}

fn file_identity(metadata: &std::fs::Metadata) -> io::Result<(u64, u64, u64, u32, i64, i64, i64, i64)> {
    use std::os::unix::fs::MetadataExt;
    if !metadata.is_file() || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0
    {
        return Err(transfer_refused());
    }
    Ok((metadata.dev(), metadata.ino(), metadata.len(), metadata.mode(),
        metadata.mtime(), metadata.mtime_nsec(), metadata.ctime(), metadata.ctime_nsec()))
}

/// Read only from the download directory retained by the original Chrome
/// profile. A replacement directory, link, special file or changing file
/// cannot supply a successful transfer receipt.
pub(super) fn read_private_download(root: &DirectoryPin, guid: &str, max: usize) -> io::Result<Vec<u8>> {
    if max == 0 || max > MAX_DOWNLOAD_BYTES || guid.len() != 36
        || !guid.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() }
        })
    {
        return Err(transfer_refused());
    }
    root.require_private()?;
    let name = std::ffi::OsStr::new(guid);
    let mut file = root.open_file(name, libc::O_RDONLY)?;
    let bytes = read_checked(root, name, &mut file, max)?;
    root.require_private()?;
    root.unlink_owned(name, &file)?;
    Ok(bytes)
}

fn read_checked(root: &DirectoryPin, name: &OsStr, file: &mut File, max: usize) -> io::Result<Vec<u8>> {
    root.require_project().map_err(|_| unavailable())?;
    root.verify_file(name, file)?;
    let before = file_identity(&file.metadata()?)?;
    if before.2 == 0 || before.2 > max as u64 {
        return Err(transfer_refused());
    }
    let mut bytes = Vec::new();
    file.rewind()?;
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    root.require_project().map_err(|_| unavailable())?;
    root.verify_file(name, file)?;
    let after = file_identity(&file.metadata()?)?;
    if after != before || bytes.len() as u64 != before.2 || bytes.len() > max {
        return Err(transfer_refused());
    }
    Ok(bytes)
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::Path;

    const GUID: &str = "12345678-1234-1234-1234-123456789abc";
    const OUTPUT: &str = "agent-bridge-download-test.txt";

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let base = fs::canonicalize(std::env::temp_dir()).unwrap();
            let parent = DirectoryPin::open(&base).unwrap();
            let pin = parent.create_child(std::ffi::OsStr::new(&format!(
                "agent-bridge-transfer-test-{}", super::super::chrome::random_id().unwrap()
            ))).unwrap();
            Self(pin.path().to_owned())
        }
        fn pin(&self) -> DirectoryPin {
            DirectoryPin::open(&self.0).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = super::super::chrome::native::remove_private_tree(&self.0);
        }
    }
    fn write(root: &Path, bytes: &[u8]) {
        fs::write(root.join(GUID), bytes).unwrap();
        fs::set_permissions(root.join(GUID), fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn project_transfers_bind_identity_size_and_create_new_output() {
        let fixture = Fixture::new();
        let project = fixture.pin();
        let source = fixture.0.join("input.txt");
        let out = fixture.0.join("out");
        fs::create_dir(&out).unwrap();
        for path in ["../input.txt", "/input.txt", ".hidden", "out//file", "out/../file"] {
            assert!(ProjectInputPin::open(&project, path).is_err());
            assert!(ProjectOutputPin::open(&project, path).is_err());
        }
        for length in [0, MAX_INPUT_BYTES + 1] {
            fs::write(&source, vec![0; length]).unwrap();
            assert!(ProjectInputPin::open(&project, "input.txt").is_err());
        }
        fs::write(&source, b"abc").unwrap();
        let mut input = ProjectInputPin::open(&project, "input.txt").unwrap();
        assert_eq!(input.verify().unwrap(), b"abc");
        assert_eq!(input.sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let output = ProjectOutputPin::open(&project, "out").unwrap();
        assert!(output.write_new(OUTPUT, &[]).is_err());
        assert!(output.write_new(OUTPUT, &vec![0; MAX_DOWNLOAD_BYTES + 1]).is_err());
        assert!(output.write_new("../input.txt", b"abc").is_err());
        assert_eq!(output.write_new(OUTPUT, b"abc").unwrap(), (format!("out/{OUTPUT}"), 3, input.sha256.clone()));
        assert!(output.write_new(OUTPUT, b"overwrite").is_err());
        assert_eq!(fs::read(out.join(OUTPUT)).unwrap(), b"abc");
        fs::write(&source, b"xyz").unwrap();
        assert!(input.verify().is_err());
        let mut rebound = ProjectInputPin::open(&project, "input.txt").unwrap();
        fs::rename(&source, fixture.0.join("prior.txt")).unwrap();
        fs::write(&source, b"xyz").unwrap();
        assert!(rebound.verify().is_err());
    }

    #[test]
    fn upload_staging_is_private_and_cancellation_only_discards_owned_files() {
        let fixture = Fixture::new();
        let scratch = Fixture::new();
        let root = scratch.pin();
        let source = fixture.0.join("input.txt");
        fs::write(&source, b"selected").unwrap();
        let mut input = ProjectInputPin::open(&fixture.pin(), "input.txt").unwrap();
        let mut stage = input.stage(&root).unwrap();
        let path = stage.verify_upload(&input.sha256).unwrap();
        assert_eq!(path, scratch.0.join("input.txt"));
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&path).unwrap(), b"selected");
        drop(stage);
        assert!(!path.exists());
        let mut stage = input.stage(&root).unwrap();
        fs::write(&path, b"tampered").unwrap();
        assert!(stage.verify_upload(&input.sha256).is_err());
        fs::rename(&path, scratch.0.join("moved")).unwrap();
        fs::write(&path, b"other").unwrap();
        assert!(stage.discard().is_err());
        drop(stage);
        assert_eq!(fs::read(&path).unwrap(), b"other");
        assert_eq!(fs::read(&source).unwrap(), b"selected");
    }

    #[test]
    fn project_transfers_refuse_links_and_replaced_roots() {
        let fixture = Fixture::new();
        let folder = fixture.0.join("root");
        let moved = fixture.0.join("moved");
        let out = folder.join("out");
        fs::create_dir_all(&out).unwrap();
        let project = DirectoryPin::open(&folder).unwrap();
        fs::write(folder.join("input.md"), b"original").unwrap();
        symlink("input.md", folder.join("alias.txt")).unwrap();
        symlink("out", folder.join("alias")).unwrap();
        assert!(ProjectInputPin::open(&project, "alias.txt").is_err());
        assert!(ProjectOutputPin::open(&project, "alias").is_err());
        fs::hard_link(folder.join("input.md"), folder.join("linked.md")).unwrap();
        assert!(ProjectInputPin::open(&project, "input.md").is_err());
        fs::remove_file(folder.join("linked.md")).unwrap();
        let mut input = ProjectInputPin::open(&project, "input.md").unwrap();
        let output = ProjectOutputPin::open(&project, "out").unwrap();
        symlink("../input.md", out.join(OUTPUT)).unwrap();
        assert!(output.write_new(OUTPUT, b"overwrite").is_err());
        fs::remove_file(out.join(OUTPUT)).unwrap();
        fs::rename(&folder, &moved).unwrap();
        fs::create_dir_all(&out).unwrap();
        fs::write(folder.join("input.md"), b"original").unwrap();
        assert!(input.verify().is_err());
        assert!(ProjectOutputPin::open(&project, "out").is_err());
        assert!(output.write_new(OUTPUT, b"wrong root").is_err());
        for path in [&folder, &moved] {
            assert_eq!(fs::read(path.join("input.md")).unwrap(), b"original");
            assert_eq!(fs::read_dir(path.join("out")).unwrap().count(), 0);
        }
    }

    #[test]
    fn reads_exact_bounded_regular_download() {
        let fixture = Fixture::new();
        let pin = fixture.pin();
        write(&fixture.0, b"project witness");
        assert!(read_private_download(&pin, GUID, 14).is_err());
        assert!(read_private_download(&pin, GUID, 0).is_err());
        assert!(read_private_download(&pin, GUID, MAX_DOWNLOAD_BYTES + 1).is_err());
        for name in ["../outside", ".", "", "12345678-1234-1234-1234-123456789abz"] {
            assert!(read_private_download(&pin, name, MAX_DOWNLOAD_BYTES).is_err());
        }
        assert_eq!(read_private_download(&pin, GUID, 15).unwrap(), b"project witness");
        assert!(!fixture.0.join(GUID).exists());
        write(&fixture.0, b"");
        assert!(read_private_download(&pin, GUID, MAX_DOWNLOAD_BYTES).is_err());
    }

    #[test]
    fn refuses_linked_special_and_nonprivate_downloads() {
        let fixture = Fixture::new();
        let outside = Fixture::new();
        let pin = fixture.pin();
        write(&outside.0, b"unrelated");
        symlink(outside.0.join(GUID), fixture.0.join(GUID)).unwrap();
        assert!(read_private_download(&pin, GUID, MAX_DOWNLOAD_BYTES).is_err());
        fs::remove_file(fixture.0.join(GUID)).unwrap();
        fs::hard_link(outside.0.join(GUID), fixture.0.join(GUID)).unwrap();
        assert!(read_private_download(&pin, GUID, MAX_DOWNLOAD_BYTES).is_err());
        fs::remove_file(fixture.0.join(GUID)).unwrap();
        fs::create_dir(fixture.0.join(GUID)).unwrap();
        assert!(read_private_download(&pin, GUID, MAX_DOWNLOAD_BYTES).is_err());
        fs::remove_dir(fixture.0.join(GUID)).unwrap();
        let fifo = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(
            fixture.0.join(GUID).as_os_str()
        )).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(read_private_download(&pin, GUID, MAX_DOWNLOAD_BYTES).is_err());
        fs::remove_file(fixture.0.join(GUID)).unwrap();
        write(&fixture.0, b"witness");
        fs::set_permissions(fixture.0.join(GUID), fs::Permissions::from_mode(0o666)).unwrap();
        assert!(read_private_download(&pin, GUID, MAX_DOWNLOAD_BYTES).is_err());
        fs::set_permissions(fixture.0.join(GUID), fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(read_private_download(&pin, GUID, MAX_DOWNLOAD_BYTES).is_err());
        fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(fs::read(outside.0.join(GUID)).unwrap(), b"unrelated");
    }

    #[test]
    fn refuses_replaced_download_root() {
        let fixture = Fixture::new();
        let pin = fixture.pin();
        let moved = fixture.0.with_extension("moved");
        fs::rename(&fixture.0, &moved).unwrap();
        fs::create_dir(&fixture.0).unwrap();
        fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o700)).unwrap();
        write(&fixture.0, b"replacement");
        let result = read_private_download(&pin, GUID, MAX_DOWNLOAD_BYTES);
        fs::remove_file(fixture.0.join(GUID)).unwrap();
        fs::remove_dir(&fixture.0).unwrap();
        fs::rename(&moved, &fixture.0).unwrap();
        assert!(result.is_err());
    }
}
