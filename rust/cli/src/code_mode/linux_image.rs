//! Linux desktop bundles WebKit, whose mappings exceed the 192 MiB worker cap.
//! The installed Debian package already contains the lighter standalone CLI.
use sha2::{Digest, Sha256};
use std::{fs::{File, OpenOptions}, io::{self, Read}, os::{fd::AsRawFd, unix::fs::{MetadataExt, OpenOptionsExt}}, path::{Path, PathBuf}, sync::OnceLock};

const CLI: &str = "/usr/lib/agent-bridge-desktop-app/agent-bridge";
static DESKTOP_DIGEST: OnceLock<&'static str> = OnceLock::new();
static PIN: OnceLock<Option<File>> = OnceLock::new();

/// Called only by the GUI at startup. Missing packaging metadata is a refusal,
/// not permission to execute the GUI again or look up an executable in PATH.
pub fn bind_desktop_worker(digest: Option<&'static str>) {
    DESKTOP_DIGEST.set(digest.unwrap_or("")).expect("desktop worker already bound");
}

fn pin(path: &Path, expected: &str) -> io::Result<File> {
    let refuse = || io::Error::other("packaged Code Mode worker unavailable");
    let mut digest = [0u8; 32];
    hex::decode_to_slice(expected, &mut digest).map_err(|_| refuse())?;
    // Only the administrator-installed package, not a mutable desktop extraction.
    for dir in path.ancestors().skip(1) {
        let dir = std::fs::symlink_metadata(dir)?;
        if !dir.is_dir() || dir.uid() != 0 || dir.mode() & 0o022 != 0 { return Err(refuse()); }
    }
    let mut image = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    let m = image.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o6022 != 0 || m.mode() & 0o111 == 0
        || m.len() == 0 || m.len() > 256 << 20 { return Err(refuse()); }
    let mut hash = Sha256::new();
    let mut buf = [0; 16384];
    loop {
        let n = image.read(&mut buf)?;
        if n == 0 { break; }
        hash.update(&buf[..n]);
    }
    if hash.finalize()[..] != digest { return Err(refuse()); }
    Ok(image)
}

pub(super) fn worker_path() -> io::Result<PathBuf> {
    let Some(digest) = DESKTOP_DIGEST.get() else { return Ok("/proc/self/exe".into()); };
    let file = PIN.get_or_init(|| pin(Path::new(CLI), digest).ok()).as_ref()
        .ok_or_else(|| io::Error::other("packaged Code Mode worker unavailable"))?;
    // The kernel executes the same held, read-only inode that was verified,
    // including across an atomic package upgrade. CLOEXEC drops it after exec.
    Ok(format!("/proc/self/fd/{}", file.as_raw_fd()).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn admits_exact_system_image_and_rejects_another_digest() {
        let path = Path::new("/usr/bin/true"); // coreutils on the supported Ubuntu release.
        let digest = hex::encode(Sha256::digest(std::fs::read(path).unwrap()));
        let image = pin(path, &digest).unwrap();
        let program = format!("/proc/self/fd/{}", image.as_raw_fd());
        assert!(std::process::Command::new(program).env_clear().status().unwrap().success());
        assert!(pin(path, &"00".repeat(32)).is_err());
        assert!(pin(path, "").is_err());
    }
}
