//! Private qualification only. Fixed host-owned limits, never read from guest input or environment.
use std::{io, process::Child};

const CPU_SECONDS: u64 = 1;
// Trial bounds, to be qualified against the final CLI, not portable measures of resident memory.
#[cfg(windows)]
const COMMIT_BYTES: usize = 64 << 20;
#[cfg(unix)]
const ADDRESS_BYTES: libc::rlim_t = 192 << 20;

#[cfg(windows)]
pub use windows::{attach, enter, within};
#[cfg(windows)]
pub(crate) fn remaining_commit(current: usize) -> io::Result<usize> {
    COMMIT_BYTES.checked_sub(current).filter(|&n| n != 0)
        .ok_or_else(|| io::Error::other("worker exceeds its commit envelope at admission"))
}
#[cfg(windows)]
mod windows {
    use super::*;
    use std::{mem::{size_of, zeroed}, os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle}, ptr};
    use windows_sys::Win32::System::{JobObjects::*, ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX}};

    pub fn within(_: &OwnedHandle, child: &Child) -> bool {
        use windows_sys::Win32::{Foundation::FILETIME, System::Threading::GetProcessTimes};
        let mut times = [FILETIME {dwLowDateTime:0,dwHighDateTime:0}; 4];
        let [created, exited, kernel, user] = &mut times;
        // SAFETY: the child handle stays open even after exit; all four FILETIMEs are writable.
        let ok = unsafe { GetProcessTimes(child.as_raw_handle(), created, exited, kernel, user) } != 0;
        ok && ((u64::from(user.dwHighDateTime) << 32) | u64::from(user.dwLowDateTime)) < CPU_SECONDS * 10_000_000
    }
    pub fn enter() -> io::Result<()> { Ok(()) } // Parent admits this process before sending input.
    pub fn attach(child: &Child) -> io::Result<OwnedHandle> {
        // SAFETY: unnamed non-inheritable job; OwnedHandle takes the sole handle on success.
        let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if raw.is_null() { return Err(io::Error::last_os_error()); }
        let job = unsafe { OwnedHandle::from_raw_handle(raw) };
        // SAFETY: all-zero limit struct is valid. Only flagged fields are consumed by the API.
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_PROCESS_TIME | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        limits.BasicLimitInformation.PerProcessUserTimeLimit = (CPU_SECONDS * 10_000_000) as i64;
        limits.ProcessMemoryLimit = COMMIT_BYTES;
        // SAFETY: live owned handles; kernel copies the struct synchronously. On failure the
        // caller's Worker kills and waits for the child before any program has been sent.
        let apply = |limits: &JOBOBJECT_EXTENDED_LIMIT_INFORMATION| {
            if unsafe { SetInformationJobObject(raw, JobObjectExtendedLimitInformation,
                ptr::from_ref(limits).cast(), size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32) } == 0 {
                Err(io::Error::last_os_error())
            } else { Ok(()) }
        };
        apply(&limits)?;
        if unsafe { AssignProcessToJobObject(raw, child.as_raw_handle()) } == 0 { return Err(io::Error::last_os_error()); }
        // Assignment does not validate earlier commits. Reserve the observed private commit from
        // the future limit too: safe even when Windows also charges some of it to this new job.
        let mut mem: PROCESS_MEMORY_COUNTERS_EX = unsafe { zeroed() };
        mem.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        if unsafe { K32GetProcessMemoryInfo(child.as_raw_handle(), ptr::from_mut(&mut mem).cast(), mem.cb) } == 0 {
            return Err(io::Error::last_os_error());
        }
        limits.ProcessMemoryLimit = remaining_commit(mem.PrivateUsage)?;
        apply(&limits)?;
        Ok(job)
    }
}

#[cfg(unix)]
pub fn attach(_: &Child) -> io::Result<()> { Ok(()) } // The child sets both caps before reading stdin.
#[cfg(unix)]
pub fn within(_: &(), _: &Child) -> bool { true } // Kernel enforces RLIMIT_CPU.
#[cfg(unix)]
pub fn enter() -> io::Result<()> {
    for (kind, cap) in [(libc::RLIMIT_CPU, CPU_SECONDS as libc::rlim_t), (libc::RLIMIT_AS, ADDRESS_BYTES)] {
        let mut inherited = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: operating on this disposable process only, with initialized, valid structs.
        if unsafe { libc::getrlimit(kind, &mut inherited) } != 0 { return Err(io::Error::last_os_error()); }
        let cap = cap.min(inherited.rlim_cur).min(inherited.rlim_max);
        #[cfg(target_os = "linux")]
        if kind == libc::RLIMIT_AS {
            // Linux accepts lowering RLIMIT_AS below maps already present. Refuse such startup.
            let statm = std::fs::read_to_string("/proc/self/statm")?;
            let pages = statm.split_whitespace().next().and_then(|s| s.parse::<u64>().ok());
            let page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok().filter(|p| *p > 0);
            if !pages.zip(page).and_then(|(n, p)| n.checked_mul(p)).is_some_and(|n| n <= cap) {
                return Err(io::Error::other("worker address-space limit unavailable"));
            }
        }
        let limit = libc::rlimit { rlim_cur: cap, rlim_max: cap };
        if unsafe { libc::setrlimit(kind, &limit) } != 0 { return Err(io::Error::last_os_error()); }
    }
    Ok(())
}
