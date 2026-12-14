// Diagnostic temporaire : reproduit le jeton restreint Low-IL d'Agent Bridge et
// fait varier une seule dimension à la fois pour isoler la cause de 0xC0000142.
#![allow(non_snake_case, non_camel_case_types)]
use std::{ffi::c_void, ptr::{null, null_mut}};
type HANDLE = *mut c_void;
#[repr(C)] struct SID_AND_ATTRIBUTES { sid: *mut c_void, attributes: u32 }
#[repr(C)] struct TRUSTEE_W { multiple: *mut c_void, op: i32, form: i32, kind: i32, name: *mut c_void }
#[repr(C)] struct EXPLICIT_ACCESS_W { perms: u32, mode: i32, inherit: u32, trustee: TRUSTEE_W }
#[repr(C)] struct SECURITY_ATTRIBUTES { len: u32, sd: *mut c_void, inherit: i32 }
#[repr(C)] struct STARTUPINFOW { cb: u32, reserved: *mut u16, desktop: *mut u16, title: *mut u16, d: [u32; 7],
    flags: u32, show: u16, cb2: u16, r2: *mut u8, stdin: HANDLE, stdout: HANDLE, stderr: HANDLE }
#[repr(C)] struct PROCESS_INFORMATION { process: HANDLE, thread: HANDLE, pid: u32, tid: u32 }
#[repr(C)] #[derive(Default)] struct BASIC_LIMIT { a: i64, b: i64, flags: u32, min_ws: usize, max_ws: usize,
    active: u32, affinity: usize, prio: u32, sched: u32 }
#[repr(C)] #[derive(Default)] struct EXT_LIMIT { basic: BASIC_LIMIT, io: [u64; 6], proc_mem: usize, job_mem: usize, p1: usize, p2: usize }
#[link(name = "advapi32")] extern "system" {
    fn OpenProcessToken(p: HANDLE, access: u32, out: *mut HANDLE) -> i32;
    fn CreateRestrictedToken(t: HANDLE, flags: u32, nd: u32, d: *const c_void, np: u32, p: *const c_void,
        nr: u32, r: *const SID_AND_ATTRIBUTES, out: *mut HANDLE) -> i32;
    fn ConvertSidToStringSidW(p: *mut c_void, out: *mut *mut u16) -> i32;
    fn ConvertStringSidToSidW(s: *const u16, out: *mut *mut c_void) -> i32;
    fn SetTokenInformation(t: HANDLE, class: u32, info: *const c_void, len: u32) -> i32;
    fn GetTokenInformation(t: HANDLE, class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32;
    fn GetLengthSid(s: *mut c_void) -> u32;
    fn SetEntriesInAclW(n: u32, e: *const EXPLICIT_ACCESS_W, old: *mut c_void, new: *mut *mut c_void) -> u32;
    fn CreateProcessAsUserW(t: HANDLE, app: *const u16, cmd: *mut u16, pa: *const c_void, ta: *const c_void,
        inherit: i32, flags: u32, env: *const c_void, cwd: *const u16, si: *const STARTUPINFOW,
        pi: *mut PROCESS_INFORMATION) -> i32;
}
#[link(name = "kernel32")] extern "system" {
    fn GetCurrentProcess() -> HANDLE;
    fn SetErrorMode(m: u32) -> u32;
    fn GetLastError() -> u32;
    fn CreatePipe(r: *mut HANDLE, w: *mut HANDLE, sa: *const SECURITY_ATTRIBUTES, size: u32) -> i32;
    fn SetHandleInformation(h: HANDLE, mask: u32, flags: u32) -> i32;
    fn CloseHandle(h: HANDLE) -> i32;
    fn ReadFile(h: HANDLE, buf: *mut u8, n: u32, read: *mut u32, ov: *mut c_void) -> i32;
    fn ResumeThread(h: HANDLE) -> u32;
    fn WaitForSingleObject(h: HANDLE, ms: u32) -> u32;
    fn GetExitCodeProcess(h: HANDLE, code: *mut u32) -> i32;
    fn TerminateProcess(h: HANDLE, code: u32) -> i32;
    fn CreateJobObjectW(sa: *const c_void, name: *const u16) -> HANDLE;
    fn SetInformationJobObject(j: HANDLE, class: u32, info: *const c_void, len: u32) -> i32;
    fn AssignProcessToJobObject(j: HANDLE, p: HANDLE) -> i32;
}
fn w(s: &str) -> Vec<u16> { s.encode_utf16().chain([0]).collect() }
fn sid(s: &str) -> *mut c_void { let mut p = null_mut(); assert!(unsafe { ConvertStringSidToSidW(w(s).as_ptr(), &mut p) } != 0, "sid {s}"); p }

struct Variant { low: bool, everyone: bool, dacl: &'static [&'static str] }

fn token(project: &str, v: &Variant) -> HANDLE {
    unsafe {
        let mut base = null_mut();
        assert!(OpenProcessToken(GetCurrentProcess(), 0x1 | 0x2 | 0x8 | 0x80, &mut base) != 0);
        let mut r = vec![SID_AND_ATTRIBUTES { sid: sid("S-1-5-12"), attributes: 0 },
                         SID_AND_ATTRIBUTES { sid: sid(project), attributes: 0 }];
        if v.everyone { r.push(SID_AND_ATTRIBUTES { sid: sid("S-1-1-0"), attributes: 0 }); }
        let mut t = null_mut();
        assert!(CreateRestrictedToken(base, 1, 0, null(), 0, null(), r.len() as u32, r.as_ptr(), &mut t) != 0, "restrict {}", GetLastError());
        if v.low {
            let label = SID_AND_ATTRIBUTES { sid: sid("S-1-16-4096"), attributes: 0x20 };
            assert!(SetTokenInformation(t, 25, (&label as *const SID_AND_ATTRIBUTES).cast(), 16 + GetLengthSid(label.sid)) != 0, "label {}", GetLastError());
        }
        if !v.dacl.is_empty() {
            let mut buf = vec![0usize; 512]; let mut n = 0;
            assert!(GetTokenInformation(t, 6, buf.as_mut_ptr().cast(), 4096, &mut n) != 0);
            let old = *(buf.as_ptr() as *const *mut c_void);
            let names: Vec<_> = v.dacl.iter().map(|s| sid(if *s == "P" { project } else { s })).collect();
            let entries: Vec<_> = names.iter().map(|s| EXPLICIT_ACCESS_W { perms: 0x1000_0000, mode: 1, inherit: 0,
                trustee: TRUSTEE_W { multiple: null_mut(), op: 0, form: 0, kind: 0, name: *s } }).collect();
            let mut new = null_mut();
            assert_eq!(SetEntriesInAclW(entries.len() as u32, entries.as_ptr(), old, &mut new), 0);
            assert!(SetTokenInformation(t, 6, (&new as *const *mut c_void).cast(), 8) != 0, "dacl {}", GetLastError());
        }
        t
    }
}

fn run(t: HANDLE, exe: &str, args: &str, cwd: &str, flags: u32, job: bool) -> String {
    unsafe {
        let sa = SECURITY_ATTRIBUTES { len: 24, sd: null_mut(), inherit: 1 };
        let (mut r, mut wr) = (null_mut(), null_mut());
        assert!(CreatePipe(&mut r, &mut wr, &sa, 0) != 0);
        SetHandleInformation(r, 1, 0);
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32; si.flags = 0x100; si.stdout = wr; si.stderr = wr;
        let root = std::env::var("SystemRoot").unwrap();
        let env: Vec<u16> = format!("SystemRoot={root}\0WINDIR={root}\0\0").encode_utf16().collect();
        let mut cmd = w(&format!("\"{exe}\" {args}"));
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        if CreateProcessAsUserW(t, w(exe).as_ptr(), cmd.as_mut_ptr(), null(), null(), 1, flags | 4 | 0x400,
            env.as_ptr().cast(), w(cwd).as_ptr(), &si, &mut pi) == 0 {
            CloseHandle(r); CloseHandle(wr); return format!("CREATE_FAILED win32={}", GetLastError());
        }
        CloseHandle(wr);
        if job {
            let j = CreateJobObjectW(null(), null());
            let mut l = EXT_LIMIT::default();
            l.basic.flags = 0x2000 | 0x8 | 0x200; l.basic.active = 8; l.job_mem = 512 << 20;
            assert!(SetInformationJobObject(j, 9, (&l as *const EXT_LIMIT).cast(), std::mem::size_of::<EXT_LIMIT>() as u32) != 0);
            assert!(AssignProcessToJobObject(j, pi.process) != 0, "job {}", GetLastError());
            std::mem::forget(j);
        }
        ResumeThread(pi.thread);
        let waited = WaitForSingleObject(pi.process, 5000);
        if waited != 0 { TerminateProcess(pi.process, 1); }
        let mut code = 0; GetExitCodeProcess(pi.process, &mut code);
        let mut out = Vec::new(); let mut buf = [0u8; 4096]; let mut n = 0;
        while ReadFile(r, buf.as_mut_ptr(), 4096, &mut n, null_mut()) != 0 && n > 0 { out.extend_from_slice(&buf[..n as usize]); }
        CloseHandle(r); CloseHandle(pi.process); CloseHandle(pi.thread);
        format!("exit=0x{code:08X} timeout={} out={:?}", waited != 0, String::from_utf8_lossy(&out).trim())
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (project, dir) = (&a[1], &a[2]);
    unsafe { SetErrorMode(0x1 | 0x2 | 0x8000); }
    unsafe {
        let mut t = null_mut(); OpenProcessToken(GetCurrentProcess(), 0x8, &mut t);
        let mut elevated = 0u32; let mut n = 0; GetTokenInformation(t, 20, (&mut elevated as *mut u32).cast(), 4, &mut n);
        let mut buf = vec![0usize; 64]; GetTokenInformation(t, 1, buf.as_mut_ptr().cast(), 512, &mut n);
        let mut s = null_mut(); ConvertSidToStringSidW(*(buf.as_ptr() as *const *mut c_void), &mut s);
        let mut len = 0; while *s.add(len) != 0 { len += 1; }
        println!("identity user={} elevated={elevated}", String::from_utf16_lossy(std::slice::from_raw_parts(s, len)));
    }
    let variants: [(&str, Variant); 3] = [
        ("T0 produit", Variant { low: true, everyone: false, dacl: &[] }),
        ("T1 dacl+P", Variant { low: true, everyone: false, dacl: &["P"] }),
        ("T2 dacl+P+RC", Variant { low: true, everyone: false, dacl: &["P", "S-1-5-12"] }),
    ];
    let exes = [("echo-static", format!("{dir}\\static\\lowil-echo.exe"), ""),
                ("cmd", format!("{dir}\\cmd\\cmd.exe"), "/d /c echo READY")];
    for (name, v) in &variants {
        let t = token(project, v);
        for (ename, exe, args) in &exes {
            for (fname, f) in [("NO_WINDOW", 0x0800_0000u32), ("DETACHED", 0x8)] {
                for job in [true] {
                    let cwd = exe.rsplit_once('\\').unwrap().0;
                    println!("{name:22} {ename:11} {fname:9} job={job:5} => {}", run(t, exe, args, cwd, f, job));
                }
            }
        }
    }
}
