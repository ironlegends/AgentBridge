//! Four-second bounded native fixture; never linked into either engine or production.
#[path = "../src/code_mode/limits.rs"]
mod limits;
use std::{hint::black_box, io::{BufRead, BufReader, Read, Write}, process::{Command, Stdio}, time::{Duration, Instant}};

fn main() {
    const CHILD: &str = "--ab191-resource-fixture-child";
    let mut args = std::env::args().skip(1);
    let first = args.next();
    if first.as_deref() == Some(CHILD) {
        let case = args.next();
        if !matches!(case.as_deref(), Some("memory" | "cpu")) || args.next().is_some() { std::process::exit(2); }
        let case = case.unwrap();
        limits::enter().unwrap();
        let mut start = [0]; std::io::stdin().read_exact(&mut start).unwrap();
        println!("READY"); std::io::stdout().flush().unwrap();
        match case.as_str() {
            "memory" => assert!(Vec::<u8>::new().try_reserve_exact(256 << 20).is_err(), "allocation accepted"),
            "cpu" => {
                let deadline = Instant::now() + Duration::from_secs(4);
                let mut x = 1u64;
                while Instant::now() < deadline {
                    for i in 0..10_000 { x = black_box(x.wrapping_add(i) ^ x.rotate_left(7)); }
                }
                std::process::exit(42); // Did not hit the one-second OS CPU envelope.
            }
            _ => panic!("bad test case"),
        }
        return;
    }
    // A direct Cargo filter targets the test harness, never a blocked fixture child.
    if first.is_some() {
        eprintln!("Run the resource fixture example without arguments"); std::process::exit(2);
    }
    #[cfg(windows)]
    {
        assert_eq!(limits::remaining_commit(4096).unwrap(), (64 << 20) - 4096);
        assert!(limits::remaining_commit(64 << 20).is_err());
        assert!(limits::remaining_commit((64 << 20) + 1).is_err());
    }
    for case in ["memory", "cpu"] {
        let mut child = Command::new(std::env::current_exe().unwrap()).args([CHILD, case])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        // Withhold the start byte until the same admission used by the worker has succeeded.
        let _owner = match limits::attach(&child) { Ok(g) => g, Err(e) => {
            drop(child.stdin.take()); let _ = child.kill(); let _ = child.wait(); panic!("{e}");
        }};
        child.stdin.take().unwrap().write_all(&[1]).unwrap();
        let mut ready = String::new();
        BufReader::new(child.stdout.take().unwrap()).read_line(&mut ready).unwrap();
        let mut withheld = false;
        let status = loop {
            let status = child.try_wait().unwrap();
            if !limits::within(&_owner, &child) {
                withheld = true;
                if status.is_none() { child.kill().unwrap(); }
                break child.wait().unwrap();
            }
            if let Some(status) = status { break status; }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(ready.trim(), "READY", "{case} failed to start: {status}");
        if case == "memory" { assert!(status.success() && !withheld, "{status}"); }
        else {
            #[cfg(unix)]
            { use std::os::unix::process::ExitStatusExt; assert!(matches!(status.signal(), Some(libc::SIGKILL | libc::SIGXCPU)), "{status}"); }
            #[cfg(windows)]
            {
                use std::os::windows::io::AsRawHandle;
                use windows_sys::Win32::System::JobObjects::*;
                let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
                // This private job owned just the fixture; distinguish a policy kill from a crash.
                assert_ne!(unsafe { QueryInformationJobObject(_owner.as_raw_handle(), JobObjectBasicAccountingInformation,
                    std::ptr::from_mut(&mut info).cast(), std::mem::size_of_val(&info) as u32, std::ptr::null_mut()) }, 0);
                assert!(withheld || info.TotalTerminatedProcesses == 1, "{status}");
                assert!(info.TotalUserTime >= 10_000_000, "no measured 1s of user CPU: {}", info.TotalUserTime);
                println!("limited child consumed {} ms of user CPU", info.TotalUserTime / 10_000);
            }
        }
        println!("resource fixture {case}: ok");
    }
}
