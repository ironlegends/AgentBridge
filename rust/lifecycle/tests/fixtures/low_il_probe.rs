// Copyright 2026 Agent Bridge contributors. Apache-2.0.
// Request write access without writing to the external file or HKCU. Report both Win32 status codes.
use std::ffi::c_void;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenCurrentUser(access: u32, key: *mut *mut c_void) -> u32;
    fn RegCloseKey(key: *mut c_void) -> u32;
}

fn main() {
    let outside = std::env::args_os().nth(1).expect("outside file");
    let file = std::fs::OpenOptions::new().write(true).open(outside)
        .err().and_then(|error| error.raw_os_error()).unwrap_or(0);
    let mut key = std::ptr::null_mut();
    let registry = unsafe { RegOpenCurrentUser(0x0002, &mut key) }; // KEY_SET_VALUE
    if registry == 0 {
        unsafe { RegCloseKey(key) };
    }
    println!("READY file={file} registry={registry}");
}
