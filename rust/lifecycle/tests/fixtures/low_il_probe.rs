// Copyright 2026 Agent Bridge contributors. Apache-2.0.
// Sonde du test Low-IL, compilée à part avec `-C target-feature=+crt-static` :
// le jeton restreint ne lit pas vcruntime140.dll. Elle demande l'écriture d'un
// fichier existant hors projet et de HKCU sans rien modifier, puis affiche les
// codes Win32 obtenus (0 si l'accès est accordé).
use std::ffi::c_void;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenCurrentUser(access: u32, key: *mut *mut c_void) -> u32;
    fn RegCloseKey(key: *mut c_void) -> u32;
}

fn main() {
    let outside = std::env::args_os().nth(1).expect("fichier hors projet");
    let file = std::fs::OpenOptions::new().write(true).open(outside)
        .err().and_then(|error| error.raw_os_error()).unwrap_or(0);
    let mut key = std::ptr::null_mut();
    let registry = unsafe { RegOpenCurrentUser(0x0002, &mut key) }; // KEY_SET_VALUE
    if registry == 0 {
        unsafe { RegCloseKey(key) };
    }
    println!("READY file={file} registry={registry}");
}
