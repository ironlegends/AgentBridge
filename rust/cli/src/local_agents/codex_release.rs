//! Native Windows signature qualification of the operator-pinned image.
//! No installation or package-release lookup is part of admission.

#[cfg(all(windows, not(test)))]
pub(super) mod windows {
    use crate::runtime::RuntimeError;
    use std::fs::File;
    use std::io::{Seek, SeekFrom};
    use std::mem::size_of;
    use std::os::windows::{ffi::OsStrExt, io::AsRawHandle};
    use std::path::Path;
    use std::ptr::null_mut;
    use windows_sys::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_ATTR_TYPE};
    use windows_sys::Win32::Security::WinTrust::*;

    const PUBLISHER: &str = "OpenAI OpCo, LLC";

    // Inspect the actual signer selected by the successful Authenticode trust
    // operation, not a separate unverified certificate in the PE's metadata.
    fn verify_publisher(path: &Path, file: &File) -> Result<(), RuntimeError> {
        // Image::open has already read the entire pinned handle for SHA-256.
        let mut reader = file;
        reader.seek(SeekFrom::Start(0))?;
        let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut info = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: path.as_ptr(),
            hFile: file.as_raw_handle(),
            ..Default::default()
        };
        let mut data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | WTD_DISABLE_MD2_MD4,
            ..Default::default()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // All pointers refer to live stack data or the pinned file. Provider
        // state and its certificate pointers remain valid until CLOSE below.
        let trusted = unsafe {
            let status = WinVerifyTrust(null_mut(), &mut action, (&mut data as *mut WINTRUST_DATA).cast());
            let mut matched = false;
            if status == 0 && !data.hWVTStateData.is_null() {
                let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
                if !provider.is_null() && (*provider).csSigners == 1 {
                    let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
                    if !signer.is_null() && (*signer).dwError == 0 {
                        let cert = WTHelperGetProvCertFromChain(signer, 0);
                        if !cert.is_null() && !(*cert).pCert.is_null() {
                            // Explicit subject common name and organization, not a
                            // friendly-name property or timestamp counter-signer.
                            matched = [c"2.5.4.3", c"2.5.4.10"].iter().all(|oid| {
                                let mut subject = [0u16; 128];
                                let n = CertGetNameStringW((*cert).pCert, CERT_NAME_ATTR_TYPE,
                                    0, oid.as_ptr().cast(), subject.as_mut_ptr(), subject.len() as u32);
                                n > 1 && (n as usize) < subject.len()
                                    && String::from_utf16(&subject[..n as usize - 1]).is_ok_and(|name| name == PUBLISHER)
                            });
                        }
                    }
                }
            }
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            let closed = WinVerifyTrust(null_mut(), &mut action, (&mut data as *mut WINTRUST_DATA).cast());
            matched && closed == 0
        };
        if !trusted {
            return Err("AGENT_CODEX_PUBLISHER_UNQUALIFIED".into());
        }
        Ok(())
    }

    pub(in crate::local_agents) fn qualify(path: &Path, file: &File) -> Result<(), RuntimeError> {
        if !path.file_name().and_then(|v| v.to_str())
            .is_some_and(|v| v.eq_ignore_ascii_case("codex.exe"))
        {
            return Err("AGENT_EXECUTABLE_REFUSED".into());
        }
        verify_publisher(path, file)
    }
}
