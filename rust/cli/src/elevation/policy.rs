//! Fail-closed UAC preflight for the elevated terminal relay.
//!
//! The consent prompt is the only approval surface. Admission therefore
//! requires a prompt that same-account UI automation cannot reach: UAC on,
//! the secure desktop on, a prompting administrator behaviour, and the
//! filtered token of an administrator in Admin Approval Mode.

/// Values under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`.
/// `None` means the value is absent. A value of another type refuses admission.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct UacPolicy {
    pub enable_lua: Option<u32>,
    pub prompt_on_secure_desktop: Option<u32>,
    pub consent_prompt_behavior_admin: Option<u32>,
    pub enable_uia_desktop_toggle: Option<u32>,
}

/// Token elevation type of the requesting (broker) process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TokenKind {
    /// Administrator in Admin Approval Mode, running filtered.
    Limited,
    /// Standard user or UAC off: a prompt would elevate another account.
    Default,
    /// Already elevated: refused, no consent would be requested.
    Full,
}

pub(crate) fn admit(policy: &UacPolicy, token: TokenKind) -> Result<(), &'static str> {
    if policy.enable_lua != Some(1) {
        return Err("EnableLUA must be 1");
    }
    if policy.prompt_on_secure_desktop != Some(1) {
        return Err("PromptOnSecureDesktop must be 1");
    }
    // 0 elevates without prompting. 1 to 5 prompt for consent or credentials.
    if !matches!(policy.consent_prompt_behavior_admin, Some(1..=5)) {
        return Err("ConsentPromptBehaviorAdmin must be a prompting value from 1 to 5");
    }
    // UIAccess applications may otherwise disable the secure desktop.
    if policy
        .enable_uia_desktop_toggle
        .is_some_and(|value| value != 0)
    {
        return Err("EnableUIADesktopToggle must be 0 or absent");
    }
    match token {
        TokenKind::Limited => Ok(()),
        TokenKind::Default => Err("the account must be an administrator in Admin Approval Mode"),
        TokenKind::Full => Err("the requesting process is already elevated"),
    }
}

/// A path the elevated helper or command loads code from. UAC displays the
/// helper and target image digests, not the libraries Windows loads beside
/// them, so none of these may be changeable by the non-elevated account.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InstallNode {
    /// The executable image itself.
    Image,
    /// The directory holding the image: Windows searches it for libraries first.
    ImageDirectory,
    /// A directory above it: deleting or renaming a child replaces the path below.
    Ancestor,
}

impl InstallNode {
    /// File access rights that must not be granted to the filtered token.
    pub(crate) const fn unsafe_rights(self) -> u32 {
        const DELETE: u32 = 0x0001_0000;
        const WRITE_DAC: u32 = 0x0004_0000;
        const WRITE_OWNER: u32 = 0x0008_0000;
        // FILE_WRITE_DATA and FILE_APPEND_DATA; on a directory these bits are
        // FILE_ADD_FILE and FILE_ADD_SUBDIRECTORY.
        const WRITE: u32 = 0x0002 | 0x0004;
        // On a directory only: on a file the same bit is FILE_EXECUTE.
        const DELETE_CHILD: u32 = 0x0040;
        const REPLACE: u32 = DELETE | WRITE_DAC | WRITE_OWNER;
        match self {
            Self::Image => REPLACE | WRITE,
            Self::ImageDirectory => REPLACE | WRITE | DELETE_CHILD,
            // A new entry cannot replace an existing child, and the root of a
            // Windows volume lets every account create folders.
            Self::Ancestor => REPLACE | DELETE_CHILD,
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Self::Image => "its image",
            Self::ImageDirectory => "the directory of its image",
            Self::Ancestor => "a directory above its image",
        }
    }
}

/// Refuses an image that the non-elevated account could replace, or beside
/// which it could plant a library: the file, its directory and every
/// directory above it. The caller's pins keep these names in place while
/// their DACLs are read. Mandatory labels are not read, so a label can only
/// make this check stricter, never weaker.
#[cfg(windows)]
pub(crate) fn require_admin_only(image: &std::path::Path) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    let token = identification_token().map_err(|error| format!("the account token is unreadable: {error}"))?;
    let mut node = InstallNode::Image;
    for path in image.ancestors() {
        let granted = granted_access(path, token.as_raw_handle())
            .map_err(|error| format!("the access check of {} failed: {error}", node.describe()))?;
        let rights = granted & node.unsafe_rights();
        if rights != 0 {
            return Err(format!("the non-elevated account holds rights 0x{rights:08x} on {}", node.describe()));
        }
        node = if node == InstallNode::Image { InstallNode::ImageDirectory } else { InstallNode::Ancestor };
    }
    Ok(())
}

/// An identification-level copy of this process's filtered token, for AccessCheck.
#[cfg(windows)]
fn identification_token() -> std::io::Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Security::{DuplicateToken, SecurityIdentification, TOKEN_DUPLICATE, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut raw = std::ptr::null_mut();
    // SAFETY: the pseudo handle needs no close; each token handle is adopted once.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut duplicate = std::ptr::null_mut();
    if unsafe { DuplicateToken(process.as_raw_handle(), SecurityIdentification, &mut duplicate) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(duplicate) })
}

/// The maximum file access the DACL of `path` grants to `token`.
#[cfg(windows)]
fn granted_access(path: &std::path::Path, token: windows_sys::Win32::Foundation::HANDLE) -> std::io::Result<u32> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::{
        AccessCheck, DACL_SECURITY_INFORMATION, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: a NUL-terminated name; the descriptor is freed below.
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32));
    }
    if descriptor.is_null() {
        return Err(std::io::Error::other("security descriptor absent"));
    }
    let mapping = GENERIC_MAPPING {
        GenericRead: 0x0012_0089,
        GenericWrite: 0x0012_0116,
        GenericExecute: 0x0012_00a0,
        GenericAll: 0x001f_01ff,
    };
    let mut privileges = [0usize; 256];
    let mut length = size_of_val(&privileges) as u32;
    let (mut granted, mut allowed) = (0u32, 0);
    // SAFETY: a live descriptor, an identification token and writable outputs.
    let checked = unsafe {
        AccessCheck(
            descriptor,
            token,
            MAXIMUM_ALLOWED,
            &mapping,
            privileges.as_mut_ptr().cast(),
            &mut length,
            &mut granted,
            &mut allowed,
        )
    };
    let error = std::io::Error::last_os_error();
    unsafe { LocalFree(descriptor.cast()) };
    if checked == 0 {
        return Err(error);
    }
    Ok(if allowed != 0 { granted } else { 0 })
}

/// Where an elevated program that is not an absolute path comes from. The
/// working directory and the account's own PATH are never searched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdminProgram {
    /// A file under the Windows system directory: cmd and Windows PowerShell.
    System(&'static str),
    /// Any other bare name, looked up only in the machine PATH.
    MachinePath,
}

/// Classifies a program that is not an absolute path. A name with a
/// separator or a drive would resolve against the working directory and
/// is refused.
pub(crate) fn admin_program(name: &str) -> Option<AdminProgram> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['\\', '/', ':', '\0']) {
        return None;
    }
    Some(match name.to_ascii_lowercase().as_str() {
        "cmd" | "cmd.exe" => AdminProgram::System("cmd.exe"),
        "powershell" | "powershell.exe" => {
            AdminProgram::System(r"WindowsPowerShell\v1.0\powershell.exe")
        }
        _ => AdminProgram::MachinePath,
    })
}

/// Reads the live policy and token. Any read failure refuses admission.
#[cfg(windows)]
pub(crate) fn preflight() -> Result<(), String> {
    let policy = read_policy().map_err(|error| format!("UAC policy unreadable: {error}"))?;
    let token =
        token_kind().map_err(|error| format!("token elevation type unreadable: {error}"))?;
    admit(&policy, token).map_err(str::to_owned)
}

/// Maps one `RegGetValueW` read restricted to `REG_DWORD`. Only an absent
/// value is unset: a value of another type or size, such as a `REG_SZ`
/// `EnableUIADesktopToggle`, refuses admission instead of reading as absent.
fn registry_dword(status: u32, size: u32, data: u32) -> std::io::Result<Option<u32>> {
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    match status {
        ERROR_SUCCESS if size == size_of::<u32>() as u32 => Ok(Some(data)),
        ERROR_FILE_NOT_FOUND => Ok(None),
        ERROR_SUCCESS => Err(std::io::Error::other("the value is not a 32-bit REG_DWORD")),
        code => Err(std::io::Error::from_raw_os_error(code as i32)),
    }
}

#[cfg(windows)]
fn read_policy() -> std::io::Result<UacPolicy> {
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_SUBKEY_WOW6464KEY,
    };
    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }
    let key = wide(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
    let read = |name: &str| -> std::io::Result<Option<u32>> {
        let name = wide(name);
        let (mut data, mut size) = (0u32, size_of::<u32>() as u32);
        // SAFETY: valid NUL-terminated names and a writable DWORD buffer.
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY,
                std::ptr::null_mut(),
                (&mut data as *mut u32).cast(),
                &mut size,
            )
        };
        registry_dword(status, size, data)
    };
    Ok(UacPolicy {
        enable_lua: read("EnableLUA")?,
        prompt_on_secure_desktop: read("PromptOnSecureDesktop")?,
        consent_prompt_behavior_admin: read("ConsentPromptBehaviorAdmin")?,
        enable_uia_desktop_toggle: read("EnableUIADesktopToggle")?,
    })
}

#[cfg(windows)]
fn token_kind() -> std::io::Result<TokenKind> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevationType, TokenElevationTypeDefault, TokenElevationTypeFull,
        TokenElevationTypeLimited, TOKEN_ELEVATION_TYPE, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut raw = std::ptr::null_mut();
    // SAFETY: the pseudo handle needs no close; the token handle is adopted once.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut kind: TOKEN_ELEVATION_TYPE = 0;
    let mut size = 0u32;
    // SAFETY: the output buffer is exactly one TOKEN_ELEVATION_TYPE.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevationType,
            (&mut kind as *mut TOKEN_ELEVATION_TYPE).cast(),
            size_of::<TOKEN_ELEVATION_TYPE>() as u32,
            &mut size,
        )
    } == 0
        || size != size_of::<TOKEN_ELEVATION_TYPE>() as u32
    {
        return Err(std::io::Error::last_os_error());
    }
    [
        (TokenElevationTypeLimited, TokenKind::Limited),
        (TokenElevationTypeDefault, TokenKind::Default),
        (TokenElevationTypeFull, TokenKind::Full),
    ]
    .into_iter()
    .find_map(|(value, token)| (value == kind).then_some(token))
    .ok_or_else(|| std::io::Error::other("unknown token elevation type"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secure() -> UacPolicy {
        UacPolicy {
            enable_lua: Some(1),
            prompt_on_secure_desktop: Some(1),
            consent_prompt_behavior_admin: Some(5),
            enable_uia_desktop_toggle: None,
        }
    }

    #[test]
    fn only_a_prompting_secure_desktop_policy_is_admitted() {
        for behaviour in 1..=5 {
            let policy = UacPolicy {
                consent_prompt_behavior_admin: Some(behaviour),
                ..secure()
            };
            admit(&policy, TokenKind::Limited).unwrap();
        }
        admit(
            &UacPolicy {
                enable_uia_desktop_toggle: Some(0),
                ..secure()
            },
            TokenKind::Limited,
        )
        .unwrap();
        for policy in [
            UacPolicy {
                enable_lua: Some(0),
                ..secure()
            },
            UacPolicy {
                enable_lua: None,
                ..secure()
            },
            UacPolicy {
                enable_lua: Some(2),
                ..secure()
            },
            UacPolicy {
                prompt_on_secure_desktop: Some(0),
                ..secure()
            },
            UacPolicy {
                prompt_on_secure_desktop: None,
                ..secure()
            },
            UacPolicy {
                consent_prompt_behavior_admin: Some(0),
                ..secure()
            },
            UacPolicy {
                consent_prompt_behavior_admin: Some(6),
                ..secure()
            },
            UacPolicy {
                consent_prompt_behavior_admin: None,
                ..secure()
            },
            UacPolicy {
                enable_uia_desktop_toggle: Some(1),
                ..secure()
            },
            UacPolicy::default(),
        ] {
            assert!(admit(&policy, TokenKind::Limited).is_err(), "{policy:?}");
        }
    }

    #[test]
    fn only_an_absent_policy_value_reads_as_unset() {
        assert_eq!(registry_dword(0, 4, 1).unwrap(), Some(1));
        assert_eq!(registry_dword(0, 4, 0).unwrap(), Some(0));
        assert_eq!(registry_dword(2, 0, 0).unwrap(), None);
        // ERROR_UNSUPPORTED_TYPE: a REG_SZ or REG_QWORD value is not absent.
        assert_eq!(registry_dword(1630, 0, 0).unwrap_err().raw_os_error(), Some(1630));
        assert!(registry_dword(0, 8, 1).is_err());
        assert!(registry_dword(5, 0, 0).is_err());
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
            assert_eq!((ERROR_SUCCESS, ERROR_FILE_NOT_FOUND), (0, 2));
        }
    }

    #[test]
    fn install_paths_refuse_rights_that_replace_code_or_plant_a_library() {
        const READ_EXECUTE: u32 = 0x0012_00a9;
        const MODIFY: u32 = 0x0013_01bf;
        const FULL: u32 = 0x001f_01ff;
        const ADD_SUBDIRECTORY: u32 = 0x0004;
        for node in [InstallNode::Image, InstallNode::ImageDirectory, InstallNode::Ancestor] {
            assert_eq!(READ_EXECUTE & node.unsafe_rights(), 0, "{node:?}");
            assert_ne!(MODIFY & node.unsafe_rights(), 0, "{node:?}");
            assert_ne!(FULL & node.unsafe_rights(), 0, "{node:?}");
            for right in [0x0001_0000, 0x0004_0000, 0x0008_0000] {
                assert_ne!(right & node.unsafe_rights(), 0, "{node:?} {right:#x}");
            }
        }
        // A volume root lets users create folders; that alone replaces nothing.
        assert_eq!(ADD_SUBDIRECTORY & InstallNode::Ancestor.unsafe_rights(), 0);
        assert_ne!(ADD_SUBDIRECTORY & InstallNode::ImageDirectory.unsafe_rights(), 0);
        // FILE_ADD_FILE in the image directory would plant a library.
        assert_ne!(0x0002 & InstallNode::ImageDirectory.unsafe_rights(), 0);
        assert_ne!(0x0040 & InstallNode::Ancestor.unsafe_rights(), 0, "FILE_DELETE_CHILD");
        // On a file 0x40 is FILE_EXECUTE, which every reader of an image holds.
        assert_eq!(0x0040 & InstallNode::Image.unsafe_rights(), 0);
    }

    #[cfg(windows)]
    #[test]
    fn a_user_writable_image_is_refused_before_any_prompt() {
        let root = std::env::temp_dir().join(format!("agent-bridge-install-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let image = root.join("planted.exe");
        std::fs::write(&image, b"MZ").unwrap();
        let error = require_admin_only(&image).unwrap_err();
        std::fs::remove_dir_all(&root).unwrap();
        assert!(error.contains("holds rights") && error.ends_with("on its image"), "{error}");
        // Only a filtered administrator token lacks the Administrators rights on System32.
        if token_kind().unwrap() == TokenKind::Limited {
            let cmd = crate::elevation::system_directory().unwrap().join("cmd.exe");
            assert_eq!(require_admin_only(&cmd), Ok(()));
        }
    }

    #[test]
    fn elevated_programs_never_resolve_from_the_working_directory() {
        assert_eq!(admin_program("cmd"), Some(AdminProgram::System("cmd.exe")));
        assert_eq!(admin_program("CMD.EXE"), Some(AdminProgram::System("cmd.exe")));
        let windows_powershell = Some(AdminProgram::System(r"WindowsPowerShell\v1.0\powershell.exe"));
        assert_eq!(admin_program("powershell"), windows_powershell);
        assert_eq!(admin_program("PowerShell.exe"), windows_powershell);
        for name in ["pwsh", "pwsh.exe", "git", "bash"] {
            assert_eq!(admin_program(name), Some(AdminProgram::MachinePath), "{name}");
        }
        for name in ["", ".", "..", r".\cmd", r"..\tools\x.exe", "tools/x.exe", "C:x.exe", r"bin\tool", "cmd\0"] {
            assert_eq!(admin_program(name), None, "{name:?}");
        }
    }

    #[test]
    fn only_a_filtered_administrator_token_may_request_consent() {
        assert!(
            admit(&secure(), TokenKind::Default).is_err(),
            "another account would be elevated"
        );
        assert!(
            admit(&secure(), TokenKind::Full).is_err(),
            "no consent would be requested"
        );
    }
}
