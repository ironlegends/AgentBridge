//! Fail-closed UAC preflight for the elevated terminal relay.
//!
//! The consent prompt is the only approval surface. Admission therefore
//! requires a prompt that same-account UI automation cannot reach: UAC on,
//! the secure desktop on, a prompting administrator behaviour, and the
//! filtered token of an administrator in Admin Approval Mode.

/// Values under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`.
/// `None` means the value is absent or is not a `REG_DWORD`.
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

/// Reads the live policy and token. Any read failure refuses admission.
#[cfg(windows)]
pub(crate) fn preflight() -> Result<(), String> {
    let policy = read_policy().map_err(|error| format!("UAC policy unreadable: {error}"))?;
    let token =
        token_kind().map_err(|error| format!("token elevation type unreadable: {error}"))?;
    admit(&policy, token).map_err(str::to_owned)
}

#[cfg(windows)]
fn read_policy() -> std::io::Result<UacPolicy> {
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, ERROR_UNSUPPORTED_TYPE,
    };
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
        match status {
            ERROR_SUCCESS if size == size_of::<u32>() as u32 => Ok(Some(data)),
            ERROR_FILE_NOT_FOUND | ERROR_UNSUPPORTED_TYPE => Ok(None),
            ERROR_SUCCESS => Ok(None),
            code => Err(std::io::Error::from_raw_os_error(code as i32)),
        }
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
