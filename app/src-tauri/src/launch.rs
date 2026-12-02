use std::ffi::OsString;
use std::path::PathBuf;

/// Pinned `install.lock` identity `{volume:x8}:{indexHigh:x8}{indexLow:x8}`
/// and the numeric inherited HANDLE. This is not an installation path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManagedLeaseToken {
    pub volume: u32,
    pub index_high: u32,
    pub index_low: u32,
    pub handle: i64,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct LaunchOptions {
    pub background: bool,
    pub config: Option<PathBuf>,
    pub managed_lease: Option<ManagedLeaseToken>,
    pub managed_core: Option<i64>,
    pub managed_ready: Option<i64>,
}

pub fn parse(args: &[OsString]) -> Result<LaunchOptions, String> {
    let mut options = LaunchOptions::default();
    let mut values = args.iter();
    while let Some(value) = values.next() {
        match value.to_str() {
            Some("--background") if !options.background => options.background = true,
            Some("--config") if options.config.is_none() => {
                let path = PathBuf::from(values.next().ok_or("--config requires an absolute local file.")?);
                if !crate::operator_connection::local_absolute_path(&path) {
                    return Err("--config requires an absolute local file.".into());
                }
                options.config = Some(path);
            }
            Some("--managed-lease") if options.managed_lease.is_some() => {
                return Err("Managed lease is already present.".into());
            }
            Some("--managed-lease") => {
                let identity = values.next().ok_or("Managed lease requires the pinned identity and the inherited handle.")?;
                let handle = values.next().ok_or("Managed lease requires the pinned identity and the inherited handle.")?;
                let identity = identity.to_str().ok_or("Managed lease identity is malformed.")?;
                let handle = handle.to_str().ok_or("Managed lease handle is malformed.")?;
                options.managed_lease = Some(parse_managed_lease(identity, handle)?);
            }
            Some("--managed-core") if options.managed_core.is_some() => {
                return Err("Managed core handle is already present.".into());
            }
            Some("--managed-core") => {
                let handle = values.next().ok_or("Managed core requires the inherited handle.")?;
                let handle = handle.to_str().ok_or("Managed core handle is malformed.")?;
                options.managed_core = Some(parse_inherited_handle(handle, "Managed core handle is malformed.")?);
            }
            Some("--managed-ready") if options.managed_ready.is_some() => {
                return Err("Managed ready handle is already present.".into());
            }
            Some("--managed-ready") => {
                let handle = values.next().ok_or("Managed ready requires the inherited handle.")?;
                let handle = handle.to_str().ok_or("Managed ready handle is malformed.")?;
                options.managed_ready = Some(parse_inherited_handle(handle, "Managed ready handle is malformed.")?);
            }
            _ => return Err("Use only --background and one --config absolute-local-file.".into()),
        }
    }
    match (options.managed_lease, options.managed_core, options.managed_ready) {
        (Some(lease), Some(core), Some(ready))
            if lease.handle != core && lease.handle != ready && core != ready => {}
        (None, None, None) => {}
        (Some(_), Some(_), Some(_)) => return Err("Managed handles must be unique.".into()),
        _ => return Err("Managed startup requires the lease, core, and ready handles.".into()),
    }
    Ok(options)
}

pub fn foreground_activation(args: &[String]) -> bool {
    !args.iter().skip(1).any(|value| value == "--background" || managed_flag(value))
}

pub(crate) fn managed_argument_present(args: &[OsString]) -> bool {
    args.iter().any(|arg| arg.to_str().is_some_and(managed_flag))
}

fn managed_flag(value: &str) -> bool {
    matches!(value, "--managed-lease" | "--managed-core" | "--managed-ready")
}

fn parse_managed_lease(identity: &str, handle: &str) -> Result<ManagedLeaseToken, String> {
    let malformed_identity = "Managed lease identity is malformed.";
    let malformed_handle = "Managed lease handle is malformed.";
    let (volume_text, index_text) = identity.split_once(':').ok_or(malformed_identity)?;
    if volume_text.len() != 8 || index_text.len() != 16
        || !lower_hex(volume_text) || !lower_hex(index_text)
    {
        return Err(malformed_identity.into());
    }
    let volume = u32::from_str_radix(volume_text, 16).map_err(|_| malformed_identity.to_owned())?;
    let index_high = u32::from_str_radix(&index_text[..8], 16).map_err(|_| malformed_identity.to_owned())?;
    let index_low = u32::from_str_radix(&index_text[8..], 16).map_err(|_| malformed_identity.to_owned())?;
    if index_high == 0 && index_low == 0 {
        return Err(malformed_identity.into());
    }
    let handle = parse_inherited_handle(handle, malformed_handle)?;
    Ok(ManagedLeaseToken { volume, index_high, index_low, handle })
}

fn parse_inherited_handle(handle: &str, malformed: &str) -> Result<i64, String> {
    if !canonical_handle(handle) {
        return Err(malformed.into());
    }
    let handle = handle.parse::<i64>().map_err(|_| malformed.to_owned())?;
    if handle <= 0 || handle > isize::MAX as i64 {
        return Err(malformed.into());
    }
    Ok(handle)
}

fn lower_hex(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn canonical_handle(text: &str) -> bool {
    let mut bytes = text.bytes();
    match bytes.next() {
        Some(byte) if (b'1'..=b'9').contains(&byte) => bytes.all(|byte| byte.is_ascii_digit()),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(values: &[&str]) -> Vec<OsString> { values.iter().map(OsString::from).collect() }

    #[test]
    fn parses_explicit_background_config_and_rejects_ambiguous_launches() {
        let path = std::env::temp_dir().join("workstation-app.json");
        let configured = vec![OsString::from("--background"), OsString::from("--config"), path.clone().into_os_string()];
        assert_eq!(parse(&configured).unwrap(), LaunchOptions {
            background: true, config: Some(path),
            managed_lease: None, managed_core: None, managed_ready: None,
        });
        for invalid in [
            args(&["--config"]), args(&["--background", "--background"]),
            args(&["--config", "relative.json"]), args(&["--unknown"]),
            args(&["--config", "a", "--config", "b"]),
        ] { assert!(parse(&invalid).is_err(), "invalid launch must not select defaults"); }
    }

    #[test]
    fn accepts_only_a_pinned_identity_with_its_inherited_handle() {
        let identity = "01234567:0000000100000002";
        let path = std::env::temp_dir().join("workstation-app.json");
        let parsed = parse(&[
            OsString::from("--background"),
            OsString::from("--config"), path.clone().into(),
            OsString::from("--managed-lease"), OsString::from(identity), OsString::from("468"),
            OsString::from("--managed-core"), OsString::from("469"),
            OsString::from("--managed-ready"), OsString::from("470"),
        ]).unwrap();
        assert!(parsed.background);
        assert_eq!(parsed.config, Some(path));
        assert_eq!(parsed.managed_core, Some(469));
        assert_eq!(parsed.managed_ready, Some(470));
        assert_eq!(parsed.managed_lease, Some(ManagedLeaseToken {
            volume: 0x0123_4567, index_high: 1, index_low: 2, handle: 468,
        }));
        assert!(managed_argument_present(&args(&["--managed-core", "469"])));
        assert!(!managed_argument_present(&args(&["--background"])));
        for invalid in [
            args(&["--installation-root", r"C:\AgentBridge"]),
            args(&["468"]),
            args(&["--managed-lease"]),
            args(&["--managed-lease", identity]),
            args(&["--managed-lease", identity, "468"]),
            args(&["--managed-lease", identity, "468", "--managed-core", "469"]),
            args(&["--managed-lease", "01234567:0000000100000002", "0", "--managed-core", "469", "--managed-ready", "470"]),
            args(&["--managed-lease", "01234567:0000000100000002", "-1", "--managed-core", "469", "--managed-ready", "470"]),
            args(&["--managed-lease", "01234567:0000000100000002", "01", "--managed-core", "469", "--managed-ready", "470"]),
            args(&["--managed-lease", "01234567:0000000100000002", "+5", "--managed-core", "469", "--managed-ready", "470"]),
            args(&["--managed-lease", "01234567:0000000000000000", "468", "--managed-core", "469", "--managed-ready", "470"]),
            args(&["--managed-lease", "01234567:000000010000000G", "468", "--managed-core", "469", "--managed-ready", "470"]),
            args(&["--managed-lease", "0123456:0000000100000002", "468", "--managed-core", "469", "--managed-ready", "470"]),
            args(&["--managed-lease", "ABCDEF01:0000000100000002", "468", "--managed-core", "469", "--managed-ready", "470"]),
            args(&["--managed-lease", identity, "468", "--managed-lease", identity, "468", "--managed-core", "469", "--managed-ready", "470"]),
            args(&["--managed-lease", identity, "468", "--managed-core", "468", "--managed-ready", "470"]),
            args(&["--managed-lease", identity, "468", "--managed-core", "469", "--managed-ready", "469"]),
            args(&["--managed-lease", identity, "468", "--managed-core", "469", "--managed-ready", "468"]),
            args(&["--managed-lease", identity, "468", "--managed-core", "01", "--managed-ready", "470"]),
            args(&["--managed-core", "469"]),
            args(&["--managed-ready", "470"]),
        ] {
            assert!(parse(&invalid).is_err(), "malformed managed lease must fail before startup");
        }
    }

    #[test]
    fn secondary_background_does_not_show_or_reapply_configuration() {
        assert!(!foreground_activation(&["app.exe".into(), "--background".into(), "--config".into(), "missing".into()]));
        assert!(foreground_activation(&["app.exe".into(), "--config".into(), "missing".into()]));
        assert!(!foreground_activation(&[
            "app.exe".into(), "--config".into(), r"C:\pinned\workstation-app.json".into(),
            "--managed-lease".into(), "01234567:0000000100000002".into(), "468".into(),
            "--managed-core".into(), "469".into(), "--managed-ready".into(), "470".into(),
        ]));
    }
}
