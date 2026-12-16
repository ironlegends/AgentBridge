//! Windows UAC elevation for one unified-terminal command.
//!
//! The UAC consent prompt on the secure desktop is the only approval surface.
//! Admission stays closed unless the operator selects `terminal_admin` in the
//! private manifest and the live UAC policy passes a fail-closed preflight.
mod policy;
mod protocol;
#[cfg(windows)]
mod broker;

#[cfg(windows)]
pub(crate) use broker::{machine_path, serve_helper, system_directory, ElevatedRelay};
#[cfg(windows)]
pub(crate) use policy::{admin_program, preflight, AdminProgram};

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    // Built from parts so this guard never matches its own source text.
    const SHELL_EXECUTE_EX: &str = concat!("ShellExecute", "ExW");
    const RUNAS_VERB: &str = concat!("\"run", "as\"");
    const CONSENT_SITE: &str = "fn request_consent(";

    fn sources(directory: &Path, found: &mut Vec<(PathBuf, String)>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                // Windows checkouts may use CRLF; the scan expects LF line ends.
                let text = std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
                found.push((path.clone(), text));
            }
        }
    }

    #[test]
    fn helper_role_matches_the_reserved_dispatch_name() {
        assert_eq!(super::protocol::HELPER_ROLE, "__terminal-elevated-command-v1");
    }

    #[test]
    fn consent_is_never_an_ordinary_dialog_and_runas_has_one_launch_site() {
        // A regression tripwire for review, not consent simulation. Tests
        // never reach the launch site: no test may need a UAC click.
        for source in [include_str!("mod.rs"), include_str!("broker.rs"),
            include_str!("policy.rs"), include_str!("protocol.rs")] {
            for forbidden in [concat!("MessageBox", "W"), concat!("ID", "YES")] {
                assert!(!source.contains(forbidden), "clickable local approval primitive: {forbidden}");
            }
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut found = Vec::new();
        sources(&root.join("rust"), &mut found);
        sources(&root.join("app/src-tauri/src"), &mut found);
        let broker = Path::new("elevation").join("broker.rs");
        for (path, text) in &found {
            let launches = text.matches(SHELL_EXECUTE_EX).count();
            let verbs = text.matches(RUNAS_VERB).count();
            if !path.ends_with(&broker) {
                assert_eq!((launches, verbs), (0, 0), "elevated launch outside the broker: {}", path.display());
                continue;
            }
            assert_eq!((launches, verbs), (1, 1), "the broker must have exactly one runas launch");
            let production = text.split("#[cfg(test)]").next().unwrap();
            let start = production.find(CONSENT_SITE).expect("consent launch site");
            let end = start + production[start..].find("\n}\n").expect("top-level consent function");
            for needle in [SHELL_EXECUTE_EX, RUNAS_VERB] {
                let at = production.find(needle).expect("launch primitive in production code");
                assert!((start..end).contains(&at), "{needle} outside the consent launch site");
            }
        }
        assert!(found.iter().any(|(path, _)| path.ends_with(&broker)), "broker source scanned");
    }
}
