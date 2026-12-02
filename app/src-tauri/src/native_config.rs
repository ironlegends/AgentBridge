pub use agent_bridge_runtime::backend::{AppConfig, TunnelConfig, APP_CONFIG_FILE as CONFIG_FILE};
use agent_bridge_runtime::backend::{parse_app_config, MAX_APP_CONFIG_BYTES};
use std::io::Read;
use std::path::Path;

pub enum NativeConfig {
    Absent,
    Configured(AppConfig),
    Invalid(String),
}

impl NativeConfig {
    pub fn load(root: &Path, explicit: Option<&Path>) -> Self {
        let default = root.join(CONFIG_FILE);
        let path = explicit.unwrap_or(&default);
        if explicit.is_none() && matches!(std::fs::symlink_metadata(path), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound) {
            return Self::Absent;
        }
        match read_config(path) {
            Ok(config) => Self::Configured(config),
            Err(error) => Self::Invalid(error),
        }
    }

    pub fn is_configured(&self) -> bool { !matches!(self, Self::Absent) }

    pub fn require(&self) -> Result<&AppConfig, String> {
        match self {
            Self::Configured(config) => Ok(config),
            Self::Invalid(error) => Err(error.clone()),
            Self::Absent => Err("No native workstation configuration is selected.".into()),
        }
    }
}

fn read_config(path: &Path) -> Result<AppConfig, String> {
    if !crate::operator_connection::local_absolute_path(path) {
        return Err("The native configuration must be an absolute local file.".into());
    }
    let file = crate::operator_connection::open_regular_file(path)
        .map_err(|_| "The native workstation configuration is unavailable or not a regular local file.")?;
    let mut bytes = Vec::new();
    file.take(MAX_APP_CONFIG_BYTES + 1).read_to_end(&mut bytes)
        .map_err(|_| "The native workstation configuration cannot be read.")?;
    parse_app_config(&bytes).map(|(config, _)| config)
}
