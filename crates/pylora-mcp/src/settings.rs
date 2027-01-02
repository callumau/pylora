//! Persistent, local-only MCP connector settings.
//!
//! Stored as `mcp-settings.json` in Pylora's config directory with owner-only
//! permissions (`0700` directory / `0600` file on Unix). MCP is disabled by
//! default until the user enables it here or passes `--enable` to `pylora mcp`.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use pylora_core::Uuid;
use serde::{Deserialize, Serialize};

use crate::guard::SshMode;
use crate::policy::McpPolicy;

pub use crate::guard::NetworkFilterConfig;

const FILE_NAME: &str = "mcp-settings.json";

/// Local-only MCP connector preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpSettings {
    /// Master switch for the local MCP connector (off by default).
    pub enabled: bool,
    /// Settings never allow non-local transports (always local stdio).
    pub local_only: bool,
    /// Permit mutating catalog/vault/Git tools.
    pub allow_write: bool,
    /// Permit SSH probing, execution, sessions, and terminal launch.
    pub allow_ssh: bool,
    /// SSH command guard mode.
    pub ssh_mode: SshMode,
    /// Layered network-filter overrides (built-ins live in Rust).
    #[serde(default)]
    pub network_filters: NetworkFilterConfig,
    /// Always-blocked command substrings (case-insensitive).
    #[serde(default, alias = "extra_deny_patterns")]
    pub custom_deny_patterns: Vec<String>,
    /// Vault UUID allowlist (empty = active vault only/unrestricted).
    pub allowed_vaults: BTreeSet<Uuid>,
    /// Folder UUID/name allowlist.
    pub allowed_folders: BTreeSet<String>,
    /// Tag allowlist.
    pub allowed_tags: BTreeSet<String>,
    /// Individual connection UUID allowlist.
    pub allowed_connections: BTreeSet<Uuid>,
}

impl Default for McpSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            local_only: true,
            allow_write: false,
            allow_ssh: false,
            ssh_mode: SshMode::NetworkReadOnly,
            network_filters: NetworkFilterConfig::default(),
            custom_deny_patterns: Vec::new(),
            allowed_vaults: BTreeSet::new(),
            allowed_folders: BTreeSet::new(),
            allowed_tags: BTreeSet::new(),
            allowed_connections: BTreeSet::new(),
        }
    }
}

impl McpSettings {
    /// Convert these settings into the runtime policy used by [`crate::McpServer`].
    #[must_use]
    pub fn to_policy(&self) -> McpPolicy {
        McpPolicy {
            allow_write: self.allow_write,
            allow_ssh: self.allow_ssh,
            allowed_tags: self.allowed_tags.clone(),
            allowed_folders: self.allowed_folders.clone(),
            allowed_vaults: self.allowed_vaults.clone(),
            allowed_connections: self.allowed_connections.clone(),
            ssh_mode: self.ssh_mode,
            network_filters: self.network_filters.clone(),
            custom_deny_patterns: self.custom_deny_patterns.clone(),
            ..McpPolicy::default()
        }
    }

    /// Load settings from an explicit path, or defaults when the file is absent.
    ///
    /// # Errors
    ///
    /// Returns a message when the file cannot be read or is invalid JSON.
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        if let Ok(metadata) = std::fs::symlink_metadata(path)
            && metadata.file_type().is_symlink()
        {
            return Err(format!(
                "refusing symlinked MCP settings file: {}",
                path.display()
            ));
        }
        let contents = match std::fs::read_to_string(path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        let mut settings: Self = serde_json::from_str(&contents)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        // Non-local MCP transports are never permitted regardless of on-disk JSON.
        settings.local_only = true;
        Ok(settings)
    }

    /// Persist settings to an explicit path with owner-only permissions.
    ///
    /// # Errors
    ///
    /// Returns a message when the parent directory or file cannot be created or
    /// serialized.
    pub fn save_to_path(&self, path: &Path) -> Result<(), String> {
        reject_symlink(path)?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if parent.is_symlink() {
            return Err(format!(
                "refusing to write MCP settings through a symlink: {}",
                path.display()
            ));
        }
        create_private_dir(parent)?;
        let mut enforced = self.clone();
        enforced.local_only = true;
        let contents = serde_json::to_string_pretty(&enforced)
            .map_err(|error| format!("cannot serialize MCP settings: {error}"))?;
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .unwrap_or(FILE_NAME);
        let temp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4().simple()));
        let result = (|| -> Result<(), String> {
            let mut file = open_private_new(&temp_path)
                .map_err(|error| format!("{}: {error}", temp_path.display()))?;
            file.write_all(contents.as_bytes())
                .and_then(|()| file.write_all(b"\n"))
                .and_then(|()| file.sync_all())
                .map_err(|error| format!("{}: {error}", temp_path.display()))?;
            drop(file);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&temp_path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|error| format!("{}: {error}", temp_path.display()))?;
            }
            replace_file(&temp_path, path)?;
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temp_path);
        }
        result
    }
}

/// Resolve `$XDG_CONFIG_HOME/pylora/mcp-settings.json` (falling back to
/// `$HOME/.config/pylora/mcp-settings.json`) on Unix.
#[must_use]
#[cfg(unix)]
pub fn mcp_settings_path() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .map(|config| config.join("pylora").join(FILE_NAME))
}

/// Resolve `%APPDATA%\pylora\mcp-settings.json` on Windows.
#[must_use]
#[cfg(windows)]
pub fn mcp_settings_path() -> Option<PathBuf> {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .map(|app_data| app_data.join("pylora").join(FILE_NAME))
}

/// No config directory convention exists on other platforms.
#[must_use]
#[cfg(not(any(unix, windows)))]
pub fn mcp_settings_path() -> Option<PathBuf> {
    None
}

/// Load persisted local MCP settings (defaults when absent/unresolvable).
///
/// # Errors
///
/// Returns a message when the settings file exists but is invalid.
pub fn load_mcp_settings() -> Result<McpSettings, String> {
    match mcp_settings_path() {
        Some(path) => McpSettings::load_from_path(&path),
        None => Ok(McpSettings::default()),
    }
}

/// Persist local MCP settings to the platform config directory.
///
/// # Errors
///
/// Returns a message when the config directory cannot be resolved or written.
pub fn save_mcp_settings(settings: &McpSettings) -> Result<(), String> {
    let path = mcp_settings_path()
        .ok_or_else(|| "cannot resolve Pylora config directory for MCP settings".to_owned())?;
    settings.save_to_path(&path)
}

/// Load MCP settings from an explicit path (testable helper).
///
/// # Errors
///
/// Same as [`McpSettings::load_from_path`].
pub fn load_mcp_settings_from_path(path: &Path) -> Result<McpSettings, String> {
    McpSettings::load_from_path(path)
}

/// Save MCP settings to an explicit path (testable helper).
///
/// # Errors
///
/// Same as [`McpSettings::save_to_path`].
pub fn save_mcp_settings_to_path(settings: &McpSettings, path: &Path) -> Result<(), String> {
    settings.save_to_path(path)
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("{}: {error}", path.display()))
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> Result<(), String> {
    std::fs::create_dir_all(path).map_err(|error| format!("{}: {error}", path.display()))
}

fn reject_symlink(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(format!(
            "refusing to write MCP settings through a symlink: {}",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

fn open_private_new(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn replace_file(temp: &Path, destination: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        match std::fs::remove_file(destination) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(format!("{}: {error}", destination.display())),
        }
    }
    std::fs::rename(temp, destination)
        .map_err(|error| format!("{}: {error}", destination.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("pylora-mcp-settings-{label}-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&path).expect("temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn defaults_are_disabled_local_only_and_read_only() {
        let settings = McpSettings::default();
        assert!(!settings.enabled);
        assert!(settings.local_only);
        assert!(!settings.allow_write);
        assert!(!settings.allow_ssh);
        assert_eq!(settings.ssh_mode, SshMode::NetworkReadOnly);
        assert_eq!(
            settings.network_filters.enabled_presets.len(),
            crate::guard::BUILTIN_PRESET_IDS.len()
        );
        assert!(settings.network_filters.disabled_builtin_ids.is_empty());
        assert!(settings.network_filters.block_config_prompts);
        assert!(settings.custom_deny_patterns.is_empty());
        assert!(settings.allowed_vaults.is_empty());
        assert!(settings.allowed_folders.is_empty());
        assert!(settings.allowed_tags.is_empty());
        assert!(settings.allowed_connections.is_empty());

        let missing = TempDir::new("missing").0.join("mcp-settings.json");
        let loaded = load_mcp_settings_from_path(&missing).expect("missing file defaults");
        assert_eq!(loaded, McpSettings::default());
    }

    #[test]
    fn settings_round_trip_with_owner_only_permissions() {
        let dir = TempDir::new("roundtrip");
        let path = dir.0.join("nested").join("mcp-settings.json");
        let mut settings = McpSettings {
            enabled: true,
            local_only: true,
            allow_write: true,
            allow_ssh: true,
            ssh_mode: SshMode::Full,
            custom_deny_patterns: vec!["forbidden".to_owned()],
            network_filters: NetworkFilterConfig {
                enabled_presets: BTreeSet::from(["cisco_arista".to_owned()]),
                disabled_builtin_ids: BTreeSet::from(["cisco_arista.show".to_owned()]),
                extra_allow_commands: vec!["custom show".to_owned()],
                extra_allow_pipes: vec!["myfilter".to_owned()],
                block_config_prompts: false,
            },
            ..McpSettings::default()
        };
        let vault_id = Uuid::new_v4();
        let connection_id = Uuid::new_v4();
        settings.allowed_vaults.insert(vault_id);
        settings.allowed_folders.insert("Production".to_owned());
        settings.allowed_tags.insert("prod".to_owned());
        settings.allowed_connections.insert(connection_id);

        save_mcp_settings_to_path(&settings, &path).expect("save");
        let loaded = load_mcp_settings_from_path(&path).expect("load");
        assert_eq!(loaded, settings);
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        assert_eq!(json["ssh_mode"], "full");
        assert_eq!(json["enabled"], true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "MCP settings must be owner-only 0600");
        }
    }

    #[test]
    fn settings_deserialize_partial_json_with_safe_defaults() {
        let settings: McpSettings = serde_json::from_str(r#"{"allow_write":true}"#).expect("json");
        assert!(!settings.enabled);
        assert!(settings.local_only);
        assert!(settings.allow_write);
        assert!(!settings.allow_ssh);
        assert_eq!(settings.ssh_mode, SshMode::NetworkReadOnly);
        assert_eq!(
            settings.network_filters.enabled_presets.len(),
            crate::guard::BUILTIN_PRESET_IDS.len()
        );
        assert!(settings.network_filters.block_config_prompts);
        assert!(settings.custom_deny_patterns.is_empty());
    }
}
