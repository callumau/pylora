//! Persisted desktop preferences.
//!
//! Only non-secret preferences live here: the preferred terminal emulator and
//! the session-logging layout. The file sits in the platform config directory
//! (`0700` directory, `0600` file on Unix) and never inside a Git vault working
//! tree, so a personal terminal choice can never be committed to a shared team
//! repository.

use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use pylora_logging::LogSettings;
use pylora_vault::to_canonical_json;

/// File name of the settings document inside the Pylora config directory.
const FILE_NAME: &str = "settings.json";

/// Desktop preferences persisted between launches.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    /// Session-logging preferences (artifact switches, layout).
    #[serde(default)]
    pub logging: LogSettings,
    /// Terminal emulator binary chosen by the user; `None` auto-detects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_terminal: Option<String>,
    /// Whether the first-launch welcome guide tour has been dismissed.
    ///
    /// Defaults to `false` so a fresh install shows the tour, while existing
    /// `settings.json` files keep loading without the new field.
    #[serde(default)]
    pub welcome_tour_completed: bool,
}

impl AppSettings {
    /// Resolve `$XDG_CONFIG_HOME/pylora/settings.json`, falling back to
    /// `$HOME/.config/pylora/settings.json` on Unix.
    #[must_use]
    #[cfg(unix)]
    pub fn default_path() -> Option<PathBuf> {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
            .map(|config| config.join("pylora").join(FILE_NAME))
    }

    /// Resolve `%APPDATA%\pylora\settings.json` on Windows.
    #[must_use]
    #[cfg(windows)]
    pub fn default_path() -> Option<PathBuf> {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .map(|app_data| app_data.join("pylora").join(FILE_NAME))
    }

    /// No config directory convention exists on other platforms.
    #[must_use]
    #[cfg(not(any(unix, windows)))]
    pub fn default_path() -> Option<PathBuf> {
        None
    }

    /// Read settings from `path`, or [`Self::default`] when the file is absent.
    ///
    /// # Errors
    ///
    /// Returns a message when the file cannot be read or is not valid settings
    /// JSON.
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let contents = match std::fs::read_to_string(path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        serde_json::from_str(&contents).map_err(|error| format!("{}: {error}", path.display()))
    }

    /// Write canonical JSON to `path`, creating the owner-only parent directory.
    ///
    /// # Errors
    ///
    /// Returns a message when the directory or file cannot be written or the
    /// settings cannot be serialized.
    pub fn save_to_path(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            create_private_dir(parent)?;
        }
        let contents = to_canonical_json(self)
            .map_err(|error| format!("cannot serialize settings: {error}"))?;
        let mut file =
            open_private(path).map_err(|error| format!("{}: {error}", path.display()))?;
        file.write_all(contents.as_bytes())
            .map_err(|error| format!("{}: {error}", path.display()))?;
        file.sync_all()
            .map_err(|error| format!("{}: {error}", path.display()))?;
        drop(file);
        restrict_file(path)
    }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> Result<(), String> {
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("{}: {error}", path.display()))
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> Result<(), String> {
    std::fs::create_dir_all(path).map_err(|error| format!("{}: {error}", path.display()))
}

fn open_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(unix)]
fn restrict_file(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|error| format!("{}: {error}", path.display()))
}

#[cfg(not(unix))]
fn restrict_file(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use pylora_logging::LogFolderLayout;
    use uuid::Uuid;

    use super::*;

    /// Minimal RAII temporary directory (no extra crates).
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "pylora-settings-{tag}-{}-{}",
                std::process::id(),
                Uuid::new_v4()
            ));
            std::fs::create_dir_all(&path).expect("temp dir");
            Self { path }
        }

        fn join(&self, relative: &str) -> PathBuf {
            self.path.join(relative)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn settings_round_trip_and_missing_file_defaults() {
        let temp = TempDir::new("round-trip");
        let path = temp.join("pylora/settings.json");

        assert_eq!(
            AppSettings::load_from_path(&path).expect("missing file"),
            AppSettings::default()
        );

        let settings = AppSettings {
            logging: LogSettings {
                layout: LogFolderLayout::Flat,
                enable_cast: true,
                ..LogSettings::default()
            },
            preferred_terminal: Some("ghostty".to_owned()),
            welcome_tour_completed: true,
        };
        settings.save_to_path(&path).expect("save settings");

        assert_eq!(AppSettings::load_from_path(&path).expect("load"), settings);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let dir_mode = std::fs::metadata(path.parent().expect("parent"))
                .expect("dir metadata")
                .permissions()
                .mode();
            assert_eq!(dir_mode & 0o777, 0o700);
        }
    }

    #[test]
    fn existing_settings_without_the_tour_flag_still_load() {
        let temp = TempDir::new("legacy");
        let path = temp.join("settings.json");
        std::fs::write(&path, "{\n  \"logging\": {}\n}\n").expect("write legacy settings");

        let settings = AppSettings::load_from_path(&path).expect("legacy settings");
        assert!(
            !settings.welcome_tour_completed,
            "a legacy settings file shows the tour on first launch"
        );
    }
}
