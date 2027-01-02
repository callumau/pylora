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
use pylora_vault::{UpdateChannel, to_canonical_json};

use crate::theme::ThemePreset;

/// File name of the settings document inside the Pylora config directory.
const FILE_NAME: &str = "settings.json";

/// Curated font families offered in the Appearance settings.
pub const FONT_FAMILIES: [&str; 6] = [
    "JetBrains Mono",
    "Inter",
    "Fira Code",
    "Cascadia Code",
    "SF Mono",
    "Ubuntu Mono",
];

fn default_font_size() -> u16 {
    13
}

fn default_auto_lock_mins() -> u32 {
    15
}

fn default_locale() -> String {
    "en".to_owned()
}

fn default_auto_check_updates() -> bool {
    true
}

fn default_notify_update_failures() -> bool {
    true
}

fn default_update_delay_hours() -> u32 {
    24
}

fn default_ssh_keepalive_interval_secs() -> u16 {
    30
}

fn default_keepalive_max_idle_mins() -> u32 {
    60
}

/// How a vault is kept in sync with its Git remote.
///
/// The type now lives in `pylora-core` ([`pylora_core::GitSyncMode`]) and
/// is stored per-vault in `vault.json`; it is re-exported here so existing
/// `settings` call sites keep working. `AppSettings` keeps the fields
/// (with serde defaults) only so legacy `settings.json` files still load;
/// the active vault's manifest is the source of truth for sync.
pub use pylora_core::{GitSyncMode, default_git_auto_pull_mins};

/// Vendor-agnostic password-manager preference shown in the header pill.
///
/// Nothing here stores a secret: the choice only selects which external
/// backend resolves `secret_ref` URIs at launch time. `Auto` prefers 1Password
/// when it is connected and falls back to the OS keychain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PasswordManagerChoice {
    /// Prefer 1Password, fall back to the OS keychain.
    #[default]
    Auto,
    /// macOS Keychain, Windows Credential Manager, Linux Secret Service.
    Keychain,
    /// 1Password CLI (`op://`).
    OnePassword,
    /// Bitwarden CLI (`bw://`).
    Bitwarden,
    /// KeePassXC CLI (`keepassxc://`).
    #[serde(rename = "keepassxc")]
    KeePassXc,
    /// `pass` store (`pass://`).
    Pass,
    /// Keeper Commander (`keeper://`).
    Keeper,
    /// Proton Pass CLI (`protonpass://`).
    ProtonPass,
    /// Dashlane CLI (`dashlane://`).
    Dashlane,
    /// Doppler CLI (`doppler://`).
    Doppler,
    /// Infisical CLI (`infisical://`).
    Infisical,
}

impl PasswordManagerChoice {
    /// Every choice pill, left to right.
    pub const ALL: [Self; 11] = [
        Self::Auto,
        Self::Keychain,
        Self::OnePassword,
        Self::Bitwarden,
        Self::KeePassXc,
        Self::Pass,
        Self::Keeper,
        Self::ProtonPass,
        Self::Dashlane,
        Self::Doppler,
        Self::Infisical,
    ];

    /// Pill and status label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Keychain => "OS Keychain",
            Self::OnePassword => "1Password",
            Self::Bitwarden => "Bitwarden",
            Self::KeePassXc => "KeePassXC",
            Self::Pass => "pass",
            Self::Keeper => "Keeper",
            Self::ProtonPass => "Proton Pass",
            Self::Dashlane => "Dashlane",
            Self::Doppler => "Doppler",
            Self::Infisical => "Infisical",
        }
    }

    /// Secret-reference URI scheme this backend resolves.
    #[must_use]
    pub fn scheme(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Keychain => "keychain://",
            Self::OnePassword => "op://",
            Self::Bitwarden => "bw://",
            Self::KeePassXc => "keepassxc://",
            Self::Pass => "pass://",
            Self::Keeper => "keeper://",
            Self::ProtonPass => "protonpass://",
            Self::Dashlane => "dashlane://",
            Self::Doppler => "doppler://",
            Self::Infisical => "infisical://",
        }
    }
}

/// Appearance preferences: theme preset, font, and custom colour overrides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppearanceSettings {
    /// Bundled colour preset.
    #[serde(default)]
    pub theme: ThemePreset,
    /// Chosen font family; `None` uses the system default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub font_family: Option<String>,
    /// Base font size in logical pixels (clamped to `10..=20` on write).
    #[serde(default = "default_font_size")]
    pub font_size: u16,
    /// Custom window background (`#RRGGBB`), overriding the preset canvas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_bg: Option<u32>,
    /// Custom primary text colour (`#RRGGBB`), overriding the preset text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_text: Option<u32>,
}

impl Default for AppearanceSettings {
    fn default() -> Self {
        Self {
            theme: ThemePreset::default(),
            font_family: None,
            font_size: default_font_size(),
            custom_bg: None,
            custom_text: None,
        }
    }
}

/// Desktop preferences persisted between launches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    /// Theme, font, and colour overrides.
    #[serde(default)]
    pub appearance: AppearanceSettings,
    /// Session-logging preferences (artifact switches, layout).
    #[serde(default)]
    pub logging: LogSettings,
    /// Preferred external password-manager backend (`Auto` by default).
    #[serde(default)]
    pub password_manager: PasswordManagerChoice,
    /// Terminal emulator binary chosen by the user; `None` auto-detects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_terminal: Option<String>,
    /// Whether the first-launch welcome guide tour has been dismissed.
    ///
    /// Defaults to `false` so a fresh install shows the tour, while existing
    /// `settings.json` files keep loading without the new field.
    #[serde(default)]
    pub welcome_tour_completed: bool,
    /// `Instant` syncs right after every vault edit; `Manual` only on request.
    #[serde(default)]
    pub git_sync_mode: GitSyncMode,
    /// Background pull interval in minutes; `0` disables periodic pulls.
    #[serde(default = "default_git_auto_pull_mins")]
    pub git_auto_pull_mins: u32,
    /// Idle minutes before the vault locks itself; `0` disables auto-lock.
    /// Clamped to `0..=1440` when patched over IPC.
    #[serde(default = "default_auto_lock_mins")]
    pub auto_lock_mins: u32,
    /// Default SSH transport keep-alive interval in seconds (`0` disables).
    #[serde(default = "default_ssh_keepalive_interval_secs")]
    pub ssh_keepalive_interval_secs: u16,
    /// Whether PTY anti-idle NUL keep-alive is enabled by default.
    #[serde(default)]
    pub pty_anti_idle_enabled: bool,
    /// Default idle cap in minutes after which anti-idle bytes pause (`0` = no cap).
    #[serde(default = "default_keepalive_max_idle_mins")]
    pub keepalive_max_idle_mins: u32,
    /// UI language code (defaults to `en`).
    #[serde(default = "default_locale")]
    pub locale: String,
    /// Whether to check for updates automatically on startup.
    #[serde(default = "default_auto_check_updates")]
    pub auto_check_updates: bool,
    /// Whether failed automatic update checks record a notification.
    #[serde(default = "default_notify_update_failures")]
    pub notify_update_failures: bool,
    /// Hours to wait after a release is published before prompting to install.
    #[serde(default = "default_update_delay_hours")]
    pub update_delay_hours: u32,
    /// Release channel checked for updates (`stable` by default).
    #[serde(default)]
    pub update_channel: UpdateChannel,
    /// Version the user chose to skip, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_update_version: Option<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            appearance: AppearanceSettings::default(),
            logging: LogSettings::default(),
            password_manager: PasswordManagerChoice::default(),
            preferred_terminal: None,
            welcome_tour_completed: false,
            git_sync_mode: GitSyncMode::default(),
            git_auto_pull_mins: default_git_auto_pull_mins(),
            auto_lock_mins: default_auto_lock_mins(),
            ssh_keepalive_interval_secs: default_ssh_keepalive_interval_secs(),
            pty_anti_idle_enabled: false,
            keepalive_max_idle_mins: default_keepalive_max_idle_mins(),
            locale: default_locale(),
            auto_check_updates: default_auto_check_updates(),
            notify_update_failures: default_notify_update_failures(),
            update_delay_hours: default_update_delay_hours(),
            update_channel: UpdateChannel::default(),
            skipped_update_version: None,
        }
    }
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
        reject_symlink_target(path)?;
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            if parent.is_symlink() {
                return Err(format!(
                    "refusing to write settings through a symlink: {}",
                    path.display()
                ));
            }
            create_private_dir(parent)?;
        }
        let contents = to_canonical_json(self)
            .map_err(|error| format!("cannot serialize settings: {error}"))?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .unwrap_or("settings.json");
        let temp_path = parent.join(format!(
            ".{file_name}.{}.tmp",
            pylora_core::Uuid::new_v4().simple()
        ));
        let write_result = (|| -> Result<(), String> {
            let mut file = open_private_new(&temp_path)
                .map_err(|error| format!("{}: {error}", temp_path.display()))?;
            file.write_all(contents.as_bytes())
                .map_err(|error| format!("{}: {error}", temp_path.display()))?;
            file.sync_all()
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
        if write_result.is_err() {
            let _ = std::fs::remove_file(&temp_path);
        }
        write_result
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

fn reject_symlink_target(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(format!(
            "refusing to write settings through a symlink: {}",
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
    use pylora_core::Uuid;
    use pylora_logging::LogFolderLayout;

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
            password_manager: PasswordManagerChoice::Bitwarden,
            preferred_terminal: Some("ghostty".to_owned()),
            welcome_tour_completed: true,
            git_sync_mode: GitSyncMode::Manual,
            git_auto_pull_mins: 15,
            auto_lock_mins: 30,
            ssh_keepalive_interval_secs: 45,
            pty_anti_idle_enabled: true,
            keepalive_max_idle_mins: 90,
            locale: "fr".to_owned(),
            auto_check_updates: false,
            notify_update_failures: false,
            update_delay_hours: 72,
            update_channel: UpdateChannel::Prerelease,
            skipped_update_version: Some("0.1.5".to_owned()),
            appearance: AppearanceSettings {
                theme: ThemePreset::Nord,
                font_family: Some("JetBrains Mono".to_owned()),
                font_size: 15,
                custom_bg: Some(0x0012_3456),
                custom_text: Some(0x00ab_cdef),
            },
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

    #[cfg(unix)]
    #[test]
    fn settings_save_rejects_symlinks_and_replaces_atomically() {
        let temp = TempDir::new("symlink-settings");
        let real = temp.join("real-settings.json");
        let link = temp.join("settings.json");
        let settings = AppSettings::default();
        settings.save_to_path(&real).expect("seed settings");
        std::os::unix::fs::symlink(&real, &link).expect("symlink settings");

        let error = settings
            .save_to_path(&link)
            .expect_err("symlink target must be rejected");
        assert!(error.contains("symlink"), "{error}");

        std::fs::remove_file(&link).expect("remove symlink");
        let updated = AppSettings {
            locale: "fr".to_owned(),
            ..AppSettings::default()
        };
        updated.save_to_path(&link).expect("save through real path");
        assert_eq!(AppSettings::load_from_path(&link).expect("load"), updated);
        // No temporary sibling file is left behind after the rename.
        let leftovers = std::fs::read_dir(&temp.path)
            .expect("read temp dir")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 0);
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
        assert_eq!(settings.appearance, AppearanceSettings::default());
        assert_eq!(settings.appearance.theme, ThemePreset::PyloraDark);
        assert_eq!(settings.appearance.font_size, 13);
        assert_eq!(settings.appearance.font_family, None);
        assert_eq!(settings.password_manager, PasswordManagerChoice::Auto);
        assert_eq!(settings.git_sync_mode, GitSyncMode::Instant);
        assert_eq!(settings.git_auto_pull_mins, 5);
        assert_eq!(settings.auto_lock_mins, 15);
        assert_eq!(settings.ssh_keepalive_interval_secs, 30);
        assert!(!settings.pty_anti_idle_enabled);
        assert_eq!(settings.keepalive_max_idle_mins, 60);
        assert_eq!(settings.locale, "en");
        assert!(settings.notify_update_failures);
        assert_eq!(settings.update_delay_hours, 24);
    }

    #[test]
    fn auto_lock_mins_defaults_and_round_trips() {
        assert_eq!(AppSettings::default().auto_lock_mins, 15);

        for mins in [0_u32, 1, 15, 1440] {
            let settings = AppSettings {
                auto_lock_mins: mins,
                ..AppSettings::default()
            };
            let encoded = to_canonical_json(&settings).expect("serialize settings");
            assert!(
                encoded.contains(&format!("\"auto_lock_mins\": {mins}")),
                "{encoded}"
            );
            let decoded: AppSettings = serde_json::from_str(&encoded).expect("deserialize");
            assert_eq!(decoded.auto_lock_mins, mins);
        }

        // A settings file written before the field existed keeps loading
        // with the 15-minute default.
        let legacy: AppSettings =
            serde_json::from_str("{\"git_auto_pull_mins\": 9}").expect("legacy settings");
        assert_eq!(legacy.auto_lock_mins, 15);
        assert_eq!(legacy.git_auto_pull_mins, 9);
    }

    #[test]
    fn git_sync_mode_round_trips_as_kebab_case() {
        for (mode, json) in [
            (GitSyncMode::Instant, "\"instant\""),
            (GitSyncMode::Manual, "\"manual\""),
        ] {
            let settings = AppSettings {
                git_sync_mode: mode,
                git_auto_pull_mins: 30,
                ..AppSettings::default()
            };
            let encoded = to_canonical_json(&settings).expect("serialize settings");
            assert!(
                encoded.contains(&format!("\"git_sync_mode\": {json}")),
                "{encoded}"
            );
            assert!(encoded.contains("\"git_auto_pull_mins\": 30"), "{encoded}");
            let decoded: AppSettings = serde_json::from_str(&encoded).expect("deserialize");
            assert_eq!(decoded.git_sync_mode, mode);
            assert_eq!(decoded.git_auto_pull_mins, 30);
        }
    }

    #[test]
    fn password_manager_choices_round_trip_as_kebab_case() {
        for (choice, json) in [
            (PasswordManagerChoice::Auto, "\"auto\""),
            (PasswordManagerChoice::Keychain, "\"keychain\""),
            (PasswordManagerChoice::OnePassword, "\"one-password\""),
            (PasswordManagerChoice::Bitwarden, "\"bitwarden\""),
            (PasswordManagerChoice::KeePassXc, "\"keepassxc\""),
            (PasswordManagerChoice::Pass, "\"pass\""),
            (PasswordManagerChoice::Keeper, "\"keeper\""),
            (PasswordManagerChoice::ProtonPass, "\"proton-pass\""),
            (PasswordManagerChoice::Dashlane, "\"dashlane\""),
            (PasswordManagerChoice::Doppler, "\"doppler\""),
            (PasswordManagerChoice::Infisical, "\"infisical\""),
        ] {
            let settings = AppSettings {
                password_manager: choice,
                ..AppSettings::default()
            };
            let encoded = to_canonical_json(&settings).expect("serialize settings");
            assert!(
                encoded.contains(&format!("\"password_manager\": {json}")),
                "{encoded}"
            );
            let decoded: AppSettings = serde_json::from_str(&encoded).expect("deserialize");
            assert_eq!(decoded.password_manager, choice);
        }
        assert_eq!(PasswordManagerChoice::ALL.len(), 11);
        assert_eq!(PasswordManagerChoice::Keeper.scheme(), "keeper://");
        assert_eq!(PasswordManagerChoice::ProtonPass.scheme(), "protonpass://");
        assert_eq!(PasswordManagerChoice::Dashlane.scheme(), "dashlane://");
        assert_eq!(PasswordManagerChoice::Doppler.scheme(), "doppler://");
        assert_eq!(PasswordManagerChoice::Infisical.scheme(), "infisical://");
        assert_eq!(PasswordManagerChoice::KeePassXc.scheme(), "keepassxc://");
    }

    #[test]
    fn appearance_round_trips_through_json() {
        let appearance = AppearanceSettings {
            theme: ThemePreset::GitHubLight,
            font_family: Some("Fira Code".to_owned()),
            font_size: 18,
            custom_bg: Some(0x0028_2a36),
            custom_text: Some(0x00e0_def4),
        };
        let settings = AppSettings {
            appearance: appearance.clone(),
            ..AppSettings::default()
        };

        let json = to_canonical_json(&settings).expect("serialize settings");
        assert!(json.contains("\"theme\": \"git-hub-light\""), "{json}");
        let decoded: AppSettings = serde_json::from_str(&json).expect("deserialize settings");
        assert_eq!(decoded.appearance, appearance);

        // Defaults serialize compactly: no fonts, colours, or `None` noise.
        let minimal = to_canonical_json(&AppSettings::default()).expect("serialize defaults");
        assert!(!minimal.contains("custom_bg"), "{minimal}");
        assert!(!minimal.contains("font_family"), "{minimal}");
        let legacy: AppSettings =
            serde_json::from_str("{\"appearance\": {\"theme\": \"nord\"}}").expect("partial");
        assert_eq!(legacy.appearance.theme, ThemePreset::Nord);
        assert_eq!(legacy.appearance.font_size, 13);
    }
}
