//! OS keychain provider backed by native CLI tools.
//!
//! Linux uses the Secret Service CLI (`secret-tool`), macOS uses `security`,
//! and any other target reports an unsupported-adapter error rather than
//! guessing at a credential store. References are `keychain://<service>/<account>`;
//! secrets are read over stdout pipes only.

use std::io::ErrorKind;
use std::process::{Command, Output};

use pylora_core::SecretString;
use pylora_core::{CoreError, SecretProvider, SecretRef, ValidationError};

use crate::{
    COMMAND_TIMEOUT, ProviderStatus, STATUS_TIMEOUT, run_with_timeout, secret_from_stdout,
};

#[cfg(target_os = "linux")]
const DEFAULT_BINARY: &str = "secret-tool";
#[cfg(target_os = "macos")]
const DEFAULT_BINARY: &str = "security";
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const DEFAULT_BINARY: &str = "";

const UNSUPPORTED_PLATFORM: &str = "OS keychain CLI unsupported on this platform";

/// Probe credentials that never exist, so a `lookup` stays read-only.
#[cfg(target_os = "linux")]
const PROBE_SERVICE: &str = "__pylora_probe__";

/// Service prefix the app reserves for its own cache of the vault master key.
const RESERVED_SERVICE_PREFIX: &str = "pylora-";

/// OS keychain secret provider.
#[derive(Debug, Clone)]
pub struct KeychainProvider {
    binary: String,
}

impl Default for KeychainProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl KeychainProvider {
    /// Use the platform's native keychain CLI.
    #[must_use]
    pub fn new() -> Self {
        Self {
            binary: DEFAULT_BINARY.to_owned(),
        }
    }

    /// Use a specific keychain CLI binary (tests, or a custom helper).
    #[must_use]
    pub fn with_binary(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
        }
    }

    /// Binary this provider invokes.
    #[must_use]
    pub fn binary(&self) -> &str {
        &self.binary
    }

    /// Probe the OS keychain: missing binary, unsupported platform, locked, or
    /// connected.
    ///
    /// Only a read-only probe runs, with stdin detached; no stored secret is
    /// ever printed, so nothing sensitive can reach `Debug` or the UI.
    #[must_use]
    pub fn status(&self) -> ProviderStatus {
        if self.binary.is_empty() {
            return ProviderStatus::Unavailable(UNSUPPORTED_PLATFORM.to_owned());
        }

        let mut cmd = Command::new(&self.binary);
        cmd.args(status_args());
        let output = match run_with_timeout(&mut cmd, STATUS_TIMEOUT) {
            Ok(output) => output,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return ProviderStatus::CliMissing {
                    binary: self.binary.clone(),
                };
            }
            Err(error) => {
                return ProviderStatus::Unavailable(format!(
                    "failed to run '{}': {error}",
                    self.binary
                ));
            }
        };

        judge_status(&self.binary, &output)
    }
}

/// Read-only status probe arguments for the platform keychain CLI.
fn status_args() -> &'static [&'static str] {
    #[cfg(target_os = "linux")]
    {
        // `secret-tool` has no `--version`; a lookup of a probe attribute pair
        // that never exists exercises the whole Secret Service path instead.
        &["lookup", "service", PROBE_SERVICE, "account", PROBE_SERVICE]
    }
    #[cfg(target_os = "macos")]
    {
        &["default-keychain"]
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        &[]
    }
}

/// Map a status probe result onto a [`ProviderStatus`] without echoing output.
fn judge_status(binary: &str, output: &Output) -> ProviderStatus {
    #[cfg(target_os = "linux")]
    {
        if output.status.success() {
            return ProviderStatus::Connected {
                detail: "OS Keychain ready".to_owned(),
            };
        }
        // A missing probe entry exits 1 with no stderr: the Secret Service is
        // reachable, there is just nothing stored under the probe attributes.
        if output.stderr.is_empty() {
            return ProviderStatus::Connected {
                detail: "OS Keychain ready".to_owned(),
            };
        }
        let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
        if stderr.contains("locked") {
            return ProviderStatus::Locked;
        }
        if stderr.contains("autolaunch") || stderr.contains("dbus") {
            return ProviderStatus::Unavailable(
                "OS keychain D-Bus Secret Service is unavailable".to_owned(),
            );
        }
        ProviderStatus::Unavailable(format!("'{}' lookup exited with {}", binary, output.status))
    }
    #[cfg(target_os = "macos")]
    {
        if output.status.success() {
            ProviderStatus::Connected {
                detail: "macOS Keychain ready".to_owned(),
            }
        } else {
            ProviderStatus::Unavailable(format!(
                "'{}' default-keychain exited with {}",
                binary, output.status
            ))
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (binary, output);
        ProviderStatus::Unavailable(UNSUPPORTED_PLATFORM.to_owned())
    }
}

impl SecretProvider for KeychainProvider {
    fn scheme(&self) -> &'static str {
        "keychain"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        let (service, account) = keychain_parts(secret_ref)?;
        let args = keychain_args(service, account)?;

        let mut cmd = Command::new(&self.binary);
        cmd.args(&args);
        let output =
            run_with_timeout(&mut cmd, COMMAND_TIMEOUT).map_err(|error| match error.kind() {
                ErrorKind::NotFound => {
                    CoreError::Adapter(format!("'{}' is not installed", self.binary))
                }
                _ => CoreError::Adapter(format!("failed to run '{}': {error}", self.binary)),
            })?;

        if !output.status.success() {
            return Err(CoreError::SecretNotFound {
                reference: secret_ref.as_uri(),
            });
        }

        secret_from_stdout(output.stdout)
    }
}

/// Split `keychain://<service>/<account>` into its two components.
fn keychain_parts(secret_ref: &SecretRef) -> Result<(&str, &str), CoreError> {
    let SecretRef::Keychain(path) = secret_ref else {
        return Err(CoreError::Adapter(format!(
            "OS keychain provider cannot resolve '{}' references (expected 'keychain://<service>/<account>')",
            secret_ref.scheme()
        )));
    };
    let (service, account) = path
        .split_once('/')
        .ok_or(CoreError::Validation(ValidationError::InvalidSecretRef))?;
    // A leading '-' could otherwise be read as a CLI option by the keychain
    // tool rather than as a service/account value.
    if service.is_empty()
        || account.is_empty()
        || service.starts_with('-')
        || account.starts_with('-')
    {
        return Err(CoreError::Validation(ValidationError::InvalidSecretRef));
    }
    // The app files its own vault-key cache under `pylora-*`; a vault-authored
    // reference must never be able to read or shadow those items.
    if service
        .get(..RESERVED_SERVICE_PREFIX.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(RESERVED_SERVICE_PREFIX))
    {
        return Err(CoreError::Validation(
            ValidationError::ReservedKeychainService {
                prefix: RESERVED_SERVICE_PREFIX,
            },
        ));
    }
    Ok((service, account))
}

/// Native keychain lookup arguments for one service/account pair.
fn keychain_args<'a>(service: &'a str, account: &'a str) -> Result<Vec<&'a str>, CoreError> {
    #[cfg(target_os = "linux")]
    {
        Ok(vec!["lookup", "service", service, "account", account])
    }
    #[cfg(target_os = "macos")]
    {
        Ok(vec![
            "find-generic-password",
            "-s",
            service,
            "-a",
            account,
            "-w",
        ])
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (service, account);
        Err(CoreError::Adapter(UNSUPPORTED_PLATFORM.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use pylora_core::ValidationError;

    use super::*;

    #[test]
    fn rejects_malformed_keychain_path_without_service_separator() {
        let reference = SecretRef::parse("keychain://serviceonly").expect("parse ref");
        assert!(matches!(
            KeychainProvider::default().resolve(&reference),
            Err(CoreError::Validation(ValidationError::InvalidSecretRef))
        ));
    }

    #[test]
    fn rejects_trailing_separator_without_account() {
        let reference = SecretRef::parse("keychain://service/").expect("parse ref");
        assert!(matches!(
            KeychainProvider::default().resolve(&reference),
            Err(CoreError::Validation(ValidationError::InvalidSecretRef))
        ));
    }

    #[test]
    fn rejects_option_shaped_components() {
        for raw in ["keychain://-s/account", "keychain://service/-a"] {
            let reference = SecretRef::parse(raw).expect("parse ref");
            assert!(
                matches!(
                    KeychainProvider::default().resolve(&reference),
                    Err(CoreError::Validation(ValidationError::InvalidSecretRef))
                ),
                "{raw}"
            );
        }
    }

    #[test]
    fn rejects_reserved_internal_keychain_namespace() {
        for raw in [
            "keychain://pylora-vault/0dd00000-0000-0000-0000-000000000000",
            "keychain://pylora-anything/x",
            "keychain://PYLORA-Vault/x",
        ] {
            let parse_error =
                SecretRef::parse(raw).expect_err("parser must reject reserved service");
            assert!(
                matches!(
                    parse_error,
                    ValidationError::ReservedKeychainService { prefix: "pylora-" }
                ),
                "{raw}: {parse_error}"
            );

            // Defense-in-depth: even a directly constructed SecretRef cannot
            // reach the app's reserved keychain entries.
            let path = raw
                .strip_prefix("keychain://")
                .expect("keychain test URI has scheme");
            let reference = SecretRef::Keychain(path.to_owned());
            let error = KeychainProvider::default()
                .resolve(&reference)
                .expect_err("reserved service");
            assert!(
                matches!(
                    &error,
                    CoreError::Validation(ValidationError::ReservedKeychainService {
                        prefix: "pylora-"
                    })
                ),
                "{raw}: {error}"
            );
        }
    }

    #[test]
    fn rejects_non_keychain_references() {
        let reference = SecretRef::parse("op://vault/item").expect("parse ref");
        let error = KeychainProvider::default()
            .resolve(&reference)
            .expect_err("wrong scheme");
        assert!(matches!(error, CoreError::Adapter(message) if message.contains("keychain://")));
    }

    #[test]
    fn parses_service_and_account() {
        let reference = SecretRef::parse("keychain://pylora/prod-db").expect("parse ref");
        assert_eq!(
            keychain_parts(&reference).expect("parts"),
            ("pylora", "prod-db")
        );
    }

    #[test]
    fn unsupported_platform_reports_unavailable() {
        assert_eq!(
            KeychainProvider::with_binary("").status(),
            ProviderStatus::Unavailable(UNSUPPORTED_PLATFORM.to_owned())
        );
    }

    #[cfg(all(unix, any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn missing_binary_reports_cli_missing() {
        assert_eq!(
            KeychainProvider::with_binary("pylora-secret-tool-does-not-exist").status(),
            ProviderStatus::CliMissing {
                binary: "pylora-secret-tool-does-not-exist".to_owned()
            }
        );
    }

    #[cfg(all(unix, target_os = "linux"))]
    #[test]
    fn status_maps_probe_exit_codes() {
        use crate::test_support::{TempDir, as_str, mock_cli};

        let temp = TempDir::new("keychain-status");
        // Not found: exit 1 with empty stderr, the Secret Service is reachable.
        let ready = mock_cli(temp.path(), "secret-tool-empty", "exit 1\n");
        assert_eq!(
            KeychainProvider::with_binary(as_str(&ready)).status(),
            ProviderStatus::Connected {
                detail: "OS Keychain ready".to_owned(),
            }
        );
        // Found: exit 0 is equally connected.
        let found = mock_cli(temp.path(), "secret-tool-found", "exit 0\n");
        assert_eq!(
            KeychainProvider::with_binary(as_str(&found)).status(),
            ProviderStatus::Connected {
                detail: "OS Keychain ready".to_owned(),
            }
        );
        // Locked keyring.
        let locked = mock_cli(
            temp.path(),
            "secret-tool-locked",
            "echo 'The keyring is locked' >&2\nexit 1\n",
        );
        assert_eq!(
            KeychainProvider::with_binary(as_str(&locked)).status(),
            ProviderStatus::Locked
        );
        // No D-Bus session / Secret Service.
        let no_dbus = mock_cli(
            temp.path(),
            "secret-tool-nodbus",
            "echo 'Cannot autolaunch D-Bus without X11 $DISPLAY' >&2\nexit 1\n",
        );
        assert!(matches!(
            KeychainProvider::with_binary(as_str(&no_dbus)).status(),
            ProviderStatus::Unavailable(_)
        ));
        // Any other failure is unavailable, never a false "connected".
        let broken = mock_cli(
            temp.path(),
            "secret-tool-broken",
            "echo 'boom' >&2\nexit 3\n",
        );
        assert!(matches!(
            KeychainProvider::with_binary(as_str(&broken)).status(),
            ProviderStatus::Unavailable(_)
        ));
    }

    #[cfg(all(unix, target_os = "macos"))]
    #[test]
    fn macos_status_maps_default_keychain_probe() {
        use crate::test_support::{TempDir, as_str, mock_cli};

        let temp = TempDir::new("keychain-status");
        let ready = mock_cli(
            temp.path(),
            "security-ok",
            "printf '%s\n' '/Users/x/Library/Keychains/login.keychain-db'\n",
        );
        assert_eq!(
            KeychainProvider::with_binary(as_str(&ready)).status(),
            ProviderStatus::Connected {
                detail: "macOS Keychain ready".to_owned(),
            }
        );

        let broken = mock_cli(temp.path(), "security-broken", "exit 2\n");
        assert!(matches!(
            KeychainProvider::with_binary(as_str(&broken)).status(),
            ProviderStatus::Unavailable(_)
        ));
    }

    #[cfg(all(unix, any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn resolves_secret_from_mock_keychain_cli() {
        use std::fs;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};

        use pylora_core::ExposeSecret;

        static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

        struct TempDir(PathBuf);

        impl TempDir {
            fn new() -> Self {
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |elapsed| elapsed.as_nanos());
                let path = std::env::temp_dir().join(format!(
                    "pylora-keychain-{}-{nanos}-{}",
                    std::process::id(),
                    TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
                ));
                fs::create_dir_all(&path).expect("create temp dir");
                Self(path)
            }
        }

        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let temp = TempDir::new();
        let script =
            crate::test_support::mock_cli(&temp.0, "keychain-cli", "printf '%s' 'hunter2'\n");

        let provider = KeychainProvider::with_binary(script.to_str().expect("utf-8 temp path"));
        let reference = SecretRef::parse("keychain://pylora/prod-db").expect("parse ref");
        let resolved = provider.resolve(&reference).expect("resolve");
        assert_eq!(resolved.expose_secret(), "hunter2");
        assert!(!format!("{resolved:?}").contains("hunter2"));
        assert!(!format!("{provider:?}").contains("hunter2"));
    }
}
