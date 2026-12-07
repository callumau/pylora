//! OS keychain provider backed by native CLI tools.
//!
//! Linux uses the Secret Service CLI (`secret-tool`), macOS uses `security`,
//! and any other target reports an unsupported-adapter error rather than
//! guessing at a credential store. References are `keychain://<service>/<account>`;
//! secrets are read over stdout pipes only.

use std::io::ErrorKind;
use std::process::{Command, Stdio};

use pylora_core::{CoreError, SecretProvider, SecretRef, ValidationError};
use secrecy::SecretString;

use crate::secret_from_stdout;

#[cfg(target_os = "linux")]
const DEFAULT_BINARY: &str = "secret-tool";
#[cfg(target_os = "macos")]
const DEFAULT_BINARY: &str = "security";
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const DEFAULT_BINARY: &str = "";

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
}

impl SecretProvider for KeychainProvider {
    fn scheme(&self) -> &'static str {
        "keychain"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        let (service, account) = keychain_parts(secret_ref)?;
        let args = keychain_args(service, account)?;

        let output = Command::new(&self.binary)
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .map_err(|error| match error.kind() {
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
        Err(CoreError::Adapter(
            "OS keychain CLI unsupported on this platform".to_owned(),
        ))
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

    #[cfg(all(unix, any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn resolves_secret_from_mock_keychain_cli() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};

        use secrecy::ExposeSecret;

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
        let script = temp.0.join("keychain-cli");
        fs::write(&script, "#!/bin/sh\nprintf '%s' 'hunter2'\n").expect("write mock script");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).expect("chmod script");

        let provider = KeychainProvider::with_binary(script.to_str().expect("utf-8 temp path"));
        let reference = SecretRef::parse("keychain://pylora/prod-db").expect("parse ref");
        let resolved = provider.resolve(&reference).expect("resolve");
        assert_eq!(resolved.expose_secret(), "hunter2");
        assert!(!format!("{resolved:?}").contains("hunter2"));
        assert!(!format!("{provider:?}").contains("hunter2"));
    }
}
