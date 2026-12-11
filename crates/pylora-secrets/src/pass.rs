//! `pass` (passwordstore.org) provider backed by the `pass` CLI.
//!
//! `pass` is invoked as `<bin> show -- <entry>` so an option-shaped entry can
//! never become a flag. Only the first stdout line is the secret (the `pass`
//! convention: line 1 is the password, later lines are metadata); it is copied
//! out of a zeroizing buffer into a [`SecretString`] and the rest is dropped
//! without ever being logged.

use std::io::ErrorKind;
use std::process::{Command, Stdio};

use pylora_core::{CoreError, SecretProvider, SecretRef, ValidationError};
use secrecy::SecretString;
use secrecy::zeroize::Zeroizing;

use crate::ProviderStatus;

const DEFAULT_BINARY: &str = "pass";

/// `pass` secret provider.
#[derive(Debug, Clone)]
pub struct PassProvider {
    binary: String,
}

impl Default for PassProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl PassProvider {
    /// Use the `pass` binary found on `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            binary: DEFAULT_BINARY.to_owned(),
        }
    }

    /// Use a specific `pass` binary path (tests, or a non-`PATH` install).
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

    /// Probe the CLI: missing binary, or a working `pass version`.
    #[must_use]
    pub fn status(&self) -> ProviderStatus {
        match Command::new(&self.binary)
            .arg("version")
            .stdin(Stdio::null())
            .output()
        {
            Ok(output) if output.status.success() => ProviderStatus::Connected {
                detail: "pass store ready".to_owned(),
            },
            Ok(output) => ProviderStatus::Unavailable(format!(
                "'{}' version exited with {}",
                self.binary, output.status
            )),
            Err(error) if error.kind() == ErrorKind::NotFound => ProviderStatus::CliMissing {
                binary: self.binary.clone(),
            },
            Err(error) => {
                ProviderStatus::Unavailable(format!("failed to run '{}': {error}", self.binary))
            }
        }
    }
}

impl SecretProvider for PassProvider {
    fn scheme(&self) -> &'static str {
        "pass"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        let entry = pass_entry(secret_ref)?;

        let output = Command::new(&self.binary)
            .args(["show", "--", entry])
            .stdin(Stdio::null())
            .output()
            .map_err(|error| match error.kind() {
                ErrorKind::NotFound => {
                    CoreError::Adapter(format!("'{}' CLI is not installed", self.binary))
                }
                _ => CoreError::Adapter(format!("failed to run '{}': {error}", self.binary)),
            })?;

        if !output.status.success() {
            return Err(CoreError::SecretNotFound {
                reference: secret_ref.as_uri(),
            });
        }

        first_line(output.stdout)
    }
}

/// Validate a `pass://<entry_path>` reference and return the entry path.
fn pass_entry(secret_ref: &SecretRef) -> Result<&str, CoreError> {
    let SecretRef::Pass(path) = secret_ref else {
        return Err(CoreError::Adapter(format!(
            "pass provider cannot resolve '{}' references (expected 'pass://<entry>')",
            secret_ref.scheme()
        )));
    };
    // A leading '-' would be read as a CLI option, and `..` segments would
    // escape the password store.
    if path.is_empty() || path.starts_with('-') || path.split('/').any(|segment| segment == "..") {
        return Err(CoreError::Validation(ValidationError::InvalidSecretRef));
    }
    Ok(path)
}

/// Take the first stdout line as the secret, zeroizing the full buffer.
fn first_line(stdout: Vec<u8>) -> Result<SecretString, CoreError> {
    let payload =
        Zeroizing::new(String::from_utf8(stdout).map_err(|_| {
            CoreError::Adapter("secret provider returned non-UTF-8 output".to_owned())
        })?);
    let line = payload.lines().next().unwrap_or_default();
    if line.is_empty() {
        return Err(CoreError::Adapter(
            "secret provider returned an empty value".to_owned(),
        ));
    }
    Ok(SecretString::from(line))
}

#[cfg(all(test, unix))]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;
    use crate::test_support::{TempDir, as_str, mock_cli};

    #[test]
    fn missing_binary_reports_cli_missing() {
        let provider = PassProvider::with_binary("pylora-pass-does-not-exist");
        assert_eq!(
            provider.status(),
            ProviderStatus::CliMissing {
                binary: "pylora-pass-does-not-exist".to_owned()
            }
        );
        assert_eq!(provider.binary(), "pylora-pass-does-not-exist");
        assert_eq!(PassProvider::default().binary(), "pass");
        assert_eq!(PassProvider::new().binary(), "pass");
    }

    #[test]
    fn status_maps_success_and_failure() {
        let temp = TempDir::new("pass-status");
        let ready = mock_cli(
            temp.path(),
            "pass-ok",
            "echo '============================================'\n",
        );
        assert_eq!(
            PassProvider::with_binary(as_str(&ready)).status(),
            ProviderStatus::Connected {
                detail: "pass store ready".to_owned(),
            }
        );

        let broken = mock_cli(temp.path(), "pass-broken", "exit 4\n");
        assert!(matches!(
            PassProvider::with_binary(as_str(&broken)).status(),
            ProviderStatus::Unavailable(_)
        ));
    }

    #[test]
    fn rejects_option_shaped_and_traversing_entries() {
        for raw in ["pass://-entry", "pass://infra/../etc/shadow", "pass://.."] {
            let reference = SecretRef::parse(raw).expect("parse ref");
            assert!(
                matches!(
                    PassProvider::default().resolve(&reference),
                    Err(CoreError::Validation(ValidationError::InvalidSecretRef))
                ),
                "{raw}"
            );
        }
    }

    #[test]
    fn rejects_non_pass_references() {
        let reference = SecretRef::parse("op://vault/item").expect("parse ref");
        let error = PassProvider::default()
            .resolve(&reference)
            .expect_err("wrong scheme");
        assert!(matches!(error, CoreError::Adapter(message) if message.contains("pass://")));
    }

    #[test]
    fn resolves_first_line_with_exact_argv() {
        let temp = TempDir::new("pass-resolve");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "pass-show",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s\\nhunter2\\nurl: https://example.com\\n' 'hunter2'\n",
                args_file.display()
            ),
        );
        let provider = PassProvider::with_binary(as_str(&script));
        let reference = SecretRef::parse("pass://infra/prod-db").expect("parse ref");

        let resolved = provider.resolve(&reference).expect("resolve");
        assert_eq!(resolved.expose_secret(), "hunter2");
        assert!(!format!("{resolved:?}").contains("hunter2"));
        assert!(!format!("{provider:?}").contains("hunter2"));
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "show\n--\ninfra/prod-db\n"
        );
    }

    #[test]
    fn rejects_empty_first_line_and_failed_lookups() {
        let temp = TempDir::new("pass-fail");
        let empty = mock_cli(temp.path(), "pass-empty", "printf '\\nmetadata only\\n'\n");
        let provider = PassProvider::with_binary(as_str(&empty));
        let reference = SecretRef::parse("pass://infra/prod-db").expect("parse ref");
        assert!(matches!(
            provider.resolve(&reference),
            Err(CoreError::Adapter(_))
        ));

        let failed = mock_cli(
            temp.path(),
            "pass-failed",
            "echo 'is not in the password store hunter2' >&2\nexit 1\n",
        );
        let provider = PassProvider::with_binary(as_str(&failed));
        let error = provider.resolve(&reference).expect_err("must fail");
        assert!(matches!(error, CoreError::SecretNotFound { .. }));
        assert!(!error.to_string().contains("hunter2"));

        assert!(first_line(vec![0xff, 0xfe, b'\n']).is_err());
    }
}
