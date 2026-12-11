//! Bitwarden provider backed by the `bw` CLI.
//!
//! `bw` is invoked as `<bin> get <password|notes> -- <item>` so a reference
//! component that looks like an option can never become one. The secret comes
//! back over the stdout pipe in a zeroizing [`SecretString`]; `argv`, env,
//! `Debug` and error messages never carry it. Vault references are
//! `bw://<item>` (password) or `bw://<item>/<password|notes>`.

use std::io::ErrorKind;
use std::process::{Command, Stdio};

use pylora_core::{CoreError, SecretProvider, SecretRef, ValidationError};
use secrecy::SecretString;

use crate::{ProviderStatus, secret_from_stdout};

const DEFAULT_BINARY: &str = "bw";

/// Bitwarden CLI (`bw`) secret provider.
#[derive(Debug, Clone)]
pub struct BitwardenProvider {
    binary: String,
}

impl Default for BitwardenProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl BitwardenProvider {
    /// Use the `bw` binary found on `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            binary: DEFAULT_BINARY.to_owned(),
        }
    }

    /// Use a specific `bw` binary path (tests, or a non-`PATH` install).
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

    /// Probe the CLI: missing binary, locked vault, or connected.
    ///
    /// Runs `<bin> status` with stdin detached and reads only the `status`
    /// field of the JSON summary, so no vault data is ever parsed or logged.
    #[must_use]
    pub fn status(&self) -> ProviderStatus {
        let output = match Command::new(&self.binary)
            .arg("status")
            .stdin(Stdio::null())
            .output()
        {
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

        let stdout = String::from_utf8_lossy(&output.stdout);
        match json_string_field(&stdout, "status") {
            Some("unlocked") => ProviderStatus::Connected {
                detail: "Bitwarden unlocked".to_owned(),
            },
            Some("locked" | "unauthenticated") => ProviderStatus::Locked,
            _ => ProviderStatus::Unavailable(format!(
                "'{}' status exited with {}",
                self.binary, output.status
            )),
        }
    }
}

impl SecretProvider for BitwardenProvider {
    fn scheme(&self) -> &'static str {
        "bw"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        let (verb, item) = bitwarden_target(secret_ref)?;

        let output = Command::new(&self.binary)
            .args(["get", verb, "--", item])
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

        secret_from_stdout(output.stdout)
    }
}

/// Map `bw://<item>` / `bw://<item>/<field>` to a `bw get` verb and item name.
///
/// Only the `password` and `notes` fields are supported; the full `bw get item`
/// JSON is never parsed, so no other vault data can leak into a session.
fn bitwarden_target(secret_ref: &SecretRef) -> Result<(&'static str, &str), CoreError> {
    let SecretRef::Bitwarden(path) = secret_ref else {
        return Err(CoreError::Adapter(format!(
            "Bitwarden provider cannot resolve '{}' references (expected 'bw://<item>')",
            secret_ref.scheme()
        )));
    };
    let path = path.as_str();
    let (item, field) = path
        .split_once('/')
        .map_or((path, None), |(item, field)| (item, Some(field)));
    // A leading '-' could otherwise be read as a CLI option by `bw`.
    if item.is_empty() || item.starts_with('-') {
        return Err(CoreError::Validation(ValidationError::InvalidSecretRef));
    }

    let verb = match field {
        None | Some("password") => "password",
        Some("notes") => "notes",
        Some(field) if field.is_empty() || field.starts_with('-') => {
            return Err(CoreError::Validation(ValidationError::InvalidSecretRef));
        }
        Some(_) => return Err(CoreError::Validation(ValidationError::InvalidSecretRef)),
    };
    Ok((verb, item))
}

/// Read one string field out of a flat JSON object without a parser crate.
///
/// `bw status` emits `{"status":"unlocked",...}`; anything unexpected yields
/// `None` rather than a guess.
fn json_string_field<'a>(json: &'a str, field: &str) -> Option<&'a str> {
    let key = json.find(&format!("\"{field}\""))?;
    let rest = json[key..].split_once(':')?.1.trim_start();
    rest.strip_prefix('"')?
        .split_once('"')
        .map(|(value, _)| value)
}

#[cfg(all(test, unix))]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;
    use crate::test_support::{TempDir, as_str, mock_cli};

    #[test]
    fn missing_binary_reports_cli_missing() {
        let provider = BitwardenProvider::with_binary("pylora-bw-does-not-exist");
        assert_eq!(
            provider.status(),
            ProviderStatus::CliMissing {
                binary: "pylora-bw-does-not-exist".to_owned()
            }
        );
        assert_eq!(provider.binary(), "pylora-bw-does-not-exist");
        assert_eq!(BitwardenProvider::default().binary(), "bw");
        assert_eq!(BitwardenProvider::new().binary(), "bw");
    }

    #[test]
    fn status_maps_unlocked_locked_and_unauthenticated() {
        let temp = TempDir::new("bw-status");
        for (name, body, expected) in [
            (
                "bw-unlocked",
                "echo '{\"status\":\"unlocked\",\"serverUrl\":null}'\n",
                ProviderStatus::Connected {
                    detail: "Bitwarden unlocked".to_owned(),
                },
            ),
            (
                "bw-locked",
                "echo '{\"status\":\"locked\"}'\n",
                ProviderStatus::Locked,
            ),
            (
                "bw-signed-out",
                "echo '{\"status\":\"unauthenticated\"}'\n",
                ProviderStatus::Locked,
            ),
        ] {
            let script = mock_cli(temp.path(), name, body);
            assert_eq!(
                BitwardenProvider::with_binary(as_str(&script)).status(),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn status_reports_unavailable_for_unexpected_output() {
        let temp = TempDir::new("bw-unavailable");
        let script = mock_cli(temp.path(), "bw-broken", "echo 'boom' >&2\nexit 3\n");
        assert!(matches!(
            BitwardenProvider::with_binary(as_str(&script)).status(),
            ProviderStatus::Unavailable(_)
        ));
    }

    #[test]
    fn resolves_password_and_notes_with_exact_argv() {
        let temp = TempDir::new("bw-resolve");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "bw-get",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s\\n' 'hunter2'\n",
                args_file.display()
            ),
        );
        let provider = BitwardenProvider::with_binary(as_str(&script));

        let reference = SecretRef::parse("bw://prod-db").expect("parse ref");
        let resolved = provider.resolve(&reference).expect("resolve");
        assert_eq!(resolved.expose_secret(), "hunter2");
        assert!(!format!("{resolved:?}").contains("hunter2"));
        assert!(!format!("{provider:?}").contains("hunter2"));
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "get\npassword\n--\nprod-db\n"
        );

        let reference = SecretRef::parse("bw://prod-db/notes").expect("parse ref");
        provider.resolve(&reference).expect("resolve notes");
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "get\nnotes\n--\nprod-db\n"
        );

        let reference = SecretRef::parse("bw://prod-db/password").expect("parse ref");
        provider
            .resolve(&reference)
            .expect("resolve password field");
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "get\npassword\n--\nprod-db\n"
        );
    }

    #[test]
    fn rejects_option_shaped_and_unknown_fields() {
        for raw in [
            "bw://-item",
            "bw://prod-db/",
            "bw://prod-db/-x",
            "bw://prod-db/username",
        ] {
            let reference = SecretRef::parse(raw).expect("parse ref");
            assert!(
                matches!(
                    BitwardenProvider::default().resolve(&reference),
                    Err(CoreError::Validation(ValidationError::InvalidSecretRef))
                ),
                "{raw}"
            );
        }
    }

    #[test]
    fn rejects_non_bitwarden_references() {
        let reference = SecretRef::parse("op://vault/item").expect("parse ref");
        let error = BitwardenProvider::default()
            .resolve(&reference)
            .expect_err("wrong scheme");
        assert!(matches!(error, CoreError::Adapter(message) if message.contains("bw://")));
    }

    #[test]
    fn failed_lookup_reports_secret_not_found_without_leaking_output() {
        let temp = TempDir::new("bw-fail");
        let script = mock_cli(
            temp.path(),
            "bw-fail",
            "echo 'no item hunter2' >&2\nexit 1\n",
        );
        let provider = BitwardenProvider::with_binary(as_str(&script));
        let reference = SecretRef::parse("bw://prod-db").expect("parse ref");

        let error = provider.resolve(&reference).expect_err("must fail");
        assert!(matches!(error, CoreError::SecretNotFound { .. }));
        assert!(!error.to_string().contains("hunter2"));
    }
}
