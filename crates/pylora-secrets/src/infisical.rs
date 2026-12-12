//! Infisical provider backed by the `infisical` CLI.
//!
//! References are `infisical://<project-id>/<env>/<path>/<secret_name>`; the
//! three-segment short form implies the root path (`--path /`). Every segment
//! travels only as an argv element and the secret returns over the stdout
//! pipe into a zeroizing [`SecretString`] — auth tokens are never part of a
//! reference or of `argv`.

use std::io::ErrorKind;
use std::process::{Command, Output};
use std::time::Duration;

use pylora_core::{CoreError, SecretProvider, SecretRef, ValidationError};
use secrecy::SecretString;

use crate::{
    ProviderStatus, SecretCatalogItem, run_with_timeout, secret_from_stdout, split_validated_path,
};

const DEFAULT_BINARY: &str = "infisical";
const TIMEOUT: Duration = Duration::from_secs(10);
const STATUS_TIMEOUT: Duration = Duration::from_secs(8);

/// Substrings in `infisical` output that mean "installed but not signed in".
const LOCKED_HINTS: [&str; 7] = [
    "not logged in",
    "login",
    "logged in",
    "not authenticated",
    "unauthorized",
    "token",
    "session",
];

/// Infisical (`infisical`) secret provider.
#[derive(Debug, Clone)]
pub struct InfisicalProvider {
    binary: String,
}

impl Default for InfisicalProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl InfisicalProvider {
    /// Use the `infisical` binary found on `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            binary: DEFAULT_BINARY.to_owned(),
        }
    }

    /// Use a specific `infisical` binary path (tests, or a non-`PATH` install).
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

    /// Probe the CLI: missing binary, signed out, or connected.
    ///
    /// `infisical --version` distinguishes a missing binary, then
    /// `infisical whoami` decides sign-in state (exit zero is connected, a
    /// login hint is [`ProviderStatus::Locked`]). The `whoami` probe avoids
    /// `user get token`, which would print credential material we never need.
    #[must_use]
    pub fn status(&self) -> ProviderStatus {
        let mut version_cmd = Command::new(&self.binary);
        version_cmd.arg("--version");
        match run_with_timeout(&mut version_cmd, STATUS_TIMEOUT) {
            Ok(output) if output.status.success() => {}
            Ok(output) => {
                return ProviderStatus::Unavailable(format!(
                    "'{}' --version exited with {}",
                    self.binary, output.status
                ));
            }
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
        }

        let mut whoami_cmd = Command::new(&self.binary);
        whoami_cmd.arg("whoami");
        let output = match run_with_timeout(&mut whoami_cmd, STATUS_TIMEOUT) {
            Ok(output) => output,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return ProviderStatus::CliMissing {
                    binary: self.binary.clone(),
                };
            }
            Err(error) if error.kind() == ErrorKind::TimedOut => {
                return ProviderStatus::Locked;
            }
            Err(error) => {
                return ProviderStatus::Unavailable(format!(
                    "failed to run '{}': {error}",
                    self.binary
                ));
            }
        };

        if output.status.success() {
            return ProviderStatus::Connected {
                detail: "Infisical signed in".to_owned(),
            };
        }
        let text = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout).to_ascii_lowercase(),
            String::from_utf8_lossy(&output.stderr).to_ascii_lowercase()
        );
        if LOCKED_HINTS.iter().any(|hint| text.contains(hint)) {
            ProviderStatus::Locked
        } else {
            ProviderStatus::Unavailable(format!(
                "'{}' whoami exited with {}",
                self.binary, output.status
            ))
        }
    }

    /// List live catalog items.
    ///
    /// Infisical has no project-agnostic metadata listing that is safe to
    /// run without an explicit project, so the catalog is cleanly empty;
    /// manual `infisical://` references resolve at launch time.
    ///
    /// # Errors
    ///
    /// Never fails.
    pub fn list_items(&self) -> Result<Vec<SecretCatalogItem>, CoreError> {
        Ok(Vec::new())
    }

    /// Run `infisical` with an argv array, detached stdin and a timeout.
    fn run(&self, args: &[&str]) -> Result<Output, CoreError> {
        let mut cmd = Command::new(&self.binary);
        cmd.args(args);
        run_with_timeout(&mut cmd, TIMEOUT).map_err(|error| match error.kind() {
            ErrorKind::NotFound => {
                CoreError::Adapter(format!("'{}' CLI is not installed", self.binary))
            }
            _ => CoreError::Adapter(format!("failed to run '{}': {error}", self.binary)),
        })
    }
}

impl SecretProvider for InfisicalProvider {
    fn scheme(&self) -> &'static str {
        "infisical"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        let SecretRef::Infisical(path) = secret_ref else {
            return Err(CoreError::Adapter(format!(
                "Infisical provider cannot resolve '{}' references (expected 'infisical://<project-id>/<env>[/<path>]/<secret_name>')",
                secret_ref.scheme()
            )));
        };
        let segments = split_validated_path(path)?;
        if segments.len() < 3 {
            return Err(CoreError::Validation(ValidationError::InvalidSecretRef));
        }
        let (project_id, env) = (segments[0], segments[1]);
        let secret_name = *segments.last().expect("validated path is non-empty");
        // Three segments address the root folder; deeper references carry
        // their folder path as `--path /a/b`.
        let dir = if segments.len() == 3 {
            "/".to_owned()
        } else {
            format!("/{}", segments[2..segments.len() - 1].join("/"))
        };
        let output = self.run(&[
            "secrets",
            "get",
            secret_name,
            "--projectId",
            project_id,
            "--env",
            env,
            "--path",
            &dir,
            "--plain",
            "--silent",
        ])?;
        if !output.status.success() {
            return Err(CoreError::SecretNotFound {
                reference: secret_ref.as_uri(),
            });
        }
        secret_from_stdout(output.stdout)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;
    use crate::test_support::{TempDir, as_str, mock_cli};

    #[test]
    fn missing_binary_reports_cli_missing() {
        let provider = InfisicalProvider::with_binary("pylora-infisical-does-not-exist");
        assert_eq!(
            provider.status(),
            ProviderStatus::CliMissing {
                binary: "pylora-infisical-does-not-exist".to_owned()
            }
        );
        assert_eq!(provider.binary(), "pylora-infisical-does-not-exist");
        assert_eq!(InfisicalProvider::default().binary(), "infisical");
        assert_eq!(InfisicalProvider::new().binary(), "infisical");
    }

    #[test]
    fn status_maps_version_and_whoami_outcomes() {
        let temp = TempDir::new("infisical-status");
        let ok = mock_cli(
            temp.path(),
            "infisical-ok",
            "if [ \"$1\" = \"--version\" ]; then echo 'infisical 0.30.0'; else echo 'alice@example.com'; fi\n",
        );
        assert!(matches!(
            InfisicalProvider::with_binary(as_str(&ok)).status(),
            ProviderStatus::Connected { .. }
        ));

        let locked = mock_cli(
            temp.path(),
            "infisical-locked",
            "if [ \"$1\" = \"--version\" ]; then echo 'infisical 0.30.0'; else echo 'you are not logged in' >&2; exit 1; fi\n",
        );
        assert_eq!(
            InfisicalProvider::with_binary(as_str(&locked)).status(),
            ProviderStatus::Locked
        );

        let broken = mock_cli(temp.path(), "infisical-broken", "exit 3\n");
        assert!(matches!(
            InfisicalProvider::with_binary(as_str(&broken)).status(),
            ProviderStatus::Unavailable(_)
        ));
    }

    #[test]
    fn resolves_root_and_nested_paths_with_exact_argv() {
        let temp = TempDir::new("infisical-resolve");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "infisical-get",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s\\n' 'hunter2'\n",
                args_file.display()
            ),
        );
        let provider = InfisicalProvider::with_binary(as_str(&script));

        // Three segments imply the root path.
        let reference = SecretRef::parse("infisical://proj-1/prod/API_KEY").expect("parse ref");
        let resolved = provider.resolve(&reference).expect("resolve root secret");
        assert_eq!(resolved.expose_secret(), "hunter2");
        assert!(!format!("{resolved:?}").contains("hunter2"));
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "secrets\nget\nAPI_KEY\n--projectId\nproj-1\n--env\nprod\n--path\n/\n--plain\n--silent\n"
        );

        // Deeper references join the middle segments as the folder path.
        let reference = SecretRef::parse("infisical://proj-1/prod/services/db/DATABASE_URL")
            .expect("parse ref");
        provider.resolve(&reference).expect("resolve nested secret");
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "secrets\nget\nDATABASE_URL\n--projectId\nproj-1\n--env\nprod\n--path\n/services/db\n--plain\n--silent\n"
        );
    }

    #[test]
    fn listing_is_cleanly_empty() {
        assert!(
            InfisicalProvider::default()
                .list_items()
                .expect("catalog")
                .is_empty()
        );
    }

    #[test]
    fn rejects_malformed_option_shaped_and_other_scheme_refs() {
        for raw in [
            "infisical://proj-1/prod",
            "infisical://-proj-1/prod/API_KEY",
            "infisical://proj-1//API_KEY",
        ] {
            let reference = SecretRef::parse(raw).expect("parse ref");
            assert!(
                matches!(
                    InfisicalProvider::default().resolve(&reference),
                    Err(CoreError::Validation(ValidationError::InvalidSecretRef))
                ),
                "{raw}"
            );
        }
        let reference = SecretRef::parse("op://vault/item").expect("parse ref");
        let error = InfisicalProvider::default()
            .resolve(&reference)
            .expect_err("wrong scheme");
        assert!(matches!(error, CoreError::Adapter(message) if message.contains("infisical://")));
    }

    #[test]
    fn failed_lookup_reports_secret_not_found_without_leaking_output() {
        let temp = TempDir::new("infisical-fail");
        let script = mock_cli(
            temp.path(),
            "infisical-fail",
            "echo 'no secret hunter2' >&2\nexit 1\n",
        );
        let provider = InfisicalProvider::with_binary(as_str(&script));
        let reference = SecretRef::parse("infisical://proj-1/prod/API_KEY").expect("parse ref");

        let error = provider.resolve(&reference).expect_err("must fail");
        assert!(matches!(error, CoreError::SecretNotFound { .. }));
        assert!(!error.to_string().contains("hunter2"));
    }
}
