//! Doppler provider backed by the `doppler` CLI.
//!
//! References are `doppler://<project>/<config>/<secret_name>`. Every segment
//! travels only as an argv element (`--plain` output is the secret itself, so
//! nothing secret-shaped is ever placed in `argv`, env, `Debug` output, or
//! error messages); the value returns over the stdout pipe into a zeroizing
//! [`SecretString`].

use std::io::ErrorKind;
use std::process::{Command, Output};
use std::time::Duration;

use pylora_core::{CoreError, SecretProvider, SecretRef, ValidationError};
use secrecy::SecretString;
use secrecy::zeroize::Zeroizing;
use serde::Deserialize;

use crate::{
    ProviderStatus, SecretCatalogItem, run_with_timeout, secret_from_stdout, split_validated_path,
};

const DEFAULT_BINARY: &str = "doppler";
const TIMEOUT: Duration = Duration::from_secs(10);
const STATUS_TIMEOUT: Duration = Duration::from_secs(8);

/// Substrings in `doppler` output that mean "installed but not authenticated".
const LOCKED_HINTS: [&str; 6] = [
    "not authenticated",
    "auth",
    "login",
    "unauthorized",
    "token",
    "401",
];

/// One object-shaped entry of a `doppler secrets --only-names --json` list.
#[derive(Deserialize)]
struct DopplerCatalogName {
    #[serde(default, alias = "secret", alias = "key")]
    name: Option<String>,
}

/// Doppler (`doppler`) secret provider.
#[derive(Debug, Clone)]
pub struct DopplerProvider {
    binary: String,
}

impl Default for DopplerProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl DopplerProvider {
    /// Use the `doppler` binary found on `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            binary: DEFAULT_BINARY.to_owned(),
        }
    }

    /// Use a specific `doppler` binary path (tests, or a non-`PATH` install).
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
    /// Runs `doppler me --json --no-check-version` bounded by a timeout;
    /// exit zero means an authenticated account, an auth/login hint means
    /// [`ProviderStatus::Locked`]. CLI output is never echoed.
    #[must_use]
    pub fn status(&self) -> ProviderStatus {
        let mut cmd = Command::new(&self.binary);
        cmd.args(["me", "--json", "--no-check-version"]);
        let output = match run_with_timeout(&mut cmd, STATUS_TIMEOUT) {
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
                detail: "Doppler authenticated".to_owned(),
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
                "'{}' me exited with {}",
                self.binary, output.status
            ))
        }
    }

    /// List secret names in the default project/config, without any value.
    ///
    /// Runs `doppler secrets --only-names --json --no-check-version`. When no
    /// default project is configured the listing is reported as an empty
    /// catalog rather than an error: the picker simply has nothing live to
    /// offer and manual entry still works.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the CLI is missing, exits non-zero
    /// for any other reason, or reports something other than a JSON name list.
    pub fn list_items(&self) -> Result<Vec<SecretCatalogItem>, CoreError> {
        let output = self.run(&["secrets", "--only-names", "--json", "--no-check-version"])?;
        if !output.status.success() {
            let text = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
            if text.contains("project") && (text.contains("no ") || text.contains("default")) {
                return Ok(Vec::new());
            }
            return Err(CoreError::Adapter(format!(
                "'{}' secrets list exited with {}",
                self.binary, output.status
            )));
        }

        let payload = Zeroizing::new(output.stdout);
        let names = doppler_secret_names(&payload).ok_or_else(|| {
            CoreError::Adapter("'doppler' returned an unexpected secret list".to_owned())
        })?;

        let mut catalog = Vec::with_capacity(names.len());
        for name in names {
            if name.is_empty() {
                continue;
            }
            catalog.push(SecretCatalogItem {
                scheme: "doppler",
                vault: None,
                name: name.clone(),
                reference_base: name,
            });
        }
        Ok(catalog)
    }

    /// Run `doppler` with an argv array, detached stdin and a timeout.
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

impl SecretProvider for DopplerProvider {
    fn scheme(&self) -> &'static str {
        "doppler"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        let SecretRef::Doppler(path) = secret_ref else {
            return Err(CoreError::Adapter(format!(
                "Doppler provider cannot resolve '{}' references (expected 'doppler://<project>/<config>/<secret_name>')",
                secret_ref.scheme()
            )));
        };
        let segments = split_validated_path(path)?;
        if segments.len() != 3 {
            return Err(CoreError::Validation(ValidationError::InvalidSecretRef));
        }
        let (project, config, secret_name) = (segments[0], segments[1], segments[2]);
        let output = self.run(&[
            "secrets",
            "get",
            secret_name,
            "-p",
            project,
            "-c",
            config,
            "--plain",
            "--silent",
            "--no-check-version",
        ])?;
        if !output.status.success() {
            return Err(CoreError::SecretNotFound {
                reference: secret_ref.as_uri(),
            });
        }
        secret_from_stdout(output.stdout)
    }
}

/// Secret names out of a `--only-names --json` payload.
///
/// The payload is either a JSON array of name strings or an array of small
/// objects carrying a `name`; anything else yields `None` rather than a
/// guess. Values are never present with `--only-names` and never read here.
fn doppler_secret_names(payload: &[u8]) -> Option<Vec<String>> {
    if let Ok(names) = serde_json::from_slice::<Vec<String>>(payload) {
        return Some(names);
    }
    let entries = serde_json::from_slice::<Vec<DopplerCatalogName>>(payload).ok()?;
    Some(entries.into_iter().filter_map(|entry| entry.name).collect())
}

#[cfg(all(test, unix))]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;
    use crate::test_support::{TempDir, as_str, mock_cli};

    #[test]
    fn missing_binary_reports_cli_missing() {
        let provider = DopplerProvider::with_binary("pylora-doppler-does-not-exist");
        assert_eq!(
            provider.status(),
            ProviderStatus::CliMissing {
                binary: "pylora-doppler-does-not-exist".to_owned()
            }
        );
        assert_eq!(provider.binary(), "pylora-doppler-does-not-exist");
        assert_eq!(DopplerProvider::default().binary(), "doppler");
        assert_eq!(DopplerProvider::new().binary(), "doppler");
    }

    #[test]
    fn status_maps_success_locked_and_unavailable() {
        let temp = TempDir::new("doppler-status");
        let ok = mock_cli(
            temp.path(),
            "doppler-ok",
            "echo '{\"user\":{\"email\":\"a@b.c\"}}'\n",
        );
        assert!(matches!(
            DopplerProvider::with_binary(as_str(&ok)).status(),
            ProviderStatus::Connected { .. }
        ));

        let locked = mock_cli(
            temp.path(),
            "doppler-locked",
            "echo 'not authenticated: please login' >&2\nexit 1\n",
        );
        assert_eq!(
            DopplerProvider::with_binary(as_str(&locked)).status(),
            ProviderStatus::Locked
        );

        let broken = mock_cli(temp.path(), "doppler-broken", "echo 'boom' >&2\nexit 3\n");
        assert!(matches!(
            DopplerProvider::with_binary(as_str(&broken)).status(),
            ProviderStatus::Unavailable(_)
        ));
    }

    #[test]
    fn resolves_secret_with_exact_argv() {
        let temp = TempDir::new("doppler-resolve");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "doppler-get",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s\\n' 'hunter2'\n",
                args_file.display()
            ),
        );
        let provider = DopplerProvider::with_binary(as_str(&script));
        let reference =
            SecretRef::parse("doppler://acme-infra/prod/DATABASE_URL").expect("parse ref");

        let resolved = provider.resolve(&reference).expect("resolve");
        assert_eq!(resolved.expose_secret(), "hunter2");
        assert!(!format!("{resolved:?}").contains("hunter2"));
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "secrets\nget\nDATABASE_URL\n-p\nacme-infra\n-c\nprod\n--plain\n--silent\n--no-check-version\n"
        );
    }

    #[test]
    fn lists_secret_names_without_values() {
        let temp = TempDir::new("doppler-catalog");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "doppler-list",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s' '[\"DATABASE_URL\",\"API_KEY\"]'\n",
                args_file.display()
            ),
        );
        let provider = DopplerProvider::with_binary(as_str(&script));

        let items = provider.list_items().expect("catalog");
        assert_eq!(
            items,
            vec![
                SecretCatalogItem {
                    scheme: "doppler",
                    vault: None,
                    name: "DATABASE_URL".to_owned(),
                    reference_base: "DATABASE_URL".to_owned(),
                },
                SecretCatalogItem {
                    scheme: "doppler",
                    vault: None,
                    name: "API_KEY".to_owned(),
                    reference_base: "API_KEY".to_owned(),
                },
            ]
        );
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "secrets\n--only-names\n--json\n--no-check-version\n"
        );
    }

    #[test]
    fn listing_without_a_default_project_is_an_empty_catalog() {
        let temp = TempDir::new("doppler-catalog-empty");
        let script = mock_cli(
            temp.path(),
            "doppler-no-project",
            "echo 'no default project configured' >&2\nexit 1\n",
        );
        let provider = DopplerProvider::with_binary(as_str(&script));
        assert!(provider.list_items().expect("empty catalog").is_empty());
    }

    #[test]
    fn rejects_malformed_option_shaped_and_other_scheme_refs() {
        for raw in [
            "doppler://acme-infra/prod",
            "doppler://acme-infra/prod/NAME/extra",
            "doppler://-acme-infra/prod/NAME",
            "doppler://acme-infra//NAME",
        ] {
            let reference = SecretRef::parse(raw).expect("parse ref");
            assert!(
                matches!(
                    DopplerProvider::default().resolve(&reference),
                    Err(CoreError::Validation(ValidationError::InvalidSecretRef))
                ),
                "{raw}"
            );
        }
        let reference = SecretRef::parse("op://vault/item").expect("parse ref");
        let error = DopplerProvider::default()
            .resolve(&reference)
            .expect_err("wrong scheme");
        assert!(matches!(error, CoreError::Adapter(message) if message.contains("doppler://")));
    }

    #[test]
    fn failed_lookup_reports_secret_not_found_without_leaking_output() {
        let temp = TempDir::new("doppler-fail");
        let script = mock_cli(
            temp.path(),
            "doppler-fail",
            "echo 'no secret hunter2' >&2\nexit 1\n",
        );
        let provider = DopplerProvider::with_binary(as_str(&script));
        let reference =
            SecretRef::parse("doppler://acme-infra/prod/DATABASE_URL").expect("parse ref");

        let error = provider.resolve(&reference).expect_err("must fail");
        assert!(matches!(error, CoreError::SecretNotFound { .. }));
        assert!(!error.to_string().contains("hunter2"));
    }
}
