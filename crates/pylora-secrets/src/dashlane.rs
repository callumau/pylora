//! Dashlane provider backed by the `dcli` CLI.
//!
//! References are `dashlane://<id-or-title>` (password) or
//! `dashlane://<id-or-title>/<field>`. `dcli` is always invoked with
//! `-o console` so a resolved password is never copied to the clipboard, and
//! the item is passed after `--`. The secret only travels over the stdout
//! pipe into a zeroizing [`SecretString`].

use std::io::ErrorKind;
use std::process::{Command, Output};
use std::time::Duration;

use pylora_core::{CoreError, SecretProvider, SecretRef};
use secrecy::SecretString;
use secrecy::zeroize::Zeroizing;
use serde::Deserialize;

use crate::{
    ProviderStatus, SecretCatalogItem, run_with_timeout, secret_from_stdout, split_validated_path,
};

const DEFAULT_BINARY: &str = "dcli";
const TIMEOUT: Duration = Duration::from_secs(10);
const STATUS_TIMEOUT: Duration = Duration::from_secs(8);

/// Substrings in `dcli` output that mean "installed but not authenticated".
const LOCKED_HINTS: [&str; 6] = [
    "not authenticated",
    "locked",
    "login",
    "session expired",
    "unauthorized",
    "sign in",
];

/// Shape of one `dcli password -o json` entry the catalog needs.
///
/// Only `id` and `title` are deserialized; any password/login/note members
/// in the same payload are skipped by serde without being copied.
#[derive(Deserialize)]
struct DashlaneCatalogItem {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    title: Option<String>,
}

/// Dashlane (`dcli`) secret provider.
#[derive(Debug, Clone)]
pub struct DashlaneProvider {
    binary: String,
}

impl Default for DashlaneProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl DashlaneProvider {
    /// Use the `dcli` binary found on `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            binary: DEFAULT_BINARY.to_owned(),
        }
    }

    /// Use a specific `dcli` binary path (tests, or a non-`PATH` install).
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
    /// Runs `dcli status` bounded by a timeout; exit zero means an
    /// authenticated session, an auth/locked hint means
    /// [`ProviderStatus::Locked`]. CLI output is never echoed.
    #[must_use]
    pub fn status(&self) -> ProviderStatus {
        let mut cmd = Command::new(&self.binary);
        cmd.arg("status");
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
                detail: "Dashlane authenticated".to_owned(),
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
                "'{}' status exited with {}",
                self.binary, output.status
            ))
        }
    }

    /// List item metadata (id, title) without any credential value.
    ///
    /// Runs `dcli password -o json` and deserializes only `id` and `title`
    /// out of a zeroizing buffer, so password/login/note members of the same
    /// payload never reach the catalog.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the CLI is missing, exits
    /// non-zero, or reports something other than a JSON item array.
    pub fn list_items(&self) -> Result<Vec<SecretCatalogItem>, CoreError> {
        let output = self.run(&["password", "-o", "json"])?;
        if !output.status.success() {
            return Err(CoreError::Adapter(format!(
                "'{}' password list exited with {}",
                self.binary, output.status
            )));
        }

        let payload = Zeroizing::new(output.stdout);
        let items: Vec<DashlaneCatalogItem> = serde_json::from_slice(&payload).map_err(|_| {
            CoreError::Adapter("'dcli' returned an unexpected item list".to_owned())
        })?;

        let mut catalog = Vec::with_capacity(items.len());
        for item in items {
            let id = item.id.filter(|value| !value.is_empty());
            let title = item.title.filter(|value| !value.is_empty());
            let Some(reference) = id.clone().or_else(|| title.clone()) else {
                continue;
            };
            let name = title.unwrap_or_else(|| reference.clone());
            catalog.push(SecretCatalogItem {
                scheme: "dashlane",
                vault: None,
                name,
                reference_base: format!("dashlane://{reference}"),
            });
        }
        Ok(catalog)
    }

    /// Run `dcli` with an argv array, detached stdin and a timeout.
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

impl SecretProvider for DashlaneProvider {
    fn scheme(&self) -> &'static str {
        "dashlane"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        let (item, field) = dashlane_target(secret_ref)?;
        // `-o console` keeps the value off the clipboard; the item follows
        // `--` so an option-shaped title can never become a `dcli` flag.
        let mut args: Vec<&str> = vec!["password", "-o", "console"];
        if let Some(field) = field.as_deref().filter(|field| *field != "password") {
            args.push("--field");
            args.push(field);
        }
        args.push("--");
        args.push(&item);
        let output = self.run(&args)?;
        if !output.status.success() {
            return Err(CoreError::SecretNotFound {
                reference: secret_ref.as_uri(),
            });
        }
        secret_from_stdout(output.stdout)
    }
}

/// Split `dashlane://<item>[/<field>]` into item and optional field.
///
/// The field is everything after the first `/`; it defaults to the password
/// when omitted. Empty segments and option-shaped segments are rejected by
/// [`split_validated_path`].
fn dashlane_target(secret_ref: &SecretRef) -> Result<(String, Option<String>), CoreError> {
    let SecretRef::Dashlane(path) = secret_ref else {
        return Err(CoreError::Adapter(format!(
            "Dashlane provider cannot resolve '{}' references (expected 'dashlane://<item>[/<field>]')",
            secret_ref.scheme()
        )));
    };
    let segments = split_validated_path(path)?;
    match segments.len() {
        1 => Ok((segments[0].to_owned(), None)),
        _ => Ok((segments[0].to_owned(), Some(segments[1..].join("/")))),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use pylora_core::ValidationError;
    use secrecy::ExposeSecret;

    use super::*;
    use crate::test_support::{TempDir, as_str, mock_cli};

    #[test]
    fn missing_binary_reports_cli_missing() {
        let provider = DashlaneProvider::with_binary("pylora-dcli-does-not-exist");
        assert_eq!(
            provider.status(),
            ProviderStatus::CliMissing {
                binary: "pylora-dcli-does-not-exist".to_owned()
            }
        );
        assert_eq!(provider.binary(), "pylora-dcli-does-not-exist");
        assert_eq!(DashlaneProvider::default().binary(), "dcli");
        assert_eq!(DashlaneProvider::new().binary(), "dcli");
    }

    #[test]
    fn status_maps_success_locked_and_unavailable() {
        let temp = TempDir::new("dashlane-status");
        let ok = mock_cli(temp.path(), "dcli-ok", "echo 'authenticated'\n");
        assert!(matches!(
            DashlaneProvider::with_binary(as_str(&ok)).status(),
            ProviderStatus::Connected { .. }
        ));

        let locked = mock_cli(
            temp.path(),
            "dcli-locked",
            "echo 'vault is locked, please login' >&2\nexit 1\n",
        );
        assert_eq!(
            DashlaneProvider::with_binary(as_str(&locked)).status(),
            ProviderStatus::Locked
        );

        let broken = mock_cli(temp.path(), "dcli-broken", "echo 'boom' >&2\nexit 3\n");
        assert!(matches!(
            DashlaneProvider::with_binary(as_str(&broken)).status(),
            ProviderStatus::Unavailable(_)
        ));
    }

    #[test]
    fn resolves_password_and_field_with_exact_argv() {
        let temp = TempDir::new("dashlane-resolve");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "dcli-get",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s\\n' 'hunter2'\n",
                args_file.display()
            ),
        );
        let provider = DashlaneProvider::with_binary(as_str(&script));

        let reference = SecretRef::parse("dashlane://prod-db").expect("parse ref");
        let resolved = provider.resolve(&reference).expect("resolve");
        assert_eq!(resolved.expose_secret(), "hunter2");
        assert!(!format!("{resolved:?}").contains("hunter2"));
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "password\n-o\nconsole\n--\nprod-db\n"
        );

        let reference = SecretRef::parse("dashlane://prod-db/notes").expect("parse ref");
        provider.resolve(&reference).expect("resolve notes field");
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "password\n-o\nconsole\n--field\nnotes\n--\nprod-db\n"
        );
    }

    #[test]
    fn lists_only_ids_and_titles_without_credential_values() {
        let temp = TempDir::new("dashlane-catalog");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "dcli-list",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s' '[{{\"id\":\"id-1\",\"title\":\"Prod DB\",\"password\":\"hunter2\",\"login\":\"alice\",\"note\":\"s3cret note\"}},{{\"title\":\"Router\"}}]'\n",
                args_file.display()
            ),
        );
        let provider = DashlaneProvider::with_binary(as_str(&script));

        let items = provider.list_items().expect("catalog");
        assert_eq!(
            items,
            vec![
                SecretCatalogItem {
                    scheme: "dashlane",
                    vault: None,
                    name: "Prod DB".to_owned(),
                    reference_base: "dashlane://id-1".to_owned(),
                },
                SecretCatalogItem {
                    scheme: "dashlane",
                    vault: None,
                    name: "Router".to_owned(),
                    reference_base: "dashlane://Router".to_owned(),
                },
            ]
        );
        let rendered = format!("{items:?}");
        assert!(!rendered.contains("hunter2"));
        assert!(!rendered.contains("alice"));
        assert!(!rendered.contains("s3cret note"));
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "password\n-o\njson\n"
        );
    }

    #[test]
    fn rejects_option_shaped_empty_and_other_scheme_refs() {
        for raw in [
            "dashlane://-item",
            "dashlane://item/",
            "dashlane://item/-field",
        ] {
            let reference = SecretRef::parse(raw).expect("parse ref");
            assert!(
                matches!(
                    DashlaneProvider::default().resolve(&reference),
                    Err(CoreError::Validation(ValidationError::InvalidSecretRef))
                ),
                "{raw}"
            );
        }
        let reference = SecretRef::parse("op://vault/item").expect("parse ref");
        let error = DashlaneProvider::default()
            .resolve(&reference)
            .expect_err("wrong scheme");
        assert!(matches!(error, CoreError::Adapter(message) if message.contains("dashlane://")));
    }

    #[test]
    fn failed_lookup_reports_secret_not_found_without_leaking_output() {
        let temp = TempDir::new("dashlane-fail");
        let script = mock_cli(
            temp.path(),
            "dcli-fail",
            "echo 'no item hunter2' >&2\nexit 1\n",
        );
        let provider = DashlaneProvider::with_binary(as_str(&script));
        let reference = SecretRef::parse("dashlane://prod-db").expect("parse ref");

        let error = provider.resolve(&reference).expect_err("must fail");
        assert!(matches!(error, CoreError::SecretNotFound { .. }));
        assert!(!error.to_string().contains("hunter2"));
    }
}
