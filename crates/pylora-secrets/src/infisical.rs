//! Infisical provider backed by the `infisical` CLI.
//!
//! References are `infisical://<project-id>/<env>/<path>/<secret_name>`; the
//! three-segment short form implies the root path (`--path /`). Every segment
//! travels only as an argv element and the secret returns over the stdout
//! pipe into a zeroizing [`SecretString`] — auth tokens are never part of a
//! reference or of `argv`.

use std::collections::BTreeMap;
use std::fmt;
use std::io::ErrorKind;
use std::process::{Command, Output};

use pylora_core::{CoreError, SecretProvider, SecretRef, ValidationError};
use secrecy::SecretString;
use secrecy::zeroize::Zeroizing;
use serde::de::{self, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::{
    COMMAND_TIMEOUT, ProviderStatus, STATUS_TIMEOUT, SecretCatalogItem, run_with_timeout,
    secret_from_stdout, split_validated_path,
};

const DEFAULT_BINARY: &str = "infisical";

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

/// One entry of `infisical secrets --output json`: either a bare key name or
/// an object carrying a `key`/`name` field. Secret values are never retained.
enum InfisicalCatalogEntry {
    Key(String),
    Object { key: Option<String> },
}

impl InfisicalCatalogEntry {
    fn into_key(self) -> Option<String> {
        match self {
            Self::Key(key) | Self::Object { key: Some(key) } => Some(key),
            Self::Object { key: None } => None,
        }
    }
}

impl<'de> Deserialize<'de> for InfisicalCatalogEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EntryVisitor;

        impl<'de> Visitor<'de> for EntryVisitor {
            type Value = InfisicalCatalogEntry;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a secret key name or object carrying a key field")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(InfisicalCatalogEntry::Key(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(InfisicalCatalogEntry::Key(value))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut key = None;
                while let Some(field) = map.next_key::<String>()? {
                    match field.as_str() {
                        "key" | "name" | "secretKey" | "secret_key" if key.is_none() => {
                            key = map.next_value::<Option<String>>()?;
                        }
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(InfisicalCatalogEntry::Object { key })
            }
        }

        deserializer.deserialize_any(EntryVisitor)
    }
}

/// Secret key names out of an `infisical secrets --output json` payload.
///
/// Supports a JSON object mapping names to values and a JSON array of key
/// strings or key-bearing objects. Values are skipped with [`IgnoredAny`] and
/// never copied into the catalog; any other shape yields `None`.
fn infisical_secret_keys(payload: &[u8]) -> Option<Vec<String>> {
    let first = payload
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())?;
    match first {
        b'{' => {
            let entries = serde_json::from_slice::<BTreeMap<String, IgnoredAny>>(payload).ok()?;
            Some(entries.into_keys().collect())
        }
        b'[' => {
            let entries = serde_json::from_slice::<Vec<InfisicalCatalogEntry>>(payload).ok()?;
            Some(
                entries
                    .into_iter()
                    .filter_map(InfisicalCatalogEntry::into_key)
                    .collect(),
            )
        }
        _ => None,
    }
}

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

    /// List secret key names in the active Infisical project/environment
    /// without ever retaining secret values.
    ///
    /// Runs `infisical secrets --output json --plain` bounded by the shared
    /// command timeout. The CLI reports key/value pairs, so the raw stdout is
    /// zeroized and only key names are extracted into the catalog; secret
    /// values never enter a [`SecretCatalogItem`], `Debug` output, or an error
    /// message. Unauthenticated sessions and missing project/config bindings
    /// yield an empty catalog so manual `infisical://` references still work.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the CLI is missing, exits non-zero
    /// for an unrelated reason, or reports something other than a JSON key list.
    pub fn list_items(&self) -> Result<Vec<SecretCatalogItem>, CoreError> {
        let output = self.run(&["secrets", "--output", "json", "--plain"])?;
        if !output.status.success() {
            let text = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout).to_ascii_lowercase(),
                String::from_utf8_lossy(&output.stderr).to_ascii_lowercase()
            );
            let graceful = LOCKED_HINTS.iter().any(|hint| text.contains(hint))
                || text.contains("project")
                || text.contains("workspace")
                || text.contains("environment")
                || text.contains("not found");
            if graceful {
                return Ok(Vec::new());
            }
            return Err(CoreError::Adapter(format!(
                "'{}' secrets list exited with {}",
                self.binary, output.status
            )));
        }

        let payload = Zeroizing::new(output.stdout);
        let keys = infisical_secret_keys(&payload).ok_or_else(|| {
            CoreError::Adapter("'infisical' returned an unexpected secret list".to_owned())
        })?;

        let mut catalog = Vec::with_capacity(keys.len());
        for key in keys {
            if key.is_empty()
                || key.starts_with('-')
                || key.contains('/')
                || key.chars().any(char::is_control)
            {
                continue;
            }
            catalog.push(SecretCatalogItem {
                scheme: "infisical",
                vault: None,
                name: key.clone(),
                reference_base: format!("infisical://{key}"),
            });
        }
        Ok(catalog)
    }

    /// Run `infisical` with an argv array, detached stdin and a timeout.
    fn run(&self, args: &[&str]) -> Result<Output, CoreError> {
        let mut cmd = Command::new(&self.binary);
        cmd.args(args);
        run_with_timeout(&mut cmd, COMMAND_TIMEOUT).map_err(|error| match error.kind() {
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
    fn lists_secret_keys_without_exposing_values() {
        let temp = TempDir::new("infisical-catalog");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "infisical-list",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s' '{{\"DATABASE_URL\":\"postgres://alice:hunter2@db\",\"API_KEY\":\"api-hunter2\"}}'\n",
                args_file.display()
            ),
        );
        let provider = InfisicalProvider::with_binary(as_str(&script));

        let items = provider.list_items().expect("catalog");
        assert_eq!(
            items,
            vec![
                SecretCatalogItem {
                    scheme: "infisical",
                    vault: None,
                    name: "API_KEY".to_owned(),
                    reference_base: "infisical://API_KEY".to_owned(),
                },
                SecretCatalogItem {
                    scheme: "infisical",
                    vault: None,
                    name: "DATABASE_URL".to_owned(),
                    reference_base: "infisical://DATABASE_URL".to_owned(),
                },
            ]
        );
        let rendered = format!("{items:?}");
        assert!(!rendered.contains("hunter2"));
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "secrets\n--output\njson\n--plain\n"
        );
    }

    #[test]
    fn lists_secret_keys_from_array_payloads() {
        let temp = TempDir::new("infisical-catalog-array");
        let script = mock_cli(
            temp.path(),
            "infisical-list-array",
            "printf '%s' '[{\"key\":\"DATABASE_URL\",\"value\":\"hunter2\"},\"API_KEY\",{\"name\":\"TOKEN\",\"secret\":\"s3cret\"}]'\n",
        );
        let provider = InfisicalProvider::with_binary(as_str(&script));

        let items = provider.list_items().expect("catalog");
        let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
        assert_eq!(names, vec!["DATABASE_URL", "API_KEY", "TOKEN"]);
        let rendered = format!("{items:?}");
        assert!(!rendered.contains("hunter2"));
        assert!(!rendered.contains("s3cret"));
    }

    #[test]
    fn listing_handles_signed_out_missing_project_and_failures() {
        let temp = TempDir::new("infisical-catalog-fail");
        let signed_out = mock_cli(
            temp.path(),
            "infisical-list-signed-out",
            "echo 'you are not logged in' >&2\nexit 1\n",
        );
        assert!(
            InfisicalProvider::with_binary(as_str(&signed_out))
                .list_items()
                .expect("empty catalog")
                .is_empty()
        );

        let missing_project = mock_cli(
            temp.path(),
            "infisical-list-no-project",
            "echo 'no project configured for workspace' >&2\nexit 1\n",
        );
        assert!(
            InfisicalProvider::with_binary(as_str(&missing_project))
                .list_items()
                .expect("empty catalog")
                .is_empty()
        );

        let broken = mock_cli(
            temp.path(),
            "infisical-list-broken",
            "echo 'boom hunter2' >&2\nexit 3\n",
        );
        let error = InfisicalProvider::with_binary(as_str(&broken))
            .list_items()
            .expect_err("must fail");
        assert!(matches!(error, CoreError::Adapter(_)));
        assert!(!error.to_string().contains("hunter2"));

        let garbage = mock_cli(
            temp.path(),
            "infisical-list-garbage",
            "printf '%s' 'hunter2'\n",
        );
        assert!(matches!(
            InfisicalProvider::with_binary(as_str(&garbage)).list_items(),
            Err(CoreError::Adapter(_))
        ));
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
