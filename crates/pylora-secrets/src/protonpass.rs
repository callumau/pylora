//! Proton Pass provider backed by the `pass-cli` CLI.
//!
//! References are `protonpass://<vault-or-share>/<item>/<field>`; they are
//! translated internally to the `pass://` URIs `pass-cli` understands and
//! passed after `--`. The secret only travels over the stdout pipe into a
//! zeroizing [`SecretString`]; `argv` carries only the reference segments,
//! never a value.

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

const DEFAULT_BINARY: &str = "pass-cli";
const TIMEOUT: Duration = Duration::from_secs(10);
const STATUS_TIMEOUT: Duration = Duration::from_secs(8);
/// Maximum vaults enumerated by one catalog listing.
const MAX_VAULTS: usize = 20;

/// Substrings in `pass-cli` output that mean "installed but not signed in".
const LOCKED_HINTS: [&str; 6] = [
    "not logged in",
    "login",
    "locked",
    "session",
    "sign in",
    "unauthorized",
];

/// One `pass-cli vault list` entry, reduced to identification metadata.
#[derive(Deserialize)]
struct ProtonVault {
    #[serde(
        default,
        alias = "share_id",
        alias = "shareId",
        alias = "vault_id",
        alias = "vaultId"
    )]
    id: Option<String>,
    #[serde(default, alias = "title")]
    name: Option<String>,
}

/// One `pass-cli item list` entry, reduced to identification metadata.
#[derive(Deserialize)]
struct ProtonItem {
    #[serde(default, alias = "item_id", alias = "itemId")]
    id: Option<String>,
    #[serde(default, alias = "name")]
    title: Option<String>,
}

/// `pass-cli vault list --output json` may be a bare array or a wrapped one.
#[derive(Deserialize)]
#[serde(untagged)]
enum ProtonVaultList {
    List(Vec<ProtonVault>),
    Wrapped {
        #[serde(default)]
        vaults: Option<Vec<ProtonVault>>,
        #[serde(default)]
        shares: Option<Vec<ProtonVault>>,
        #[serde(default)]
        data: Option<Vec<ProtonVault>>,
    },
}

/// `pass-cli item list --output json` may be a bare array or a wrapped one.
#[derive(Deserialize)]
#[serde(untagged)]
enum ProtonItemList {
    List(Vec<ProtonItem>),
    Wrapped {
        #[serde(default)]
        items: Option<Vec<ProtonItem>>,
        #[serde(default)]
        data: Option<Vec<ProtonItem>>,
    },
}

/// Proton Pass (`pass-cli`) secret provider.
#[derive(Debug, Clone)]
pub struct ProtonPassProvider {
    binary: String,
}

impl Default for ProtonPassProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtonPassProvider {
    /// Use the `pass-cli` binary found on `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            binary: DEFAULT_BINARY.to_owned(),
        }
    }

    /// Use a specific `pass-cli` binary path (tests, or a non-`PATH` install).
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
    /// Runs `pass-cli info` bounded by a timeout; exit zero means signed in,
    /// a sign-in/locked hint means [`ProviderStatus::Locked`], and anything
    /// else is [`ProviderStatus::Unavailable`]. CLI output is never echoed.
    #[must_use]
    pub fn status(&self) -> ProviderStatus {
        let mut cmd = Command::new(&self.binary);
        cmd.arg("info");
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
                detail: "Proton Pass signed in".to_owned(),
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
                "'{}' info exited with {}",
                self.binary, output.status
            ))
        }
    }

    /// List item metadata (vault name, item title) without any secret value.
    ///
    /// Runs `pass-cli vault list --output json`, then `pass-cli item list`
    /// per vault (capped at [`MAX_VAULTS`] vaults). Only vault/item
    /// identification fields are deserialized.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the CLI is missing, exits
    /// non-zero, or reports something other than the expected JSON.
    pub fn list_items(&self) -> Result<Vec<SecretCatalogItem>, CoreError> {
        let output = self.run(&["vault", "list", "--output", "json"])?;
        if !output.status.success() {
            return Err(CoreError::Adapter(format!(
                "'{}' vault list exited with {}",
                self.binary, output.status
            )));
        }
        let payload = Zeroizing::new(output.stdout);
        let vaults: Vec<ProtonVault> = match serde_json::from_slice::<ProtonVaultList>(&payload)
            .map_err(|_| {
                CoreError::Adapter("'pass-cli' returned an unexpected vault list".to_owned())
            })? {
            ProtonVaultList::List(vaults) => vaults,
            ProtonVaultList::Wrapped {
                vaults: vault_list,
                shares,
                data,
            } => vault_list.or(shares).or(data).unwrap_or_default(),
        };

        let mut catalog = Vec::new();
        for vault in vaults.into_iter().take(MAX_VAULTS) {
            let Some(vault_ref) = vault
                .id
                .as_deref()
                .filter(|value| !value.is_empty())
                .or_else(|| vault.name.as_deref().filter(|value| !value.is_empty()))
            else {
                continue;
            };
            // `vault_ref` comes from CLI output (untrusted): never let it be
            // mistaken for an option or smuggle extra path segments.
            if vault_ref.is_empty()
                || vault_ref.starts_with('-')
                || vault_ref.contains('/')
                || vault_ref.chars().any(|ch| ch.is_control())
            {
                continue;
            }
            let vault_label = vault
                .name
                .as_deref()
                .filter(|value| !value.is_empty())
                .unwrap_or(vault_ref)
                .to_owned();
            let share_arg = format!("--share-id={vault_ref}");
            let output = self.run(&["item", "list", &share_arg, "--output", "json"])?;
            if !output.status.success() {
                return Err(CoreError::Adapter(format!(
                    "'{}' item list exited with {}",
                    self.binary, output.status
                )));
            }
            let payload = Zeroizing::new(output.stdout);
            let items: Vec<ProtonItem> = match serde_json::from_slice::<ProtonItemList>(&payload)
                .map_err(|_| {
                    CoreError::Adapter("'pass-cli' returned an unexpected item list".to_owned())
                })? {
                ProtonItemList::List(items) => items,
                ProtonItemList::Wrapped { items, data } => items.or(data).unwrap_or_default(),
            };
            for item in items {
                let title = item.title.as_deref().filter(|value| !value.is_empty());
                let id = item.id.as_deref().filter(|value| !value.is_empty());
                let Some(item_ref) = title.or(id) else {
                    continue;
                };
                catalog.push(SecretCatalogItem {
                    scheme: "protonpass",
                    vault: Some(vault_label.clone()),
                    name: item_ref.to_owned(),
                    reference_base: format!("protonpass://{vault_ref}/{item_ref}"),
                });
            }
        }
        Ok(catalog)
    }

    /// Run `pass-cli` with an argv array, detached stdin and a timeout.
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

impl SecretProvider for ProtonPassProvider {
    fn scheme(&self) -> &'static str {
        "protonpass"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        let SecretRef::ProtonPass(path) = secret_ref else {
            return Err(CoreError::Adapter(format!(
                "Proton Pass provider cannot resolve '{}' references (expected 'protonpass://<vault>/<item>/<field>')",
                secret_ref.scheme()
            )));
        };
        let segments = split_validated_path(path)?;
        if segments.len() != 3 {
            return Err(CoreError::Validation(
                pylora_core::ValidationError::InvalidSecretRef,
            ));
        }
        // `pass-cli` reads the same three-segment shape under its own scheme.
        let uri = format!("pass://{}", segments.join("/"));
        let output = self.run(&["item", "view", "--", &uri])?;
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
    use pylora_core::ValidationError;
    use secrecy::ExposeSecret;

    use super::*;
    use crate::test_support::{TempDir, as_str, mock_cli};

    #[test]
    fn missing_binary_reports_cli_missing() {
        let provider = ProtonPassProvider::with_binary("pylora-pass-cli-does-not-exist");
        assert_eq!(
            provider.status(),
            ProviderStatus::CliMissing {
                binary: "pylora-pass-cli-does-not-exist".to_owned()
            }
        );
        assert_eq!(provider.binary(), "pylora-pass-cli-does-not-exist");
        assert_eq!(ProtonPassProvider::default().binary(), "pass-cli");
        assert_eq!(ProtonPassProvider::new().binary(), "pass-cli");
    }

    #[test]
    fn status_maps_success_locked_and_unavailable() {
        let temp = TempDir::new("proton-status");
        let ok = mock_cli(temp.path(), "pass-cli-ok", "echo 'signed in'\n");
        assert!(matches!(
            ProtonPassProvider::with_binary(as_str(&ok)).status(),
            ProviderStatus::Connected { .. }
        ));

        let locked = mock_cli(
            temp.path(),
            "pass-cli-locked",
            "echo 'session expired, please login' >&2\nexit 1\n",
        );
        assert_eq!(
            ProtonPassProvider::with_binary(as_str(&locked)).status(),
            ProviderStatus::Locked
        );

        let broken = mock_cli(temp.path(), "pass-cli-broken", "echo 'boom' >&2\nexit 3\n");
        assert!(matches!(
            ProtonPassProvider::with_binary(as_str(&broken)).status(),
            ProviderStatus::Unavailable(_)
        ));
    }

    #[test]
    fn resolves_field_with_exact_argv() {
        let temp = TempDir::new("proton-resolve");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "pass-cli-view",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s\\n' 'hunter2'\n",
                args_file.display()
            ),
        );
        let provider = ProtonPassProvider::with_binary(as_str(&script));
        let reference =
            SecretRef::parse("protonpass://Private/prod-db/password").expect("parse ref");

        let resolved = provider.resolve(&reference).expect("resolve");
        assert_eq!(resolved.expose_secret(), "hunter2");
        assert!(!format!("{resolved:?}").contains("hunter2"));
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "item\nview\n--\npass://Private/prod-db/password\n"
        );
    }

    #[test]
    fn lists_vault_items_without_secret_values() {
        let temp = TempDir::new("proton-catalog");
        let args_file = temp.path().join("argv.txt");
        // One mock answers both calls; record every invocation's argv.
        let script = mock_cli(
            temp.path(),
            "pass-cli-list",
            &format!(
                "printf '%s\\n' \"$@\" >> '{}'\nif [ \"$1\" = \"vault\" ]; then printf '%s' '[{{\"id\":\"share-1\",\"name\":\"Private\",\"secret\":\"hunter2\"}}]'; else printf '%s' '[{{\"id\":\"item-1\",\"title\":\"Prod DB\",\"password\":\"hunter2\"}}]'; fi\n",
                args_file.display()
            ),
        );
        let provider = ProtonPassProvider::with_binary(as_str(&script));

        let items = provider.list_items().expect("catalog");
        assert_eq!(
            items,
            vec![SecretCatalogItem {
                scheme: "protonpass",
                vault: Some("Private".to_owned()),
                name: "Prod DB".to_owned(),
                reference_base: "protonpass://share-1/Prod DB".to_owned(),
            }]
        );
        assert!(!format!("{items:?}").contains("hunter2"));
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "vault\nlist\n--output\njson\nitem\nlist\n--share-id=share-1\n--output\njson\n"
        );
    }

    #[test]
    fn list_items_skips_dash_prefixed_vault_ref() {
        let temp = TempDir::new("proton-catalog-dash");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "pass-cli-list-dash",
            &format!(
                "printf '%s\\n' \"$@\" >> '{}'\nif [ \"$1\" = \"vault\" ]; then printf '%s' '[{{\"name\":\"-evil\"}},{{\"id\":\"share-1\",\"name\":\"Private\"}}]'; else printf '%s' '[{{\"id\":\"item-1\",\"title\":\"Prod DB\"}}]'; fi\n",
                args_file.display()
            ),
        );
        let provider = ProtonPassProvider::with_binary(as_str(&script));

        let items = provider.list_items().expect("catalog");
        assert_eq!(
            items,
            vec![SecretCatalogItem {
                scheme: "protonpass",
                vault: Some("Private".to_owned()),
                name: "Prod DB".to_owned(),
                reference_base: "protonpass://share-1/Prod DB".to_owned(),
            }]
        );
        let argv = std::fs::read_to_string(&args_file).expect("read argv");
        assert!(!argv.contains("-evil"), "dash vault reached argv: {argv}");
        assert_eq!(
            argv,
            "vault\nlist\n--output\njson\nitem\nlist\n--share-id=share-1\n--output\njson\n"
        );
    }

    #[test]
    fn rejects_malformed_option_shaped_and_other_scheme_refs() {
        for raw in [
            "protonpass://Private/prod-db",
            "protonpass://Private/prod-db/password/extra",
            "protonpass://-vault/item/password",
            "protonpass://vault//password",
        ] {
            let reference = SecretRef::parse(raw).expect("parse ref");
            assert!(
                matches!(
                    ProtonPassProvider::default().resolve(&reference),
                    Err(CoreError::Validation(ValidationError::InvalidSecretRef))
                ),
                "{raw}"
            );
        }
        let reference = SecretRef::parse("op://vault/item").expect("parse ref");
        let error = ProtonPassProvider::default()
            .resolve(&reference)
            .expect_err("wrong scheme");
        assert!(matches!(error, CoreError::Adapter(message) if message.contains("protonpass://")));
    }

    #[test]
    fn failed_lookup_reports_secret_not_found_without_leaking_output() {
        let temp = TempDir::new("proton-fail");
        let script = mock_cli(
            temp.path(),
            "pass-cli-fail",
            "echo 'no item hunter2' >&2\nexit 1\n",
        );
        let provider = ProtonPassProvider::with_binary(as_str(&script));
        let reference =
            SecretRef::parse("protonpass://Private/prod-db/password").expect("parse ref");

        let error = provider.resolve(&reference).expect_err("must fail");
        assert!(matches!(error, CoreError::SecretNotFound { .. }));
        assert!(!error.to_string().contains("hunter2"));
    }
}
