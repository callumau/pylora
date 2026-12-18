//! Bitwarden provider backed by the `bw` CLI.
//!
//! `bw` is invoked as `<bin> get <password|username|notes> -- <item>` (custom
//! fields and SSH private keys go through `<bin> get item -- <item>`) so a
//! reference component that looks like an option can never become one. The
//! secret comes back over the stdout pipe in a zeroizing [`SecretString`];
//! `argv`, env, `Debug` and error messages never carry it. Vault references are
//! `bw://<item>` (password), `bw://<item>/<password|username|notes|private_key>`,
//! or `bw://<item>/<custom-field>`.

use std::io::ErrorKind;
use std::process::{Command, Output};

use pylora_core::{CoreError, SecretProvider, SecretRef, ValidationError};
use secrecy::SecretString;
use secrecy::zeroize::{Zeroize, Zeroizing};
use serde::Deserialize;

use crate::{
    COMMAND_TIMEOUT, ProviderStatus, STATUS_TIMEOUT, SecretCatalogItem, run_with_timeout,
    secret_from_stdout,
};

const DEFAULT_BINARY: &str = "bw";

/// Shape of one `bw list items` entry that the catalog needs.
///
/// Only the non-secret `name` is deserialized; `serde_json` skips
/// `login.password`, `notes`, `sshKey` and every other member without
/// allocating a `String` for them.
#[derive(Deserialize)]
struct BwCatalogItem {
    #[serde(default)]
    name: Option<String>,
}

/// Shape of `bw get item` needed to extract one field.
///
/// Every parsed secret value is wrapped in [`Zeroizing`], so no copy of a
/// password, note or key survives on the heap after the lookup.
#[derive(Deserialize)]
struct BwItem {
    #[serde(default)]
    fields: Vec<BwField>,
    #[serde(default, rename = "sshKey")]
    ssh_key: Option<BwSshKey>,
}

#[derive(Deserialize)]
struct BwField {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
struct BwSshKey {
    #[serde(default, rename = "privateKey")]
    private_key: Option<Zeroizing<String>>,
}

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
        let mut cmd = Command::new(&self.binary);
        cmd.arg("status");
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

    /// List item names without reading any credential or note.
    ///
    /// Runs `<bin> list items` with stdin detached. The command's JSON includes
    /// passwords and notes: the raw stdout buffer is zeroized in memory and
    /// only each item's top-level `name` is deserialized, so secret fields are
    /// skipped rather than copied into the catalog.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the CLI is missing, exits non-zero,
    /// or reports something other than a JSON item array.
    pub fn list_items(&self) -> Result<Vec<SecretCatalogItem>, CoreError> {
        let output = self.run(&["list", "items"])?;
        if !output.status.success() {
            return Err(CoreError::Adapter(format!(
                "'{}' list items exited with {}",
                self.binary, output.status
            )));
        }

        let payload = Zeroizing::new(String::from_utf8(output.stdout).map_err(|error| {
            let mut bytes = error.into_bytes();
            bytes.zeroize();
            CoreError::Adapter("'bw' returned non-UTF-8 output".to_owned())
        })?);
        let items: Vec<BwCatalogItem> = serde_json::from_str(payload.as_str())
            .map_err(|_| CoreError::Adapter("'bw' returned an unexpected item list".to_owned()))?;

        let mut catalog = Vec::with_capacity(items.len());
        for item in items {
            let Some(name) = item.name else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            catalog.push(SecretCatalogItem {
                scheme: "bw",
                vault: None,
                name: name.clone(),
                reference_base: name,
            });
        }
        Ok(catalog)
    }

    /// Run `bw` with an argv array and detached stdin.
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

impl SecretProvider for BitwardenProvider {
    fn scheme(&self) -> &'static str {
        "bw"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        match bitwarden_target(secret_ref)? {
            BitwardenTarget::Verb(verb, item) => {
                let output = self.run(&["get", verb, "--", item])?;
                if !output.status.success() {
                    return Err(CoreError::SecretNotFound {
                        reference: secret_ref.as_uri(),
                    });
                }
                secret_from_stdout(output.stdout)
            }
            BitwardenTarget::SshPrivateKey { field, item } => {
                let output = self.run(&["get", "item", "--", item])?;
                if !output.status.success() {
                    return Err(CoreError::SecretNotFound {
                        reference: secret_ref.as_uri(),
                    });
                }
                ssh_private_key_or_field(output.stdout, field, &secret_ref.as_uri())
            }
            BitwardenTarget::CustomField(field, item) => {
                let output = self.run(&["get", "item", "--", item])?;
                if !output.status.success() {
                    return Err(CoreError::SecretNotFound {
                        reference: secret_ref.as_uri(),
                    });
                }
                custom_field_value(output.stdout, field, &secret_ref.as_uri())
            }
        }
    }
}

/// What a `bw://` reference asks the CLI for.
enum BitwardenTarget<'a> {
    /// `bw get <verb> -- <item>` (password, username or notes).
    Verb(&'static str, &'a str),
    /// `bw get item -- <item>`, then `sshKey.privateKey` (or `field`).
    SshPrivateKey { field: &'a str, item: &'a str },
    /// `bw get item -- <item>`, then the named custom field is extracted.
    CustomField(&'a str, &'a str),
}

/// Map `bw://<item>` / `bw://<item>/<field>` to a `bw get` invocation.
///
/// `password`, `username` and `notes` keep their dedicated CLI verbs; SSH
/// private keys read `sshKey.privateKey` from `bw get item` JSON with a custom
/// field of the same name as fallback; any other non-empty field name (not
/// option-shaped) is treated as a custom field and looked up in `bw get item`
/// JSON. No other vault data is ever returned.
fn bitwarden_target(secret_ref: &SecretRef) -> Result<BitwardenTarget<'_>, CoreError> {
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

    match field {
        None | Some("password") => Ok(BitwardenTarget::Verb("password", item)),
        Some("username") => Ok(BitwardenTarget::Verb("username", item)),
        Some("notes") => Ok(BitwardenTarget::Verb("notes", item)),
        Some(field @ ("private_key" | "private key")) => {
            Ok(BitwardenTarget::SshPrivateKey { field, item })
        }
        Some(field) if field.is_empty() || field.starts_with('-') => {
            Err(CoreError::Validation(ValidationError::InvalidSecretRef))
        }
        Some(field) => Ok(BitwardenTarget::CustomField(field, item)),
    }
}

/// Deserialize `bw get item` stdout, zeroizing the raw buffer on drop.
fn parse_item(stdout: Vec<u8>) -> Result<BwItem, CoreError> {
    let payload = Zeroizing::new(String::from_utf8(stdout).map_err(|error| {
        let mut bytes = error.into_bytes();
        bytes.zeroize();
        CoreError::Adapter("'bw' returned non-UTF-8 output".to_owned())
    })?);
    serde_json::from_str(payload.as_str())
        .map_err(|_| CoreError::Adapter("'bw' returned an unexpected item".to_owned()))
}

/// First non-empty `fields[]` value named `field`.
fn field_value<'a>(item: &'a BwItem, field: &str) -> Option<&'a str> {
    item.fields
        .iter()
        .find(|entry| entry.name.as_deref() == Some(field))
        .and_then(|entry| entry.value.as_deref())
        .map(String::as_str)
        .filter(|value| !value.is_empty())
}

/// Extract one custom field value from `bw get item` JSON.
///
/// Only the `fields[]` entry whose `name` matches is returned; every other
/// value in the item (login password, notes) is skipped or zeroized. The value
/// is copied straight into a [`SecretString`].
fn custom_field_value(
    stdout: Vec<u8>,
    field: &str,
    reference: &str,
) -> Result<SecretString, CoreError> {
    let item = parse_item(stdout)?;
    let Some(value) = field_value(&item, field) else {
        return Err(CoreError::SecretNotFound {
            reference: reference.to_owned(),
        });
    };
    Ok(SecretString::from(value.to_owned()))
}

/// Extract `sshKey.privateKey` from `bw get item` JSON, falling back to a
/// custom field named `field` (e.g. `private_key`).
fn ssh_private_key_or_field(
    stdout: Vec<u8>,
    field: &str,
    reference: &str,
) -> Result<SecretString, CoreError> {
    let item = parse_item(stdout)?;
    let private_key = item
        .ssh_key
        .as_ref()
        .and_then(|ssh_key| ssh_key.private_key.as_deref())
        .map(String::as_str)
        .filter(|value| !value.is_empty());
    let Some(value) = private_key.or_else(|| field_value(&item, field)) else {
        return Err(CoreError::SecretNotFound {
            reference: reference.to_owned(),
        });
    };
    Ok(SecretString::from(value.to_owned()))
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
    fn resolves_custom_field_from_item_json_without_exposing_plaintext() {
        let temp = TempDir::new("bw-custom");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "bw-item",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s' '{{\"name\":\"my-server\",\"notes\":\"top secret notes\",\"login\":{{\"username\":\"alice\",\"password\":\"login-pass\"}},\"fields\":[{{\"name\":\"username\",\"value\":\"alice\"}},{{\"name\":\"sudo_pass\",\"value\":\"hunter2\"}}]}}'\n",
                args_file.display()
            ),
        );
        let provider = BitwardenProvider::with_binary(as_str(&script));

        let reference = SecretRef::parse("bw://my-server/sudo_pass").expect("parse ref");
        let resolved = provider.resolve(&reference).expect("resolve custom field");
        assert_eq!(resolved.expose_secret(), "hunter2");
        assert!(!format!("{resolved:?}").contains("hunter2"));
        assert!(!format!("{provider:?}").contains("hunter2"));
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "get\nitem\n--\nmy-server\n"
        );

        let missing = SecretRef::parse("bw://my-server/no_such_field").expect("parse ref");
        let error = provider
            .resolve(&missing)
            .expect_err("field must be missing");
        assert!(matches!(error, CoreError::SecretNotFound { .. }));
        assert!(!error.to_string().contains("hunter2"));
        assert!(!error.to_string().contains("login-pass"));
    }

    #[test]
    fn resolves_username_with_the_native_verb() {
        let temp = TempDir::new("bw-username");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "bw-username",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s\\n' 'alice'\n",
                args_file.display()
            ),
        );
        let provider = BitwardenProvider::with_binary(as_str(&script));

        let reference = SecretRef::parse("bw://Prod Server/username").expect("parse ref");
        let resolved = provider.resolve(&reference).expect("resolve username");
        assert_eq!(resolved.expose_secret(), "alice");
        assert!(!format!("{resolved:?}").contains("alice"));
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "get\nusername\n--\nProd Server\n"
        );
    }

    #[test]
    fn resolves_ssh_private_key_from_ssh_key_json() {
        let temp = TempDir::new("bw-ssh-key");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "bw-ssh-key",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s' '{{\"name\":\"prod-server\",\"login\":{{\"password\":\"hunter2\"}},\"fields\":[{{\"name\":\"private_key\",\"value\":\"custom-key\"}}],\"sshKey\":{{\"privateKey\":\"ssh-key-material\",\"publicKey\":\"ssh-ed25519 AAAA\"}}}}'\n",
                args_file.display()
            ),
        );
        let provider = BitwardenProvider::with_binary(as_str(&script));

        let reference = SecretRef::parse("bw://prod-server/private_key").expect("parse ref");
        let resolved = provider.resolve(&reference).expect("resolve private key");
        assert_eq!(resolved.expose_secret(), "ssh-key-material");
        assert!(!format!("{resolved:?}").contains("ssh-key-material"));
        assert!(!format!("{provider:?}").contains("ssh-key-material"));
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "get\nitem\n--\nprod-server\n"
        );

        // The 1Password-style spelling resolves the same key.
        let reference = SecretRef::parse("bw://prod-server/private key").expect("parse ref");
        assert_eq!(
            provider
                .resolve(&reference)
                .expect("resolve private key")
                .expose_secret(),
            "ssh-key-material"
        );
    }

    #[test]
    fn ssh_private_key_falls_back_to_a_custom_field() {
        let temp = TempDir::new("bw-ssh-key-fallback");
        let script = mock_cli(
            temp.path(),
            "bw-ssh-key-fallback",
            "printf '%s' '{\"name\":\"prod-server\",\"fields\":[{\"name\":\"private_key\",\"value\":\"field-key\"}]}'\n",
        );
        let provider = BitwardenProvider::with_binary(as_str(&script));

        let reference = SecretRef::parse("bw://prod-server/private_key").expect("parse ref");
        assert_eq!(
            provider
                .resolve(&reference)
                .expect("resolve private key")
                .expose_secret(),
            "field-key"
        );

        let missing = SecretRef::parse("bw://prod-server/no_such_key").expect("parse ref");
        let error = provider.resolve(&missing).expect_err("must be missing");
        assert!(matches!(error, CoreError::SecretNotFound { .. }));
        assert!(!error.to_string().contains("field-key"));
    }

    #[test]
    fn lists_item_names_without_credentials_or_notes() {
        let temp = TempDir::new("bw-catalog");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "bw-list",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s' '[{{\"name\":\"Prod Bastion\",\"notes\":\"hunter2 notes\",\"login\":{{\"username\":\"alice\",\"password\":\"hunter2\"}}}},{{\"name\":\"Work DB\",\"login\":{{\"password\":\"s3cret\"}}}}]'\n",
                args_file.display()
            ),
        );
        let provider = BitwardenProvider::with_binary(as_str(&script));

        let items = provider.list_items().expect("catalog");
        assert_eq!(
            items,
            vec![
                SecretCatalogItem {
                    scheme: "bw",
                    vault: None,
                    name: "Prod Bastion".to_owned(),
                    reference_base: "Prod Bastion".to_owned(),
                },
                SecretCatalogItem {
                    scheme: "bw",
                    vault: None,
                    name: "Work DB".to_owned(),
                    reference_base: "Work DB".to_owned(),
                },
            ]
        );
        let rendered = format!("{items:?}");
        assert!(!rendered.contains("hunter2"));
        assert!(!rendered.contains("s3cret"));
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "list\nitems\n"
        );
    }

    #[test]
    fn catalog_rejects_failed_or_unexpected_listing_without_leaking_output() {
        let temp = TempDir::new("bw-catalog-fail");
        let failed = mock_cli(temp.path(), "bw-list-fail", "echo 'hunter2' >&2\nexit 1\n");
        let error = BitwardenProvider::with_binary(as_str(&failed))
            .list_items()
            .expect_err("must fail");
        assert!(matches!(error, CoreError::Adapter(_)));
        assert!(!error.to_string().contains("hunter2"));

        let garbage = mock_cli(temp.path(), "bw-list-garbage", "printf '%s' 'hunter2'\n");
        assert!(matches!(
            BitwardenProvider::with_binary(as_str(&garbage)).list_items(),
            Err(CoreError::Adapter(_))
        ));
    }

    #[test]
    fn rejects_option_shaped_and_unknown_fields() {
        for raw in ["bw://-item", "bw://prod-db/", "bw://prod-db/-x"] {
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
