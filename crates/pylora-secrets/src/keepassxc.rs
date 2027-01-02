//! KeePassXC provider backed by the `keepassxc-cli` binary.
//!
//! `keepassxc-cli` is invoked as `<bin> show -s -a Password -- <db> <entry>` so
//! an option-shaped database path or entry name can never become a flag. The
//! secret comes back over the stdout pipe in a zeroizing [`SecretString`];
//! `argv`, env, `Debug` and error messages never carry it. References are
//! `keepassxc://<db_path>#<entry>`.

use std::io::ErrorKind;
use std::process::Command;

use pylora_core::SecretString;
use pylora_core::{CoreError, SecretProvider, SecretRef, ValidationError};

use crate::{
    COMMAND_TIMEOUT, ProviderStatus, STATUS_TIMEOUT, run_with_timeout, secret_from_stdout,
};

const DEFAULT_BINARY: &str = "keepassxc-cli";

/// KeePassXC CLI (`keepassxc-cli`) secret provider.
#[derive(Debug, Clone)]
pub struct KeePassXcProvider {
    binary: String,
}

impl Default for KeePassXcProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl KeePassXcProvider {
    /// Use the `keepassxc-cli` binary found on `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            binary: DEFAULT_BINARY.to_owned(),
        }
    }

    /// Use a specific `keepassxc-cli` binary path (tests, or a non-`PATH` install).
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

    /// Probe the CLI: missing binary, or a working `--version`.
    #[must_use]
    pub fn status(&self) -> ProviderStatus {
        let mut cmd = Command::new(&self.binary);
        cmd.arg("--version");
        match run_with_timeout(&mut cmd, STATUS_TIMEOUT) {
            Ok(output) if output.status.success() => ProviderStatus::Connected {
                detail: "KeePassXC CLI ready".to_owned(),
            },
            Ok(output) => ProviderStatus::Unavailable(format!(
                "'{}' --version exited with {}",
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

impl SecretProvider for KeePassXcProvider {
    fn scheme(&self) -> &'static str {
        "keepassxc"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        let (database, entry) = keepassxc_parts(secret_ref)?;

        let mut cmd = Command::new(&self.binary);
        cmd.args(["show", "-s", "-a", "Password", "--", database, entry]);
        let output =
            run_with_timeout(&mut cmd, COMMAND_TIMEOUT).map_err(|error| match error.kind() {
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

/// Split `keepassxc://<db_path>#<entry>` into its two components.
fn keepassxc_parts(secret_ref: &SecretRef) -> Result<(&str, &str), CoreError> {
    let SecretRef::KeePassXc(path) = secret_ref else {
        return Err(CoreError::Adapter(format!(
            "KeePassXC provider cannot resolve '{}' references (expected 'keepassxc://<db_path>#<entry>')",
            secret_ref.scheme()
        )));
    };
    let (database, entry) = path
        .split_once('#')
        .ok_or(CoreError::Validation(ValidationError::InvalidSecretRef))?;
    // A leading '-' could otherwise be read as a CLI option by keepassxc-cli.
    if database.is_empty()
        || entry.is_empty()
        || database.starts_with('-')
        || entry.starts_with('-')
    {
        return Err(CoreError::Validation(ValidationError::InvalidSecretRef));
    }
    // A UNC/network database path would make keepassxc-cli read the
    // database from an attacker-controlled network location. Reject when
    // the first two bytes are both path separators in any combination
    // (`\\\\`, `\/`, `/\\`, `//`) so mixed-separator Windows UNC paths
    // cannot slip through, and reject `..` segments that would escape the
    // directory the vault entry intends.
    let database_bytes = database.as_bytes();
    if database_bytes.len() >= 2
        && matches!(database_bytes[0], b'/' | b'\\')
        && matches!(database_bytes[1], b'/' | b'\\')
    {
        return Err(CoreError::Validation(ValidationError::InvalidSecretRef));
    }
    if database.chars().any(|ch| ch.is_ascii_control())
        || entry.chars().any(|ch| ch.is_ascii_control())
    {
        return Err(CoreError::Validation(ValidationError::InvalidSecretRef));
    }
    if database.split(['/', '\\']).any(|segment| segment == "..") {
        return Err(CoreError::Validation(ValidationError::InvalidSecretRef));
    }
    Ok((database, entry))
}

#[cfg(all(test, unix))]
mod tests {
    use pylora_core::ExposeSecret;

    use super::*;
    use crate::test_support::{TempDir, as_str, mock_cli};

    #[test]
    fn missing_binary_reports_cli_missing() {
        let provider = KeePassXcProvider::with_binary("pylora-keepassxc-does-not-exist");
        assert_eq!(
            provider.status(),
            ProviderStatus::CliMissing {
                binary: "pylora-keepassxc-does-not-exist".to_owned()
            }
        );
        assert_eq!(provider.binary(), "pylora-keepassxc-does-not-exist");
        assert_eq!(KeePassXcProvider::default().binary(), "keepassxc-cli");
        assert_eq!(KeePassXcProvider::new().binary(), "keepassxc-cli");
    }

    #[test]
    fn status_maps_success_and_failure() {
        let temp = TempDir::new("keepassxc-status");
        let ready = mock_cli(temp.path(), "kpxc-ok", "echo 'keepassxc-cli 2.7.9'\n");
        assert_eq!(
            KeePassXcProvider::with_binary(as_str(&ready)).status(),
            ProviderStatus::Connected {
                detail: "KeePassXC CLI ready".to_owned(),
            }
        );

        let broken = mock_cli(temp.path(), "kpxc-broken", "exit 2\n");
        assert!(matches!(
            KeePassXcProvider::with_binary(as_str(&broken)).status(),
            ProviderStatus::Unavailable(_)
        ));
    }

    #[test]
    fn rejects_malformed_keepassxc_paths() {
        for raw in [
            "keepassxc:///vaults/team.kdbx",
            "keepassxc://#prod-db",
            "keepassxc:///vaults/team.kdbx#",
            "keepassxc://-db#prod-db",
            "keepassxc:///vaults/team.kdbx#-entry",
        ] {
            let reference = SecretRef::parse(raw).expect("parse ref");
            assert!(
                matches!(
                    KeePassXcProvider::default().resolve(&reference),
                    Err(CoreError::Validation(ValidationError::InvalidSecretRef))
                ),
                "{raw}"
            );
        }
    }

    #[test]
    fn rejects_unc_and_parent_traversal_database_paths() {
        for raw in [
            r"keepassxc://\\attacker.example\share\vault.kdbx#entry",
            r"keepassxc://\/attacker\share\db.kdbx#entry",
            r"keepassxc:///\attacker/share/db.kdbx#entry",
            "keepassxc:////attacker.example/share/vault.kdbx#entry",
            "keepassxc://../vault.kdbx#entry",
            "keepassxc:///vaults/../vault.kdbx#entry",
            r"keepassxc://vaults\..\vault.kdbx#entry",
        ] {
            let reference = SecretRef::parse(raw).expect("parse ref");
            assert!(
                matches!(
                    KeePassXcProvider::default().resolve(&reference),
                    Err(CoreError::Validation(ValidationError::InvalidSecretRef))
                ),
                "{raw}"
            );
        }
    }

    #[test]
    fn rejects_non_keepassxc_references() {
        let reference = SecretRef::parse("op://vault/item").expect("parse ref");
        let error = KeePassXcProvider::default()
            .resolve(&reference)
            .expect_err("wrong scheme");
        assert!(matches!(error, CoreError::Adapter(message) if message.contains("keepassxc://")));
    }

    #[test]
    fn resolves_secret_with_exact_argv() {
        let temp = TempDir::new("keepassxc-resolve");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "kpxc-show",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s\\n' 'hunter2'\n",
                args_file.display()
            ),
        );
        let provider = KeePassXcProvider::with_binary(as_str(&script));
        let reference =
            SecretRef::parse("keepassxc:///vaults/team.kdbx#prod-db").expect("parse ref");

        let resolved = provider.resolve(&reference).expect("resolve");
        assert_eq!(resolved.expose_secret(), "hunter2");
        assert!(!format!("{resolved:?}").contains("hunter2"));
        assert!(!format!("{provider:?}").contains("hunter2"));
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "show\n-s\n-a\nPassword\n--\n/vaults/team.kdbx\nprod-db\n"
        );
    }

    #[test]
    fn failed_lookup_reports_secret_not_found_without_leaking_output() {
        let temp = TempDir::new("keepassxc-fail");
        let script = mock_cli(
            temp.path(),
            "kpxc-fail",
            "echo 'invalid credentials hunter2' >&2\nexit 1\n",
        );
        let provider = KeePassXcProvider::with_binary(as_str(&script));
        let reference =
            SecretRef::parse("keepassxc:///vaults/team.kdbx#prod-db").expect("parse ref");

        let error = provider.resolve(&reference).expect_err("must fail");
        assert!(matches!(error, CoreError::SecretNotFound { .. }));
        assert!(!error.to_string().contains("hunter2"));
    }
}
