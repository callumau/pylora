//! 1Password provider backed by the `op` CLI.
//!
//! `op` is invoked as `<bin> read --no-newline -- <op://...>` so an
//! option-injection attempt inside a reference cannot turn into an `op` flag.
//! The secret comes back over the stdout pipe in a zeroizing
//! [`SecretString`]; `argv`, env, `Debug` and error messages never carry it.

use std::io::{self, ErrorKind};
use std::process::{Command, Output};
use std::time::Duration;

use pylora_core::SecretString;
use pylora_core::{CoreError, SecretProvider, SecretRef};

use crate::{
    COMMAND_TIMEOUT, ProviderStatus, STATUS_TIMEOUT, SecretCatalogItem, run_with_timeout,
    secret_from_stdout,
};

const DEFAULT_BINARY: &str = "op";

/// Substrings in `op` output that mean "installed but not signed in".
const LOCKED_HINTS: [&str; 9] = [
    "signed in",
    "sign in",
    "no accounts",
    "no account",
    "session expired",
    "locked",
    "app integration",
    "cli integration",
    "integrate with 1password",
];

/// 1Password CLI (`op`) secret provider.
#[derive(Debug, Clone)]
pub struct OnePasswordProvider {
    binary: String,
}

impl Default for OnePasswordProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl OnePasswordProvider {
    /// Use the `op` binary found on `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            binary: DEFAULT_BINARY.to_owned(),
        }
    }

    /// Use a specific `op` binary path (tests, or a non-`PATH` install).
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

    /// Run `op` with desktop biometric unlock enabled. On Linux a
    /// "connection reset" failure from the desktop integration is retried
    /// once through the user systemd manager.
    fn run_op(&self, args: &[&str], timeout: Duration) -> io::Result<Output> {
        let mut cmd = Command::new(&self.binary);
        cmd.args(args).env("OP_BIOMETRIC_UNLOCK_ENABLED", "true");
        let output = run_with_timeout(&mut cmd, timeout)?;
        #[cfg(target_os = "linux")]
        if !output.status.success()
            && String::from_utf8_lossy(&output.stderr)
                .to_ascii_lowercase()
                .contains("connection reset")
        {
            let mut fallback = Command::new("systemd-run");
            fallback
                .args([
                    "--user",
                    "--wait",
                    "--pipe",
                    "--collect",
                    "--setenv=OP_BIOMETRIC_UNLOCK_ENABLED=true",
                    "--",
                    self.binary.as_str(),
                ])
                .args(args);
            return run_with_timeout(&mut fallback, timeout);
        }
        Ok(output)
    }

    /// Probe the CLI: missing binary, signed out, or connected.
    ///
    /// Runs `<bin> account list --format=json` with stdin detached. A zero exit
    /// status means at least one account is usable; a non-zero status is
    /// reported as [`ProviderStatus::Locked`] when `op` says it needs a sign-in
    /// and as [`ProviderStatus::Unavailable`] otherwise.
    #[must_use]
    pub fn status(&self) -> ProviderStatus {
        let output = match self.run_op(&["account", "list", "--format=json"], STATUS_TIMEOUT) {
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

        if output.status.success() {
            return ProviderStatus::Connected {
                detail: format!("'{}' account list succeeded", self.binary),
            };
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let message = format!("{stdout}\n{stderr}").to_ascii_lowercase();
        let empty_accounts = stdout.trim() == "[]";
        if LOCKED_HINTS.iter().any(|hint| message.contains(hint))
            || empty_accounts
            || output.status.code() == Some(1)
        {
            ProviderStatus::Locked
        } else {
            ProviderStatus::Unavailable(format!(
                "'{}' account list exited with {}",
                self.binary, output.status
            ))
        }
    }

    /// List item metadata (title, vault name) without reading any secret.
    ///
    /// Runs `<bin> item list --format=json` with stdin detached. Only `title`
    /// and `vault.name` are kept: the command never returns field values, and
    /// nothing from stderr is echoed.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the CLI is missing, exits non-zero,
    /// or reports something other than a JSON item array.
    pub fn list_items(&self) -> Result<Vec<SecretCatalogItem>, CoreError> {
        let output = self
            .run_op(&["item", "list", "--format=json"], COMMAND_TIMEOUT)
            .map_err(|error| match error.kind() {
                ErrorKind::NotFound => {
                    CoreError::Adapter(format!("'{}' CLI is not installed", self.binary))
                }
                _ => CoreError::Adapter(format!("failed to run '{}': {error}", self.binary)),
            })?;

        if !output.status.success() {
            return Err(CoreError::Adapter(format!(
                "'{}' item list exited with {}",
                self.binary, output.status
            )));
        }

        let items: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout)
            .map_err(|_| CoreError::Adapter("'op' returned an unexpected item list".to_owned()))?;

        let mut catalog = Vec::with_capacity(items.len());
        for item in &items {
            let Some(title) = item.get("title").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(vault) = item
                .get("vault")
                .and_then(|vault| vault.get("name"))
                .and_then(serde_json::Value::as_str)
            else {
                continue;
            };
            if title.is_empty() || vault.is_empty() {
                continue;
            }
            catalog.push(SecretCatalogItem {
                scheme: "op",
                vault: Some(vault.to_owned()),
                name: title.to_owned(),
                reference_base: format!("{vault}/{title}"),
            });
        }
        Ok(catalog)
    }
}

impl SecretProvider for OnePasswordProvider {
    fn scheme(&self) -> &'static str {
        "op"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        if !matches!(secret_ref, SecretRef::OnePassword(_)) {
            return Err(CoreError::Adapter(format!(
                "1Password provider cannot resolve '{}' references (expected 'op://...')",
                secret_ref.scheme()
            )));
        }
        let reference = secret_ref.as_uri();

        let output = self
            .run_op(
                &["read", "--no-newline", "--", reference.as_str()],
                COMMAND_TIMEOUT,
            )
            .map_err(|error| match error.kind() {
                ErrorKind::NotFound => {
                    CoreError::Adapter(format!("'{}' CLI is not installed", self.binary))
                }
                _ => CoreError::Adapter(format!("failed to run '{}': {error}", self.binary)),
            })?;

        // `op` reports a missing item/session on stderr; only the exit status
        // and reference are echoed, never the CLI output.
        if !output.status.success() {
            let message = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
            if LOCKED_HINTS.iter().any(|hint| message.contains(hint)) {
                return Err(CoreError::Adapter(
                    "1Password CLI is locked or not signed in".to_owned(),
                ));
            }
            return Err(CoreError::SecretNotFound { reference });
        }

        secret_from_stdout(output.stdout)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use pylora_core::ExposeSecret;

    use super::*;

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    /// Minimal RAII temporary directory (no extra crates).
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "pylora-op-{label}-{}-{nanos}-{}",
                std::process::id(),
                TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Write an executable mock `op` script into `dir`.
    ///
    /// Holds the script test lock so the write cannot race a concurrent exec.
    fn mock_op(dir: &Path, name: &str, body: &str) -> PathBuf {
        crate::test_support::mock_cli(dir, name, body)
    }

    fn as_str(path: &Path) -> &str {
        path.to_str().expect("utf-8 temp path")
    }

    #[test]
    fn missing_binary_reports_cli_missing() {
        let provider = OnePasswordProvider::with_binary("pylora-op-does-not-exist");
        assert_eq!(
            provider.status(),
            ProviderStatus::CliMissing {
                binary: "pylora-op-does-not-exist".to_owned()
            }
        );
        assert_eq!(provider.binary(), "pylora-op-does-not-exist");
    }

    #[test]
    fn signed_out_cli_reports_locked_and_generic_failure_unavailable() {
        let temp = TempDir::new("status");
        let locked = mock_op(
            temp.path(),
            "op-locked",
            "echo 'You are not currently signed in' >&2\nexit 1\n",
        );
        assert_eq!(
            OnePasswordProvider::with_binary(as_str(&locked)).status(),
            ProviderStatus::Locked
        );

        let desktop_disabled = mock_op(
            temp.path(),
            "op-desktop-disabled",
            "echo '1Password CLI could not connect to the desktop app. Enable Settings > Developer > Integrate with 1Password CLI.' >&2\nexit 1\n",
        );
        assert_eq!(
            OnePasswordProvider::with_binary(as_str(&desktop_disabled)).status(),
            ProviderStatus::Locked
        );

        let empty = mock_op(
            temp.path(),
            "op-empty",
            "echo 'No accounts configured' >&2\nexit 2\n",
        );
        assert_eq!(
            OnePasswordProvider::with_binary(as_str(&empty)).status(),
            ProviderStatus::Locked
        );

        let broken = mock_op(temp.path(), "op-broken", "echo 'boom' >&2\nexit 3\n");
        assert!(matches!(
            OnePasswordProvider::with_binary(as_str(&broken)).status(),
            ProviderStatus::Unavailable(_)
        ));

        let ok = mock_op(temp.path(), "op-ok", "echo '[]'\nexit 0\n");
        assert!(matches!(
            OnePasswordProvider::with_binary(as_str(&ok)).status(),
            ProviderStatus::Connected { .. }
        ));
    }

    #[test]
    fn lists_item_metadata_with_exact_argv_and_no_secret_values() {
        let temp = TempDir::new("catalog");
        let args_file = temp.path().join("argv.txt");
        let script = mock_op(
            temp.path(),
            "op-list",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s' '[{{\"id\":\"a1\",\"title\":\"Prod Server\",\"vault\":{{\"id\":\"v1\",\"name\":\"Team Infra\"}}}},{{\"id\":\"a2\",\"title\":\"Hidden\"}}]'\n",
                args_file.display()
            ),
        );
        let provider = OnePasswordProvider::with_binary(as_str(&script));

        let items = provider.list_items().expect("catalog");
        assert_eq!(
            items,
            vec![SecretCatalogItem {
                scheme: "op",
                vault: Some("Team Infra".to_owned()),
                name: "Prod Server".to_owned(),
                reference_base: "Team Infra/Prod Server".to_owned(),
            }]
        );
        assert_eq!(
            fs::read_to_string(&args_file).expect("read argv"),
            "item\nlist\n--format=json\n"
        );
    }

    #[test]
    fn catalog_rejects_failed_or_unexpected_listing_without_leaking_output() {
        let temp = TempDir::new("catalog-fail");
        let failed = mock_op(temp.path(), "op-list-fail", "echo 'hunter2' >&2\nexit 1\n");
        let error = OnePasswordProvider::with_binary(as_str(&failed))
            .list_items()
            .expect_err("must fail");
        assert!(matches!(error, CoreError::Adapter(_)));
        assert!(!error.to_string().contains("hunter2"));

        let garbage = mock_op(temp.path(), "op-list-garbage", "printf '%s' 'hunter2'\n");
        assert!(matches!(
            OnePasswordProvider::with_binary(as_str(&garbage)).list_items(),
            Err(CoreError::Adapter(_))
        ));
    }

    #[test]
    fn resolves_secret_from_stdout_with_exact_argv() {
        let temp = TempDir::new("resolve");
        let args_file = temp.path().join("argv.txt");
        let script = mock_op(
            temp.path(),
            "op-read",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s' 'hunter2'\n",
                args_file.display()
            ),
        );
        let provider = OnePasswordProvider::with_binary(as_str(&script));
        let reference = SecretRef::parse("op://vault/item/password").expect("parse ref");

        let resolved = provider.resolve(&reference).expect("resolve");
        assert_eq!(resolved.expose_secret(), "hunter2");
        assert!(!format!("{resolved:?}").contains("hunter2"));
        assert!(!format!("{provider:?}").contains("hunter2"));

        let argv = fs::read_to_string(&args_file).expect("read argv");
        assert_eq!(argv, "read\n--no-newline\n--\nop://vault/item/password\n");
    }

    #[test]
    fn locked_or_signed_out_failure_reports_adapter_error_without_leaking_output() {
        let temp = TempDir::new("locked");
        let script = mock_op(
            temp.path(),
            "op-locked-read",
            "echo 'You are not currently signed in (hunter2)' >&2\nexit 1\n",
        );
        let provider = OnePasswordProvider::with_binary(as_str(&script));
        let reference = SecretRef::parse("op://vault/item").expect("parse ref");

        let error = provider.resolve(&reference).expect_err("must fail");
        assert!(
            matches!(
                &error,
                CoreError::Adapter(message)
                    if message == "1Password CLI is locked or not signed in"
            ),
            "unexpected error: {error}"
        );
        assert!(!error.to_string().contains("hunter2"));
    }

    #[test]
    fn fenced_failure_reports_secret_not_found_without_leaking_output() {
        let temp = TempDir::new("fail");
        let script = mock_op(
            temp.path(),
            "op-fail",
            "echo 'not a valid reference: hunter2' >&2\nexit 1\n",
        );
        let provider = OnePasswordProvider::with_binary(as_str(&script));
        let reference = SecretRef::parse("op://vault/item").expect("parse ref");

        let error = provider.resolve(&reference).expect_err("must fail");
        let rendered = error.to_string();
        assert!(matches!(error, CoreError::SecretNotFound { .. }));
        assert!(!rendered.contains("hunter2"));
    }

    #[test]
    fn rejects_non_op_references() {
        let reference = SecretRef::parse("keychain://team/ssh").expect("parse ref");
        let error = OnePasswordProvider::default()
            .resolve(&reference)
            .expect_err("wrong scheme");
        assert!(matches!(error, CoreError::Adapter(message) if message.contains("keychain")));
    }
}
