//! `pass` (passwordstore.org) provider backed by the `pass` CLI.
//!
//! `pass` is invoked as `<bin> show -- <entry>` so an option-shaped entry can
//! never become a flag. Only the first stdout line is the secret (the `pass`
//! convention: line 1 is the password, later lines are metadata); it is copied
//! out of a zeroizing buffer into a [`SecretString`] and the rest is dropped
//! without ever being logged. Catalog listings walk the store directory for
//! `*.gpg` filenames only and never decrypt anything.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

use pylora_core::{CoreError, SecretProvider, SecretRef, ValidationError};
use secrecy::SecretString;
use secrecy::zeroize::{Zeroize, Zeroizing};

use crate::{COMMAND_TIMEOUT, ProviderStatus, STATUS_TIMEOUT, SecretCatalogItem, run_with_timeout};

const DEFAULT_BINARY: &str = "pass";
const STORE_DIR_ENV: &str = "PASSWORD_STORE_DIR";
const ENTRY_SUFFIX: &str = ".gpg";

/// Collect `*.gpg` entries under `dir` as slash-separated relative paths.
fn collect_pass_entries(
    dir: &Path,
    prefix: &str,
    entries: &mut Vec<String>,
) -> Result<(), CoreError> {
    let read_dir = match fs::read_dir(dir) {
        Ok(read_dir) => read_dir,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(CoreError::Adapter(format!(
                "failed to read password store '{}': {error}",
                dir.display()
            )));
        }
    };

    for entry in read_dir {
        let entry = entry.map_err(|error| {
            CoreError::Adapter(format!(
                "failed to read password store '{}': {error}",
                dir.display()
            ))
        })?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        // `file_type` describes the link itself, so symlinks are skipped
        // instead of followed: no cycles and no escaping the store.
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            let relative = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            collect_pass_entries(&entry.path(), &relative, entries)?;
        } else if file_type.is_file()
            && let Some(stem) = name.strip_suffix(ENTRY_SUFFIX)
            && !stem.is_empty()
        {
            entries.push(if prefix.is_empty() {
                stem.to_owned()
            } else {
                format!("{prefix}/{stem}")
            });
        }
    }
    Ok(())
}

/// `pass` secret provider.
#[derive(Debug, Clone)]
pub struct PassProvider {
    binary: String,
    /// Explicit password-store root; `None` resolves the environment default.
    store_dir: Option<PathBuf>,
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
            store_dir: None,
        }
    }

    /// Use a specific `pass` binary path (tests, or a non-`PATH` install).
    #[must_use]
    pub fn with_binary(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
            store_dir: None,
        }
    }

    /// Use a specific `pass` binary and password-store root.
    #[must_use]
    pub fn with_store_dir(binary: impl Into<String>, store_dir: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
            store_dir: Some(store_dir.into()),
        }
    }

    /// Binary this provider invokes.
    #[must_use]
    pub fn binary(&self) -> &str {
        &self.binary
    }

    /// Password-store root: the explicit override, `$PASSWORD_STORE_DIR`, or
    /// `$HOME/.password-store`.
    #[must_use]
    pub fn store_dir(&self) -> Option<PathBuf> {
        if let Some(dir) = &self.store_dir {
            return Some(dir.clone());
        }
        if let Some(dir) = std::env::var_os(STORE_DIR_ENV) {
            return Some(PathBuf::from(dir));
        }
        std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".password-store"))
    }

    /// List entry metadata from the password store without decrypting anything.
    ///
    /// The store directory is walked read-only for `*.gpg` files; the suffix is
    /// stripped to give the `pass` entry path. Hidden entries (`.git`,
    /// `.gpg-id`, ...) and symlinks are skipped, so a link cycle cannot loop and
    /// a link cannot escape the store.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when a store directory exists but cannot
    /// be read. A missing store is an empty catalog.
    pub fn list_items(&self) -> Result<Vec<SecretCatalogItem>, CoreError> {
        let Some(store) = self.store_dir() else {
            return Ok(Vec::new());
        };
        let mut entries = Vec::new();
        collect_pass_entries(&store, "", &mut entries)?;
        entries.sort();

        Ok(entries
            .into_iter()
            .map(|entry| SecretCatalogItem {
                scheme: "pass",
                vault: entry.rsplit_once('/').map(|(folder, _)| folder.to_owned()),
                name: entry.clone(),
                reference_base: entry,
            })
            .collect())
    }

    /// Probe the CLI: missing binary, or a working `pass version`.
    #[must_use]
    pub fn status(&self) -> ProviderStatus {
        let mut cmd = Command::new(&self.binary);
        cmd.arg("version");
        match run_with_timeout(&mut cmd, STATUS_TIMEOUT) {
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

        let mut cmd = Command::new(&self.binary);
        cmd.args(["show", "--", entry]);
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
    let payload = Zeroizing::new(String::from_utf8(stdout).map_err(|error| {
        let mut bytes = error.into_bytes();
        bytes.zeroize();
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
    fn lists_store_entries_without_decrypting_or_following_symlinks() {
        let temp = TempDir::new("pass-catalog");
        let store = temp.path().join("store");
        for dir in ["work/sub", ".git"] {
            std::fs::create_dir_all(store.join(dir)).expect("create store dir");
        }
        for (path, body) in [
            ("personal.gpg", "hunter2"),
            ("work/prod-ssh.gpg", "hunter2"),
            ("work/sub/deep.gpg", "hunter2"),
            ("work/notes.txt", "hunter2"),
            (".hidden.gpg", "hunter2"),
        ] {
            std::fs::write(store.join(path), body).expect("write store entry");
        }
        std::fs::write(store.join(".git/config"), "hunter2").expect("write git config");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&store, store.join("loop")).expect("create symlink loop");

        let provider = PassProvider::with_store_dir("pass", &store);
        assert_eq!(provider.binary(), "pass");
        assert_eq!(provider.store_dir(), Some(store.clone()));

        let items = provider.list_items().expect("catalog");
        assert_eq!(
            items,
            vec![
                SecretCatalogItem {
                    scheme: "pass",
                    vault: None,
                    name: "personal".to_owned(),
                    reference_base: "personal".to_owned(),
                },
                SecretCatalogItem {
                    scheme: "pass",
                    vault: Some("work".to_owned()),
                    name: "work/prod-ssh".to_owned(),
                    reference_base: "work/prod-ssh".to_owned(),
                },
                SecretCatalogItem {
                    scheme: "pass",
                    vault: Some("work/sub".to_owned()),
                    name: "work/sub/deep".to_owned(),
                    reference_base: "work/sub/deep".to_owned(),
                },
            ]
        );
        // Listing only walks filenames; no entry content is ever read.
        let rendered = format!("{items:?}");
        assert!(!rendered.contains("hunter2"));
        assert!(!rendered.contains(".gpg"));
        assert!(!rendered.contains("loop"));
    }

    #[test]
    fn missing_store_directory_lists_nothing() {
        let temp = TempDir::new("pass-catalog-missing");
        let provider = PassProvider::with_store_dir("pass", temp.path().join("absent"));
        assert!(provider.list_items().expect("catalog").is_empty());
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
