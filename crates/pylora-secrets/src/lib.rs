//! Secret provider implementations.
//!
//! Pylora has no password database: providers resolve
//! [`pylora_core::SecretRef`] URIs to zeroizing [`SecretString`] handles from
//! 1Password, Bitwarden, KeePassXC, `pass`, the OS keychain, or the SSH agent.
//! Plaintext is never logged, formatted, or serialized.
//!
//! Every provider spawns its backing CLI through `Command` argv arrays with
//! stdin detached; no shell is involved, and secret values only ever travel
//! through pipes, never through `argv` or the environment.

mod bitwarden;
mod composite;
mod keepassxc;
mod keychain;
mod onepassword;
mod pass;
mod ssh_agent;
#[cfg(all(test, unix))]
mod test_support;

use std::collections::BTreeMap;
use std::fmt;

use pylora_core::{CoreError, SecretProvider, SecretRef};
use secrecy::SecretString;
use secrecy::zeroize::Zeroizing;

pub use bitwarden::BitwardenProvider;
pub use composite::CompositeSecretProvider;
pub use keepassxc::KeePassXcProvider;
pub use keychain::KeychainProvider;
pub use onepassword::OnePasswordProvider;
pub use pass::PassProvider;
pub use ssh_agent::SshAgentProvider;

/// Non-secret metadata for one item discoverable in a password manager.
///
/// Catalog listings never carry secret material: providers return only names
/// and references, so a picker can render them without touching a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretCatalogItem {
    /// Provider scheme (`"op"`, `"bw"`, `"pass"`, `"ssh-agent"`, etc.).
    pub scheme: &'static str,
    /// Optional vault / folder / group label (e.g. 1Password vault name).
    pub vault: Option<String>,
    /// Human-readable item name/title.
    pub name: String,
    /// Base path before the attribute suffix (e.g. `"Private/Prod Bastion"` for `op`,
    /// `"Prod Bastion"` for `bw`, `"work/prod-ssh"` for `pass`).
    pub reference_base: String,
}

/// Health of an external secret-provider backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderStatus {
    /// The backend is reachable and unlocked.
    Connected {
        /// Human-readable detail safe to show in the UI (never a secret).
        detail: String,
    },
    /// The backend exists but needs the user to unlock or sign in first.
    Locked,
    /// The provider's CLI binary is not installed.
    CliMissing {
        /// Binary name that was looked up on `PATH`.
        binary: String,
    },
    /// The backend is installed but unusable right now.
    Unavailable(String),
}

/// In-memory provider for tests and headless wiring.
///
/// The `Debug` impl reports only a count, never secret values.
#[derive(Default)]
pub struct MemoryMockProvider {
    entries: BTreeMap<String, SecretString>,
}

impl MemoryMockProvider {
    /// Create an empty provider.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind `value` to the URI form of `secret_ref`.
    pub fn insert(&mut self, secret_ref: SecretRef, value: SecretString) {
        self.entries.insert(secret_ref.as_uri(), value);
    }
}

impl fmt::Debug for MemoryMockProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MemoryMockProvider")
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

impl SecretProvider for MemoryMockProvider {
    fn scheme(&self) -> &'static str {
        "memory"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        let reference = secret_ref.as_uri();
        self.entries
            .get(&reference)
            .cloned()
            .ok_or(CoreError::SecretNotFound { reference })
    }
}

/// Wrap CLI stdout in a [`SecretString`], stripping the trailing line break.
///
/// The intermediate buffer is zeroized on drop, invalid UTF-8 is reported
/// without echoing any of the captured bytes, and an empty value is an error
/// rather than a silent empty password.
pub(crate) fn secret_from_stdout(stdout: Vec<u8>) -> Result<SecretString, CoreError> {
    let mut payload =
        Zeroizing::new(String::from_utf8(stdout).map_err(|_| {
            CoreError::Adapter("secret provider returned non-UTF-8 output".to_owned())
        })?);
    let trimmed = payload.trim_end_matches(['\r', '\n']).len();
    payload.truncate(trimmed);
    if payload.is_empty() {
        return Err(CoreError::Adapter(
            "secret provider returned an empty value".to_owned(),
        ));
    }
    Ok(SecretString::from(payload.as_str()))
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    fn secret(value: &str) -> SecretString {
        SecretString::from(value.to_owned())
    }

    #[test]
    fn resolves_op_reference_without_exposing_plaintext_in_debug() {
        let reference = SecretRef::parse("op://vault/item/password").expect("parse ref");
        let mut provider = MemoryMockProvider::new();
        provider.insert(reference.clone(), secret("hunter2"));

        let resolved = provider.resolve(&reference).expect("resolve");
        assert_eq!(resolved.expose_secret(), "hunter2");
        assert!(!format!("{resolved:?}").contains("hunter2"));
        assert!(!format!("{provider:?}").contains("hunter2"));
    }

    #[test]
    fn reports_unknown_reference() {
        let reference = SecretRef::parse("op://vault/missing").expect("parse ref");
        let error = MemoryMockProvider::new()
            .resolve(&reference)
            .expect_err("missing secret");
        assert!(matches!(error, CoreError::SecretNotFound { .. }));
    }

    #[test]
    fn providers_advertise_their_scheme() {
        assert_eq!(OnePasswordProvider::default().scheme(), "op");
        assert_eq!(KeychainProvider::default().scheme(), "keychain");
        assert_eq!(SshAgentProvider::default().scheme(), "ssh-agent");
        assert_eq!(BitwardenProvider::default().scheme(), "bw");
        assert_eq!(KeePassXcProvider::default().scheme(), "keepassxc");
        assert_eq!(PassProvider::default().scheme(), "pass");
        assert_eq!(CompositeSecretProvider::new().scheme(), "composite");
        assert_eq!(MemoryMockProvider::new().scheme(), "memory");
    }

    #[test]
    fn trims_one_trailing_line_break_from_stdout() {
        let resolved = secret_from_stdout(b"hunter2\n".to_vec()).expect("secret");
        assert_eq!(resolved.expose_secret(), "hunter2");
        assert!(!format!("{resolved:?}").contains("hunter2"));
    }

    #[test]
    fn rejects_empty_or_non_utf8_stdout() {
        assert!(secret_from_stdout(Vec::new()).is_err());
        assert!(secret_from_stdout(vec![0xff, 0xfe]).is_err());
    }
}
