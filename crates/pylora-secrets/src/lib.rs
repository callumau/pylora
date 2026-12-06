//! Secret provider implementations.
//!
//! Pylora has no password database: providers resolve
//! [`pylora_core::SecretRef`] URIs to zeroizing [`SecretString`] handles from
//! 1Password, an OS keychain, or the SSH agent. Plaintext is never logged,
//! formatted, or serialized.

use std::collections::BTreeMap;
use std::fmt;

use pylora_core::{CoreError, SecretProvider, SecretRef};
use secrecy::SecretString;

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

/// Stub for the 1Password `op` CLI provider (V1).
#[derive(Debug, Clone, Copy, Default)]
pub struct OnePasswordProvider;

impl SecretProvider for OnePasswordProvider {
    fn scheme(&self) -> &'static str {
        "op"
    }

    fn resolve(&self, _secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        Err(CoreError::Adapter(
            "1Password provider is not wired up yet".to_owned(),
        ))
    }
}

/// Stub for the OS keychain provider (V1).
#[derive(Debug, Clone, Copy, Default)]
pub struct KeychainProvider;

impl SecretProvider for KeychainProvider {
    fn scheme(&self) -> &'static str {
        "keychain"
    }

    fn resolve(&self, _secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        Err(CoreError::Adapter(
            "OS keychain provider is not wired up yet".to_owned(),
        ))
    }
}

/// Stub for the SSH agent provider (V1).
#[derive(Debug, Clone, Copy, Default)]
pub struct SshAgentProvider;

impl SecretProvider for SshAgentProvider {
    fn scheme(&self) -> &'static str {
        "ssh-agent"
    }

    fn resolve(&self, _secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        Err(CoreError::Adapter(
            "SSH agent provider is not wired up yet".to_owned(),
        ))
    }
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
    fn stubs_advertise_their_scheme() {
        assert_eq!(OnePasswordProvider.scheme(), "op");
        assert_eq!(KeychainProvider.scheme(), "keychain");
        assert_eq!(SshAgentProvider.scheme(), "ssh-agent");
        assert_eq!(MemoryMockProvider::new().scheme(), "memory");
    }
}
