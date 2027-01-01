//! Scheme-dispatching secret provider.
//!
//! Vault entries carry references of several schemes; the launch path registers
//! one provider per scheme here and asks once. `var://` references are rejected
//! outright: they must be resolved through [`pylora_core::VariableLayers`]
//! before any provider is consulted, so a local binding can never be mistaken
//! for a stored secret.

use std::collections::BTreeMap;
use std::fmt;

use pylora_core::SecretString;
use pylora_core::{CoreError, SecretProvider, SecretRef};

use crate::{
    BitwardenProvider, DashlaneProvider, DopplerProvider, InfisicalProvider, KeePassXcProvider,
    KeeperProvider, KeychainProvider, OnePasswordProvider, PassProvider, ProtonPassProvider,
    SshAgentProvider,
};

/// Routes each [`SecretRef`] to the provider registered for its scheme.
#[derive(Default)]
pub struct CompositeSecretProvider {
    providers: BTreeMap<&'static str, Box<dyn SecretProvider>>,
}

impl CompositeSecretProvider {
    /// Create an empty dispatcher (every lookup fails as unsupported).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Dispatcher over every built-in backend: 1Password, Bitwarden,
    /// KeePassXC, `pass`, Keeper, Proton Pass, Dashlane, Doppler, Infisical,
    /// the OS keychain, and the SSH agent.
    #[must_use]
    pub fn with_standard_providers() -> Self {
        Self::new()
            .with(Box::new(OnePasswordProvider::default()))
            .with(Box::new(BitwardenProvider::default()))
            .with(Box::new(KeePassXcProvider::default()))
            .with(Box::new(PassProvider::default()))
            .with(Box::new(KeeperProvider::default()))
            .with(Box::new(ProtonPassProvider::default()))
            .with(Box::new(DashlaneProvider::default()))
            .with(Box::new(DopplerProvider::default()))
            .with(Box::new(InfisicalProvider::default()))
            .with(Box::new(KeychainProvider::default()))
            .with(Box::new(SshAgentProvider::default()))
    }

    /// Builder form of [`Self::register`].
    #[must_use]
    pub fn with(mut self, provider: Box<dyn SecretProvider>) -> Self {
        self.register(provider);
        self
    }

    /// Register `provider` under its own [`SecretProvider::scheme`].
    ///
    /// A later registration for the same scheme replaces the earlier one.
    pub fn register(&mut self, provider: Box<dyn SecretProvider>) {
        self.providers.insert(provider.scheme(), provider);
    }

    /// Schemes with a registered provider.
    #[must_use]
    pub fn schemes(&self) -> Vec<&'static str> {
        self.providers.keys().copied().collect()
    }
}

impl fmt::Debug for CompositeSecretProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CompositeSecretProvider")
            .field("schemes", &self.schemes())
            .finish()
    }
}

impl SecretProvider for CompositeSecretProvider {
    fn scheme(&self) -> &'static str {
        "composite"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        if let SecretRef::Variable(name) = secret_ref {
            return Err(CoreError::Adapter(format!(
                "variable reference 'var://{name}' must be resolved through VariableLayers before secret lookup"
            )));
        }

        let scheme = secret_ref.scheme();
        self.providers
            .get(scheme)
            .ok_or_else(|| CoreError::UnsupportedSecretScheme {
                scheme: scheme.to_owned(),
            })?
            .resolve(secret_ref)
    }
}

#[cfg(test)]
mod tests {
    use pylora_core::{ExposeSecret, SecretString};

    use super::*;

    struct StubProvider {
        scheme: &'static str,
        secret: SecretString,
    }

    impl SecretProvider for StubProvider {
        fn scheme(&self) -> &'static str {
            self.scheme
        }

        fn resolve(&self, _secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
            Ok(self.secret.clone())
        }
    }

    fn stub(scheme: &'static str, secret: &str) -> Box<StubProvider> {
        Box::new(StubProvider {
            scheme,
            secret: SecretString::from(secret.to_owned()),
        })
    }

    #[test]
    fn standard_providers_cover_every_scheme() {
        let composite = CompositeSecretProvider::with_standard_providers();
        assert_eq!(
            composite.schemes(),
            [
                "bw",
                "dashlane",
                "doppler",
                "infisical",
                "keepassxc",
                "keeper",
                "keychain",
                "op",
                "pass",
                "protonpass",
                "ssh-agent",
            ]
        );
        assert!(!format!("{composite:?}").contains("password"));
    }

    #[test]
    fn routes_each_scheme_to_its_provider() {
        let composite = CompositeSecretProvider::new()
            .with(stub("op", "op-secret"))
            .with(stub("keychain", "keychain-secret"))
            .with(stub("ssh-agent", "ssh-agent-secret"));

        assert_eq!(composite.schemes(), ["keychain", "op", "ssh-agent"]);
        assert!(!format!("{composite:?}").contains("secret"));

        for (raw, expected) in [
            ("op://vault/item/password", "op-secret"),
            ("keychain://pylora/prod-db", "keychain-secret"),
            ("ssh-agent://id_ed25519_work", "ssh-agent-secret"),
        ] {
            let reference = SecretRef::parse(raw).expect("parse ref");
            let resolved = composite.resolve(&reference).expect("resolve");
            assert_eq!(resolved.expose_secret(), expected, "{raw}");
        }
    }

    #[test]
    fn rejects_variable_references_with_an_explicit_hint() {
        let reference = SecretRef::parse("var://user.prod_ssh_user").expect("parse ref");
        let error = CompositeSecretProvider::new()
            .with(stub("op", "op-secret"))
            .resolve(&reference)
            .expect_err("variables are not secrets");
        assert!(
            matches!(&error, CoreError::Adapter(message) if message.contains("VariableLayers")),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn rejects_unregistered_schemes() {
        let reference = SecretRef::parse("keychain://pylora/prod-db").expect("parse ref");
        let error = CompositeSecretProvider::new()
            .with(stub("op", "op-secret"))
            .resolve(&reference)
            .expect_err("no keychain provider");
        assert!(matches!(
            error,
            CoreError::UnsupportedSecretScheme { scheme } if scheme == "keychain"
        ));
    }
}
