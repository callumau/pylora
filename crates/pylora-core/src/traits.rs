//! Cross-cutting traits implemented by the protocol, terminal, secret, and
//! discovery crates.

use std::collections::BTreeMap;

use std::fmt;

use crate::SecretString;

use crate::model::{
    CommandTrustApproval, ConnectionEntry, ProtocolKind, SecretRef, TrustedCommandKind,
    TrustedCommandRequest,
};
use crate::overlay::{OverlayError, VariableLayers};
use crate::validation::ValidationError;

/// Failure at a core trait boundary.
#[derive(Debug)]
pub enum CoreError {
    Validation(ValidationError),
    Overlay(OverlayError),
    UnsupportedSecretScheme {
        scheme: String,
    },
    SecretNotFound {
        reference: String,
    },
    Adapter(String),
    UntrustedCommandRequired {
        kind: TrustedCommandKind,
        digest: String,
    },
}

impl fmt::Display for CoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(error) => error.fmt(formatter),
            Self::Overlay(error) => error.fmt(formatter),
            Self::UnsupportedSecretScheme { scheme } => {
                write!(
                    formatter,
                    "secret provider for scheme '{scheme}' is not implemented"
                )
            }
            Self::SecretNotFound { reference } => {
                write!(
                    formatter,
                    "secret '{reference}' was not found by the provider"
                )
            }
            Self::Adapter(message) => write!(formatter, "adapter error: {message}"),
            Self::UntrustedCommandRequired { kind, digest } => {
                write!(
                    formatter,
                    "untrusted {kind} requires explicit approval (digest {digest})"
                )
            }
        }
    }
}

impl std::error::Error for CoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Validation(error) => error.source(),
            Self::Overlay(error) => error.source(),
            _ => None,
        }
    }
}

impl From<ValidationError> for CoreError {
    fn from(error: ValidationError) -> Self {
        Self::Validation(error)
    }
}

impl From<OverlayError> for CoreError {
    fn from(error: OverlayError) -> Self {
        Self::Overlay(error)
    }
}

/// Launch-time context carrying the vault identity and command trust approvals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchContext {
    /// Vault that owns the connection, bound into command approval digests.
    pub vault_id: crate::Uuid,
    /// Explicitly approved vault-defined command digests.
    pub command_trust: CommandTrustApproval,
}

impl Default for LaunchContext {
    fn default() -> Self {
        Self {
            vault_id: crate::Uuid::nil(),
            command_trust: CommandTrustApproval::default(),
        }
    }
}

impl LaunchContext {
    /// Context for `vault_id` with no commands approved.
    #[must_use]
    pub fn new(vault_id: crate::Uuid) -> Self {
        Self {
            vault_id,
            command_trust: CommandTrustApproval::new(),
        }
    }

    /// Replace the command trust policy.
    #[must_use]
    pub fn with_command_trust(mut self, trust: CommandTrustApproval) -> Self {
        self.command_trust = trust;
        self
    }

    /// Approve one exact trusted-command request.
    pub fn approve_command(&mut self, request: &TrustedCommandRequest) {
        self.command_trust.approve(request);
    }

    /// Approve the command currently stored on `connection` for `kind`.
    ///
    /// Returns `false` when the connection does not define that command.
    pub fn approve_connection_command(
        &mut self,
        connection: &ConnectionEntry,
        kind: TrustedCommandKind,
    ) -> bool {
        let Some(request) = TrustedCommandRequest::from_connection(self.vault_id, connection, kind)
        else {
            return false;
        };
        self.command_trust.approve(&request);
        true
    }

    /// Require explicit approval for `request`, or fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::UntrustedCommandRequired`] when the digest is not
    /// present in [`Self::command_trust`].
    pub fn require_command(&self, request: &TrustedCommandRequest) -> Result<(), CoreError> {
        if self.command_trust.is_approved(request) {
            Ok(())
        } else {
            Err(CoreError::UntrustedCommandRequired {
                kind: request.command_kind,
                digest: request.canonical_digest(),
            })
        }
    }
}

/// Resolves a [`SecretRef`] to a zeroizing secret handle.
///
/// Implementations never persist secrets, never implement `Display`, and never
/// expose plaintext through `Debug`.
pub trait SecretProvider {
    /// URI scheme handled by this provider (`op`, `keychain`, ...).
    fn scheme(&self) -> &'static str;

    /// Resolve `secret_ref` to secret material.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when the reference is unknown or the backing
    /// provider cannot be reached.
    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError>;
}

/// A shell-free process invocation: program plus argv array plus environment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaunchSpec {
    pub program: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
}

/// Builds a client [`LaunchSpec`] for one protocol.
pub trait ProtocolAdapter {
    /// Protocol handled by this adapter.
    fn protocol(&self) -> ProtocolKind;

    /// Validate `conn` and build the client argv array.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when template resolution or validation fails.
    fn build_launch_spec(
        &self,
        conn: &ConnectionEntry,
        layers: &VariableLayers,
    ) -> Result<LaunchSpec, CoreError>;

    /// Build a launch spec with launch-time trust context.
    ///
    /// Adapters that can execute vault-defined commands override this to
    /// enforce [`LaunchContext::command_trust`]; others delegate to
    /// [`Self::build_launch_spec`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when validation fails or an unapproved command is
    /// present.
    fn build_launch_spec_with_context(
        &self,
        conn: &ConnectionEntry,
        layers: &VariableLayers,
        context: &LaunchContext,
    ) -> Result<LaunchSpec, CoreError> {
        let _ = context;
        self.build_launch_spec(conn, layers)
    }
}

/// Wraps an inner [`LaunchSpec`] in an external terminal emulator.
pub trait TerminalAdapter {
    /// Terminal binary/identifier (e.g. `ghostty`).
    fn name(&self) -> &'static str;

    /// Wrap `inner` so the terminal runs it directly (no shell).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when the terminal cannot express the command.
    fn wrap_command(
        &self,
        inner: &LaunchSpec,
        title: Option<&str>,
    ) -> Result<LaunchSpec, CoreError>;
}

/// A candidate connection found by a [`DeviceDiscovery`] source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredDevice {
    pub id: String,
    pub label: String,
    pub protocol: ProtocolKind,
    pub endpoint: String,
    pub source: String,
}

/// Enumerates reachable devices into candidate connections.
pub trait DeviceDiscovery {
    /// Discovery source name (e.g. `ssh-config`).
    fn name(&self) -> &'static str;

    /// Return all devices currently discoverable by this source.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when the underlying source cannot be read.
    fn discover(&self) -> Result<Vec<DiscoveredDevice>, CoreError>;
}
