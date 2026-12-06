//! Cross-cutting traits implemented by the protocol, terminal, secret, and
//! discovery crates.

use std::collections::BTreeMap;

use secrecy::SecretString;
use thiserror::Error;

use crate::model::{ConnectionEntry, ProtocolKind, SecretRef};
use crate::overlay::{OverlayError, VariableLayers};
use crate::validation::ValidationError;

/// Failure at a core trait boundary.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error(transparent)]
    Validation(#[from] ValidationError),
    #[error(transparent)]
    Overlay(#[from] OverlayError),
    #[error("secret provider for scheme '{scheme}' is not implemented")]
    UnsupportedSecretScheme { scheme: String },
    #[error("secret '{reference}' was not found by the provider")]
    SecretNotFound { reference: String },
    #[error("adapter error: {0}")]
    Adapter(String),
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
