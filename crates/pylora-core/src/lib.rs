//! UI-agnostic domain core for Pylora.
//!
//! This crate holds the vault data model, layered variable resolution,
//! injection-safe validation, and every cross-cutting trait
//! ([`SecretProvider`], [`ProtocolAdapter`], [`TerminalAdapter`],
//! [`DeviceDiscovery`]). It performs no I/O and depends on no UI, network,
//! filesystem, or OS-specific library.

pub mod base64;
pub mod model;
pub mod overlay;
pub mod secret;
pub mod traits;
pub mod uuid;
pub mod validation;

pub use model::{
    AuthMethod, CommandTrustApproval, CommandTrustPolicy, ConnectionEntry, FieldValue, FolderEntry,
    GitSyncMode, IdentityAuthMethod, IdentityEntry, ProtocolKind, RdpClientKind, SecretRef,
    SerialConfig, SerialFlowControl, SerialParity, SshTunnel, TrustedCommandKind,
    TrustedCommandRequest, TunnelKind, VaultManifest, canonical_command_digest,
    canonical_command_payload, default_git_auto_pull_mins, resolved_command_payload,
};
pub use overlay::{OverlayError, VariableLayers, resolve_template};
pub use secret::{ExposeSecret, SecretString};
pub use traits::{
    CoreError, DeviceDiscovery, DiscoveredDevice, LaunchContext, LaunchSpec, ProtocolAdapter,
    SecretProvider, TerminalAdapter,
};
pub use uuid::{Uuid, UuidParseError};
pub use validation::{
    ValidationError, validate_hostname, validate_identity_custom_field, validate_identity_file,
    validate_jump_host, validate_serial_config, validate_serial_device, validate_ssh_tunnel,
    validate_username,
};
