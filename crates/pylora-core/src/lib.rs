//! UI-agnostic domain core for Pylora.
//!
//! This crate holds the vault data model, layered variable resolution,
//! injection-safe validation, and every cross-cutting trait
//! ([`SecretProvider`], [`ProtocolAdapter`], [`TerminalAdapter`],
//! [`DeviceDiscovery`]). It performs no I/O and depends on no UI, network,
//! filesystem, or OS-specific library.

pub mod model;
pub mod overlay;
pub mod traits;
pub mod validation;

pub use model::{
    AuthMethod, ConnectionEntry, FieldValue, FolderEntry, GitSyncMode, IdentityAuthMethod,
    IdentityEntry, ProtocolKind, SecretRef, VaultManifest, default_git_auto_pull_mins,
};
pub use overlay::{OverlayError, VariableLayers, resolve_template};
pub use traits::{
    CoreError, DeviceDiscovery, DiscoveredDevice, LaunchSpec, ProtocolAdapter, SecretProvider,
    TerminalAdapter,
};
pub use validation::{
    ValidationError, validate_hostname, validate_identity_custom_field, validate_identity_file,
    validate_jump_host, validate_username,
};
