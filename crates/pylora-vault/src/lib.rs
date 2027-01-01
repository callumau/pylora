//! Git-backed vault storage: canonical JSON serialization, authenticated data
//! (AAD) binding, and hybrid post-quantum encryption for vault files.
//!
//! This crate owns the on-disk vault format and the VMK key hierarchy. Every
//! operation is headless-testable and secrets stay in zeroizing wrappers.

pub mod aad;
pub mod canonical;
pub mod crypto;
pub mod notifications;
pub mod overlay_store;
pub mod personal_identities;
pub mod repo;
pub mod transfer;
pub mod update_manifest;

use std::path::PathBuf;

use thiserror::Error;

/// Failure from vault serialization, path validation, or cryptography.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault entity serialization failed: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("vault path must not be empty")]
    EmptyPath,
    #[error("vault path must be relative, without a leading '/'")]
    AbsolutePath,
    #[error("vault path must use '/' separators only")]
    BackslashInPath,
    #[error("vault path must not contain NUL bytes")]
    NullByteInPath,
    #[error("vault path must not contain '..' traversal segments")]
    PathTraversal,
    #[error("vault file authentication failed")]
    AuthenticationFailed,
    #[error("invalid encrypted envelope: {0}")]
    InvalidEnvelope(&'static str),
    #[error("invalid cryptographic key material: {0}")]
    InvalidKeyMaterial(&'static str),
    #[error("insecure cryptographic parameters: {0}")]
    InsecureParameters(&'static str),
    #[error("signature verification failed")]
    SignatureVerificationFailed,
    #[error("key derivation failed")]
    KeyDerivation,
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("signing failed")]
    SigningFailed,
    #[error("base64 decoding failed: {0}")]
    Base64(#[from] pylora_core::base64::Base64DecodeError),
    #[error("filesystem error: {0}")]
    Io(String),
    #[error("local overlay root is inside the vault working tree: {}", .0.display())]
    OverlayInsideVault(PathBuf),
    #[error("system random number generator failed: {0}")]
    Random(#[from] getrandom::Error),
    #[error("vault is locked: unlock it before reading or writing encrypted entities")]
    VaultLocked,
    #[error("vault is already encrypted")]
    AlreadyEncrypted,
    #[error("vault is not encrypted")]
    NotEncrypted,
    #[error("vault password must not be empty")]
    EmptyPassword,
    #[error("vault keyring is missing or has no matching wrap block")]
    MissingKeyring,
    #[error(
        "encryption downgrade detected: encrypted vault artifacts exist while vault.json has encrypted=false"
    )]
    EncryptionDowngrade,
    #[error("plaintext entity file found in encrypted vault: {0}")]
    PlaintextInEncryptedVault(String),
    #[error("vault entity validation failed: {0}")]
    Validation(#[from] pylora_core::ValidationError),
    #[error("vault transfer failed: {0}")]
    Transfer(String),
    #[error("symlinked vault path is not allowed: {}", .0.display())]
    SymlinkNotAllowed(PathBuf),
    #[error("vault registry conflict: {0}")]
    VaultRegistryConflict(String),
    #[error("unsupported vault schema version {found} (supported: 1..={supported})")]
    UnsupportedSchemaVersion { found: u32, supported: u32 },
    #[error("invalid vault manifest signature: {0}")]
    InvalidManifestSignature(String),
    #[error(
        "vault manifest is signed; update it with save_manifest_and_resign so the signature stays valid"
    )]
    ManifestSignedResignRequired,
    #[error("vault recipient not found: {0}")]
    RecipientNotFound(String),
    #[error("refusing to remove the last unlock mechanism from the vault")]
    LastUnlockMechanism,
    #[error("rotating the VMK while a password wrap exists requires the vault password")]
    RotationRequiresPassword,
}

pub use aad::build_file_aad;
pub use canonical::to_canonical_json;
pub use crypto::{
    HybridSigningPublicKey, ManifestSignatureFile, sign_trusted_command, verify_trusted_command,
};
pub use notifications::{
    MAX_NOTIFICATIONS, NotificationEntry, NotificationStore, NotificationTone,
};
pub use overlay_store::{
    GitAuthConfig, IdentityLocalOverride, LocalOverlay, OverlayStore, ResolvedIdentity, VaultPin,
    VaultRegistry, resolve_identity, resolve_identity_with_personal,
};
pub use personal_identities::PersonalIdentityStore;
pub use repo::{
    ManifestSignatureStatus, RecipientInfo, SUPPORTED_SCHEMA_VERSION, VaultCatalog, VaultKeyring,
    VaultRepository,
};
pub use transfer::{
    ExportBundle, ExportConnection, ExportFolder, ImportReport, export_to_csv, export_to_json,
    import_into_vault, parse_import_csv, parse_import_json,
};
pub use update_manifest::{
    ChangelogEntry, DEFAULT_ALLOWED_DOWNLOAD_PREFIX, DOMAIN_UPDATE_MANIFEST, PlatformArtifact,
    SemVer, UPDATE_MANIFEST_SCHEMA_VERSION, UPDATE_MANIFEST_SIG_FORMAT_VERSION, UpdateChannel,
    UpdateManifest, UpdateManifestError, UpdateManifestSignatureFile, build_tauri_latest_json,
    cumulative_changelog, parse_changelog_md, sha3_256_hex, sign_update_manifest,
    verify_artifact_bytes, verify_update_manifest,
};
