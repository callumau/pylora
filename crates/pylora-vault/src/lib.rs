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

use std::fmt;
use std::path::PathBuf;

/// Failure from vault serialization, path validation, or cryptography.
#[derive(Debug)]
pub enum VaultError {
    Serialize(serde_json::Error),
    EmptyPath,
    AbsolutePath,
    BackslashInPath,
    NullByteInPath,
    PathTraversal,
    AuthenticationFailed,
    InvalidEnvelope(&'static str),
    InvalidKeyMaterial(&'static str),
    InsecureParameters(&'static str),
    SignatureVerificationFailed,
    KeyDerivation,
    EncryptionFailed,
    SigningFailed,
    Base64(pylora_core::base64::Base64DecodeError),
    Io(String),
    OverlayInsideVault(PathBuf),
    Random(getrandom::Error),
    VaultLocked,
    AlreadyEncrypted,
    NotEncrypted,
    EmptyPassword,
    MissingKeyring,
    EncryptionDowngrade,
    PlaintextInEncryptedVault(String),
    Validation(pylora_core::ValidationError),
    Transfer(String),
    SymlinkNotAllowed(PathBuf),
    VaultRegistryConflict(String),
    UnsupportedSchemaVersion { found: u32, supported: u32 },
    InvalidManifestSignature(String),
    ManifestSignedResignRequired,
    RecipientNotFound(String),
    LastUnlockMechanism,
    RotationRequiresPassword,
}

impl fmt::Display for VaultError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Serialize(error) => {
                write!(formatter, "vault entity serialization failed: {error}")
            }
            Self::EmptyPath => write!(formatter, "vault path must not be empty"),
            Self::AbsolutePath => {
                write!(
                    formatter,
                    "vault path must be relative, without a leading '/'"
                )
            }
            Self::BackslashInPath => write!(formatter, "vault path must use '/' separators only"),
            Self::NullByteInPath => write!(formatter, "vault path must not contain NUL bytes"),
            Self::PathTraversal => {
                write!(
                    formatter,
                    "vault path must not contain '..' traversal segments"
                )
            }
            Self::AuthenticationFailed => write!(formatter, "vault file authentication failed"),
            Self::InvalidEnvelope(reason) => {
                write!(formatter, "invalid encrypted envelope: {reason}")
            }
            Self::InvalidKeyMaterial(reason) => {
                write!(formatter, "invalid cryptographic key material: {reason}")
            }
            Self::InsecureParameters(reason) => {
                write!(formatter, "insecure cryptographic parameters: {reason}")
            }
            Self::SignatureVerificationFailed => {
                write!(formatter, "signature verification failed")
            }
            Self::KeyDerivation => write!(formatter, "key derivation failed"),
            Self::EncryptionFailed => write!(formatter, "encryption failed"),
            Self::SigningFailed => write!(formatter, "signing failed"),
            Self::Base64(error) => write!(formatter, "base64 decoding failed: {error}"),
            Self::Io(message) => write!(formatter, "filesystem error: {message}"),
            Self::OverlayInsideVault(path) => write!(
                formatter,
                "local overlay root is inside the vault working tree: {}",
                path.display()
            ),
            Self::Random(error) => {
                write!(formatter, "system random number generator failed: {error}")
            }
            Self::VaultLocked => write!(
                formatter,
                "vault is locked: unlock it before reading or writing encrypted entities"
            ),
            Self::AlreadyEncrypted => write!(formatter, "vault is already encrypted"),
            Self::NotEncrypted => write!(formatter, "vault is not encrypted"),
            Self::EmptyPassword => write!(formatter, "vault password must not be empty"),
            Self::MissingKeyring => {
                write!(
                    formatter,
                    "vault keyring is missing or has no matching wrap block"
                )
            }
            Self::EncryptionDowngrade => write!(
                formatter,
                "encryption downgrade detected: encrypted vault artifacts exist while vault.json has encrypted=false"
            ),
            Self::PlaintextInEncryptedVault(path) => write!(
                formatter,
                "plaintext entity file found in encrypted vault: {path}"
            ),
            Self::Validation(error) => {
                write!(formatter, "vault entity validation failed: {error}")
            }
            Self::Transfer(message) => write!(formatter, "vault transfer failed: {message}"),
            Self::SymlinkNotAllowed(path) => write!(
                formatter,
                "symlinked vault path is not allowed: {}",
                path.display()
            ),
            Self::VaultRegistryConflict(message) => {
                write!(formatter, "vault registry conflict: {message}")
            }
            Self::UnsupportedSchemaVersion { found, supported } => write!(
                formatter,
                "unsupported vault schema version {found} (supported: 1..={supported})"
            ),
            Self::InvalidManifestSignature(message) => {
                write!(formatter, "invalid vault manifest signature: {message}")
            }
            Self::ManifestSignedResignRequired => write!(
                formatter,
                "vault manifest is signed; update it with save_manifest_and_resign so the signature stays valid"
            ),
            Self::RecipientNotFound(name) => write!(formatter, "vault recipient not found: {name}"),
            Self::LastUnlockMechanism => {
                write!(
                    formatter,
                    "refusing to remove the last unlock mechanism from the vault"
                )
            }
            Self::RotationRequiresPassword => write!(
                formatter,
                "rotating the VMK while a password wrap exists requires the vault password"
            ),
        }
    }
}

impl std::error::Error for VaultError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Serialize(error) => Some(error),
            Self::Base64(error) => Some(error),
            Self::Random(error) => Some(error),
            Self::Validation(error) => Some(error),
            _ => None,
        }
    }
}

impl From<serde_json::Error> for VaultError {
    fn from(error: serde_json::Error) -> Self {
        Self::Serialize(error)
    }
}

impl From<pylora_core::base64::Base64DecodeError> for VaultError {
    fn from(error: pylora_core::base64::Base64DecodeError) -> Self {
        Self::Base64(error)
    }
}

impl From<getrandom::Error> for VaultError {
    fn from(error: getrandom::Error) -> Self {
        Self::Random(error)
    }
}

impl From<pylora_core::ValidationError> for VaultError {
    fn from(error: pylora_core::ValidationError) -> Self {
        Self::Validation(error)
    }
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
    ApprovedSecretHosts, GitAuthConfig, IdentityLocalOverride, LocalOverlay, OverlayStore,
    ResolvedIdentity, VaultPin, VaultRegistry, canonical_vault_root_str,
    default_approved_secret_hosts_path, resolve_identity, resolve_identity_with_personal,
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
