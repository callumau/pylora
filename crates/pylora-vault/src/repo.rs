//! Real on-disk vault repository: one entity per canonical JSON file.
//!
//! The layout follows ADR-0002: `vault.json` holds the manifest, each folder
//! lives in `folders/<uuid>.json` (or `.enc`) and each connection in
//! `connections/<uuid>.json` (or `.enc`). When the vault is encrypted, every
//! entity file is an [`EncryptedFileEnvelope`] whose AAD binds the exact
//! vault-relative path, so swapping files at rest is detected on load.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use pylora_core::Uuid;
use pylora_core::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use pylora_core::{
    ConnectionEntry, FolderEntry, IdentityEntry, VaultManifest, validate_identity_custom_field,
};

pub use crate::crypto::ManifestSignatureFile;
use crate::crypto::wrapped_recipient_fingerprint;
use crate::crypto::{
    Argon2Params, DOMAIN_VAULT_MANIFEST, EncryptedFileEnvelope, HybridKemKeypair,
    HybridKemPublicKey, HybridSigningKeypair, HybridWrappedVmk, MANIFEST_SIGNATURE_FORMAT_VERSION,
    PasswordWrappedVmk, VaultMasterKey, compute_vmk_verifier, open_file, recipient_key_fingerprint,
    seal_file, sign_hybrid, unix_timestamp_seconds, unwrap_vmk_for_recipient,
    unwrap_vmk_with_password, verify_hybrid, verifying_key_fingerprint, wrap_vmk_for_recipient,
    wrap_vmk_with_password,
};
use crate::{VaultError, to_canonical_json};

/// Schema version understood by this crate.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;
/// Persisted manifest dual-signature envelope filename.
pub const MANIFEST_SIGNATURE_FILE: &str = "vault.manifest.sig";
const MANIFEST_FILE: &str = "vault.json";
const KEYRING_FILE: &str = "vault.key.json";
const FOLDERS_DIR: &str = "folders";
const CONNECTIONS_DIR: &str = "connections";
const IDENTITIES_DIR: &str = "identities";

/// Maximum size of one vault manifest, keyring, signature or entity file.
pub const MAX_VAULT_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Read a vault file into memory, rejecting files larger than `max_bytes`.
///
/// Reads at most `max_bytes + 1` bytes so an oversized file fails without
/// allocating its full contents.
///
/// # Errors
///
/// Returns the underlying [`std::io::Error`], including a synthetic
/// `InvalidData` error when the file exceeds `max_bytes` or is not UTF-8.
pub fn read_to_string_bounded(path: &Path, max_bytes: usize) -> std::io::Result<String> {
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("file exceeds maximum size of {max_bytes} bytes"),
        ));
    }
    String::from_utf8(bytes).map_err(|error| std::io::Error::new(ErrorKind::InvalidData, error))
}

/// Public VMK wrapping material stored in `vault.key.json` when encrypted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultKeyring {
    /// VMK wrapped by the vault password (vault password mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_wrap: Option<PasswordWrappedVmk>,
    /// VMK wrapped to each team recipient (multi-recipient PQC mode).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recipient_wraps: Vec<HybridWrappedVmk>,
    /// Public HKDF-SHA3-256 verifier tag for a cached VMK handle
    /// (`HKDF(vmk, vault_id || "pylora-vmk-verifier-v1")`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmk_verifier: Option<String>,
}

/// Public metadata describing one enrolled team recipient.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientInfo {
    /// Stable recipient identifier.
    pub recipient_id: String,
    /// Human-readable label (defaults to the recipient ID).
    pub label: String,
    /// Lowercase-hex fingerprint of the recipient's hybrid public key.
    pub key_fingerprint: String,
    /// Unix timestamp (seconds) when the recipient was enrolled.
    pub created_at: u64,
}

/// Result of checking the persisted `vault.manifest.sig` envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestSignatureStatus {
    /// No `vault.manifest.sig` envelope is present.
    Unsigned,
    /// The hybrid ML-DSA-87 + Ed25519 signature verified against `vault.json`
    /// and matches the locally pinned signer fingerprint.
    Verified {
        /// Signer ID recorded in the verified envelope.
        signer_id: String,
        /// Fingerprint of the signer's hybrid public key.
        public_key_fingerprint: String,
    },
    /// The hybrid ML-DSA-87 + Ed25519 signature verified against `vault.json`,
    /// but no local pin was available to authenticate the signer identity.
    VerifiedUnpinned {
        /// Signer ID recorded in the verified envelope.
        signer_id: String,
        /// Fingerprint of the signer's hybrid public key.
        public_key_fingerprint: String,
    },
}

/// Everything a vault currently holds, loaded from disk.
#[derive(Debug, Clone, PartialEq)]
pub struct VaultCatalog {
    /// Vault manifest read from `vault.json`.
    pub manifest: VaultManifest,
    /// Folders sorted by `(name, id)`.
    pub folders: Vec<FolderEntry>,
    /// Connections sorted by `(name, id)`.
    pub connections: Vec<ConnectionEntry>,
    /// Shared identities sorted by `(name, id)`.
    pub identities: Vec<IdentityEntry>,
}

/// On-disk vault rooted at a Git working tree.
pub struct VaultRepository {
    root: PathBuf,
    manifest: VaultManifest,
    keyring: Option<VaultKeyring>,
    manifest_signature_status: ManifestSignatureStatus,
    unlocked_vmk: Mutex<Option<VaultMasterKey>>,
}

impl std::fmt::Debug for VaultRepository {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultRepository")
            .field("root", &self.root)
            .field("manifest", &self.manifest)
            .field("keyring", &self.keyring)
            .field("manifest_signature_status", &self.manifest_signature_status)
            .field("unlocked", &self.has_unlocked_vmk())
            .finish()
    }
}

impl Clone for VaultRepository {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
            manifest: self.manifest.clone(),
            keyring: self.keyring.clone(),
            manifest_signature_status: self.manifest_signature_status.clone(),
            unlocked_vmk: Mutex::new(self.stored_unlocked_vmk()),
        }
    }
}

impl VaultRepository {
    /// Create a new plaintext vault and return its handle.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Io`] when the directories or manifest cannot be
    /// written, and [`VaultError::Serialize`] when the manifest cannot be
    /// serialized.
    pub fn init_plaintext(
        root: impl Into<PathBuf>,
        name: impl Into<String>,
    ) -> Result<Self, VaultError> {
        let repository = Self {
            root: root.into(),
            manifest: VaultManifest {
                vault_id: Uuid::new_v4(),
                name: name.into(),
                schema_version: SUPPORTED_SCHEMA_VERSION,
                encrypted: false,
                git_sync_mode: pylora_core::GitSyncMode::default(),
                git_auto_pull_mins: pylora_core::default_git_auto_pull_mins(),
            },
            keyring: None,
            manifest_signature_status: ManifestSignatureStatus::Unsigned,
            unlocked_vmk: Mutex::new(None),
        };
        repository.create_layout()?;
        Ok(repository)
    }

    /// Create a new password-encrypted vault, returning its handle and VMK.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] when the Argon2id parameters are insecure, the
    /// CSPRNG fails, key wrapping fails, or files cannot be written.
    pub fn init_encrypted_password(
        root: impl Into<PathBuf>,
        name: impl Into<String>,
        password: &SecretString,
        params: Argon2Params,
    ) -> Result<(Self, VaultMasterKey), VaultError> {
        if password.expose_secret().is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let vmk = VaultMasterKey::generate()?;
        let manifest = VaultManifest {
            vault_id: Uuid::new_v4(),
            name: name.into(),
            schema_version: SUPPORTED_SCHEMA_VERSION,
            encrypted: true,
            git_sync_mode: pylora_core::GitSyncMode::default(),
            git_auto_pull_mins: pylora_core::default_git_auto_pull_mins(),
        };
        let password_wrap = wrap_vmk_with_password(&vmk, password, manifest.vault_id, params)?;
        let keyring = VaultKeyring {
            password_wrap: Some(password_wrap),
            recipient_wraps: Vec::new(),
            vmk_verifier: Some(compute_vmk_verifier(&vmk, manifest.vault_id)?),
        };
        let repository = Self {
            root: root.into(),
            manifest,
            keyring: Some(keyring),
            manifest_signature_status: ManifestSignatureStatus::Unsigned,
            unlocked_vmk: Mutex::new(Some(VaultMasterKey::from_bytes(*vmk.as_bytes()))),
        };
        repository.create_layout()?;
        Ok((repository, vmk))
    }

    /// Create a new multi-recipient team vault encrypted under hybrid
    /// `ML-KEM-1024` + `X25519` recipient wraps, returning its handle and VMK.
    ///
    /// At least one recipient public key is required; duplicate recipient IDs
    /// are rejected so each recipient has one unambiguous wrap block.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidKeyMaterial`] when the recipient list is
    /// empty or malformed/duplicated, or [`VaultError`] when key generation,
    /// wrapping, or filesystem writes fail.
    pub fn init_encrypted_for_recipients(
        root: impl Into<PathBuf>,
        name: impl Into<String>,
        recipients: &[HybridKemPublicKey],
    ) -> Result<(Self, VaultMasterKey), VaultError> {
        if recipients.is_empty() {
            return Err(VaultError::InvalidKeyMaterial(
                "at least one recipient is required",
            ));
        }
        let vmk = VaultMasterKey::generate()?;
        let manifest = VaultManifest {
            vault_id: Uuid::new_v4(),
            name: name.into(),
            schema_version: SUPPORTED_SCHEMA_VERSION,
            encrypted: true,
            git_sync_mode: pylora_core::GitSyncMode::default(),
            git_auto_pull_mins: pylora_core::default_git_auto_pull_mins(),
        };
        let recipient_wraps = wrap_vmk_for_recipients(&vmk, recipients, manifest.vault_id)?;
        let keyring = VaultKeyring {
            password_wrap: None,
            recipient_wraps,
            vmk_verifier: Some(compute_vmk_verifier(&vmk, manifest.vault_id)?),
        };
        let repository = Self {
            root: root.into(),
            manifest,
            keyring: Some(keyring),
            manifest_signature_status: ManifestSignatureStatus::Unsigned,
            unlocked_vmk: Mutex::new(Some(VaultMasterKey::from_bytes(*vmk.as_bytes()))),
        };
        repository.create_layout()?;
        Ok((repository, vmk))
    }

    /// Upgrade this plaintext vault to password encryption in place.
    ///
    /// Generates a fresh random VMK, wraps it with `Argon2id` under `password`,
    /// persists the wrapping material in `vault.key.json`, re-seals every
    /// existing folder and connection with `XChaCha20-Poly1305` under a
    /// per-file `HKDF-SHA3-256` subkey and path-bound AAD, then flips the
    /// manifest to encrypted mode and deletes the plaintext entity files.
    ///
    /// The handle keeps its new encrypted state in memory; per the crate's
    /// stateless-VMK convention the key itself is never stored in the handle,
    /// so callers obtain it with [`VaultRepository::unlock_with_password`]
    /// using the same password.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::AlreadyEncrypted`] when the vault is not
    /// plaintext, [`VaultError::EmptyPassword`] for an empty password, and
    /// [`VaultError`] when reading, wrapping, sealing, or writing fails.
    pub fn enable_password_encryption(
        &mut self,
        password: &SecretString,
    ) -> Result<(), VaultError> {
        if self.manifest.encrypted {
            return Err(VaultError::AlreadyEncrypted);
        }
        if password.expose_secret().is_empty() {
            return Err(VaultError::EmptyPassword);
        }

        let vmk = VaultMasterKey::generate()?;
        let keyring = VaultKeyring {
            password_wrap: Some(wrap_vmk_with_password(
                &vmk,
                password,
                self.manifest.vault_id,
                Argon2Params::default(),
            )?),
            recipient_wraps: Vec::new(),
            vmk_verifier: Some(compute_vmk_verifier(&vmk, self.manifest.vault_id)?),
        };
        self.enable_encryption_in_place(&vmk, keyring)
    }

    /// Upgrade this plaintext vault to multi-recipient team encryption in place.
    ///
    /// Generates a fresh random VMK, wraps it for each supplied recipient with
    /// hybrid `ML-KEM-1024` + `X25519`, re-seals every existing folder,
    /// connection and identity, then flips the manifest to encrypted mode.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::AlreadyEncrypted`] when already encrypted,
    /// [`VaultError::InvalidKeyMaterial`] for an empty/malformed/duplicate
    /// recipient list, and [`VaultError`] on sealing or filesystem failure.
    pub fn enable_recipient_encryption(
        &mut self,
        recipients: &[HybridKemPublicKey],
    ) -> Result<(), VaultError> {
        if self.manifest.encrypted {
            return Err(VaultError::AlreadyEncrypted);
        }
        if recipients.is_empty() {
            return Err(VaultError::InvalidKeyMaterial(
                "at least one recipient is required",
            ));
        }
        let vmk = VaultMasterKey::generate()?;
        let recipient_wraps = wrap_vmk_for_recipients(&vmk, recipients, self.manifest.vault_id)?;
        let keyring = VaultKeyring {
            password_wrap: None,
            recipient_wraps,
            vmk_verifier: Some(compute_vmk_verifier(&vmk, self.manifest.vault_id)?),
        };
        self.enable_encryption_in_place(&vmk, keyring)
    }

    fn enable_encryption_in_place(
        &mut self,
        vmk: &VaultMasterKey,
        keyring: VaultKeyring,
    ) -> Result<(), VaultError> {
        // Snapshot every plaintext entity before touching any file so a failed
        // upgrade can roll back to a still-readable plaintext vault.
        let catalog = self.load_all(None)?;
        self.write_contents(KEYRING_FILE, &to_canonical_json(&keyring)?)?;

        self.manifest.encrypted = true;
        self.keyring = Some(keyring);
        if let Err(error) = self.seal_catalog(&catalog, vmk) {
            // Roll back to the plaintext manifest still on disk and delete every
            // encryption artifact, so the vault stays a valid plaintext vault
            // instead of tripping the downgrade guard on the next open.
            self.manifest.encrypted = false;
            self.keyring = None;
            self.clear_unlocked_vmk();
            let _ = fs::remove_file(self.root.join(KEYRING_FILE));
            let _ = self.remove_entity_files(ENCRYPTED_EXT);
            return Err(error);
        }
        self.store_unlocked_vmk(vmk);
        self.remove_entity_files(PLAINTEXT_EXT)
    }

    /// Rotate the vault master key to a fresh random key wrapped by a new
    /// vault password, re-sealing every entity under the new VMK.
    ///
    /// The full catalog is first loaded with `current_vmk`, a fresh random
    /// VMK is generated and wrapped with `new_password`, every folder,
    /// connection and identity is re-sealed under the new VMK through the
    /// atomic [`write_private_file`] path, and the new `vault.key.json` is
    /// published last as the commit point. Recipient wraps for the old VMK
    /// cannot survive rotation, so the new keyring carries only the
    /// password wrap. On any error before completion the old
    /// `vault.key.json` and old ciphertext files are restored on a
    /// best-effort basis and `self.keyring` is left unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotEncrypted`] when the vault is plaintext,
    /// [`VaultError::EmptyPassword`] for an empty new password, and
    /// [`VaultError`] when loading, wrapping, sealing, or writing fails
    /// (including authentication failure for a wrong `current_vmk`).
    pub fn rotate_vmk_with_password(
        &mut self,
        current_vmk: &VaultMasterKey,
        new_password: &SecretString,
        params: Argon2Params,
    ) -> Result<VaultMasterKey, VaultError> {
        if !self.manifest.encrypted {
            return Err(VaultError::NotEncrypted);
        }
        if new_password.expose_secret().is_empty() {
            return Err(VaultError::EmptyPassword);
        }

        let new_vmk = VaultMasterKey::generate()?;
        let new_keyring = VaultKeyring {
            password_wrap: Some(wrap_vmk_with_password(
                &new_vmk,
                new_password,
                self.manifest.vault_id,
                params,
            )?),
            recipient_wraps: Vec::new(),
            vmk_verifier: Some(compute_vmk_verifier(&new_vmk, self.manifest.vault_id)?),
        };
        self.rekey_with_keyring(current_vmk, &new_vmk, new_keyring)?;
        Ok(new_vmk)
    }

    /// Alias for [`Self::rotate_vmk_with_password`] using passphrase wording.
    ///
    /// # Errors
    ///
    /// Propagates [`Self::rotate_vmk_with_password`] failures.
    pub fn rotate_vmk_with_passphrase(
        &mut self,
        current_vmk: &VaultMasterKey,
        new_password: &SecretString,
        params: Argon2Params,
    ) -> Result<VaultMasterKey, VaultError> {
        self.rotate_vmk_with_password(current_vmk, new_password, params)
    }

    /// Re-seal every entity under `new_vmk` and publish `new_keyring` last,
    /// restoring the previous keyring and ciphertexts if any step fails.
    fn rekey_with_keyring(
        &mut self,
        current_vmk: &VaultMasterKey,
        new_vmk: &VaultMasterKey,
        new_keyring: VaultKeyring,
    ) -> Result<(), VaultError> {
        let catalog = self.load_all(Some(current_vmk))?;
        let new_keyring_contents = to_canonical_json(&new_keyring)?;

        // Snapshot the old wrapping material and ciphertexts (public
        // material, never plaintext or keys) so a failed rotation can be
        // rolled back to a still-unlockable vault.
        let keyring_path = self.root.join(KEYRING_FILE);
        let old_keyring_contents = match read_to_string_bounded(&keyring_path, MAX_VAULT_FILE_BYTES)
        {
            Ok(contents) => Some(contents.into_bytes()),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(io_error(&keyring_path, error)),
        };
        let mut old_entities: Vec<(PathBuf, Vec<u8>)> = Vec::new();
        for (dir, ids) in [
            (
                FOLDERS_DIR,
                catalog
                    .folders
                    .iter()
                    .map(|folder| folder.id)
                    .collect::<Vec<_>>(),
            ),
            (
                CONNECTIONS_DIR,
                catalog
                    .connections
                    .iter()
                    .map(|connection| connection.id)
                    .collect::<Vec<_>>(),
            ),
            (
                IDENTITIES_DIR,
                catalog
                    .identities
                    .iter()
                    .map(|identity| identity.id)
                    .collect::<Vec<_>>(),
            ),
        ] {
            for id in ids {
                let rel = format!("{dir}/{id}.{ENCRYPTED_EXT}");
                let path = self.root.join(&rel);
                let contents = read_to_string_bounded(&path, MAX_VAULT_FILE_BYTES)
                    .map_err(|error| io_error(&path, error))?
                    .into_bytes();
                old_entities.push((path, contents));
            }
        }

        // Re-seal under the new VMK first and publish the new keyring last:
        // until that final write the vault still unlocks with the old
        // mechanism, and a failure anywhere restores the snapshot above.
        let attempt = (|| -> Result<(), VaultError> {
            for folder in &catalog.folders {
                self.save_folder(folder, Some(new_vmk))?;
            }
            for connection in &catalog.connections {
                self.save_connection(connection, Some(new_vmk))?;
            }
            for identity in &catalog.identities {
                self.save_identity(identity, Some(new_vmk))?;
            }
            self.write_contents(KEYRING_FILE, &new_keyring_contents)
        })();

        if let Err(error) = attempt {
            match &old_keyring_contents {
                Some(contents) => {
                    let _ = write_private_file(&keyring_path, contents);
                }
                None => {
                    let _ = fs::remove_file(&keyring_path);
                }
            }
            for (path, contents) in &old_entities {
                let _ = write_private_file(path, contents);
            }
            return Err(error);
        }

        self.keyring = Some(new_keyring);
        self.store_unlocked_vmk(new_vmk);
        Ok(())
    }

    /// Open an existing vault without unlocking it.
    ///
    /// Opening also migrates an existing vault on disk to owner-only
    /// permissions (`0700` directories / `0600` files on Unix).
    ///
    /// When `vault.manifest.sig` exists, it is verified against `vault.json`
    /// during open and any malformed, mismatched, tampered, or failing
    /// signature fails closed with [`VaultError::InvalidManifestSignature`].
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Io`] when `vault.json` cannot be read,
    /// [`VaultError::Serialize`] when it is malformed,
    /// [`VaultError::UnsupportedSchemaVersion`] when `schema_version` is `0` or
    /// newer than [`SUPPORTED_SCHEMA_VERSION`],
    /// [`VaultError::EncryptionDowngrade`] when `vault.json` claims the vault is
    /// plaintext while encrypted artifacts exist,
    /// [`VaultError::InvalidManifestSignature`] when the persisted signature
    /// fails verification, and [`VaultError::MissingKeyring`] when an encrypted
    /// vault has no `vault.key.json`.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, VaultError> {
        let root = root.into();
        reject_if_symlink(&root)?;
        reject_if_symlink(&root.join(MANIFEST_FILE))?;
        reject_if_symlink(&root.join(KEYRING_FILE))?;
        reject_if_symlink(&root.join(MANIFEST_SIGNATURE_FILE))?;
        for dir in [FOLDERS_DIR, CONNECTIONS_DIR, IDENTITIES_DIR] {
            reject_if_symlink(&root.join(dir))?;
        }
        let manifest_path = root.join(MANIFEST_FILE);
        let contents = read_to_string_bounded(&manifest_path, MAX_VAULT_FILE_BYTES)
            .map_err(|error| io_error(&manifest_path, error))?;
        let has_signature = root.join(MANIFEST_SIGNATURE_FILE).is_file();
        let manifest: VaultManifest = match serde_json::from_str(&contents) {
            Ok(manifest) => manifest,
            Err(error) if has_signature => {
                return Err(VaultError::InvalidManifestSignature(format!(
                    "signed manifest is malformed: {error}"
                )));
            }
            Err(error) => return Err(error.into()),
        };
        validate_schema_version(manifest.schema_version)?;

        // A plaintext manifest next to encrypted artifacts is a downgrade
        // attack: refuse it instead of silently reading injected plaintext.
        if !manifest.encrypted
            && (root.join(KEYRING_FILE).is_file() || dir_has_extension(&root, ENCRYPTED_EXT)?)
        {
            return Err(VaultError::EncryptionDowngrade);
        }

        let keyring =
            if manifest.encrypted {
                let keyring_path = root.join(KEYRING_FILE);
                let contents = read_to_string_bounded(&keyring_path, MAX_VAULT_FILE_BYTES)
                    .map_err(|error| match error.kind() {
                        ErrorKind::NotFound => VaultError::MissingKeyring,
                        _ => io_error(&keyring_path, error),
                    })?;
                Some(serde_json::from_str(&contents)?)
            } else {
                None
            };

        let mut repository = Self {
            root,
            manifest,
            keyring,
            manifest_signature_status: ManifestSignatureStatus::Unsigned,
            unlocked_vmk: Mutex::new(None),
        };
        repository.manifest_signature_status = repository.verify_manifest_signature()?;
        repository.restrict_permissions()?;
        Ok(repository)
    }

    /// Vault root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Vault manifest.
    #[must_use]
    pub fn manifest(&self) -> &VaultManifest {
        &self.manifest
    }

    /// Persist the current in-memory manifest as canonical `vault.json`.
    ///
    /// The manifest is never encrypted (it carries no secrets), so this is
    /// safe for shared per-vault settings such as the Git sync mode.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Serialize`] when serialization fails and
    /// [`VaultError::Io`] when the file cannot be written.
    pub fn save_manifest(&self) -> Result<(), VaultError> {
        validate_schema_version(self.manifest.schema_version)?;
        if self.root.join(MANIFEST_SIGNATURE_FILE).exists() {
            return Err(VaultError::ManifestSignedResignRequired);
        }
        self.write_contents(MANIFEST_FILE, &to_canonical_json(&self.manifest)?)
    }

    /// Persist the current manifest and re-sign it with `keypair`.
    ///
    /// The old signature/manifest are restored if the second write fails, so a
    /// signed vault never ends up with only one half updated.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Serialize`]/[`VaultError::Io`] on write failure
    /// and [`VaultError`] when signing fails.
    pub fn save_manifest_and_resign(
        &self,
        signer_id: &str,
        keypair: &HybridSigningKeypair,
    ) -> Result<ManifestSignatureFile, VaultError> {
        validate_schema_version(self.manifest.schema_version)?;
        if signer_id.is_empty() {
            return Err(VaultError::InvalidKeyMaterial(
                "signer id must not be empty",
            ));
        }
        if signer_id != keypair.key_id() {
            return Err(VaultError::InvalidKeyMaterial(
                "signer id does not match signing key id",
            ));
        }
        let manifest_contents = to_canonical_json(&self.manifest)?;
        let signature = sign_hybrid(keypair, DOMAIN_VAULT_MANIFEST, manifest_contents.as_bytes())?;
        let envelope = ManifestSignatureFile {
            format_version: MANIFEST_SIGNATURE_FORMAT_VERSION,
            vault_id: self.manifest.vault_id,
            signer_id: signer_id.to_owned(),
            public_key: keypair.verifying_key(),
            signature,
            signed_at: unix_timestamp_seconds(),
        };
        let signature_contents = to_canonical_json(&envelope)?;
        let manifest_path = self.root.join(MANIFEST_FILE);
        let old_manifest = match read_to_string_bounded(&manifest_path, MAX_VAULT_FILE_BYTES) {
            Ok(contents) => Some(contents.into_bytes()),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(io_error(&manifest_path, error)),
        };
        self.write_contents(MANIFEST_FILE, &manifest_contents)?;
        if let Err(error) = self.write_contents(MANIFEST_SIGNATURE_FILE, &signature_contents) {
            match old_manifest {
                Some(bytes) => {
                    let _ = write_private_file(&manifest_path, &bytes);
                }
                None => {
                    let _ = fs::remove_file(&manifest_path);
                }
            }
            return Err(error);
        }
        Ok(envelope)
    }

    /// Status recorded when this handle opened the vault.
    #[must_use]
    pub fn manifest_signature_status(&self) -> &ManifestSignatureStatus {
        &self.manifest_signature_status
    }

    /// Mutably borrow the manifest so callers can update shared settings
    /// (e.g. Git sync) and persist them with [`Self::save_manifest`].
    #[must_use]
    pub fn manifest_mut(&mut self) -> &mut VaultManifest {
        &mut self.manifest
    }

    /// VMK wrapping material, present only for encrypted vaults.
    #[must_use]
    pub fn keyring(&self) -> Option<&VaultKeyring> {
        self.keyring.as_ref()
    }

    /// Unwrap the VMK with the vault password.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::MissingKeyring`] when no password wrap block
    /// exists, [`VaultError::AuthenticationFailed`] for a wrong password, and
    /// [`VaultError`] when the wrap block is malformed or insecure.
    pub fn unlock_with_password(
        &self,
        password: &SecretString,
    ) -> Result<VaultMasterKey, VaultError> {
        let wrapped = self
            .keyring
            .as_ref()
            .and_then(|keyring| keyring.password_wrap.as_ref())
            .ok_or(VaultError::MissingKeyring)?;
        let vmk = unwrap_vmk_with_password(wrapped, password, self.manifest.vault_id)?;
        self.store_unlocked_vmk(&vmk);
        Ok(vmk)
    }

    /// Unwrap the VMK with a team recipient keypair.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::MissingKeyring`] when no wrap block matches the
    /// keypair's recipient ID, and [`VaultError::AuthenticationFailed`] when
    /// the wrap block does not authenticate.
    pub fn unlock_with_recipient(
        &self,
        keypair: &HybridKemKeypair,
    ) -> Result<VaultMasterKey, VaultError> {
        // Try every wrap naming this recipient, not just the first: a forged
        // wrap prepended to the keyring must not be able to DoS unlock for
        // the legitimate holder of a later, valid wrap.
        let keyring = self.keyring.as_ref().ok_or(VaultError::MissingKeyring)?;
        let mut last_error: Option<VaultError> = None;
        for wrapped in keyring
            .recipient_wraps
            .iter()
            .filter(|wrapped| wrapped.recipient_id == keypair.recipient_id())
        {
            match unwrap_vmk_for_recipient(wrapped, keypair, self.manifest.vault_id) {
                Ok(vmk) => {
                    self.store_unlocked_vmk(&vmk);
                    return Ok(vmk);
                }
                Err(error) => last_error = Some(error),
            }
        }
        match last_error {
            Some(error) => Err(error),
            None => Err(VaultError::MissingKeyring),
        }
    }

    /// Sign canonical `vault.json` bytes with a hybrid ML-DSA-87 + Ed25519
    /// keypair and atomically persist `vault.manifest.sig`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] when `vault.json` cannot be read, signing fails,
    /// or the signature envelope cannot be serialized/written.
    pub fn sign_manifest(
        &self,
        signer_id: &str,
        keypair: &HybridSigningKeypair,
    ) -> Result<ManifestSignatureFile, VaultError> {
        reject_if_symlink(&self.root)?;
        if signer_id.is_empty() {
            return Err(VaultError::InvalidKeyMaterial(
                "signer id must not be empty",
            ));
        }
        if signer_id != keypair.key_id() {
            return Err(VaultError::InvalidKeyMaterial(
                "signer id does not match signing key id",
            ));
        }
        let manifest_path = self.root.join(MANIFEST_FILE);
        reject_if_symlink(&manifest_path)?;
        let manifest_bytes = read_to_string_bounded(&manifest_path, MAX_VAULT_FILE_BYTES)
            .map_err(|error| io_error(&manifest_path, error))?
            .into_bytes();
        let signature = sign_hybrid(keypair, DOMAIN_VAULT_MANIFEST, &manifest_bytes)?;
        let envelope = ManifestSignatureFile {
            format_version: MANIFEST_SIGNATURE_FORMAT_VERSION,
            vault_id: self.manifest.vault_id,
            signer_id: signer_id.to_owned(),
            public_key: keypair.verifying_key(),
            signature,
            signed_at: unix_timestamp_seconds(),
        };
        self.write_contents(MANIFEST_SIGNATURE_FILE, &to_canonical_json(&envelope)?)?;
        Ok(envelope)
    }

    /// Verify the persisted `vault.manifest.sig` envelope, if present.
    ///
    /// Returns [`ManifestSignatureStatus::Unsigned`] when no signature file
    /// exists. Any malformed envelope, format-version mismatch, vault-ID
    /// mismatch, tampered `vault.json`, or failed ML-DSA-87 / Ed25519 check is
    /// reported as [`VaultError::InvalidManifestSignature`].
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidManifestSignature`] when a signature file
    /// exists but does not verify, and [`VaultError`] on path/symlink errors.
    pub fn verify_manifest_signature(&self) -> Result<ManifestSignatureStatus, VaultError> {
        self.verify_manifest_signature_with_pin(None)
    }

    /// Verify the persisted `vault.manifest.sig` envelope against an optional
    /// locally pinned signer fingerprint.
    ///
    /// Fails closed with [`VaultError::InvalidManifestSignature`] when a pin is
    /// supplied and the signature is missing (downgrade), malformed, or its
    /// public key fingerprint does not match the pinned value.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidManifestSignature`] on verification, pin,
    /// or downgrade failures, and [`VaultError`] on path/symlink errors.
    pub fn verify_manifest_signature_with_pin(
        &self,
        pinned_fingerprint: Option<&str>,
    ) -> Result<ManifestSignatureStatus, VaultError> {
        reject_if_symlink(&self.root)?;
        let signature_path = self.root.join(MANIFEST_SIGNATURE_FILE);
        reject_if_symlink(&signature_path)?;
        let contents = match read_to_string_bounded(&signature_path, MAX_VAULT_FILE_BYTES) {
            Ok(contents) => contents,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                if pinned_fingerprint.is_some() {
                    return Err(VaultError::InvalidManifestSignature(
                        "manifest signature was removed (downgrade detected)".to_owned(),
                    ));
                }
                return Ok(ManifestSignatureStatus::Unsigned);
            }
            Err(error) => {
                return Err(VaultError::InvalidManifestSignature(format!(
                    "cannot read signature file: {error}"
                )));
            }
        };
        let envelope: ManifestSignatureFile = serde_json::from_str(&contents).map_err(|error| {
            VaultError::InvalidManifestSignature(format!("malformed signature file: {error}"))
        })?;
        if envelope.format_version != MANIFEST_SIGNATURE_FORMAT_VERSION {
            return Err(VaultError::InvalidManifestSignature(format!(
                "unsupported signature format version {}",
                envelope.format_version
            )));
        }
        if envelope.vault_id != self.manifest.vault_id {
            return Err(VaultError::InvalidManifestSignature(
                "signature vault_id does not match manifest vault_id".to_owned(),
            ));
        }
        if envelope.signer_id.is_empty() {
            return Err(VaultError::InvalidManifestSignature(
                "signature signer_id must not be empty".to_owned(),
            ));
        }
        if envelope.signer_id != envelope.public_key.key_id {
            return Err(VaultError::InvalidManifestSignature(
                "signature signer_id does not match public key key_id".to_owned(),
            ));
        }
        let manifest_path = self.root.join(MANIFEST_FILE);
        reject_if_symlink(&manifest_path)?;
        let manifest_bytes = read_to_string_bounded(&manifest_path, MAX_VAULT_FILE_BYTES)
            .map_err(|error| {
                VaultError::InvalidManifestSignature(format!("cannot read manifest: {error}"))
            })?
            .into_bytes();
        verify_hybrid(
            &envelope.public_key,
            DOMAIN_VAULT_MANIFEST,
            &manifest_bytes,
            &envelope.signature,
        )
        .map_err(|error| {
            VaultError::InvalidManifestSignature(format!("signature verification failed: {error}"))
        })?;
        let public_key_fingerprint =
            verifying_key_fingerprint(&envelope.public_key).map_err(|error| {
                VaultError::InvalidManifestSignature(format!("invalid signing public key: {error}"))
            })?;
        if let Some(expected) = pinned_fingerprint {
            if public_key_fingerprint != expected {
                return Err(VaultError::InvalidManifestSignature(
                    "manifest signer key does not match pinned signer".to_owned(),
                ));
            }
            Ok(ManifestSignatureStatus::Verified {
                signer_id: envelope.signer_id,
                public_key_fingerprint,
            })
        } else {
            Ok(ManifestSignatureStatus::VerifiedUnpinned {
                signer_id: envelope.signer_id,
                public_key_fingerprint,
            })
        }
    }

    /// Accept a cached 32-byte VMK handle, verify it belongs to this vault,
    /// and mark the handle unlocked for recipient lifecycle operations.
    ///
    /// When the keyring carries a `vmk_verifier` tag it is checked directly;
    /// legacy keyrings without one are checked by decrypting an existing
    /// encrypted entity (an empty legacy vault is accepted).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotEncrypted`] for plaintext vaults,
    /// [`VaultError::AuthenticationFailed`] when the VMK is wrong, and
    /// [`VaultError`] on missing keyring or entity-decryption failure.
    pub fn unlock_with_vmk(&mut self, vmk: VaultMasterKey) -> Result<(), VaultError> {
        if !self.manifest.encrypted {
            return Err(VaultError::NotEncrypted);
        }
        let keyring = self.keyring.as_ref().ok_or(VaultError::MissingKeyring)?;
        match &keyring.vmk_verifier {
            Some(expected) => {
                let actual = compute_vmk_verifier(&vmk, self.manifest.vault_id)?;
                if &actual != expected {
                    return Err(VaultError::AuthenticationFailed);
                }
            }
            None => self.verify_vmk_against_encrypted_entities(&vmk)?,
        }
        self.store_unlocked_vmk(&vmk);
        Ok(())
    }

    /// Export the unlocked VMK bytes wrapped in [`Zeroizing`] for OS keychain
    /// caching. Never exposed through `Debug` or `Serialize`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotEncrypted`] for plaintext vaults and
    /// [`VaultError::VaultLocked`] when this handle has not been unlocked.
    pub fn export_vmk_bytes_for_keychain(&self) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        if !self.manifest.encrypted {
            return Err(VaultError::NotEncrypted);
        }
        let vmk = self.stored_unlocked_vmk().ok_or(VaultError::VaultLocked)?;
        Ok(Zeroizing::new(*vmk.as_bytes()))
    }

    /// Clone the unlocked VMK for a caller that needs an owned key handle.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotEncrypted`] for plaintext vaults and
    /// [`VaultError::VaultLocked`] when this handle has not been unlocked.
    pub fn vmk_clone(&self) -> Result<VaultMasterKey, VaultError> {
        if !self.manifest.encrypted {
            return Err(VaultError::NotEncrypted);
        }
        self.stored_unlocked_vmk().ok_or(VaultError::VaultLocked)
    }

    /// List enrolled team recipients and their public metadata.
    ///
    /// # Errors
    ///
    /// Requires an unlocked encrypted vault; returns
    /// [`VaultError::NotEncrypted`] or [`VaultError::VaultLocked`] otherwise.
    pub fn list_recipients(&self) -> Result<Vec<RecipientInfo>, VaultError> {
        if !self.manifest.encrypted {
            return Err(VaultError::NotEncrypted);
        }
        if !self.has_unlocked_vmk() {
            return Err(VaultError::VaultLocked);
        }
        let keyring = self.keyring.as_ref().ok_or(VaultError::MissingKeyring)?;
        let mut seen = BTreeSet::new();
        let mut infos = Vec::new();
        for wrapped in &keyring.recipient_wraps {
            if !seen.insert(wrapped.recipient_id.clone()) {
                continue;
            }
            let label = wrapped
                .label
                .clone()
                .filter(|label| !label.is_empty())
                .unwrap_or_else(|| wrapped.recipient_id.clone());
            let key_fingerprint = verified_recipient_fingerprint(wrapped)?;
            infos.push(RecipientInfo {
                recipient_id: wrapped.recipient_id.clone(),
                label,
                key_fingerprint,
                created_at: wrapped.created_at,
            });
        }
        Ok(infos)
    }

    /// Enrol a team recipient by wrapping the current VMK for their hybrid
    /// `ML-KEM-1024` + `X25519` public key, replacing any existing wrap with
    /// the same recipient ID, and persist `vault.key.json` atomically.
    ///
    /// # Errors
    ///
    /// Requires an unlocked encrypted vault and a recipient public key whose
    /// `recipient_id` matches the supplied ID.
    pub fn add_recipient(
        &mut self,
        recipient_id: impl Into<String>,
        public_key: &HybridKemPublicKey,
    ) -> Result<(), VaultError> {
        let recipient_id = recipient_id.into();
        if recipient_id.is_empty() {
            return Err(VaultError::InvalidKeyMaterial(
                "recipient id must not be empty",
            ));
        }
        if public_key.recipient_id != recipient_id {
            return Err(VaultError::InvalidKeyMaterial(
                "recipient id does not match public key recipient_id",
            ));
        }
        if !self.manifest.encrypted {
            return Err(VaultError::NotEncrypted);
        }
        let vault_id = self.manifest.vault_id;
        let (wrapped, verifier) = {
            let vmk = self.stored_unlocked_vmk().ok_or(VaultError::VaultLocked)?;
            (
                wrap_vmk_for_recipient(&vmk, public_key, vault_id)?,
                compute_vmk_verifier(&vmk, vault_id)?,
            )
        };
        let mut keyring = self.keyring.clone().ok_or(VaultError::MissingKeyring)?;
        keyring
            .recipient_wraps
            .retain(|existing| existing.recipient_id != recipient_id);
        keyring.recipient_wraps.push(wrapped);
        if keyring.vmk_verifier.is_none() {
            keyring.vmk_verifier = Some(verifier);
        }
        self.persist_keyring(keyring)
    }

    /// Remove a team recipient from the keyring.
    ///
    /// Refuses to remove the last unlock mechanism (no password wrap and no
    /// other recipients remain). When `rotate_vmk` is true and no password
    /// wrap exists, a fresh VMK is generated, every entity is re-encrypted,
    /// and the remaining recipients are re-wrapped under the new VMK. If a
    /// password wrap exists, rotation requires the vault password: use
    /// [`Self::remove_recipient_with_password`] instead.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::RecipientNotFound`] when no wrap matches,
    /// [`VaultError::LastUnlockMechanism`] when removal would orphan the
    /// vault, [`VaultError::RotationRequiresPassword`] when rotating a
    /// password-wrapped vault through this method, and [`VaultError`] on
    /// persistence or re-encryption failure.
    pub fn remove_recipient(
        &mut self,
        recipient_id: &str,
        rotate_vmk: bool,
    ) -> Result<(), VaultError> {
        self.remove_recipient_with_pinned(
            recipient_id,
            rotate_vmk,
            &std::collections::BTreeMap::new(),
        )
    }

    /// Remove a team recipient while verifying every remaining recipient used
    /// for VMK rotation against the locally pinned fingerprint map.
    ///
    /// # Errors
    ///
    /// Propagates [`Self::remove_recipient`] checks and fails closed with
    /// [`VaultError::InvalidKeyMaterial`] when a remaining recipient has no
    /// local pin, its stored fingerprint disagrees with its public key, or
    /// its recomputed fingerprint does not match the pinned value.
    pub fn remove_recipient_with_pinned(
        &mut self,
        recipient_id: &str,
        rotate_vmk: bool,
        pinned_recipients: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), VaultError> {
        if !self.manifest.encrypted {
            return Err(VaultError::NotEncrypted);
        }
        let _ = self.vmk_clone()?;
        let keyring = self.keyring.clone().ok_or(VaultError::MissingKeyring)?;
        let mut remaining = keyring.recipient_wraps.clone();
        let before = remaining.len();
        remaining.retain(|wrapped| wrapped.recipient_id != recipient_id);
        if remaining.len() == before {
            return Err(VaultError::RecipientNotFound(recipient_id.to_owned()));
        }
        let has_password = keyring.password_wrap.is_some();
        if !has_password && remaining.is_empty() {
            return Err(VaultError::LastUnlockMechanism);
        }
        if !rotate_vmk {
            let mut updated = keyring;
            updated.recipient_wraps = remaining;
            return self.persist_keyring(updated);
        }
        if has_password {
            return Err(VaultError::RotationRequiresPassword);
        }
        let current_vmk = self.vmk_clone()?;
        let new_vmk = VaultMasterKey::generate()?;
        let vault_id = self.manifest.vault_id;
        let mut new_wraps = Vec::with_capacity(remaining.len());
        for wrapped in &remaining {
            let public_key = pinned_rotation_public_key(wrapped, pinned_recipients)?;
            let mut rewrapped = wrap_vmk_for_recipient(&new_vmk, public_key, vault_id)?;
            rewrapped.label = wrapped.label.clone();
            new_wraps.push(rewrapped);
        }
        let new_keyring = VaultKeyring {
            password_wrap: None,
            recipient_wraps: new_wraps,
            vmk_verifier: Some(compute_vmk_verifier(&new_vmk, vault_id)?),
        };
        self.rekey_with_keyring(&current_vmk, &new_vmk, new_keyring)?;
        Ok(())
    }

    /// Remove a team recipient and rotate the VMK, re-wrapping the fresh VMK
    /// under `password` (and any remaining recipients).
    ///
    /// # Errors
    ///
    /// Propagates recipient checks from [`Self::remove_recipient`] and fails on
    /// an empty password or wrapping/sealing failure.
    pub fn remove_recipient_with_password(
        &mut self,
        recipient_id: &str,
        password: &SecretString,
    ) -> Result<VaultMasterKey, VaultError> {
        self.remove_recipient_with_password_and_pinned(
            recipient_id,
            password,
            &std::collections::BTreeMap::new(),
        )
    }

    /// Remove a team recipient and rotate the VMK while verifying every
    /// remaining recipient's public key against its locally pinned fingerprint.
    ///
    /// # Errors
    ///
    /// Propagates [`Self::remove_recipient_with_password`] checks and fails
    /// closed on any missing or mismatched local recipient pin.
    pub fn remove_recipient_with_password_and_pinned(
        &mut self,
        recipient_id: &str,
        password: &SecretString,
        pinned_recipients: &std::collections::BTreeMap<String, String>,
    ) -> Result<VaultMasterKey, VaultError> {
        if !self.manifest.encrypted {
            return Err(VaultError::NotEncrypted);
        }
        if password.expose_secret().is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let _ = self.vmk_clone()?;
        let keyring = self.keyring.clone().ok_or(VaultError::MissingKeyring)?;
        let mut remaining = keyring.recipient_wraps.clone();
        let before = remaining.len();
        remaining.retain(|wrapped| wrapped.recipient_id != recipient_id);
        if remaining.len() == before {
            return Err(VaultError::RecipientNotFound(recipient_id.to_owned()));
        }
        let params = keyring
            .password_wrap
            .as_ref()
            .map_or_else(Argon2Params::default, |wrapped| wrapped.params);
        let current_vmk = self.vmk_clone()?;
        let new_vmk = VaultMasterKey::generate()?;
        let vault_id = self.manifest.vault_id;
        let mut new_wraps = Vec::with_capacity(remaining.len());
        for wrapped in &remaining {
            let public_key = pinned_rotation_public_key(wrapped, pinned_recipients)?;
            let mut rewrapped = wrap_vmk_for_recipient(&new_vmk, public_key, vault_id)?;
            rewrapped.label = wrapped.label.clone();
            new_wraps.push(rewrapped);
        }
        let new_keyring = VaultKeyring {
            password_wrap: Some(wrap_vmk_with_password(
                &new_vmk, password, vault_id, params,
            )?),
            recipient_wraps: new_wraps,
            vmk_verifier: Some(compute_vmk_verifier(&new_vmk, vault_id)?),
        };
        self.rekey_with_keyring(&current_vmk, &new_vmk, new_keyring)?;
        Ok(new_vmk)
    }

    fn persist_keyring(&mut self, keyring: VaultKeyring) -> Result<(), VaultError> {
        let contents = to_canonical_json(&keyring)?;
        self.write_contents(KEYRING_FILE, &contents)?;
        self.keyring = Some(keyring);
        Ok(())
    }

    /// Persist a folder and return its canonical vault-relative path.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::VaultLocked`] when the vault is encrypted and no
    /// VMK is supplied, and [`VaultError`] on serialization, encryption, or
    /// filesystem failure.
    pub fn save_folder(
        &self,
        folder: &FolderEntry,
        vmk: Option<&VaultMasterKey>,
    ) -> Result<String, VaultError> {
        self.save_entity(FOLDERS_DIR, folder.id, folder, vmk)
    }

    /// Persist a connection and return its canonical vault-relative path.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::VaultLocked`] when the vault is encrypted and no
    /// VMK is supplied, and [`VaultError`] on serialization, encryption, or
    /// filesystem failure.
    pub fn save_connection(
        &self,
        connection: &ConnectionEntry,
        vmk: Option<&VaultMasterKey>,
    ) -> Result<String, VaultError> {
        self.save_entity(CONNECTIONS_DIR, connection.id, connection, vmk)
    }

    /// Persist an identity and return its canonical vault-relative path.
    ///
    /// Only [`IdentityEntry::for_vault_storage`] is written, so an identity
    /// with `share_bindings == false` never leaks personal bindings into Git.
    /// A shared identity's custom fields are validated first: a plaintext
    /// text value under a secret-bearing name (e.g. `api_token`) is rejected.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::VaultLocked`] when the vault is encrypted and no
    /// VMK is supplied, [`VaultError::Validation`] when a shared identity's
    /// custom field would leak a plaintext secret, and [`VaultError`] on
    /// serialization, encryption, or filesystem failure.
    pub fn save_identity(
        &self,
        identity: &IdentityEntry,
        vmk: Option<&VaultMasterKey>,
    ) -> Result<String, VaultError> {
        if identity.share_bindings {
            for (name, value) in &identity.custom_fields {
                validate_identity_custom_field(name, value)?;
            }
        }
        self.save_entity(
            IDENTITIES_DIR,
            identity.id,
            &identity.for_vault_storage(),
            vmk,
        )
    }

    /// Load one identity, or `None` when no file exists for `id`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::VaultLocked`] when the vault is encrypted and no
    /// VMK is supplied, [`VaultError::AuthenticationFailed`] when the file was
    /// swapped or tampered with, and [`VaultError`] on filesystem or
    /// serialization failure.
    pub fn load_identity(
        &self,
        id: Uuid,
        vmk: Option<&VaultMasterKey>,
    ) -> Result<Option<IdentityEntry>, VaultError> {
        if self.manifest.encrypted && vmk.is_none() {
            return Err(VaultError::VaultLocked);
        }
        let rel = format!("{IDENTITIES_DIR}/{id}.{}", self.extension());
        if !self.root.join(&rel).is_file() {
            return Ok(None);
        }
        self.load_entity(&rel, vmk).map(Some)
    }

    /// Load every identity, sorted by `(name, id)`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::VaultLocked`] when the vault is encrypted and no
    /// VMK is supplied, [`VaultError::AuthenticationFailed`] when an identity
    /// file was swapped or tampered with, and [`VaultError`] on filesystem or
    /// serialization failure.
    pub fn list_identities(
        &self,
        vmk: Option<&VaultMasterKey>,
    ) -> Result<Vec<IdentityEntry>, VaultError> {
        if self.manifest.encrypted && vmk.is_none() {
            return Err(VaultError::VaultLocked);
        }
        let mut identities = self.load_dir::<IdentityEntry>(IDENTITIES_DIR, vmk)?;
        identities.sort_by(|left, right| {
            (left.name.as_str(), left.id).cmp(&(right.name.as_str(), right.id))
        });
        Ok(identities)
    }

    /// Delete an identity file if present, returning its relative path.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Io`] when an existing file cannot be removed.
    pub fn delete_identity(&self, id: Uuid) -> Result<Option<String>, VaultError> {
        reject_if_symlink(&self.root.join(IDENTITIES_DIR))?;
        for extension in [PLAINTEXT_EXT, ENCRYPTED_EXT] {
            let rel = format!("{IDENTITIES_DIR}/{id}.{extension}");
            let path = self.root.join(&rel);
            match fs::remove_file(&path) {
                Ok(()) => return Ok(Some(rel)),
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(io_error(&path, error)),
            }
        }
        Ok(None)
    }

    /// Delete a connection file if present, returning its relative path.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Io`] when an existing file cannot be removed.
    pub fn delete_connection(&self, id: Uuid) -> Result<Option<String>, VaultError> {
        reject_if_symlink(&self.root.join(CONNECTIONS_DIR))?;
        for extension in [PLAINTEXT_EXT, ENCRYPTED_EXT] {
            let rel = format!("{CONNECTIONS_DIR}/{id}.{extension}");
            let path = self.root.join(&rel);
            match fs::remove_file(&path) {
                Ok(()) => return Ok(Some(rel)),
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(io_error(&path, error)),
            }
        }
        Ok(None)
    }

    /// Delete a folder file if present, returning its relative path.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Io`] when an existing file cannot be removed.
    pub fn delete_folder(&self, id: Uuid) -> Result<Option<String>, VaultError> {
        reject_if_symlink(&self.root.join(FOLDERS_DIR))?;
        for extension in [PLAINTEXT_EXT, ENCRYPTED_EXT] {
            let rel = format!("{FOLDERS_DIR}/{id}.{extension}");
            let path = self.root.join(&rel);
            match fs::remove_file(&path) {
                Ok(()) => return Ok(Some(rel)),
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(io_error(&path, error)),
            }
        }
        Ok(None)
    }

    /// Load every folder and connection, decrypting when the vault is sealed.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::VaultLocked`] when the vault is encrypted and no
    /// VMK is supplied, [`VaultError::AuthenticationFailed`] when an entity
    /// file was swapped or tampered with, and [`VaultError`] on filesystem or
    /// serialization failure.
    pub fn load_all(&self, vmk: Option<&VaultMasterKey>) -> Result<VaultCatalog, VaultError> {
        if self.manifest.encrypted && vmk.is_none() {
            return Err(VaultError::VaultLocked);
        }

        let mut folders = self.load_dir::<FolderEntry>(FOLDERS_DIR, vmk)?;
        folders.sort_by(|left, right| {
            (left.name.as_str(), left.id).cmp(&(right.name.as_str(), right.id))
        });

        let mut connections = self.load_dir::<ConnectionEntry>(CONNECTIONS_DIR, vmk)?;
        connections.sort_by(|left, right| {
            (left.name.as_str(), left.id).cmp(&(right.name.as_str(), right.id))
        });

        let mut identities = self.load_dir::<IdentityEntry>(IDENTITIES_DIR, vmk)?;
        identities.sort_by(|left, right| {
            (left.name.as_str(), left.id).cmp(&(right.name.as_str(), right.id))
        });

        Ok(VaultCatalog {
            manifest: self.manifest.clone(),
            folders,
            connections,
            identities,
        })
    }

    /// List entity IDs from filenames alone, without decrypting anything.
    ///
    /// This works while the vault is locked; it exposes only the structure a
    /// Git host already sees.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Io`] when the entity directories cannot be read.
    pub fn list_entity_ids(&self) -> Result<(Vec<Uuid>, Vec<Uuid>), VaultError> {
        Ok((
            collect_ids(&self.root.join(FOLDERS_DIR))?,
            collect_ids(&self.root.join(CONNECTIONS_DIR))?,
        ))
    }

    /// Tighten an existing vault on disk to owner-only permissions.
    ///
    /// On read-only or root-squashed mounts where `chmod` fails with `EROFS`
    /// or `EPERM`, opening succeeds only when the existing permissions are
    /// already owner-only (no group or other bits set); world- or
    /// group-readable vaults fail closed. Writes stay strictly `0600` (see
    /// [`write_private_file`]).
    fn restrict_permissions(&self) -> Result<(), VaultError> {
        reject_if_symlink(&self.root)?;
        migrate_permissions(&self.root, 0o700)?;
        for dir in [FOLDERS_DIR, CONNECTIONS_DIR, IDENTITIES_DIR] {
            let path = self.root.join(dir);
            reject_if_symlink(&path)?;
            if path.is_dir() {
                migrate_permissions(&path, 0o700)?;
                restrict_entity_files(&path)?;
            }
        }
        for file in [MANIFEST_FILE, KEYRING_FILE, MANIFEST_SIGNATURE_FILE] {
            let path = self.root.join(file);
            reject_if_symlink(&path)?;
            if path.is_file() {
                migrate_permissions(&path, 0o600)?;
            }
        }
        Ok(())
    }

    fn store_unlocked_vmk(&self, vmk: &VaultMasterKey) {
        let mut guard = match self.unlocked_vmk.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = Some(VaultMasterKey::from_bytes(*vmk.as_bytes()));
    }

    fn stored_unlocked_vmk(&self) -> Option<VaultMasterKey> {
        let guard = match self.unlocked_vmk.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard
            .as_ref()
            .map(|vmk| VaultMasterKey::from_bytes(*vmk.as_bytes()))
    }

    fn has_unlocked_vmk(&self) -> bool {
        let guard = match self.unlocked_vmk.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.is_some()
    }

    fn clear_unlocked_vmk(&self) {
        let mut guard = match self.unlocked_vmk.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = None;
    }

    /// Legacy keyrings without `vmk_verifier` are verified by decrypting an
    /// existing encrypted entity; an empty encrypted vault is accepted.
    fn verify_vmk_against_encrypted_entities(
        &self,
        vmk: &VaultMasterKey,
    ) -> Result<(), VaultError> {
        for dir in [FOLDERS_DIR, CONNECTIONS_DIR, IDENTITIES_DIR] {
            let dir_path = self.root.join(dir);
            reject_if_symlink(&dir_path)?;
            let entries = match fs::read_dir(&dir_path) {
                Ok(entries) => entries,
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                Err(error) => return Err(io_error(&dir_path, error)),
            };
            let mut rels = Vec::new();
            for entry in entries {
                let entry = entry.map_err(|error| io_error(&dir_path, error))?;
                let path = entry.path();
                reject_if_symlink(&path)?;
                if path.is_file() && path.extension().and_then(OsStr::to_str) == Some(ENCRYPTED_EXT)
                {
                    let name = path.file_name().and_then(OsStr::to_str).ok_or_else(|| {
                        VaultError::Io(format!("non-UTF-8 vault filename: {}", path.display()))
                    })?;
                    rels.push(format!("{dir}/{name}"));
                }
            }
            rels.sort();
            if let Some(rel) = rels.first() {
                let path = self.root.join(rel);
                reject_if_symlink(&path)?;
                let contents = read_to_string_bounded(&path, MAX_VAULT_FILE_BYTES)
                    .map_err(|error| io_error(&path, error))?;
                let envelope: EncryptedFileEnvelope = serde_json::from_str(&contents)?;
                open_file(
                    vmk,
                    self.manifest.vault_id,
                    rel,
                    self.manifest.schema_version,
                    &envelope,
                )?;
                return Ok(());
            }
        }
        Ok(())
    }

    fn create_layout(&self) -> Result<(), VaultError> {
        create_private_dir(&self.root)?;
        create_private_dir(&self.root.join(FOLDERS_DIR))?;
        create_private_dir(&self.root.join(CONNECTIONS_DIR))?;
        create_private_dir(&self.root.join(IDENTITIES_DIR))?;
        self.write_contents(MANIFEST_FILE, &to_canonical_json(&self.manifest)?)?;
        if let Some(keyring) = self.keyring.as_ref() {
            self.write_contents(KEYRING_FILE, &to_canonical_json(keyring)?)?;
        }
        Ok(())
    }

    /// Re-seal a plaintext catalog under this (now encrypted) handle's manifest.
    fn seal_catalog(&self, catalog: &VaultCatalog, vmk: &VaultMasterKey) -> Result<(), VaultError> {
        for folder in &catalog.folders {
            self.save_folder(folder, Some(vmk))?;
        }
        for connection in &catalog.connections {
            self.save_connection(connection, Some(vmk))?;
        }
        for identity in &catalog.identities {
            self.save_identity(identity, Some(vmk))?;
        }
        self.write_contents(MANIFEST_FILE, &to_canonical_json(&self.manifest)?)
    }

    /// Delete every entity file with `extension` in the entity directories.
    fn remove_entity_files(&self, extension: &str) -> Result<(), VaultError> {
        for dir in [FOLDERS_DIR, CONNECTIONS_DIR, IDENTITIES_DIR] {
            let dir_path = self.root.join(dir);
            reject_if_symlink(&self.root.join(dir))?;
            let entries = match fs::read_dir(&dir_path) {
                Ok(entries) => entries,
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                Err(error) => return Err(io_error(&dir_path, error)),
            };
            for entry in entries {
                let entry = entry.map_err(|error| io_error(&dir_path, error))?;
                let path = entry.path();
                if path.extension().and_then(OsStr::to_str) != Some(extension) {
                    continue;
                }
                fs::remove_file(&path).map_err(|error| io_error(&path, error))?;
            }
        }
        Ok(())
    }

    fn save_entity<T: Serialize>(
        &self,
        dir: &str,
        id: Uuid,
        entity: &T,
        vmk: Option<&VaultMasterKey>,
    ) -> Result<String, VaultError> {
        let rel = format!("{dir}/{id}.{}", self.extension());
        reject_if_symlink(&self.root.join(dir))?;
        reject_if_symlink(&self.root.join(&rel))?;
        let contents = if self.manifest.encrypted {
            let vmk = vmk.ok_or(VaultError::VaultLocked)?;
            // Zeroize the serialized plaintext as soon as the envelope is sealed.
            let plaintext = Zeroizing::new(to_canonical_json(entity)?);
            let envelope = seal_file(
                vmk,
                self.manifest.vault_id,
                &rel,
                self.manifest.schema_version,
                plaintext.as_bytes(),
            )?;
            to_canonical_json(&envelope)?
        } else {
            to_canonical_json(entity)?
        };
        self.write_contents(&rel, &contents)?;
        Ok(rel)
    }

    fn load_dir<T: DeserializeOwned>(
        &self,
        dir: &str,
        vmk: Option<&VaultMasterKey>,
    ) -> Result<Vec<T>, VaultError> {
        let dir_path = self.root.join(dir);
        reject_if_symlink(&dir_path)?;
        let entries = match fs::read_dir(&dir_path) {
            Ok(entries) => entries,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(io_error(&dir_path, error)),
        };

        let wanted = self.extension();
        let mut entities = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| io_error(&dir_path, error))?;
            let path = entry.path();
            reject_if_symlink(&path)?;
            // A plaintext entity inside an encrypted vault is injected data;
            // never silently ignore it.
            if self.manifest.encrypted
                && path.is_file()
                && path.extension().and_then(OsStr::to_str) == Some(PLAINTEXT_EXT)
            {
                return Err(VaultError::PlaintextInEncryptedVault(
                    path.display().to_string(),
                ));
            }
            if path.extension().and_then(OsStr::to_str) != Some(wanted) {
                continue;
            }
            let name = path.file_name().and_then(OsStr::to_str).ok_or_else(|| {
                VaultError::Io(format!("non-UTF-8 vault filename: {}", path.display()))
            })?;
            entities.push(self.load_entity(&format!("{dir}/{name}"), vmk)?);
        }
        Ok(entities)
    }

    fn load_entity<T: DeserializeOwned>(
        &self,
        rel: &str,
        vmk: Option<&VaultMasterKey>,
    ) -> Result<T, VaultError> {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            reject_if_symlink(parent)?;
        }
        reject_if_symlink(&path)?;
        let contents = read_to_string_bounded(&path, MAX_VAULT_FILE_BYTES)
            .map_err(|error| io_error(&path, error))?;
        if self.manifest.encrypted {
            let vmk = vmk.ok_or(VaultError::VaultLocked)?;
            let envelope: EncryptedFileEnvelope = serde_json::from_str(&contents)?;
            let plaintext = open_file(
                vmk,
                self.manifest.vault_id,
                rel,
                self.manifest.schema_version,
                &envelope,
            )?;
            Ok(serde_json::from_slice(&plaintext)?)
        } else {
            Ok(serde_json::from_str(&contents)?)
        }
    }

    fn write_contents(&self, rel: &str, contents: &str) -> Result<(), VaultError> {
        let path = self.root.join(rel);
        reject_if_symlink(&self.root)?;
        reject_if_symlink(&path)?;
        if let Some(parent) = path.parent() {
            reject_if_symlink(parent)?;
            create_private_dir(parent)?;
        }
        reject_if_symlink(&path)?;
        write_private_file(&path, contents.as_bytes())
    }

    /// Entity file extension for the current vault mode.
    fn extension(&self) -> &'static str {
        if self.manifest.encrypted {
            ENCRYPTED_EXT
        } else {
            PLAINTEXT_EXT
        }
    }
}

const PLAINTEXT_EXT: &str = "json";
const ENCRYPTED_EXT: &str = "enc";

/// Recompute a recipient wrap's public-key fingerprint and reject a stored
/// fingerprint that disagrees with the recomputed value.
fn verified_recipient_fingerprint(wrapped: &HybridWrappedVmk) -> Result<String, VaultError> {
    if let Some(public_key) = &wrapped.recipient_public_key {
        if public_key.recipient_id != wrapped.recipient_id {
            return Err(VaultError::InvalidKeyMaterial(
                "recipient public key id does not match wrap recipient_id",
            ));
        }
        let recomputed = recipient_key_fingerprint(public_key)?;
        if !wrapped.key_fingerprint.is_empty() && wrapped.key_fingerprint != recomputed {
            return Err(VaultError::InvalidKeyMaterial(
                "stored recipient fingerprint does not match public key",
            ));
        }
        Ok(recomputed)
    } else if wrapped.key_fingerprint.is_empty() {
        Ok(wrapped_recipient_fingerprint(wrapped))
    } else {
        Ok(wrapped.key_fingerprint.clone())
    }
}

/// Verify a remaining recipient's public key against the recomputed and
/// locally pinned fingerprint before re-wrapping the rotated VMK.
fn pinned_rotation_public_key<'a>(
    wrapped: &'a HybridWrappedVmk,
    pinned_recipients: &std::collections::BTreeMap<String, String>,
) -> Result<&'a HybridKemPublicKey, VaultError> {
    let public_key =
        wrapped
            .recipient_public_key
            .as_ref()
            .ok_or(VaultError::InvalidKeyMaterial(
                "recipient wrap lacks stored public key for VMK rotation",
            ))?;
    let recomputed = verified_recipient_fingerprint(wrapped)?;
    let pinned =
        pinned_recipients
            .get(&wrapped.recipient_id)
            .ok_or(VaultError::InvalidKeyMaterial(
                "recipient is not locally pinned for VMK rotation",
            ))?;
    if pinned != &recomputed {
        return Err(VaultError::InvalidKeyMaterial(
            "recipient public key fingerprint does not match locally pinned fingerprint",
        ));
    }
    Ok(public_key)
}

fn validate_schema_version(found: u32) -> Result<(), VaultError> {
    if found == 0 || found > SUPPORTED_SCHEMA_VERSION {
        return Err(VaultError::UnsupportedSchemaVersion {
            found,
            supported: SUPPORTED_SCHEMA_VERSION,
        });
    }
    Ok(())
}

fn wrap_vmk_for_recipients(
    vmk: &VaultMasterKey,
    recipients: &[HybridKemPublicKey],
    vault_id: Uuid,
) -> Result<Vec<HybridWrappedVmk>, VaultError> {
    let mut seen = BTreeSet::new();
    let mut wraps = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        if recipient.recipient_id.is_empty() {
            return Err(VaultError::InvalidKeyMaterial(
                "recipient id must not be empty",
            ));
        }
        if !seen.insert(recipient.recipient_id.clone()) {
            return Err(VaultError::InvalidKeyMaterial(
                "duplicate recipient id in recipient list",
            ));
        }
        wraps.push(wrap_vmk_for_recipient(vmk, recipient, vault_id)?);
    }
    Ok(wraps)
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> Result<(), VaultError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    reject_if_symlink(path)?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|error| io_error(path, error))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|error| io_error(path, error))
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> Result<(), VaultError> {
    reject_if_symlink(path)?;
    fs::create_dir_all(path).map_err(|error| io_error(path, error))
}

fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), VaultError> {
    reject_if_symlink(path)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    reject_if_symlink(parent)?;
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault-file".to_owned());

    // Write to a freshly created sibling temp file, then atomically rename
    // over the target. The rename replaces the target path itself (never
    // following a symlink planted at the target), and `create_new` guarantees
    // the temp file cannot be a pre-planted symlink or FIFO.
    let mut temp_path: Option<PathBuf> = None;
    let mut file: Option<fs::File> = None;
    for _ in 0..16 {
        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix).map_err(VaultError::from)?;
        let suffix_hex: String = suffix.iter().map(|byte| format!("{byte:02x}")).collect();
        let candidate = parent.join(format!(".{file_name}.tmp-{suffix_hex}"));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;

            options.mode(0o600);
        }
        match options.open(&candidate) {
            Ok(opened) => {
                temp_path = Some(candidate);
                file = Some(opened);
                break;
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(io_error(&candidate, error)),
        }
    }
    let (temp_path, mut file) = match (temp_path, file) {
        (Some(temp_path), Some(file)) => (temp_path, file),
        _ => {
            return Err(VaultError::Io(format!(
                "could not create temporary file beside {}",
                path.display()
            )));
        }
    };

    let write_result = (|| -> Result<(), VaultError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|error| io_error(&temp_path, error))?;
        }
        file.write_all(contents)
            .map_err(|error| io_error(&temp_path, error))?;
        file.flush().map_err(|error| io_error(&temp_path, error))?;
        file.sync_all()
            .map_err(|error| io_error(&temp_path, error))?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }

    // Re-verify the target is not a symlink a racing writer planted.
    if let Err(error) = reject_if_symlink(path) {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }
    if let Err(error) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(io_error(path, error));
    }
    reject_if_symlink(path)?;
    restrict_file(path)
}

#[cfg(unix)]
fn restrict_file(path: &Path) -> Result<(), VaultError> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|error| io_error(path, error))
}

#[cfg(not(unix))]
fn restrict_file(_path: &Path) -> Result<(), VaultError> {
    Ok(())
}

/// Whether a chmod failure only means this mount cannot be tightened.
///
/// `EPERM` covers a root-squashed network share and `EROFS` a read-only
/// mount; neither may block opening a vault.
#[cfg(unix)]
fn is_immutable_mount(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
    )
}

/// Whether an existing Unix mode is already restricted to the owner (no group
/// or other permission bits set).
#[cfg(unix)]
fn is_owner_only_mode(mode: u32) -> bool {
    (mode & 0o077) == 0
}

/// Tighten one existing path during the open-time permission migration.
///
/// On read-only or root-squashed mounts where `chmod` fails with `EROFS` or
/// `EPERM`, succeed only when the existing permissions are already owner-only
/// (no group/other bits); fail closed if the vault would remain readable by
/// other local users.
#[cfg(unix)]
fn migrate_permissions(path: &Path, mode: u32) -> Result<(), VaultError> {
    use std::os::unix::fs::PermissionsExt;

    reject_if_symlink(path)?;
    match fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
        Ok(()) => Ok(()),
        Err(error) if is_immutable_mount(&error) => {
            let current = fs::symlink_metadata(path)
                .map_err(|meta_err| io_error(path, meta_err))?
                .permissions()
                .mode();
            if is_owner_only_mode(current) {
                Ok(())
            } else {
                Err(io_error(path, error))
            }
        }
        Err(error) => Err(io_error(path, error)),
    }
}

#[cfg(not(unix))]
fn migrate_permissions(path: &Path, _mode: u32) -> Result<(), VaultError> {
    reject_if_symlink(path)
}

/// Tighten every regular file inside one entity directory (`folders/`,
/// `connections/`, `identities/`) so vaults written before entity files were
/// `0600` are migrated on open.
fn restrict_entity_files(dir: &Path) -> Result<(), VaultError> {
    reject_if_symlink(dir)?;
    let entries = fs::read_dir(dir).map_err(|error| io_error(dir, error))?;
    for entry in entries {
        let entry = entry.map_err(|error| io_error(dir, error))?;
        let path = entry.path();
        reject_if_symlink(&path)?;
        if path.is_file() {
            migrate_permissions(&path, 0o600)?;
        }
    }
    Ok(())
}

/// Whether any entity directory below `root` holds a `*.<extension>` file.
fn dir_has_extension(root: &Path, extension: &str) -> Result<bool, VaultError> {
    for dir in [FOLDERS_DIR, CONNECTIONS_DIR, IDENTITIES_DIR] {
        let dir_path = root.join(dir);
        let entries = match fs::read_dir(&dir_path) {
            Ok(entries) => entries,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(io_error(&dir_path, error)),
        };
        for entry in entries {
            let entry = entry.map_err(|error| io_error(&dir_path, error))?;
            let path = entry.path();
            reject_if_symlink(&path)?;
            if path.is_file() && path.extension().and_then(OsStr::to_str) == Some(extension) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn io_error(path: &Path, error: std::io::Error) -> VaultError {
    VaultError::Io(format!("{}: {error}", path.display()))
}

/// Reject `path` when its final component is a symlink.
///
/// Vault files live in a Git working tree another tool (or attacker) may
/// have planted symlinks in; following one could read or chmod outside the
/// vault. A missing path is not an error: callers handle absence themselves.
fn reject_if_symlink(path: &Path) -> Result<(), VaultError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(VaultError::SymlinkNotAllowed(path.to_path_buf()))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error(path, error)),
    }
}

fn collect_ids(dir: &Path) -> Result<Vec<Uuid>, VaultError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(io_error(dir, error)),
    };

    let mut ids = BTreeSet::new();
    for entry in entries {
        let entry = entry.map_err(|error| io_error(dir, error))?;
        if let Some(id) = entry
            .path()
            .file_stem()
            .and_then(OsStr::to_str)
            .and_then(|stem| Uuid::parse_str(stem).ok())
        {
            ids.insert(id);
        }
    }
    Ok(ids.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use pylora_core::SecretString;

    use super::*;
    use crate::crypto::wrap_vmk_for_recipient;
    use pylora_core::{FieldValue, IdentityAuthMethod, ProtocolKind, SecretRef, ValidationError};

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    /// Minimal RAII temporary directory (no extra crates).
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "pylora-repo-{label}-{}-{nanos}-{}",
                std::process::id(),
                TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn folder(id: Uuid, name: &str) -> FolderEntry {
        FolderEntry {
            id,
            name: name.to_owned(),
            parent_id: None,
            sort_order: 0,
            defaults: BTreeMap::new(),
        }
    }

    fn connection(id: Uuid, name: &str, host: &str) -> ConnectionEntry {
        ConnectionEntry {
            id,
            name: name.to_owned(),
            folder_id: None,
            protocol: ProtocolKind::Ssh,
            host: host.to_owned(),
            port: Some(22),
            username: Some("alice".to_owned()),
            secret_ref: Some(SecretRef::OnePassword("vault/item".to_owned())),
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: vec!["prod".to_owned()],
            logging_enabled: true,
            serial: None,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            ssh_tunnels: Vec::new(),
            extra: BTreeMap::new(),
        }
    }

    fn password(value: &str) -> SecretString {
        SecretString::from(value.to_owned())
    }

    fn identity(id: Uuid, name: &str, share_bindings: bool) -> IdentityEntry {
        IdentityEntry {
            id,
            name: name.to_owned(),
            auth_method: IdentityAuthMethod::Password,
            share_bindings,
            username: Some(FieldValue::Text("alice".to_owned())),
            secret_ref: Some(SecretRef::OnePassword("Team/Prod/password".to_owned())),
            identity_file: Some(FieldValue::Text("~/.ssh/id_ed25519".to_owned())),
            custom_fields: BTreeMap::from([(
                "otp".to_owned(),
                FieldValue::SecretRef(SecretRef::Keychain("pylora/prod-otp".to_owned())),
            )]),
        }
    }

    #[test]
    fn identities_round_trip_and_private_bindings_stay_out_of_the_vault() {
        let temp = TempDir::new("identities");
        let root = temp.path().join("vault");
        let repository = VaultRepository::init_plaintext(&root, "Team").expect("init");

        let shared = identity(Uuid::from_u128(41), "shared-prod", true);
        let private = identity(Uuid::from_u128(42), "private-lab", false);

        let shared_rel = repository
            .save_identity(&shared, None)
            .expect("save shared identity");
        let private_rel = repository
            .save_identity(&private, None)
            .expect("save private identity");
        assert_eq!(shared_rel, format!("identities/{}.json", shared.id));
        assert_eq!(private_rel, format!("identities/{}.json", private.id));

        let shared_on_disk = fs::read_to_string(root.join(&shared_rel)).expect("read shared");
        assert!(shared_on_disk.contains("op://Team/Prod/password"));
        assert!(shared_on_disk.contains("\"alice\""));
        assert!(shared_on_disk.contains("keychain://pylora/prod-otp"));

        // A private identity keeps its vault-visible metadata only.
        let private_on_disk = fs::read_to_string(root.join(&private_rel)).expect("read private");
        for leaked in [
            "alice",
            "op://",
            "keychain://",
            "id_ed25519",
            "secret_ref",
            "custom_fields",
        ] {
            assert!(!private_on_disk.contains(leaked), "leaked {leaked}");
        }
        assert!(private_on_disk.contains("private-lab"));
        assert!(private_on_disk.contains("\"share_bindings\": false"));

        let reopened = VaultRepository::open(&root).expect("open");
        assert_eq!(
            reopened
                .load_identity(shared.id, None)
                .expect("load shared"),
            Some(shared.clone())
        );
        assert_eq!(
            reopened
                .load_identity(private.id, None)
                .expect("load private"),
            Some(private.for_vault_storage())
        );
        assert_eq!(
            reopened
                .load_identity(Uuid::from_u128(99), None)
                .expect("missing identity"),
            None
        );

        // Sorted by `(name, id)`: private-lab precedes shared-prod.
        assert_eq!(
            reopened.list_identities(None).expect("list identities"),
            vec![private.for_vault_storage(), shared.clone()]
        );
        assert_eq!(
            reopened.load_all(None).expect("load all").identities,
            vec![private.for_vault_storage(), shared]
        );

        assert_eq!(
            reopened.delete_identity(private.id).expect("delete"),
            Some(private_rel)
        );
        assert_eq!(
            reopened.delete_identity(private.id).expect("delete again"),
            None
        );
        assert_eq!(
            reopened.list_identities(None).expect("relist"),
            vec![identity(Uuid::from_u128(41), "shared-prod", true)]
        );
    }

    #[test]
    fn encrypted_vault_seals_and_round_trips_an_identity() {
        let temp = TempDir::new("identity-sealed");
        let root = temp.path().join("vault");
        let (repository, vmk) = VaultRepository::init_encrypted_password(
            &root,
            "Team",
            &password("vault password"),
            Argon2Params::default(),
        )
        .expect("init");

        let shared = identity(Uuid::from_u128(51), "prod-team", true);
        let rel = repository
            .save_identity(&shared, Some(&vmk))
            .expect("save identity");
        assert_eq!(rel, format!("identities/{}.enc", shared.id));
        assert!(matches!(
            repository.save_identity(&shared, None),
            Err(VaultError::VaultLocked)
        ));

        let on_disk = fs::read_to_string(root.join(&rel)).expect("read sealed identity");
        for leaked in ["prod-team", "alice", "op://Team/Prod/password"] {
            assert!(!on_disk.contains(leaked), "sealed file leaked {leaked}");
        }

        assert!(matches!(
            repository.load_identity(shared.id, None),
            Err(VaultError::VaultLocked)
        ));
        assert!(matches!(
            repository.list_identities(None),
            Err(VaultError::VaultLocked)
        ));

        let reopened = VaultRepository::open(&root).expect("open");
        let unlocked = reopened
            .unlock_with_password(&password("vault password"))
            .expect("unlock");
        assert_eq!(
            reopened
                .load_identity(shared.id, Some(&unlocked))
                .expect("load identity"),
            Some(shared.clone())
        );
        assert_eq!(
            reopened
                .load_all(Some(&unlocked))
                .expect("load all")
                .identities,
            vec![shared]
        );
    }

    #[test]
    fn in_place_encryption_upgrade_seals_identities_too() {
        let temp = TempDir::new("identity-upgrade");
        let root = temp.path().join("vault");
        let mut repository = VaultRepository::init_plaintext(&root, "Team").expect("init");

        let shared = identity(Uuid::from_u128(61), "prod-team", true);
        repository
            .save_identity(&shared, None)
            .expect("save identity");

        let vault_password = password("upgrade password");
        repository
            .enable_password_encryption(&vault_password)
            .expect("enable encryption");

        assert!(!root.join(format!("identities/{}.json", shared.id)).exists());
        assert!(root.join(format!("identities/{}.enc", shared.id)).is_file());

        let unlocked = VaultRepository::open(&root)
            .expect("reopen")
            .unlock_with_password(&vault_password)
            .expect("unlock");
        assert_eq!(
            repository
                .load_all(Some(&unlocked))
                .expect("load all")
                .identities,
            vec![shared]
        );
    }

    #[test]
    fn plaintext_vault_round_trips_through_the_filesystem() {
        let temp = TempDir::new("plaintext");
        let root = temp.path().join("vault");
        let repository = VaultRepository::init_plaintext(&root, "Personal").expect("init");

        let folder_id = Uuid::from_u128(1);
        let connection_id = Uuid::from_u128(2);
        let fol = folder(folder_id, "prod");
        let conn = connection(connection_id, "web", "example.internal");

        let folder_rel = repository.save_folder(&fol, None).expect("save folder");
        let connection_rel = repository
            .save_connection(&conn, None)
            .expect("save connection");
        assert_eq!(folder_rel, format!("folders/{folder_id}.json"));
        assert_eq!(connection_rel, format!("connections/{connection_id}.json"));
        assert!(root.join(&folder_rel).is_file());
        assert!(root.join(&connection_rel).is_file());

        let reopened = VaultRepository::open(&root).expect("open");
        assert!(reopened.keyring().is_none());
        let catalog = reopened.load_all(None).expect("load all");
        assert_eq!(catalog.manifest, reopened.manifest().clone());
        assert_eq!(catalog.folders, vec![fol]);
        assert_eq!(catalog.connections, vec![conn]);

        assert_eq!(
            reopened.delete_connection(connection_id).expect("delete"),
            Some(connection_rel)
        );
        assert!(
            !root
                .join(format!("connections/{connection_id}.json"))
                .exists()
        );
        assert_eq!(
            reopened
                .delete_connection(connection_id)
                .expect("delete again"),
            None
        );
        assert_eq!(
            reopened.load_all(None).expect("reload").connections,
            Vec::new()
        );
    }

    #[test]
    fn encrypted_vault_seals_entities_and_requires_unlock() {
        let temp = TempDir::new("encrypted");
        let root = temp.path().join("vault");
        let vault_password = password("correct horse battery staple");
        let (repository, vmk) = VaultRepository::init_encrypted_password(
            &root,
            "Team",
            &vault_password,
            Argon2Params::default(),
        )
        .expect("init");

        let folder_id = Uuid::from_u128(11);
        let connection_id = Uuid::from_u128(12);
        let fol = folder(folder_id, "prod");
        let conn = connection(connection_id, "web", "secret.example.internal");

        let folder_rel = repository
            .save_folder(&fol, Some(&vmk))
            .expect("save folder");
        let connection_rel = repository
            .save_connection(&conn, Some(&vmk))
            .expect("save connection");
        assert_eq!(folder_rel, format!("folders/{folder_id}.enc"));
        assert_eq!(connection_rel, format!("connections/{connection_id}.enc"));
        assert!(matches!(
            repository.save_connection(&conn, None),
            Err(VaultError::VaultLocked)
        ));

        let on_disk = fs::read_to_string(root.join(&connection_rel)).expect("read sealed file");
        assert!(!on_disk.contains("secret.example.internal"));
        assert!(!on_disk.contains("\"web\""));

        assert!(matches!(
            repository.load_all(None),
            Err(VaultError::VaultLocked)
        ));
        assert_eq!(
            repository.list_entity_ids().expect("list while locked"),
            (vec![folder_id], vec![connection_id])
        );

        let reopened = VaultRepository::open(&root).expect("open");
        assert!(reopened.keyring().is_some());
        assert!(matches!(
            reopened.unlock_with_password(&password("wrong password")),
            Err(VaultError::AuthenticationFailed)
        ));
        let unlocked = reopened
            .unlock_with_password(&vault_password)
            .expect("unlock");
        assert_eq!(unlocked.as_bytes(), vmk.as_bytes());

        let catalog = reopened.load_all(Some(&unlocked)).expect("load all");
        assert_eq!(
            catalog,
            VaultCatalog {
                manifest: reopened.manifest().clone(),
                folders: vec![fol],
                connections: vec![conn],
                identities: Vec::new(),
            }
        );
    }

    #[test]
    fn in_place_encryption_upgrade_seals_existing_entities() {
        let temp = TempDir::new("upgrade");
        let root = temp.path().join("vault");
        let mut repository = VaultRepository::init_plaintext(&root, "Personal").expect("init");

        let fol = folder(Uuid::from_u128(31), "prod");
        let conn = connection(Uuid::from_u128(32), "web", "web.example.internal");
        repository.save_folder(&fol, None).expect("save folder");
        repository
            .save_connection(&conn, None)
            .expect("save connection");

        let vault_password = password("upgrade password");
        assert!(matches!(
            repository.enable_password_encryption(&password("")),
            Err(VaultError::EmptyPassword)
        ));
        assert!(!repository.manifest().encrypted);

        repository
            .enable_password_encryption(&vault_password)
            .expect("enable encryption");
        assert!(repository.manifest().encrypted);
        assert!(repository.keyring().is_some());
        assert!(matches!(
            repository.enable_password_encryption(&vault_password),
            Err(VaultError::AlreadyEncrypted)
        ));

        // No plaintext entity file survives the upgrade.
        for rel in [
            format!("folders/{}.json", fol.id),
            format!("connections/{}.json", conn.id),
        ] {
            assert!(!root.join(rel).exists(), "plaintext entity must be gone");
        }
        let sealed = fs::read_to_string(root.join(format!("connections/{}.enc", conn.id)))
            .expect("read sealed connection");
        assert!(!sealed.contains("web.example.internal"));

        // The handle needs an explicit VMK, like every other encrypted repo.
        assert!(matches!(
            repository.load_all(None),
            Err(VaultError::VaultLocked)
        ));

        let unlocked = VaultRepository::open(&root)
            .expect("reopen")
            .unlock_with_password(&vault_password)
            .expect("unlock");
        let catalog = repository.load_all(Some(&unlocked)).expect("load all");
        assert_eq!(catalog.folders, vec![fol]);
        assert_eq!(catalog.connections, vec![conn]);
    }

    #[test]
    fn file_swap_between_encrypted_connections_fails_authentication() {
        let temp = TempDir::new("swap");
        let root = temp.path().join("vault");
        let (repository, vmk) = VaultRepository::init_encrypted_password(
            &root,
            "Team",
            &password("vault password"),
            Argon2Params::default(),
        )
        .expect("init");

        let first = Uuid::from_u128(21);
        let second = Uuid::from_u128(22);
        repository
            .save_connection(&connection(first, "alpha", "alpha.internal"), Some(&vmk))
            .expect("save first");
        repository
            .save_connection(&connection(second, "beta", "beta.internal"), Some(&vmk))
            .expect("save second");

        let first_path = root.join(format!("connections/{first}.enc"));
        let second_path = root.join(format!("connections/{second}.enc"));
        fs::copy(&first_path, &second_path).expect("swap ciphertexts");

        assert!(matches!(
            repository.load_all(Some(&vmk)),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    #[test]
    fn recipient_wrap_unlocks_a_team_vault() {
        let temp = TempDir::new("recipient");
        let root = temp.path().join("vault");
        let (repository, _) = VaultRepository::init_encrypted_password(
            &root,
            "Team",
            &password("vault password"),
            Argon2Params::default(),
        )
        .expect("init");

        let keypair = HybridKemKeypair::generate("alice").expect("keygen");
        let vmk = VaultMasterKey::from_bytes([0x42; 32]);
        let mut keyring = repository.keyring().cloned().expect("keyring");
        keyring.recipient_wraps.push(
            wrap_vmk_for_recipient(&vmk, &keypair.public_key(), repository.manifest().vault_id)
                .expect("wrap"),
        );
        fs::write(
            root.join(KEYRING_FILE),
            to_canonical_json(&keyring).expect("serialize keyring"),
        )
        .expect("write keyring");

        let reopened = VaultRepository::open(&root).expect("open");
        let unlocked = reopened
            .unlock_with_recipient(&keypair)
            .expect("unlock with recipient");
        assert_eq!(unlocked.as_bytes(), vmk.as_bytes());

        let stranger = HybridKemKeypair::generate("bob").expect("keygen");
        assert!(matches!(
            reopened.unlock_with_recipient(&stranger),
            Err(VaultError::MissingKeyring)
        ));
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;

        fs::metadata(path)
            .unwrap_or_else(|error| panic!("metadata {}: {error}", path.display()))
            .permissions()
            .mode()
            & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn vault_directories_and_entity_files_are_owner_only() {
        let temp = TempDir::new("permissions");
        let root = temp.path().join("vault");
        let repository = VaultRepository::init_plaintext(&root, "Personal").expect("init");

        let fol = folder(Uuid::from_u128(81), "prod");
        let conn = connection(Uuid::from_u128(82), "web", "web.example.internal");
        let ident = identity(Uuid::from_u128(83), "prod-team", true);
        let folder_rel = repository.save_folder(&fol, None).expect("save folder");
        let connection_rel = repository
            .save_connection(&conn, None)
            .expect("save connection");
        let identity_rel = repository
            .save_identity(&ident, None)
            .expect("save identity");

        assert_eq!(mode_of(&root), 0o700, "vault root");
        for dir in [FOLDERS_DIR, CONNECTIONS_DIR, IDENTITIES_DIR] {
            assert_eq!(mode_of(&root.join(dir)), 0o700, "directory {dir}");
        }
        for rel in [
            MANIFEST_FILE.to_owned(),
            folder_rel,
            connection_rel,
            identity_rel,
        ] {
            assert_eq!(mode_of(&root.join(&rel)), 0o600, "file {rel}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn reopening_migrates_an_existing_vault_to_owner_only_permissions() {
        let temp = TempDir::new("permissions-migrate");
        let root = temp.path().join("vault");
        let vault_password = password("vault password");
        let (repository, vmk) = VaultRepository::init_encrypted_password(
            &root,
            "Team",
            &vault_password,
            Argon2Params::default(),
        )
        .expect("init");
        let connection_rel = repository
            .save_connection(
                &connection(Uuid::from_u128(84), "web", "web.internal"),
                Some(&vmk),
            )
            .expect("save connection");
        let folder_rel = repository
            .save_folder(&folder(Uuid::from_u128(86), "prod"), Some(&vmk))
            .expect("save folder");
        let identity_rel = repository
            .save_identity(
                &identity(Uuid::from_u128(87), "prod-team", true),
                Some(&vmk),
            )
            .expect("save identity");

        // Simulate a vault written before owner-only permissions were enforced.
        let loosen = |path: &Path, mode: u32| {
            use std::os::unix::fs::PermissionsExt;

            fs::set_permissions(path, fs::Permissions::from_mode(mode))
                .unwrap_or_else(|error| panic!("chmod {}: {error}", path.display()));
        };
        loosen(&root, 0o755);
        for dir in [FOLDERS_DIR, CONNECTIONS_DIR, IDENTITIES_DIR] {
            loosen(&root.join(dir), 0o755);
        }
        for file in [
            MANIFEST_FILE,
            KEYRING_FILE,
            connection_rel.as_str(),
            folder_rel.as_str(),
            identity_rel.as_str(),
        ] {
            loosen(&root.join(file), 0o644);
        }

        VaultRepository::open(&root).expect("reopen");

        assert_eq!(mode_of(&root), 0o700, "vault root");
        for dir in [FOLDERS_DIR, CONNECTIONS_DIR, IDENTITIES_DIR] {
            assert_eq!(mode_of(&root.join(dir)), 0o700, "directory {dir}");
        }
        for file in [
            MANIFEST_FILE,
            KEYRING_FILE,
            connection_rel.as_str(),
            folder_rel.as_str(),
            identity_rel.as_str(),
        ] {
            assert_eq!(mode_of(&root.join(file)), 0o600, "file {file}");
        }
    }

    #[test]
    fn flipping_encrypted_false_on_an_encrypted_vault_is_rejected() {
        let temp = TempDir::new("downgrade");
        let root = temp.path().join("vault");
        let (repository, vmk) = VaultRepository::init_encrypted_password(
            &root,
            "Team",
            &password("vault password"),
            Argon2Params::default(),
        )
        .expect("init");
        repository
            .save_connection(
                &connection(Uuid::from_u128(85), "web", "web.internal"),
                Some(&vmk),
            )
            .expect("save connection");

        // Keep the real encrypted artifacts but claim the vault is plaintext.
        let mut downgraded = repository.manifest().clone();
        downgraded.encrypted = false;
        fs::write(
            root.join(MANIFEST_FILE),
            to_canonical_json(&downgraded).expect("serialize downgraded manifest"),
        )
        .expect("write manifest");

        let error = VaultRepository::open(&root).expect_err("downgrade must be rejected");
        assert!(matches!(error, VaultError::EncryptionDowngrade));
        assert!(
            error.to_string().contains("encryption downgrade detected"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn stray_plaintext_entity_in_an_encrypted_vault_is_rejected() {
        let temp = TempDir::new("plaintext-injection");
        let root = temp.path().join("vault");
        let vault_password = password("vault password");
        let (repository, vmk) = VaultRepository::init_encrypted_password(
            &root,
            "Team",
            &vault_password,
            Argon2Params::default(),
        )
        .expect("init");
        repository
            .save_connection(
                &connection(Uuid::from_u128(86), "web", "web.internal"),
                Some(&vmk),
            )
            .expect("save connection");

        // An attacker drops a plaintext entity into the sealed vault.
        fs::write(
            root.join(CONNECTIONS_DIR).join("evil.json"),
            "{\"id\":\"00000000-0000-0000-0000-000000000000\"}",
        )
        .expect("inject plaintext entity");

        let reopened = VaultRepository::open(&root).expect("open");
        let unlocked = reopened
            .unlock_with_password(&vault_password)
            .expect("unlock");
        let error = reopened
            .load_all(Some(&unlocked))
            .expect_err("plaintext entity must be rejected");
        assert!(matches!(error, VaultError::PlaintextInEncryptedVault(_)));
        assert!(
            error
                .to_string()
                .contains("plaintext entity file found in encrypted vault"),
            "unexpected error: {error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_connections_directory_is_rejected_on_open_and_save() {
        let temp = TempDir::new("symlink-connections-dir");
        let root = temp.path().join("vault");
        let repository = VaultRepository::init_plaintext(&root, "Team").expect("init");

        let outside = temp.path().join("outside-connections");
        fs::create_dir_all(&outside).expect("create outside dir");
        fs::write(outside.join("evil.json"), "{}").expect("write outside file");
        fs::remove_dir_all(root.join(CONNECTIONS_DIR)).expect("remove connections dir");
        std::os::unix::fs::symlink(&outside, root.join(CONNECTIONS_DIR)).expect("symlink dir");

        assert!(matches!(
            VaultRepository::open(&root),
            Err(VaultError::SymlinkNotAllowed(_))
        ));
        assert!(matches!(
            repository.save_connection(
                &connection(Uuid::from_u128(91), "web", "web.internal"),
                None
            ),
            Err(VaultError::SymlinkNotAllowed(_))
        ));
        assert_eq!(
            fs::read_to_string(outside.join("evil.json")).expect("read outside"),
            "{}",
            "symlink target must never be written through"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_connection_file_is_rejected_on_open_and_save() {
        let temp = TempDir::new("symlink-connection-file");
        let root = temp.path().join("vault");
        let repository = VaultRepository::init_plaintext(&root, "Team").expect("init");
        let conn = connection(Uuid::from_u128(92), "web", "web.internal");
        let rel = repository
            .save_connection(&conn, None)
            .expect("save connection");

        let outside_target = temp.path().join("outside-connection.json");
        fs::write(&outside_target, "outside").expect("write outside target");
        let entity_path = root.join(&rel);
        fs::remove_file(&entity_path).expect("remove entity file");
        std::os::unix::fs::symlink(&outside_target, &entity_path).expect("symlink entity file");

        assert!(matches!(
            VaultRepository::open(&root),
            Err(VaultError::SymlinkNotAllowed(_))
        ));
        assert!(matches!(
            repository.save_connection(&conn, None),
            Err(VaultError::SymlinkNotAllowed(_))
        ));
        assert!(matches!(
            repository.load_all(None),
            Err(VaultError::SymlinkNotAllowed(_))
        ));
        assert_eq!(
            fs::read_to_string(&outside_target).expect("read outside target"),
            "outside",
            "symlink target must never be written through"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_keyring_is_rejected_on_open() {
        let temp = TempDir::new("symlink-keyring");
        let root = temp.path().join("vault");
        let (repository, _vmk) = VaultRepository::init_encrypted_password(
            &root,
            "Team",
            &password("vault password"),
            Argon2Params::default(),
        )
        .expect("init");
        assert!(repository.keyring().is_some());

        let outside_keyring = temp.path().join("outside-vault-key.json");
        fs::copy(root.join(KEYRING_FILE), &outside_keyring).expect("copy keyring");
        fs::remove_file(root.join(KEYRING_FILE)).expect("remove keyring");
        std::os::unix::fs::symlink(&outside_keyring, root.join(KEYRING_FILE))
            .expect("symlink keyring");

        assert!(matches!(
            VaultRepository::open(&root),
            Err(VaultError::SymlinkNotAllowed(_))
        ));
    }

    #[test]
    fn prepended_forged_recipient_wrap_does_not_block_valid_wrap() {
        let temp = TempDir::new("forged-recipient-wrap");
        let root = temp.path().join("vault");
        let (repository, _) = VaultRepository::init_encrypted_password(
            &root,
            "Team",
            &password("vault password"),
            Argon2Params::default(),
        )
        .expect("init");

        let keypair = HybridKemKeypair::generate("alice").expect("keygen");
        let vmk = VaultMasterKey::from_bytes([0x43; 32]);
        let valid =
            wrap_vmk_for_recipient(&vmk, &keypair.public_key(), repository.manifest().vault_id)
                .expect("wrap valid");
        // A forged wrap for the same recipient (zero nonce) prepended to the
        // keyring: stopping at the first matching wrap would let it DoS
        // unlock, so unlock must keep trying later wraps.
        let mut forged = valid.clone();
        forged.nonce_b64 = "A".repeat(32);

        let mut keyring = repository.keyring().cloned().expect("keyring");
        keyring.recipient_wraps = vec![forged.clone(), valid];
        fs::write(
            root.join(KEYRING_FILE),
            to_canonical_json(&keyring).expect("serialize keyring"),
        )
        .expect("write keyring");

        let reopened = VaultRepository::open(&root).expect("open");
        let unlocked = reopened
            .unlock_with_recipient(&keypair)
            .expect("valid wrap behind forged wrap must unlock");
        assert_eq!(unlocked.as_bytes(), vmk.as_bytes());

        // With only the forged wrap present, the last error surfaces instead
        // of a spurious missing-keyring.
        let mut keyring = repository.keyring().cloned().expect("keyring");
        keyring.recipient_wraps = vec![forged];
        fs::write(
            root.join(KEYRING_FILE),
            to_canonical_json(&keyring).expect("serialize keyring"),
        )
        .expect("write forged-only keyring");
        let reopened = VaultRepository::open(&root).expect("reopen");
        assert!(matches!(
            reopened.unlock_with_recipient(&keypair),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    #[test]
    fn shared_identity_rejects_plaintext_secret_custom_fields() {
        let temp = TempDir::new("identity-secret-field");
        let root = temp.path().join("vault");
        let repository = VaultRepository::init_plaintext(&root, "Team").expect("init");

        let mut shared = identity(Uuid::from_u128(87), "prod-team", true);
        shared.custom_fields.insert(
            "api_token".to_owned(),
            FieldValue::Text("ghp_plaintextsecret".to_owned()),
        );
        let error = repository
            .save_identity(&shared, None)
            .expect_err("plaintext secret custom field must be rejected");
        assert!(matches!(
            error,
            VaultError::Validation(ValidationError::PlaintextSecret { .. })
        ));
        assert!(
            !root.join(format!("identities/{}.json", shared.id)).exists(),
            "a rejected identity must never reach disk"
        );

        // A secret reference and a non-secret text field stay allowed.
        shared.custom_fields.insert(
            "api_token".to_owned(),
            FieldValue::SecretRef(SecretRef::OnePassword("Team/Prod/api-token".to_owned())),
        );
        shared.custom_fields.insert(
            "region".to_owned(),
            FieldValue::Text("eu-central-1".to_owned()),
        );
        let rel = repository
            .save_identity(&shared, None)
            .expect("save shared identity");
        let on_disk = fs::read_to_string(root.join(&rel)).expect("read identity");
        assert!(on_disk.contains("op://Team/Prod/api-token"));
        assert!(on_disk.contains("eu-central-1"));
        assert!(!on_disk.contains("ghp_plaintextsecret"));

        // A private identity's bindings never reach the vault file at all.
        let mut private = identity(Uuid::from_u128(88), "private-lab", false);
        private.custom_fields.insert(
            "api_token".to_owned(),
            FieldValue::Text("local-only-token".to_owned()),
        );
        let private_rel = repository
            .save_identity(&private, None)
            .expect("save private identity");
        let private_on_disk = fs::read_to_string(root.join(&private_rel)).expect("read private");
        assert!(!private_on_disk.contains("local-only-token"));
    }

    #[test]
    fn rotate_vmk_with_password_unlocks_with_new_password_only() {
        let temp = TempDir::new("rotate-vmk");
        let root = temp.path().join("vault");
        let old_password = password("old vault password");
        let (mut repository, vmk) = VaultRepository::init_encrypted_password(
            &root,
            "Team",
            &old_password,
            Argon2Params::default(),
        )
        .expect("init");

        let fol = folder(Uuid::from_u128(71), "prod");
        let conn = connection(Uuid::from_u128(72), "web", "secret.example.internal");
        let ident = identity(Uuid::from_u128(73), "prod-team", true);
        repository
            .save_folder(&fol, Some(&vmk))
            .expect("save folder");
        repository
            .save_connection(&conn, Some(&vmk))
            .expect("save connection");
        repository
            .save_identity(&ident, Some(&vmk))
            .expect("save identity");

        // An empty replacement password is refused before anything moves.
        assert!(matches!(
            repository.rotate_vmk_with_password(&vmk, &password(""), Argon2Params::default()),
            Err(VaultError::EmptyPassword)
        ));
        assert_eq!(
            repository
                .unlock_with_password(&old_password)
                .expect("old password still unlocks after refused rotation")
                .as_bytes(),
            vmk.as_bytes()
        );

        let new_password = password("new vault password");
        let new_vmk = repository
            .rotate_vmk_with_password(&vmk, &new_password, Argon2Params::default())
            .expect("rotate vmk");
        assert_ne!(
            new_vmk.as_bytes(),
            vmk.as_bytes(),
            "rotation mints a fresh VMK"
        );

        // The live handle's keyring now unwraps only with the new password.
        assert_eq!(
            repository
                .unlock_with_password(&new_password)
                .expect("unlock with new password")
                .as_bytes(),
            new_vmk.as_bytes()
        );
        assert!(matches!(
            repository.unlock_with_password(&old_password),
            Err(VaultError::AuthenticationFailed)
        ));

        // A freshly reopened vault decrypts every entity intact under the
        // new password and rejects the old one.
        let reopened = VaultRepository::open(&root).expect("reopen");
        assert!(matches!(
            reopened.unlock_with_password(&old_password),
            Err(VaultError::AuthenticationFailed)
        ));
        let unlocked = reopened
            .unlock_with_password(&new_password)
            .expect("reopen unlocks with new password");
        assert_eq!(unlocked.as_bytes(), new_vmk.as_bytes());
        let catalog = reopened.load_all(Some(&unlocked)).expect("load all");
        assert_eq!(catalog.folders, vec![fol]);
        assert_eq!(catalog.connections, vec![conn]);
        assert_eq!(catalog.identities, vec![ident]);
    }

    #[test]
    fn save_manifest_refuses_to_brick_signed_vault_and_resign_succeeds() {
        let temp = TempDir::new("save-signed-manifest");
        let root = temp.path().join("vault");
        let repository = VaultRepository::init_plaintext(&root, "Team").expect("init");
        repository.save_manifest().expect("unsigned save works");

        let signing = HybridSigningKeypair::generate("alice@team").expect("signer");
        repository
            .sign_manifest("alice@team", &signing)
            .expect("sign manifest");

        let mut reopened = VaultRepository::open(&root).expect("open signed");
        assert!(matches!(
            reopened.manifest_signature_status(),
            ManifestSignatureStatus::VerifiedUnpinned { .. }
        ));
        reopened.manifest_mut().name = "Renamed Team".to_owned();
        assert!(matches!(
            reopened.save_manifest(),
            Err(VaultError::ManifestSignedResignRequired)
        ));
        // The old manifest and signature still verify after the refused save.
        let still_valid = VaultRepository::open(&root).expect("still valid");
        assert_eq!(still_valid.manifest().name, "Team");

        let envelope = reopened
            .save_manifest_and_resign("alice@team", &signing)
            .expect("resign");
        assert_eq!(envelope.signer_id, "alice@team");
        let fingerprint = verifying_key_fingerprint(&envelope.public_key).expect("fingerprint");
        let reopened = VaultRepository::open(&root).expect("open resigned");
        assert_eq!(reopened.manifest().name, "Renamed Team");
        assert_eq!(
            reopened
                .verify_manifest_signature_with_pin(Some(&fingerprint))
                .expect("pinned verify"),
            ManifestSignatureStatus::Verified {
                signer_id: "alice@team".to_owned(),
                public_key_fingerprint: fingerprint,
            }
        );
    }

    #[test]
    fn rotate_vmk_with_password_rejects_plaintext_vaults() {
        let temp = TempDir::new("rotate-vmk-plaintext");
        let root = temp.path().join("vault");
        let mut repository = VaultRepository::init_plaintext(&root, "Team").expect("init");
        let vmk = VaultMasterKey::generate().expect("generate");

        assert!(matches!(
            repository.rotate_vmk_with_password(
                &vmk,
                &password("new password"),
                Argon2Params::default(),
            ),
            Err(VaultError::NotEncrypted)
        ));
        assert!(!repository.manifest().encrypted);
        assert!(repository.keyring().is_none());
        assert!(!root.join(KEYRING_FILE).exists());
    }

    #[test]
    fn bounded_reads_reject_oversized_files() {
        let temp = TempDir::new("bounded-read");
        let path = temp.path().join("oversized.json");
        fs::write(&path, vec![b'a'; 1025]).expect("write oversized");
        let error = read_to_string_bounded(&path, 1024).expect_err("must reject oversized");
        assert_eq!(error.kind(), ErrorKind::InvalidData);

        fs::write(&path, "{\"ok\":true}").expect("write small");
        assert_eq!(
            read_to_string_bounded(&path, 1024).expect("read small"),
            "{\"ok\":true}"
        );
    }

    #[test]
    fn init_encrypted_password_rejects_empty_password() {
        let temp = TempDir::new("init-empty-password");
        let root = temp.path().join("vault");
        assert!(matches!(
            VaultRepository::init_encrypted_password(
                &root,
                "Team",
                &password(""),
                Argon2Params::default(),
            ),
            Err(VaultError::EmptyPassword)
        ));
        assert!(!root.exists());
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_mode_check_rejects_group_and_other_bits() {
        assert!(is_owner_only_mode(0o600));
        assert!(is_owner_only_mode(0o400));
        assert!(is_owner_only_mode(0o700));
        assert!(is_owner_only_mode(0o500));
        assert!(!is_owner_only_mode(0o640));
        assert!(!is_owner_only_mode(0o644));
        assert!(!is_owner_only_mode(0o755));
        assert!(!is_owner_only_mode(0o701));
    }
}
