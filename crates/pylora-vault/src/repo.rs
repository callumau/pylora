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
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use secrecy::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use pylora_core::{ConnectionEntry, FolderEntry, IdentityEntry, VaultManifest};

use crate::crypto::{
    Argon2Params, EncryptedFileEnvelope, HybridKemKeypair, HybridWrappedVmk, PasswordWrappedVmk,
    VaultMasterKey, open_file, seal_file, unwrap_vmk_for_recipient, unwrap_vmk_with_password,
    wrap_vmk_with_password,
};
use crate::{VaultError, to_canonical_json};

const MANIFEST_FILE: &str = "vault.json";
const KEYRING_FILE: &str = "vault.key.json";
const FOLDERS_DIR: &str = "folders";
const CONNECTIONS_DIR: &str = "connections";
const IDENTITIES_DIR: &str = "identities";

/// Public VMK wrapping material stored in `vault.key.json` when encrypted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultKeyring {
    /// VMK wrapped by the vault password (vault password mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_wrap: Option<PasswordWrappedVmk>,
    /// VMK wrapped to each team recipient (multi-recipient PQC mode).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recipient_wraps: Vec<HybridWrappedVmk>,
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
#[derive(Debug, Clone)]
pub struct VaultRepository {
    root: PathBuf,
    manifest: VaultManifest,
    keyring: Option<VaultKeyring>,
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
                schema_version: 1,
                encrypted: false,
            },
            keyring: None,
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
        let vmk = VaultMasterKey::generate()?;
        let manifest = VaultManifest {
            vault_id: Uuid::new_v4(),
            name: name.into(),
            schema_version: 1,
            encrypted: true,
        };
        let password_wrap = wrap_vmk_with_password(&vmk, password, manifest.vault_id, params)?;
        let keyring = VaultKeyring {
            password_wrap: Some(password_wrap),
            recipient_wraps: Vec::new(),
        };
        let repository = Self {
            root: root.into(),
            manifest,
            keyring: Some(keyring),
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

        // Snapshot every plaintext entity before touching any file so a failed
        // upgrade can roll back to a still-readable plaintext vault.
        let catalog = self.load_all(None)?;
        let vmk = VaultMasterKey::generate()?;
        let keyring = VaultKeyring {
            password_wrap: Some(wrap_vmk_with_password(
                &vmk,
                password,
                self.manifest.vault_id,
                Argon2Params::default(),
            )?),
            recipient_wraps: Vec::new(),
        };
        self.write_contents(KEYRING_FILE, &to_canonical_json(&keyring)?)?;

        self.manifest.encrypted = true;
        self.keyring = Some(keyring);
        if let Err(error) = self.seal_catalog(&catalog, &vmk) {
            // Roll back to the plaintext manifest still on disk; stray keyring
            // and `.enc` files carry no plaintext and are ignored in that mode.
            self.manifest.encrypted = false;
            self.keyring = None;
            let _ = fs::remove_file(self.root.join(KEYRING_FILE));
            return Err(error);
        }

        self.remove_plaintext_entities()
    }

    /// Open an existing vault without unlocking it.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Io`] when `vault.json` cannot be read,
    /// [`VaultError::Serialize`] when it is malformed, and
    /// [`VaultError::MissingKeyring`] when an encrypted vault has no
    /// `vault.key.json`.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, VaultError> {
        let root = root.into();
        let manifest_path = root.join(MANIFEST_FILE);
        let contents =
            fs::read_to_string(&manifest_path).map_err(|error| io_error(&manifest_path, error))?;
        let manifest: VaultManifest = serde_json::from_str(&contents)?;

        let keyring = if manifest.encrypted {
            let keyring_path = root.join(KEYRING_FILE);
            let contents =
                fs::read_to_string(&keyring_path).map_err(|error| match error.kind() {
                    ErrorKind::NotFound => VaultError::MissingKeyring,
                    _ => io_error(&keyring_path, error),
                })?;
            Some(serde_json::from_str(&contents)?)
        } else {
            None
        };

        Ok(Self {
            root,
            manifest,
            keyring,
        })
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
        unwrap_vmk_with_password(wrapped, password, self.manifest.vault_id)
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
        let wrapped = self
            .keyring
            .as_ref()
            .and_then(|keyring| {
                keyring
                    .recipient_wraps
                    .iter()
                    .find(|wrapped| wrapped.recipient_id == keypair.recipient_id())
            })
            .ok_or(VaultError::MissingKeyring)?;
        unwrap_vmk_for_recipient(wrapped, keypair, self.manifest.vault_id)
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
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::VaultLocked`] when the vault is encrypted and no
    /// VMK is supplied, and [`VaultError`] on serialization, encryption, or
    /// filesystem failure.
    pub fn save_identity(
        &self,
        identity: &IdentityEntry,
        vmk: Option<&VaultMasterKey>,
    ) -> Result<String, VaultError> {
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

    fn create_layout(&self) -> Result<(), VaultError> {
        create_dir(&self.root)?;
        create_dir(&self.root.join(FOLDERS_DIR))?;
        create_dir(&self.root.join(CONNECTIONS_DIR))?;
        create_dir(&self.root.join(IDENTITIES_DIR))?;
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

    /// Delete leftover plaintext entity files after an in-place upgrade.
    fn remove_plaintext_entities(&self) -> Result<(), VaultError> {
        for dir in [FOLDERS_DIR, CONNECTIONS_DIR, IDENTITIES_DIR] {
            let dir_path = self.root.join(dir);
            let entries = match fs::read_dir(&dir_path) {
                Ok(entries) => entries,
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                Err(error) => return Err(io_error(&dir_path, error)),
            };
            for entry in entries {
                let entry = entry.map_err(|error| io_error(&dir_path, error))?;
                let path = entry.path();
                if path.extension().and_then(OsStr::to_str) != Some(PLAINTEXT_EXT) {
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
        let contents = if self.manifest.encrypted {
            let vmk = vmk.ok_or(VaultError::VaultLocked)?;
            let plaintext = to_canonical_json(entity)?;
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
        let contents = fs::read_to_string(&path).map_err(|error| io_error(&path, error))?;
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
        if let Some(parent) = path.parent() {
            create_dir(parent)?;
        }
        fs::write(&path, contents.as_bytes()).map_err(|error| io_error(&path, error))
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

fn create_dir(path: &Path) -> Result<(), VaultError> {
    fs::create_dir_all(path).map_err(|error| io_error(path, error))
}

fn io_error(path: &Path, error: std::io::Error) -> VaultError {
    VaultError::Io(format!("{}: {error}", path.display()))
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

    use secrecy::SecretString;

    use super::*;
    use crate::crypto::wrap_vmk_for_recipient;
    use pylora_core::{FieldValue, IdentityAuthMethod, ProtocolKind, SecretRef};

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
}
