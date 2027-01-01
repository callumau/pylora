//! Personal identities: this user's own reusable identity bindings, stored
//! strictly outside every Git vault.
//!
//! A team vault shares infrastructure metadata; the credentials a user binds to
//! it are private. [`PersonalIdentityStore`] keeps those identities in
//! `$XDG_CONFIG_HOME/pylora/identities.json` (`%APPDATA%\pylora` on Windows)
//! with owner-only (`0700` directory / `0600` file) permissions, so one personal
//! identity can be linked to any number of shared vault identities without ever
//! being pushed to a team repository.
//!
//! Secret-named custom fields are validated on save exactly like shared vault
//! identities: a plaintext [`pylora_core::FieldValue::Text`] under a name such
//! as `api_token` is rejected, so only [`pylora_core::SecretRef`] values may
//! carry secrets.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use pylora_core::Uuid;

use pylora_core::{IdentityEntry, validate_identity_custom_field};

use crate::overlay_store::{
    create_private_dir, io_error, normalize, reject_if_symlink, write_private_atomic,
};
use crate::{VaultError, to_canonical_json};

const IDENTITIES_FILE: &str = "identities.json";

/// Owner-only JSON file holding this user's personal identities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonalIdentityStore {
    path: PathBuf,
}

impl PersonalIdentityStore {
    /// Use `path` as the personal identity file.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Resolve the platform config path for the personal identity file.
    ///
    /// Uses `$XDG_CONFIG_HOME/pylora/identities.json` (falling back to
    /// `$HOME/.config/pylora/identities.json`) on Unix and
    /// `%APPDATA%\pylora\identities.json` on Windows. Returns `None` when the
    /// environment does not define a config directory.
    #[must_use]
    #[cfg(unix)]
    pub fn default_path() -> Option<PathBuf> {
        let config_dir = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?;
        Some(config_dir.join("pylora").join(IDENTITIES_FILE))
    }

    /// Resolve the platform config path for the personal identity file.
    ///
    /// Returns `None` when `%APPDATA%` is unset.
    #[must_use]
    #[cfg(windows)]
    pub fn default_path() -> Option<PathBuf> {
        let app_data = std::env::var_os("APPDATA")?;
        Some(PathBuf::from(app_data).join("pylora").join(IDENTITIES_FILE))
    }

    /// Resolve the platform config path for the personal identity file.
    ///
    /// Always `None` on platforms without a config directory convention.
    #[must_use]
    #[cfg(not(any(unix, windows)))]
    pub fn default_path() -> Option<PathBuf> {
        None
    }

    /// Path of the personal identity file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reject a personal identity file path that sits inside `vault_root`.
    ///
    /// Both sides are canonicalised so symlinks and `..` segments cannot hide a
    /// nested location.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::OverlayInsideVault`] when `path` equals or is a
    /// descendant of `vault_root`, and [`VaultError::Io`] when a path cannot
    /// be resolved.
    pub fn assert_outside_vault(path: &Path, vault_root: &Path) -> Result<(), VaultError> {
        let vault_root = normalize(vault_root)?;
        let path = normalize(path)?;
        if path == vault_root || path.starts_with(&vault_root) {
            return Err(VaultError::OverlayInsideVault(path));
        }
        Ok(())
    }

    /// Read every personal identity after enforcing that the identity store
    /// path stays outside `vault_root`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::OverlayInsideVault`] when the store is inside
    /// `vault_root`, plus the errors documented on [`Self::load`].
    pub fn load_for_vault(&self, vault_root: &Path) -> Result<Vec<IdentityEntry>, VaultError> {
        Self::assert_outside_vault(&self.path, vault_root)?;
        self.load()
    }

    /// Read every personal identity, or an empty list before the first save.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Io`] when an existing file cannot be read and
    /// [`VaultError::Serialize`] when it is not a valid identity list.
    pub fn load(&self) -> Result<Vec<IdentityEntry>, VaultError> {
        if let Some(parent) = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            reject_if_symlink(parent)?;
        }
        reject_if_symlink(&self.path)?;
        let contents = match fs::read_to_string(&self.path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(io_error(&self.path, error)),
        };
        Ok(serde_json::from_str(&contents)?)
    }

    /// Persist every personal identity as canonical JSON and return nothing.
    ///
    /// The parent directory is created with `0700` and the file written with
    /// `0600` on Unix; on other platforms the file inherits the user profile's
    /// ACLs.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Validation`] when a custom field would store a
    /// plaintext secret, [`VaultError::Serialize`] when serialization fails,
    /// and [`VaultError::Io`] on filesystem failure.
    pub fn save(&self, identities: &[IdentityEntry]) -> Result<(), VaultError> {
        for identity in identities {
            for (name, value) in &identity.custom_fields {
                validate_identity_custom_field(name, value)?;
            }
        }

        let parent = match self.path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        reject_if_symlink(parent)?;
        reject_if_symlink(&self.path)?;
        create_private_dir(parent)?;
        reject_if_symlink(&self.path)?;

        let contents = to_canonical_json(&identities)?;
        write_private_atomic(&self.path, contents.as_bytes())
    }

    /// Insert or replace `identity` by id and return the stored list.
    ///
    /// # Errors
    ///
    /// Propagates [`PersonalIdentityStore::load`] and
    /// [`PersonalIdentityStore::save`] failures.
    pub fn upsert(&self, identity: IdentityEntry) -> Result<Vec<IdentityEntry>, VaultError> {
        let mut identities = self.load()?;
        match identities
            .iter_mut()
            .find(|stored| stored.id == identity.id)
        {
            Some(stored) => *stored = identity,
            None => identities.push(identity),
        }
        self.save(&identities)?;
        Ok(identities)
    }

    /// Remove `id` if present and return the remaining list.
    ///
    /// # Errors
    ///
    /// Propagates [`PersonalIdentityStore::load`] and
    /// [`PersonalIdentityStore::save`] failures.
    pub fn delete(&self, id: Uuid) -> Result<Vec<IdentityEntry>, VaultError> {
        let mut identities = self.load()?;
        identities.retain(|stored| stored.id != id);
        self.save(&identities)?;
        Ok(identities)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use pylora_core::{FieldValue, IdentityAuthMethod, SecretRef};

    use super::*;

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    /// Minimal RAII temporary directory (no extra crates).
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "pylora-personal-identities-{label}-{}-{nanos}-{}",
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

    fn personal_identity(id_u128: u128, name: &str) -> IdentityEntry {
        IdentityEntry {
            id: Uuid::from_u128(id_u128),
            name: name.to_owned(),
            auth_method: IdentityAuthMethod::Password,
            share_bindings: true,
            username: Some(FieldValue::Text("mish".to_owned())),
            secret_ref: Some(
                SecretRef::parse("op://Personal/Corp LDAP/password").expect("personal ref"),
            ),
            identity_file: Some(FieldValue::Text("~/.ssh/id_ed25519".to_owned())),
            custom_fields: BTreeMap::from([(
                "otp".to_owned(),
                FieldValue::SecretRef(
                    SecretRef::parse("keychain://pylora/corp-otp").expect("otp ref"),
                ),
            )]),
        }
    }

    #[test]
    fn missing_file_loads_as_an_empty_list() {
        let temp = TempDir::new("missing");
        let store = PersonalIdentityStore::new(temp.path().join("pylora/identities.json"));
        assert_eq!(store.load().expect("load"), Vec::new());
    }

    #[test]
    fn save_then_load_round_trips_canonical_json() {
        let temp = TempDir::new("roundtrip");
        let path = temp.path().join("pylora/identities.json");
        let store = PersonalIdentityStore::new(path.clone());
        let identities = vec![personal_identity(1, "My Enterprise LDAP")];

        store.save(&identities).expect("save");
        assert_eq!(store.load().expect("load"), identities);

        let written = fs::read_to_string(&path).expect("read");
        assert_eq!(written, to_canonical_json(&identities).expect("canonical"));
        assert!(!written.contains('\r'));
        assert!(written.ends_with("]\n"));
        assert!(
            written.contains("op://Personal/Corp LDAP/password"),
            "{written}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn saved_directory_and_file_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new("modes");
        let path = temp.path().join("pylora/identities.json");
        let store = PersonalIdentityStore::new(path.clone());
        store
            .save(&[personal_identity(2, "personal")])
            .expect("save");

        let dir_mode = fs::metadata(path.parent().expect("parent"))
            .expect("dir metadata")
            .permissions()
            .mode();
        let file_mode = fs::metadata(&path)
            .expect("file metadata")
            .permissions()
            .mode();
        assert_eq!(dir_mode & 0o777, 0o700);
        assert_eq!(file_mode & 0o777, 0o600);
    }

    #[test]
    fn rejects_plaintext_secret_named_custom_fields() {
        let temp = TempDir::new("plaintext-secret");
        let store = PersonalIdentityStore::new(temp.path().join("identities.json"));
        let mut identity = personal_identity(3, "leaky");
        identity.custom_fields.insert(
            "api_token".to_owned(),
            FieldValue::Text("hunter2".to_owned()),
        );

        assert!(matches!(
            store.save(&[identity.clone()]),
            Err(VaultError::Validation(_))
        ));
        assert!(
            !store.path().exists(),
            "a rejected save must not write the file"
        );

        // A secret reference under the same name is fine.
        identity.custom_fields.insert(
            "api_token".to_owned(),
            FieldValue::SecretRef(SecretRef::parse("op://Personal/leaky/token").expect("ref")),
        );
        store.save(&[identity]).expect("secret reference");
    }

    #[test]
    fn upsert_replaces_by_id_and_delete_removes() {
        let temp = TempDir::new("upsert");
        let store = PersonalIdentityStore::new(temp.path().join("identities.json"));

        store
            .upsert(personal_identity(4, "first"))
            .expect("first upsert");
        store
            .upsert(personal_identity(5, "second"))
            .expect("second upsert");
        let mut renamed = personal_identity(4, "renamed");
        renamed.username = Some(FieldValue::Text("alice".to_owned()));
        let stored = store.upsert(renamed).expect("replacing upsert");
        assert_eq!(stored.len(), 2);
        assert_eq!(stored[0].name, "renamed");
        assert_eq!(store.load().expect("load"), stored);

        let remaining = store.delete(Uuid::from_u128(4)).expect("delete");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].name, "second");
        assert_eq!(store.load().expect("load"), remaining);
    }
}
