//! Per-vault local notification history stored outside the Git vault.
//!
//! Notifications are local UI state, never shared vault metadata, so they live
//! beside the local overlay files rather than inside the Git working tree.
//! When the vault has a [`VaultMasterKey`], the history is sealed with the same
//! per-file AEAD and AAD binding as vault entities; plaintext vaults use a
//! canonical JSON file instead.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use pylora_core::Uuid;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{EncryptedFileEnvelope, VaultMasterKey, open_file, seal_file};
use crate::overlay_store::{
    create_private_dir, io_error, normalize, reject_if_symlink, write_private_atomic,
};
use crate::{SUPPORTED_SCHEMA_VERSION, VaultError, to_canonical_json};

/// Canonical AAD path bound into encrypted notification histories.
const CANONICAL_PATH: &str = "local/notifications.json";
/// Maximum number of newest-first notifications retained per vault.
pub const MAX_NOTIFICATIONS: usize = 200;

/// Colour-coded severity of one notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotificationTone {
    Info,
    Success,
    Warning,
    Error,
}

/// One persisted local notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationEntry {
    pub id: String,
    pub tone: NotificationTone,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
    pub timestamp_ms: u64,
    #[serde(default)]
    pub read: bool,
}

/// Owner-only store for per-vault notification histories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationStore {
    base_dir: PathBuf,
}

impl NotificationStore {
    /// Use `base_dir` as the local notification root.
    #[must_use]
    pub fn new(base_dir: impl Into<PathBuf>) -> Self {
        Self {
            base_dir: base_dir.into(),
        }
    }

    /// Local notification root directory.
    #[must_use]
    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    /// Path of `vault_id`'s encrypted notification history.
    #[must_use]
    pub fn encrypted_path(&self, vault_id: Uuid) -> PathBuf {
        self.base_dir.join(format!("{vault_id}.notifications.enc"))
    }

    /// Path of `vault_id`'s plaintext notification history.
    #[must_use]
    pub fn plaintext_path(&self, vault_id: Uuid) -> PathBuf {
        self.base_dir.join(format!("{vault_id}.notifications.json"))
    }

    /// Reject a notification root that sits inside `vault_root`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::OverlayInsideVault`] when the root equals or is a
    /// descendant of `vault_root`, and [`VaultError::Io`] when a path cannot be
    /// resolved.
    pub fn assert_outside_vault(&self, vault_root: &Path) -> Result<(), VaultError> {
        let vault_root = normalize(vault_root)?;
        let base_dir = normalize(&self.base_dir)?;
        if base_dir == vault_root || base_dir.starts_with(&vault_root) {
            return Err(VaultError::OverlayInsideVault(self.base_dir.clone()));
        }
        Ok(())
    }

    /// Load `vault_id`'s notification history, newest-first.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::OverlayInsideVault`] when the store is inside
    /// `vault_root`, [`VaultError::AuthenticationFailed`] when an encrypted
    /// history does not authenticate under `vmk`/`vault_id`, and
    /// [`VaultError::Io`]/[`VaultError::Serialize`] on filesystem or format
    /// failures.
    pub fn load(
        &self,
        vault_root: &Path,
        vault_id: Uuid,
        vmk: Option<&VaultMasterKey>,
    ) -> Result<Vec<NotificationEntry>, VaultError> {
        self.assert_outside_vault(vault_root)?;
        reject_if_symlink(&self.base_dir)?;

        if let Some(vmk) = vmk {
            let path = self.encrypted_path(vault_id);
            reject_if_symlink(&path)?;
            let contents = match fs::read_to_string(&path) {
                Ok(contents) => contents,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
                Err(error) => return Err(io_error(&path, error)),
            };
            let envelope: EncryptedFileEnvelope = serde_json::from_str(&contents)?;
            let plaintext = open_file(
                vmk,
                vault_id,
                CANONICAL_PATH,
                SUPPORTED_SCHEMA_VERSION,
                &envelope,
            )?;
            Ok(serde_json::from_slice(&plaintext)?)
        } else {
            let path = self.plaintext_path(vault_id);
            reject_if_symlink(&path)?;
            let contents = match fs::read_to_string(&path) {
                Ok(contents) => contents,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
                Err(error) => return Err(io_error(&path, error)),
            };
            Ok(serde_json::from_str(&contents)?)
        }
    }

    /// Persist `entries` (capped to [`MAX_NOTIFICATIONS`], newest-first).
    ///
    /// Encrypted writes seal the canonical JSON, write the `.enc` file
    /// atomically with owner-only permissions and remove any stale plaintext
    /// history. Plaintext writes update the `.json` file atomically.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::OverlayInsideVault`] when the store is inside
    /// `vault_root`, [`VaultError::Serialize`] on serialization failure, and
    /// [`VaultError::Io`] on filesystem failure.
    pub fn save(
        &self,
        vault_root: &Path,
        vault_id: Uuid,
        entries: &[NotificationEntry],
        vmk: Option<&VaultMasterKey>,
    ) -> Result<(), VaultError> {
        self.assert_outside_vault(vault_root)?;

        reject_if_symlink(&self.base_dir)?;
        create_private_dir(&self.base_dir)?;
        let capped = entries.iter().take(MAX_NOTIFICATIONS).collect::<Vec<_>>();

        if let Some(vmk) = vmk {
            let final_path = self.encrypted_path(vault_id);
            reject_if_symlink(&final_path)?;
            let plaintext = Zeroizing::new(to_canonical_json(&capped)?);
            let envelope = seal_file(
                vmk,
                vault_id,
                CANONICAL_PATH,
                SUPPORTED_SCHEMA_VERSION,
                plaintext.as_bytes(),
            )?;
            let contents = to_canonical_json(&envelope)?;
            write_private_atomic(&final_path, contents.as_bytes())?;

            let plaintext_path = self.plaintext_path(vault_id);
            reject_if_symlink(&plaintext_path)?;
            match fs::remove_file(&plaintext_path) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(io_error(&plaintext_path, error)),
            }
        } else {
            let final_path = self.plaintext_path(vault_id);
            reject_if_symlink(&final_path)?;
            let contents = to_canonical_json(&capped)?;
            write_private_atomic(&final_path, contents.as_bytes())?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "pylora-notifications-{label}-{}-{nanos}-{}",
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

    fn vault_id() -> Uuid {
        Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0)
    }

    fn vmk(byte: u8) -> VaultMasterKey {
        VaultMasterKey::from_bytes([byte; 32])
    }

    fn entry(index: usize) -> NotificationEntry {
        NotificationEntry {
            id: format!("notification-{index}"),
            tone: match index % 4 {
                0 => NotificationTone::Info,
                1 => NotificationTone::Success,
                2 => NotificationTone::Warning,
                _ => NotificationTone::Error,
            },
            message: format!("message {index}"),
            details: index.is_multiple_of(2).then(|| format!("details {index}")),
            timestamp_ms: 1_700_000_000_000 + index as u64,
            read: index.is_multiple_of(3),
        }
    }

    #[test]
    fn encrypted_round_trip_with_vmk() {
        let temp = TempDir::new("encrypted");
        let store = NotificationStore::new(temp.path().join("overlays"));
        let vault_root = temp.path().join("vault");
        fs::create_dir_all(&vault_root).expect("create vault root");
        let entries = vec![entry(0), entry(1), entry(2)];
        let key = vmk(0x5a);

        store
            .save(&vault_root, vault_id(), &entries, Some(&key))
            .expect("save");
        let loaded = store
            .load(&vault_root, vault_id(), Some(&key))
            .expect("load");
        assert_eq!(loaded, entries);
        assert!(store.encrypted_path(vault_id()).is_file());
        assert!(!store.plaintext_path(vault_id()).exists());
    }

    #[test]
    fn wrong_vmk_or_vault_id_fails_authentication() {
        let temp = TempDir::new("auth");
        let store = NotificationStore::new(temp.path().join("overlays"));
        let vault_root = temp.path().join("vault");
        fs::create_dir_all(&vault_root).expect("create vault root");
        let entries = vec![entry(0)];
        let key = vmk(0x5a);
        store
            .save(&vault_root, vault_id(), &entries, Some(&key))
            .expect("save");

        assert!(matches!(
            store.load(&vault_root, vault_id(), Some(&vmk(0x5b))),
            Err(VaultError::AuthenticationFailed)
        ));

        let other_vault = Uuid::from_u128(0xfeed);
        fs::copy(
            store.encrypted_path(vault_id()),
            store.encrypted_path(other_vault),
        )
        .expect("copy ciphertext");
        assert!(matches!(
            store.load(&vault_root, other_vault, Some(&key)),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    #[test]
    fn plaintext_round_trip_when_unencrypted() {
        let temp = TempDir::new("plaintext");
        let store = NotificationStore::new(temp.path().join("overlays"));
        let vault_root = temp.path().join("vault");
        fs::create_dir_all(&vault_root).expect("create vault root");
        let entries = vec![entry(0), entry(1)];

        store
            .save(&vault_root, vault_id(), &entries, None)
            .expect("save");
        assert_eq!(
            store.load(&vault_root, vault_id(), None).expect("load"),
            entries
        );
        assert!(store.plaintext_path(vault_id()).is_file());
    }

    #[test]
    fn caps_entries_at_max_notifications() {
        let temp = TempDir::new("cap");
        let store = NotificationStore::new(temp.path().join("overlays"));
        let vault_root = temp.path().join("vault");
        fs::create_dir_all(&vault_root).expect("create vault root");
        let entries = (0..MAX_NOTIFICATIONS + 25).map(entry).collect::<Vec<_>>();

        store
            .save(&vault_root, vault_id(), &entries, None)
            .expect("save");
        let loaded = store.load(&vault_root, vault_id(), None).expect("load");
        assert_eq!(loaded.len(), MAX_NOTIFICATIONS);
        assert_eq!(loaded, entries[..MAX_NOTIFICATIONS]);
    }

    #[test]
    fn rejects_store_root_inside_vault_working_tree() {
        let temp = TempDir::new("inside");
        let vault_root = temp.path().join("vault");
        fs::create_dir_all(&vault_root).expect("create vault root");
        let store = NotificationStore::new(vault_root.join("overlays"));

        assert!(matches!(
            store.load(&vault_root, vault_id(), None),
            Err(VaultError::OverlayInsideVault(_))
        ));
        assert!(matches!(
            store.save(&vault_root, vault_id(), &[entry(0)], None),
            Err(VaultError::OverlayInsideVault(_))
        ));
    }
}
