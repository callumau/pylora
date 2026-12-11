//! Local variable overlays stored outside the shared vault working tree.
//!
//! A team vault is shared infrastructure metadata; the identities and values a
//! user binds to it are private. Overlays therefore live in a per-user config
//! directory, are written with owner-only (`0700` directory / `0600` file)
//! permissions, and are refused outright when the configured location is inside
//! the vault being opened.

use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use pylora_core::{FieldValue, IdentityAuthMethod, IdentityEntry, SecretRef};

use crate::{VaultError, to_canonical_json};

const OVERLAY_FILE: &str = "overlay.json";
const TEMP_SUFFIX: &str = "overlay.json.tmp";

/// One user's private bindings for a single shared vault.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalOverlay {
    /// Vault these bindings belong to; must match the directory on load.
    pub vault_id: Uuid,
    /// Vault-root variable bindings.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vault_vars: BTreeMap<String, String>,
    /// Per-folder variable bindings, keyed by folder UUID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub folder_vars: BTreeMap<Uuid, BTreeMap<String, String>>,
    /// Per-tag variable bindings, keyed by tag name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tag_vars: BTreeMap<String, BTreeMap<String, String>>,
    /// Per-connection overrides, keyed by connection UUID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub connection_overrides: BTreeMap<Uuid, BTreeMap<String, String>>,
    /// Per-identity binding overrides, keyed by identity UUID.
    ///
    /// This is where a team member keeps identity bindings that must never be
    /// pushed to the shared vault, and where they replace a shared provider
    /// reference (e.g. a team 1Password item) with a personal one.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub identity_overrides: BTreeMap<Uuid, IdentityLocalOverride>,
}

/// One user's private bindings for a shared [`IdentityEntry`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityLocalOverride {
    /// Personal identity from [`crate::PersonalIdentityStore`] that supplies
    /// every field this user has not overridden directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_personal_identity_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<FieldValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<FieldValue>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom_fields: BTreeMap<String, FieldValue>,
}

/// An identity's fields after this user's local overlay is applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedIdentity {
    pub id: Uuid,
    pub name: String,
    pub auth_method: IdentityAuthMethod,
    pub username: Option<FieldValue>,
    pub secret_ref: Option<SecretRef>,
    pub identity_file: Option<FieldValue>,
    pub custom_fields: BTreeMap<String, FieldValue>,
    /// Whether this user has any local binding for the identity.
    pub has_local_override: bool,
    /// Personal identity this user linked to the vault identity, if any.
    pub linked_personal_identity_id: Option<Uuid>,
    /// Name of the linked personal identity, for display in the UI.
    pub linked_personal_identity_name: Option<String>,
}

/// Overlay `overlay`'s private bindings for `identity` on top of its shared ones.
///
/// Equivalent to [`resolve_identity_with_personal`] with no personal identities
/// in scope: an overlay value wins over the shared vault value, and an identity
/// whose `share_bindings` is `false` resolves to nothing but its overlay
/// bindings, since its vault file holds no bindings at all (see
/// [`IdentityEntry::for_vault_storage`]).
#[must_use]
pub fn resolve_identity(identity: &IdentityEntry, overlay: &LocalOverlay) -> ResolvedIdentity {
    resolve_identity_with_personal(identity, overlay, &[])
}

/// Resolve `identity` from the shared vault, the linked personal identity, and
/// this user's overlay, in descending precedence:
///
/// 1. direct per-field override in `overlay.identity_overrides`,
/// 2. the personal identity linked by `linked_personal_identity_id`,
/// 3. the shared vault identity's fields (only when `share_bindings` is set).
///
/// Custom fields merge per key, so a personal identity can supply an OTP
/// reference while the overlay still replaces a single shared field.
#[must_use]
pub fn resolve_identity_with_personal(
    identity: &IdentityEntry,
    overlay: &LocalOverlay,
    personal: &[IdentityEntry],
) -> ResolvedIdentity {
    let local = overlay.identity_overrides.get(&identity.id);
    let linked = local
        .and_then(|local| local.linked_personal_identity_id)
        .and_then(|id| personal.iter().find(|candidate| candidate.id == id));

    let mut resolved = ResolvedIdentity {
        id: identity.id,
        name: identity.name.clone(),
        auth_method: identity.auth_method,
        username: None,
        secret_ref: None,
        identity_file: None,
        custom_fields: BTreeMap::new(),
        has_local_override: local.is_some(),
        linked_personal_identity_id: linked.map(|personal| personal.id),
        linked_personal_identity_name: linked.map(|personal| personal.name.clone()),
    };

    // A private identity keeps no bindings in Git, so only a shared identity
    // contributes its vault fields here.
    if identity.share_bindings {
        resolved.username = identity.username.clone();
        resolved.secret_ref = identity.secret_ref.clone();
        resolved.identity_file = identity.identity_file.clone();
        resolved.custom_fields = identity.custom_fields.clone();
    }

    if let Some(personal) = linked {
        resolved.username = personal.username.clone().or(resolved.username);
        resolved.secret_ref = personal.secret_ref.clone().or(resolved.secret_ref);
        resolved.identity_file = personal.identity_file.clone().or(resolved.identity_file);
        for (key, value) in &personal.custom_fields {
            resolved.custom_fields.insert(key.clone(), value.clone());
        }
    }

    if let Some(local) = local {
        resolved.username = local.username.clone().or(resolved.username);
        resolved.secret_ref = local.secret_ref.clone().or(resolved.secret_ref);
        resolved.identity_file = local.identity_file.clone().or(resolved.identity_file);
        for (key, value) in &local.custom_fields {
            resolved.custom_fields.insert(key.clone(), value.clone());
        }
    }

    resolved
}

impl LocalOverlay {
    /// Flatten this overlay into the resolver's layered variable scopes.
    ///
    /// Folders are applied root-first so a child folder overrides its parents,
    /// and tags are applied last within the local scope layer.
    #[must_use]
    pub fn to_variable_layers(
        &self,
        shared_defaults: BTreeMap<String, String>,
        folder_chain: &[Uuid],
        tags: &[String],
        connection_id: Uuid,
        runtime_overrides: BTreeMap<String, String>,
    ) -> pylora_core::VariableLayers {
        let mut local_scope_vars = BTreeMap::new();
        local_scope_vars.extend(self.vault_vars.clone());
        for folder_id in folder_chain {
            if let Some(vars) = self.folder_vars.get(folder_id) {
                local_scope_vars.extend(vars.clone());
            }
        }
        for tag in tags {
            if let Some(vars) = self.tag_vars.get(tag) {
                local_scope_vars.extend(vars.clone());
            }
        }

        pylora_core::VariableLayers {
            shared_defaults,
            local_scope_vars,
            local_connection_overrides: self
                .connection_overrides
                .get(&connection_id)
                .cloned()
                .unwrap_or_default(),
            runtime_overrides,
        }
    }
}

/// Filesystem location of every local overlay for this user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayStore {
    base_dir: PathBuf,
}

impl OverlayStore {
    /// Use `base_dir` as the overlay root.
    #[must_use]
    pub fn new(base_dir: impl Into<PathBuf>) -> Self {
        Self {
            base_dir: base_dir.into(),
        }
    }

    /// Overlay root directory.
    #[must_use]
    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    /// Resolve the platform config directory for overlays.
    ///
    /// Uses `$XDG_CONFIG_HOME/pylora/overlays` (falling back to
    /// `$HOME/.config/pylora/overlays`) on Unix and
    /// `%APPDATA%\pylora\overlays` on Windows.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Io`] when the platform config directory cannot be
    /// resolved from the environment.
    #[cfg(unix)]
    pub fn default_xdg() -> Result<Self, VaultError> {
        let config_dir = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
            .ok_or_else(|| VaultError::Io("neither XDG_CONFIG_HOME nor HOME is set".to_owned()))?;
        Ok(Self::new(config_dir.join("pylora").join("overlays")))
    }

    /// Resolve the platform config directory for overlays.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Io`] when `%APPDATA%` is unset.
    #[cfg(windows)]
    pub fn default_xdg() -> Result<Self, VaultError> {
        let app_data = std::env::var_os("APPDATA")
            .ok_or_else(|| VaultError::Io("%APPDATA% is not set".to_owned()))?;
        Ok(Self::new(
            PathBuf::from(app_data).join("pylora").join("overlays"),
        ))
    }

    /// Resolve the platform config directory for overlays.
    ///
    /// # Errors
    ///
    /// Always returns [`VaultError::Io`] on platforms without a config
    /// directory convention.
    #[cfg(not(any(unix, windows)))]
    pub fn default_xdg() -> Result<Self, VaultError> {
        Err(VaultError::Io(
            "no config directory convention on this platform".to_owned(),
        ))
    }

    /// Path of `vault_id`'s overlay file (`<base>/<vault_id>/overlay.json`).
    #[must_use]
    pub fn overlay_path(&self, vault_id: Uuid) -> PathBuf {
        self.base_dir.join(vault_id.to_string()).join(OVERLAY_FILE)
    }

    /// Reject an overlay root that sits inside `vault_root`.
    ///
    /// Both sides are canonicalised so symlinks and `..` segments cannot hide a
    /// nested location. A root that does not exist yet is resolved through its
    /// deepest existing ancestor.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::OverlayInsideVault`] when the overlay root equals
    /// or is a descendant of `vault_root`, and [`VaultError::Io`] when a path
    /// cannot be resolved.
    pub fn assert_outside_vault(&self, vault_root: &Path) -> Result<(), VaultError> {
        let vault_root = normalize(vault_root)?;
        let base_dir = normalize(&self.base_dir)?;
        if base_dir == vault_root || base_dir.starts_with(&vault_root) {
            return Err(VaultError::OverlayInsideVault(self.base_dir.clone()));
        }
        Ok(())
    }

    /// Persist `overlay` and return the written file's path.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::OverlayInsideVault`] when the overlay root is
    /// inside `vault_root`, [`VaultError::Io`] on filesystem failure, and
    /// [`VaultError::Serialize`] when canonical serialization fails.
    pub fn save(&self, vault_root: &Path, overlay: &LocalOverlay) -> Result<PathBuf, VaultError> {
        self.assert_outside_vault(vault_root)?;

        create_private_dir(&self.base_dir)?;
        let vault_dir = self.base_dir.join(overlay.vault_id.to_string());
        create_private_dir(&vault_dir)?;

        let contents = to_canonical_json(overlay)?;
        let temp_path = vault_dir.join(TEMP_SUFFIX);
        let final_path = vault_dir.join(OVERLAY_FILE);

        let mut file = open_private(&temp_path).map_err(|error| io_error(&temp_path, error))?;
        file.write_all(contents.as_bytes())
            .map_err(|error| io_error(&temp_path, error))?;
        file.sync_all()
            .map_err(|error| io_error(&temp_path, error))?;
        drop(file);

        fs::rename(&temp_path, &final_path).map_err(|error| io_error(&final_path, error))?;
        restrict_file(&final_path)?;
        Ok(final_path)
    }

    /// Read `vault_id`'s overlay, or `None` when no overlay has been saved yet.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Io`] on read failure,
    /// [`VaultError::Serialize`] on malformed JSON, and
    /// [`VaultError::InvalidEnvelope`] when the stored `vault_id` differs from
    /// the requested one.
    pub fn load(&self, vault_id: Uuid) -> Result<Option<LocalOverlay>, VaultError> {
        let path = self.overlay_path(vault_id);
        let contents = match fs::read_to_string(&path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(io_error(&path, error)),
        };

        let overlay: LocalOverlay = serde_json::from_str(&contents)?;
        if overlay.vault_id != vault_id {
            return Err(VaultError::InvalidEnvelope("overlay vault_id mismatch"));
        }
        Ok(Some(overlay))
    }
}

/// Canonicalise `path`, resolving the deepest existing ancestor and re-applying
/// the components that do not exist yet.
fn normalize(path: &Path) -> Result<PathBuf, VaultError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| VaultError::Io(format!("current directory: {error}")))?
            .join(path)
    };

    let mut existing = absolute.as_path();
    let mut missing = Vec::new();
    loop {
        match existing.canonicalize() {
            Ok(mut canonical) => {
                for component in missing.iter().rev() {
                    canonical.push(component);
                }
                return Ok(canonical);
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let name = existing.file_name().ok_or_else(|| {
                    VaultError::Io(format!("cannot resolve path: {}", absolute.display()))
                })?;
                missing.push(name.to_owned());
                existing = existing.parent().ok_or_else(|| {
                    VaultError::Io(format!("cannot resolve path: {}", absolute.display()))
                })?;
            }
            Err(error) => return Err(io_error(&absolute, error)),
        }
    }
}

pub(crate) fn io_error(path: &Path, error: std::io::Error) -> VaultError {
    VaultError::Io(format!("{}: {error}", path.display()))
}

#[cfg(unix)]
pub(crate) fn create_private_dir(path: &Path) -> Result<(), VaultError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|error| io_error(path, error))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|error| io_error(path, error))
}

#[cfg(not(unix))]
pub(crate) fn create_private_dir(path: &Path) -> Result<(), VaultError> {
    fs::create_dir_all(path).map_err(|error| io_error(path, error))
}

pub(crate) fn open_private(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(unix)]
pub(crate) fn restrict_file(path: &Path) -> Result<(), VaultError> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|error| io_error(path, error))
}

#[cfg(not(unix))]
pub(crate) fn restrict_file(_path: &Path) -> Result<(), VaultError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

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
                "pylora-overlay-{label}-{}-{nanos}-{}",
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

    fn sample_overlay() -> LocalOverlay {
        LocalOverlay {
            vault_id: vault_id(),
            vault_vars: BTreeMap::from([("user".to_owned(), "alice".to_owned())]),
            folder_vars: BTreeMap::from([(
                Uuid::from_u128(1),
                BTreeMap::from([("port".to_owned(), "2222".to_owned())]),
            )]),
            tag_vars: BTreeMap::from([(
                "prod".to_owned(),
                BTreeMap::from([("env".to_owned(), "production".to_owned())]),
            )]),
            connection_overrides: BTreeMap::from([(
                Uuid::from_u128(2),
                BTreeMap::from([("identity_file".to_owned(), "~/.ssh/id_ed25519".to_owned())]),
            )]),
            identity_overrides: BTreeMap::new(),
        }
    }

    #[test]
    fn save_then_load_round_trips_and_missing_overlay_is_none() {
        let temp = TempDir::new("roundtrip");
        let store = OverlayStore::new(temp.path().join("overlays"));
        let vault_root = temp.path().join("shared-vault");
        let overlay = sample_overlay();

        assert_eq!(store.load(vault_id()).expect("load missing"), None);

        let path = store.save(&vault_root, &overlay).expect("save");
        assert_eq!(path, store.overlay_path(vault_id()));
        assert_eq!(store.load(vault_id()).expect("load"), Some(overlay));
    }

    #[cfg(unix)]
    #[test]
    fn saved_overlay_directories_and_file_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new("modes");
        let store = OverlayStore::new(temp.path().join("overlays"));
        let path = store
            .save(&temp.path().join("shared-vault"), &sample_overlay())
            .expect("save");

        let vault_dir = path.parent().expect("vault dir");
        let dir_mode = fs::metadata(vault_dir)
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
    fn overlay_root_must_stay_outside_the_vault() {
        let temp = TempDir::new("inside");
        let vault_root = temp.path().join("shared-vault");
        fs::create_dir_all(&vault_root).expect("create vault root");

        let equal = OverlayStore::new(vault_root.clone());
        assert!(matches!(
            equal.save(&vault_root, &sample_overlay()),
            Err(VaultError::OverlayInsideVault(rejected)) if rejected == vault_root
        ));

        let nested = OverlayStore::new(vault_root.join("overlays"));
        assert!(matches!(
            nested.assert_outside_vault(&vault_root),
            Err(VaultError::OverlayInsideVault(_))
        ));

        let sibling = OverlayStore::new(temp.path().join("overlays"));
        sibling
            .assert_outside_vault(&vault_root)
            .expect("sibling root is allowed");
    }

    #[test]
    fn to_variable_layers_applies_precedence_low_to_high() {
        let parent = Uuid::from_u128(10);
        let child = Uuid::from_u128(11);
        let connection = Uuid::from_u128(12);

        let overlay = LocalOverlay {
            vault_id: vault_id(),
            vault_vars: BTreeMap::from([
                ("user".to_owned(), "vault".to_owned()),
                ("port".to_owned(), "22".to_owned()),
            ]),
            folder_vars: BTreeMap::from([
                (
                    parent,
                    BTreeMap::from([("user".to_owned(), "parent".to_owned())]),
                ),
                (
                    child,
                    BTreeMap::from([("user".to_owned(), "child".to_owned())]),
                ),
            ]),
            tag_vars: BTreeMap::from([(
                "prod".to_owned(),
                BTreeMap::from([("user".to_owned(), "tag".to_owned())]),
            )]),
            connection_overrides: BTreeMap::from([(
                connection,
                BTreeMap::from([("user".to_owned(), "connection".to_owned())]),
            )]),
            identity_overrides: BTreeMap::new(),
        };
        let shared = BTreeMap::from([("user".to_owned(), "shared".to_owned())]);

        let layers = overlay.to_variable_layers(
            shared.clone(),
            &[parent, child],
            &["prod".to_owned()],
            connection,
            BTreeMap::new(),
        );
        assert_eq!(layers.shared_defaults, shared);
        assert_eq!(layers.get("user"), Some("connection"));
        assert_eq!(layers.get("port"), Some("22"));

        // Without the connection override and tag, the deepest folder wins.
        let folder_only = overlay.to_variable_layers(
            shared.clone(),
            &[parent, child],
            &[],
            Uuid::from_u128(99),
            BTreeMap::new(),
        );
        assert_eq!(folder_only.get("user"), Some("child"));
        assert!(folder_only.local_connection_overrides.is_empty());

        let parent_only = overlay.to_variable_layers(
            shared.clone(),
            &[parent],
            &[],
            Uuid::from_u128(99),
            BTreeMap::new(),
        );
        assert_eq!(parent_only.get("user"), Some("parent"));

        let runtime = overlay.to_variable_layers(
            shared,
            &[parent, child],
            &["prod".to_owned()],
            connection,
            BTreeMap::from([("user".to_owned(), "runtime".to_owned())]),
        );
        assert_eq!(runtime.get("user"), Some("runtime"));
    }

    #[test]
    fn load_rejects_a_mismatched_vault_id() {
        let temp = TempDir::new("mismatch");
        let store = OverlayStore::new(temp.path().join("overlays"));

        let saved = store
            .save(&temp.path().join("shared-vault"), &sample_overlay())
            .expect("save");
        let other_id = Uuid::from_u128(0xdead_beef);
        let other_path = store.overlay_path(other_id);
        fs::create_dir_all(other_path.parent().expect("parent")).expect("create other dir");
        fs::copy(saved, other_path).expect("copy overlay");

        assert!(matches!(
            store.load(other_id),
            Err(VaultError::InvalidEnvelope("overlay vault_id mismatch"))
        ));
    }

    #[test]
    fn saved_overlay_is_canonical_json() {
        let temp = TempDir::new("canonical");
        let store = OverlayStore::new(temp.path().join("overlays"));
        let overlay = sample_overlay();

        let path = store
            .save(&temp.path().join("shared-vault"), &overlay)
            .expect("save");
        let written = fs::read_to_string(&path).expect("read overlay");
        assert_eq!(written, to_canonical_json(&overlay).expect("canonical"));
        assert!(!written.contains('\r'));
        assert!(written.ends_with("}\n"));
        assert!(!written.ends_with("\n\n"));

        // Canonical output sorts keys: `connection_overrides` precedes
        // `folder_vars`, `tag_vars`, `vault_id`, and `vault_vars`.
        let connections = written.find("\"connection_overrides\"").expect("key");
        let vault = written.find("\"vault_id\"").expect("key");
        assert!(connections < vault);
    }

    fn shared_identity(id: Uuid) -> IdentityEntry {
        IdentityEntry {
            id,
            name: "prod-team".to_owned(),
            auth_method: IdentityAuthMethod::Password,
            share_bindings: true,
            username: Some(FieldValue::Text("alice".to_owned())),
            secret_ref: Some(SecretRef::OnePassword("Team/Prod/password".to_owned())),
            identity_file: Some(FieldValue::Text("~/.ssh/id_ed25519".to_owned())),
            custom_fields: BTreeMap::from([
                ("otp".to_owned(), FieldValue::Text("shared".to_owned())),
                (
                    "passphrase".to_owned(),
                    FieldValue::SecretRef(SecretRef::Keychain("pylora/team-key".to_owned())),
                ),
            ]),
        }
    }

    #[test]
    fn resolve_identity_without_an_override_keeps_shared_bindings() {
        let identity = shared_identity(Uuid::from_u128(71));
        let overlay = LocalOverlay {
            vault_id: vault_id(),
            ..LocalOverlay::default()
        };

        let resolved = resolve_identity(&identity, &overlay);
        assert_eq!(resolved.id, identity.id);
        assert_eq!(resolved.name, identity.name);
        assert_eq!(resolved.auth_method, identity.auth_method);
        assert_eq!(resolved.username, identity.username);
        assert_eq!(resolved.secret_ref, identity.secret_ref);
        assert_eq!(resolved.identity_file, identity.identity_file);
        assert_eq!(resolved.custom_fields, identity.custom_fields);
        assert!(!resolved.has_local_override);
    }

    #[test]
    fn local_override_replaces_a_shared_provider_reference() {
        // Alice shares a 1Password-backed identity with the team...
        let mut identity = shared_identity(Uuid::from_u128(72));
        identity.name = "team-prod".to_owned();

        // ...while Bob binds only his KeePassXC item locally.
        let bob_ref = SecretRef::KeePassXc("bob.kdbx#prod".to_owned());
        let overlay = LocalOverlay {
            vault_id: vault_id(),
            identity_overrides: BTreeMap::from([(
                identity.id,
                IdentityLocalOverride {
                    secret_ref: Some(bob_ref.clone()),
                    custom_fields: BTreeMap::from([
                        ("otp".to_owned(), FieldValue::Text("bob".to_owned())),
                        (
                            "passphrase".to_owned(),
                            FieldValue::SecretRef(SecretRef::Pass(
                                "bob/prod-passphrase".to_owned(),
                            )),
                        ),
                    ]),
                    ..IdentityLocalOverride::default()
                },
            )]),
            ..LocalOverlay::default()
        };

        let resolved = resolve_identity(&identity, &overlay);
        assert!(resolved.has_local_override);
        assert_eq!(resolved.secret_ref, Some(bob_ref));
        // Unset override fields keep the shared value.
        assert_eq!(resolved.username, identity.username);
        assert_eq!(resolved.identity_file, identity.identity_file);
        // Custom fields merge per key, with the local binding winning.
        assert_eq!(
            resolved.custom_fields.get("otp"),
            Some(&FieldValue::Text("bob".to_owned()))
        );
        assert_eq!(
            resolved.custom_fields.get("passphrase"),
            Some(&FieldValue::SecretRef(SecretRef::Pass(
                "bob/prod-passphrase".to_owned()
            )))
        );
        // The shared identity itself is never mutated.
        assert_eq!(
            identity.secret_ref,
            Some(SecretRef::OnePassword("Team/Prod/password".to_owned()))
        );
    }

    #[test]
    fn identity_overrides_round_trip_through_the_overlay_file() {
        let temp = TempDir::new("identity-overrides");
        let store = OverlayStore::new(temp.path().join("overlays"));
        let identity_id = Uuid::from_u128(73);

        let overlay = LocalOverlay {
            vault_id: vault_id(),
            identity_overrides: BTreeMap::from([(
                identity_id,
                IdentityLocalOverride {
                    linked_personal_identity_id: None,
                    username: Some(FieldValue::Text("bob".to_owned())),
                    secret_ref: Some(SecretRef::KeePassXc("bob.kdbx#prod".to_owned())),
                    identity_file: Some(FieldValue::Text("~/.ssh/id_bob".to_owned())),
                    custom_fields: BTreeMap::new(),
                },
            )]),
            ..LocalOverlay::default()
        };

        let path = store
            .save(&temp.path().join("shared-vault"), &overlay)
            .expect("save");
        assert_eq!(store.load(vault_id()).expect("load"), Some(overlay));

        let written = fs::read_to_string(&path).expect("read overlay");
        assert!(written.contains("keepassxc://bob.kdbx#prod"), "{written}");
        assert!(written.contains("\"identity_overrides\""), "{written}");
        assert!(!written.contains("op://Team/Prod/password"), "{written}");
    }

    /// A shared team vault defines a password-backed LDAP identity without any
    /// bindings (`share_bindings: false`), so every member must supply their
    /// own. The user defines their LDAP login once as a personal identity and
    /// links it from their overlay.
    fn corp_ldap_fixture() -> (IdentityEntry, IdentityEntry, LocalOverlay) {
        let corp_ldap = IdentityEntry {
            id: Uuid::from_u128(80),
            name: "Corp LDAP".to_owned(),
            auth_method: IdentityAuthMethod::Password,
            share_bindings: false,
            username: None,
            secret_ref: None,
            identity_file: None,
            custom_fields: BTreeMap::new(),
        };
        let my_ldap = IdentityEntry {
            id: Uuid::from_u128(81),
            name: "My Enterprise LDAP".to_owned(),
            auth_method: IdentityAuthMethod::Password,
            share_bindings: true,
            username: Some(FieldValue::Text("mish".to_owned())),
            secret_ref: Some(
                SecretRef::parse("op://Personal/Corp LDAP/password").expect("personal ref"),
            ),
            identity_file: None,
            custom_fields: BTreeMap::from([(
                "otp".to_owned(),
                FieldValue::SecretRef(
                    SecretRef::parse("op://Personal/Corp LDAP/otp").expect("otp ref"),
                ),
            )]),
        };
        let overlay = LocalOverlay {
            vault_id: vault_id(),
            identity_overrides: BTreeMap::from([(
                corp_ldap.id,
                IdentityLocalOverride {
                    linked_personal_identity_id: Some(my_ldap.id),
                    ..IdentityLocalOverride::default()
                },
            )]),
            ..LocalOverlay::default()
        };
        (corp_ldap, my_ldap, overlay)
    }

    #[test]
    fn personal_identity_link_round_trips_through_the_overlay_file() {
        let temp = TempDir::new("identity-link");
        let store = OverlayStore::new(temp.path().join("overlays"));
        let (corp_ldap, my_ldap, overlay) = corp_ldap_fixture();

        store
            .save(&temp.path().join("shared-vault"), &overlay)
            .expect("save");
        let loaded = store.load(vault_id()).expect("load").expect("overlay file");
        assert_eq!(loaded, overlay);
        assert_eq!(
            loaded
                .identity_overrides
                .get(&corp_ldap.id)
                .and_then(|local| local.linked_personal_identity_id),
            Some(my_ldap.id)
        );

        let written = fs::read_to_string(store.overlay_path(vault_id())).expect("read overlay");
        assert!(written.contains("linked_personal_identity_id"), "{written}");
        // The link is an id only: no personal username or secret reference is
        // copied into the vault-side overlay file.
        assert!(
            !written.contains("op://Personal/Corp LDAP/password"),
            "{written}"
        );
        assert!(!written.contains("mish"), "{written}");
    }

    #[test]
    fn linked_personal_identity_supplies_the_bindings() {
        let (corp_ldap, my_ldap, overlay) = corp_ldap_fixture();

        let resolved =
            resolve_identity_with_personal(&corp_ldap, &overlay, std::slice::from_ref(&my_ldap));
        assert_eq!(resolved.id, corp_ldap.id);
        assert_eq!(resolved.name, "Corp LDAP");
        assert_eq!(resolved.username, Some(FieldValue::Text("mish".to_owned())));
        assert_eq!(
            resolved
                .secret_ref
                .as_ref()
                .map(SecretRef::as_uri)
                .as_deref(),
            Some("op://Personal/Corp LDAP/password")
        );
        assert_eq!(
            resolved.custom_fields.get("otp"),
            my_ldap.custom_fields.get("otp")
        );
        assert!(resolved.has_local_override);
        assert_eq!(resolved.linked_personal_identity_id, Some(my_ldap.id));
        assert_eq!(
            resolved.linked_personal_identity_name.as_deref(),
            Some("My Enterprise LDAP")
        );

        // Without the personal identity in scope nothing resolves, and the
        // link is reported as dangling rather than silently guessed.
        let dangling = resolve_identity_with_personal(&corp_ldap, &overlay, &[]);
        assert_eq!(dangling.username, None);
        assert_eq!(dangling.secret_ref, None);
        assert_eq!(dangling.linked_personal_identity_id, None);
        assert_eq!(dangling.linked_personal_identity_name, None);
        assert!(dangling.has_local_override);
    }

    #[test]
    fn direct_override_beats_the_linked_personal_identity() {
        let (corp_ldap, my_ldap, mut overlay) = corp_ldap_fixture();
        let direct_ref = SecretRef::parse("keychain://pylora/corp-ldap").expect("direct ref");
        overlay.identity_overrides.insert(
            corp_ldap.id,
            IdentityLocalOverride {
                linked_personal_identity_id: Some(my_ldap.id),
                username: Some(FieldValue::Text("alice".to_owned())),
                secret_ref: Some(direct_ref.clone()),
                identity_file: None,
                custom_fields: BTreeMap::from([(
                    "otp".to_owned(),
                    FieldValue::Text("direct".to_owned()),
                )]),
            },
        );

        let resolved = resolve_identity_with_personal(&corp_ldap, &overlay, &[my_ldap]);
        assert_eq!(
            resolved.username,
            Some(FieldValue::Text("alice".to_owned()))
        );
        assert_eq!(resolved.secret_ref, Some(direct_ref));
        assert_eq!(
            resolved.custom_fields.get("otp"),
            Some(&FieldValue::Text("direct".to_owned()))
        );
    }

    #[test]
    fn shared_fields_still_fall_back_below_a_partial_personal_identity() {
        let identity = shared_identity(Uuid::from_u128(82));
        let personal = IdentityEntry {
            id: Uuid::from_u128(83),
            name: "My Team Key".to_owned(),
            auth_method: IdentityAuthMethod::SshKey,
            share_bindings: true,
            username: None,
            secret_ref: None,
            identity_file: Some(FieldValue::Text("~/.ssh/id_mish".to_owned())),
            custom_fields: BTreeMap::new(),
        };
        let overlay = LocalOverlay {
            vault_id: vault_id(),
            identity_overrides: BTreeMap::from([(
                identity.id,
                IdentityLocalOverride {
                    linked_personal_identity_id: Some(personal.id),
                    ..IdentityLocalOverride::default()
                },
            )]),
            ..LocalOverlay::default()
        };

        let resolved = resolve_identity_with_personal(&identity, &overlay, &[personal]);
        // The personal identity overrides the key path...
        assert_eq!(
            resolved.identity_file,
            Some(FieldValue::Text("~/.ssh/id_mish".to_owned()))
        );
        // ...while unset personal fields keep the shared team binding.
        assert_eq!(resolved.username, identity.username);
        assert_eq!(resolved.secret_ref, identity.secret_ref);
        assert_eq!(resolved.custom_fields, identity.custom_fields);
    }

    #[test]
    fn resolve_identity_ignores_personal_identities() {
        let (corp_ldap, _my_ldap, overlay) = corp_ldap_fixture();
        let plain = resolve_identity(&corp_ldap, &overlay);
        let explicit = resolve_identity_with_personal(&corp_ldap, &overlay, &[]);
        assert_eq!(plain, explicit);
        assert_eq!(plain.username, None);
        assert!(plain.linked_personal_identity_id.is_none());
    }
}
