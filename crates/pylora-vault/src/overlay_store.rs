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

use pylora_core::Uuid;
use serde::{Deserialize, Serialize};

use pylora_core::{FieldValue, IdentityAuthMethod, IdentityEntry, SecretRef};

use crate::{VaultError, to_canonical_json};

const OVERLAY_FILE: &str = "overlay.json";

/// This user's Git SSH authentication for one vault.
///
/// Strictly local: stored only in [`LocalOverlay`] (outside every Git
/// working tree) and never serialized into a shared vault file, so a
/// personal key path or personal identity binding can never be pushed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum GitAuthConfig {
    /// Use the system SSH configuration and agent untouched.
    #[default]
    SystemDefault,
    /// Pin a specific SSH identity for Git transport to this vault's remote.
    SshKey {
        /// Explicit private-key path (`-i`), when given directly.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identity_file: Option<String>,
        /// Personal identity (in the personal identity store) whose
        /// `identity_file` supplies the key, when given indirectly.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        personal_identity_id: Option<Uuid>,
        /// SSH-agent reference hint, when the key lives in an agent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ssh_agent_ref: Option<String>,
    },
}

impl GitAuthConfig {
    /// Whether this is the untouched system-default configuration.
    #[must_use]
    pub fn is_system_default(&self) -> bool {
        matches!(self, Self::SystemDefault)
    }
}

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
    /// This user's Git SSH auth for the vault's remote; never in Git.
    #[serde(default, skip_serializing_if = "GitAuthConfig::is_system_default")]
    pub git_auth: GitAuthConfig,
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
        resolved.auth_method = personal.auth_method;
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

        reject_if_symlink(&self.base_dir)?;
        create_private_dir(&self.base_dir)?;
        let vault_dir = self.base_dir.join(overlay.vault_id.to_string());
        reject_if_symlink(&vault_dir)?;
        create_private_dir(&vault_dir)?;
        let final_path = vault_dir.join(OVERLAY_FILE);
        reject_if_symlink(&final_path)?;

        let contents = to_canonical_json(overlay)?;
        write_private_atomic(&final_path, contents.as_bytes())?;
        Ok(final_path)
    }

    /// Read `vault_id`'s overlay after enforcing that the overlay store sits
    /// outside `vault_root`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::OverlayInsideVault`] when the store is inside
    /// `vault_root`, plus the errors documented on [`Self::load`].
    pub fn load_for_vault(
        &self,
        vault_id: Uuid,
        vault_root: &Path,
    ) -> Result<Option<LocalOverlay>, VaultError> {
        self.assert_outside_vault(vault_root)?;
        self.load(vault_id)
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
        if let Some(parent) = path.parent() {
            reject_if_symlink(parent)?;
        }
        reject_if_symlink(&path)?;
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

/// Locally pinned facts about one vault root.
///
/// The pin lives only in the per-user registry outside Git: `vault_id` binds
/// a root directory to the vault it claimed to be, `encrypted` records
/// whether that vault was ever seen encrypted (so a later plaintext manifest
/// at the same root is a downgrade instead of a fresh vault), and the
/// recipient/signer fingerprints anchor team keys so an untrusted shared
/// vault cannot silently swap them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultPin {
    /// Vault ID seen at this root.
    pub vault_id: Uuid,
    /// Whether the vault was encrypted when pinned (never downgrades).
    pub encrypted: bool,
    /// Locally pinned recipient public-key fingerprints (`recipient_id` ->
    /// recomputed fingerprint).
    #[serde(default)]
    pub pinned_recipients: BTreeMap<String, String>,
    /// Locally pinned manifest signer public-key fingerprint, when known.
    #[serde(default)]
    pub pinned_manifest_signer: Option<String>,
}

/// On-disk form of [`VaultRegistry`]: canonical root paths as string keys.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct VaultRegistryFile {
    #[serde(default)]
    pins: BTreeMap<String, VaultPin>,
}

/// Per-user registry mapping canonical vault roots to their [`VaultPin`].
///
/// Stored locally outside every Git vault (by default
/// `<config_dir>/pylora/vault-registry.json`, `0700` directory / `0600`
/// file, written atomically and refusing symlinked paths), so pins can
/// never be pushed, reverted, or forged by a shared vault. [`Self::verify_or_register`]
/// is the gate that stops one root claiming another vault's ID for
/// overlay/keychain/log lookups, and stops an encrypted vault silently
/// reverting to a plaintext manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultRegistry {
    path: PathBuf,
    pins: BTreeMap<PathBuf, VaultPin>,
}

impl VaultRegistry {
    /// An empty registry that persists on the first
    /// [`Self::verify_or_register`]. `path` may be the registry file itself
    /// (`.../vault-registry.json`) or its parent directory, in which case
    /// `vault-registry.json` is appended.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: resolve_registry_path(path.into()),
            pins: BTreeMap::new(),
        }
    }

    /// Load the registry at `path`, or an empty one when no file exists yet.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::SymlinkNotAllowed`] when the registry file (or
    /// its parent directory) is a symlink, [`VaultError::Io`] on read
    /// failure, and [`VaultError::Serialize`] on malformed JSON.
    pub fn load(path: impl Into<PathBuf>) -> Result<Self, VaultError> {
        let path = resolve_registry_path(path.into());
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            reject_if_symlink(parent)?;
        }
        reject_if_symlink(&path)?;
        let contents = match fs::read_to_string(&path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(Self {
                    path,
                    pins: BTreeMap::new(),
                });
            }
            Err(error) => return Err(io_error(&path, error)),
        };
        let file: VaultRegistryFile = serde_json::from_str(&contents)?;
        Ok(Self {
            path,
            pins: file
                .pins
                .into_iter()
                .map(|(root, pin)| (PathBuf::from(root), pin))
                .collect(),
        })
    }

    /// Resolve the platform config location (`<config_dir>/pylora/vault-registry.json`)
    /// and load the registry there.
    ///
    /// Uses `$XDG_CONFIG_HOME/pylora` (falling back to
    /// `$HOME/.config/pylora`) on Unix and `%APPDATA%\pylora` on Windows.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Io`] when the platform config directory cannot
    /// be resolved, and the [`Self::load`] errors.
    #[cfg(unix)]
    pub fn default_xdg() -> Result<Self, VaultError> {
        let config_dir = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
            .ok_or_else(|| VaultError::Io("neither XDG_CONFIG_HOME nor HOME is set".to_owned()))?;
        Self::load(config_dir.join("pylora").join("vault-registry.json"))
    }

    /// Resolve the platform config location and load the registry there.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Io`] when `%APPDATA%` is unset, and the
    /// [`Self::load`] errors.
    #[cfg(windows)]
    pub fn default_xdg() -> Result<Self, VaultError> {
        let app_data = std::env::var_os("APPDATA")
            .ok_or_else(|| VaultError::Io("%APPDATA% is not set".to_owned()))?;
        Self::load(
            PathBuf::from(app_data)
                .join("pylora")
                .join("vault-registry.json"),
        )
    }

    /// Resolve the platform config location and load the registry there.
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

    /// Registry file path this handle persists to.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// All pins, keyed by canonical vault root.
    #[must_use]
    pub fn pins(&self) -> &BTreeMap<PathBuf, VaultPin> {
        &self.pins
    }

    /// Pin for `vault_root` (canonicalised the same way as registration),
    /// or `None` when this root was never registered.
    #[must_use]
    pub fn pin_for(&self, vault_root: &Path) -> Option<&VaultPin> {
        let canonical = normalize(vault_root).ok()?;
        self.pins.get(&canonical)
    }

    /// Alias for [`Self::pin_for`].
    #[must_use]
    pub fn get(&self, vault_root: &Path) -> Option<&VaultPin> {
        self.pin_for(vault_root)
    }

    /// Verify `vault_root` against its pin, registering it on first sight.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::VaultRegistryConflict`] when a different root
    /// already owns `vault_id` (cross-vault hijacking), or when this root is
    /// pinned to a different `vault_id`; [`VaultError::EncryptionDowngrade`]
    /// when this root was pinned encrypted and now claims plaintext; and
    /// [`VaultError`] when canonicalisation or persisting the pin fails.
    /// A plaintext-to-encrypted upgrade updates the pin and persists it.
    pub fn verify_or_register(
        &mut self,
        vault_root: &Path,
        vault_id: Uuid,
        encrypted: bool,
    ) -> Result<(), VaultError> {
        let canonical = normalize(vault_root)?;
        // Reload on-disk pins so a stale in-memory registry cannot clobber
        // pins another handle registered after this one was loaded, and so
        // an on-disk encryption pin cannot be downgraded by stale state.
        let on_disk = Self::load(self.path.clone())?;
        for (root, disk_pin) in on_disk.pins {
            match self.pins.get_mut(&root) {
                Some(existing) => {
                    if existing.vault_id != disk_pin.vault_id {
                        return Err(VaultError::VaultRegistryConflict(format!(
                            "vault at {} is registered with vault_id {} on disk, not {}",
                            root.display(),
                            disk_pin.vault_id,
                            existing.vault_id
                        )));
                    }
                    existing.encrypted = existing.encrypted || disk_pin.encrypted;
                    for (recipient_id, fingerprint) in disk_pin.pinned_recipients {
                        existing
                            .pinned_recipients
                            .entry(recipient_id)
                            .or_insert(fingerprint);
                    }
                    if existing.pinned_manifest_signer.is_none() {
                        existing.pinned_manifest_signer = disk_pin.pinned_manifest_signer;
                    }
                }
                None => {
                    self.pins.insert(root, disk_pin);
                }
            }
        }
        for (root, pin) in &self.pins {
            if root != &canonical && pin.vault_id == vault_id {
                return Err(VaultError::VaultRegistryConflict(format!(
                    "vault_id {vault_id} is already registered for a different vault root: {}",
                    root.display()
                )));
            }
        }
        match self.pins.get(&canonical).cloned() {
            Some(pin) => {
                if pin.vault_id != vault_id {
                    return Err(VaultError::VaultRegistryConflict(format!(
                        "vault at {} is registered with vault_id {}, not {vault_id}",
                        canonical.display(),
                        pin.vault_id
                    )));
                }
                if pin.encrypted && !encrypted {
                    return Err(VaultError::EncryptionDowngrade);
                }
                if !pin.encrypted && encrypted {
                    let updated = VaultPin {
                        vault_id,
                        encrypted,
                        ..pin.clone()
                    };
                    self.pins.insert(canonical.clone(), updated);
                    if let Err(error) = self.persist() {
                        self.pins.insert(canonical, pin);
                        return Err(error);
                    }
                }
                Ok(())
            }
            None => {
                self.pins.insert(
                    canonical.clone(),
                    VaultPin {
                        vault_id,
                        encrypted,
                        pinned_recipients: BTreeMap::new(),
                        pinned_manifest_signer: None,
                    },
                );
                if let Err(error) = self.persist() {
                    self.pins.remove(&canonical);
                    return Err(error);
                }
                Ok(())
            }
        }
    }

    /// Record a recipient's recomputed public-key fingerprint for `vault_root`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::VaultRegistryConflict`] when the root is not
    /// registered, and propagates canonicalisation/persistence errors.
    pub fn pin_recipient(
        &mut self,
        vault_root: &Path,
        recipient_id: &str,
        fingerprint: &str,
    ) -> Result<(), VaultError> {
        if recipient_id.is_empty() || fingerprint.is_empty() {
            return Err(VaultError::InvalidKeyMaterial(
                "recipient id and fingerprint must not be empty",
            ));
        }
        let canonical = normalize(vault_root)?;
        let Some(original) = self.pins.get(&canonical).cloned() else {
            return Err(VaultError::VaultRegistryConflict(format!(
                "vault at {} is not registered",
                canonical.display()
            )));
        };
        let mut updated = original.clone();
        updated
            .pinned_recipients
            .insert(recipient_id.to_owned(), fingerprint.to_owned());
        self.pins.insert(canonical.clone(), updated);
        if let Err(error) = self.persist() {
            self.pins.insert(canonical, original);
            return Err(error);
        }
        Ok(())
    }

    /// Remove a locally pinned recipient fingerprint for `vault_root`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::VaultRegistryConflict`] when the root is not
    /// registered, and propagates canonicalisation/persistence errors.
    pub fn unpin_recipient(
        &mut self,
        vault_root: &Path,
        recipient_id: &str,
    ) -> Result<(), VaultError> {
        let canonical = normalize(vault_root)?;
        let Some(original) = self.pins.get(&canonical).cloned() else {
            return Err(VaultError::VaultRegistryConflict(format!(
                "vault at {} is not registered",
                canonical.display()
            )));
        };
        let mut updated = original.clone();
        updated.pinned_recipients.remove(recipient_id);
        self.pins.insert(canonical.clone(), updated);
        if let Err(error) = self.persist() {
            self.pins.insert(canonical, original);
            return Err(error);
        }
        Ok(())
    }

    /// Record the manifest signer's public-key fingerprint for `vault_root`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::VaultRegistryConflict`] when the root is not
    /// registered, and propagates canonicalisation/persistence errors.
    pub fn pin_manifest_signer(
        &mut self,
        vault_root: &Path,
        fingerprint: &str,
    ) -> Result<(), VaultError> {
        if fingerprint.is_empty() {
            return Err(VaultError::InvalidKeyMaterial(
                "manifest signer fingerprint must not be empty",
            ));
        }
        let canonical = normalize(vault_root)?;
        let Some(original) = self.pins.get(&canonical).cloned() else {
            return Err(VaultError::VaultRegistryConflict(format!(
                "vault at {} is not registered",
                canonical.display()
            )));
        };
        let mut updated = original.clone();
        updated.pinned_manifest_signer = Some(fingerprint.to_owned());
        self.pins.insert(canonical.clone(), updated);
        if let Err(error) = self.persist() {
            self.pins.insert(canonical, original);
            return Err(error);
        }
        Ok(())
    }

    /// Atomically persist every pin: private parent directory, a freshly
    /// created `0600` sibling temp file, sync, then rename over the target
    /// after verifying neither side is a symlink.
    fn persist(&self) -> Result<(), VaultError> {
        let parent = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty());
        if let Some(parent) = parent {
            reject_if_symlink(parent)?;
            create_private_dir(parent)?;
        }
        reject_if_symlink(&self.path)?;

        let file = VaultRegistryFile {
            pins: self
                .pins
                .iter()
                .map(|(root, pin)| (root.to_string_lossy().into_owned(), pin.clone()))
                .collect(),
        };
        let contents = to_canonical_json(&file)?;
        let temp_parent = parent.unwrap_or_else(|| Path::new("."));

        let mut temp_path: Option<PathBuf> = None;
        let mut handle: Option<fs::File> = None;
        for _ in 0..16 {
            let mut suffix = [0u8; 8];
            getrandom::fill(&mut suffix).map_err(VaultError::from)?;
            let suffix_hex: String = suffix.iter().map(|byte| format!("{byte:02x}")).collect();
            let candidate = temp_parent.join(format!(".vault-registry.tmp-{suffix_hex}"));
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
                    handle = Some(opened);
                    break;
                }
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(io_error(&candidate, error)),
            }
        }
        let (temp_path, mut handle) = match (temp_path, handle) {
            (Some(temp_path), Some(handle)) => (temp_path, handle),
            _ => {
                return Err(VaultError::Io(format!(
                    "could not create temporary registry file beside {}",
                    self.path.display()
                )));
            }
        };
        let write_result = (|| -> Result<(), VaultError> {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;

                handle
                    .set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|error| io_error(&temp_path, error))?;
            }
            handle
                .write_all(contents.as_bytes())
                .map_err(|error| io_error(&temp_path, error))?;
            handle
                .flush()
                .map_err(|error| io_error(&temp_path, error))?;
            handle
                .sync_all()
                .map_err(|error| io_error(&temp_path, error))?;
            Ok(())
        })();
        drop(handle);
        if let Err(error) = write_result {
            let _ = fs::remove_file(&temp_path);
            return Err(error);
        }
        if let Err(error) = reject_if_symlink(&self.path) {
            let _ = fs::remove_file(&temp_path);
            return Err(error);
        }
        if let Err(error) = fs::rename(&temp_path, &self.path) {
            let _ = fs::remove_file(&temp_path);
            return Err(io_error(&self.path, error));
        }
        restrict_file(&self.path)
    }
}

/// Accept either a registry file path or its parent directory.
fn resolve_registry_path(path: PathBuf) -> PathBuf {
    if path.extension().is_some_and(|ext| ext == "json") {
        path
    } else {
        path.join("vault-registry.json")
    }
}

/// One persisted `(canonical_vault_root, secret_ref_uri, host)` approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ApprovedSecretHostEntry {
    vault_root: String,
    secret_ref: String,
    host: String,
}

/// Canonical string form of a vault root used to key local approvals.
#[must_use]
pub fn canonical_vault_root_str(root: &Path) -> String {
    normalize(root)
        .unwrap_or_else(|_| root.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

/// Default per-user path for `approved-secret-hosts.json` (beside the vault
/// registry, outside every Git working tree).
#[must_use]
pub fn default_approved_secret_hosts_path() -> Option<PathBuf> {
    OverlayStore::default_xdg()
        .ok()
        .and_then(|store| store.base_dir().parent().map(Path::to_path_buf))
        .map(|dir| dir.join("approved-secret-hosts.json"))
}

/// Locally approved secret-to-host bindings for shared/remote vaults.
///
/// Persisted as `approved-secret-hosts.json` (`0600`, symlink-safe) beside the
/// vault registry, outside every Git working tree, so a vault-authored
/// `secret_ref` can never silently resolve against a host the operator has
/// not approved. When no file path is configured the approvals live in
/// memory only (in-memory demo state and unit tests).
#[derive(Debug, Clone, Default)]
pub struct ApprovedSecretHosts {
    path: Option<PathBuf>,
    entries: std::collections::BTreeSet<(String, String, String)>,
}

impl ApprovedSecretHosts {
    /// Load persisted approvals from `path`, failing closed to an empty set
    /// when the file is missing, symlinked, or malformed.
    #[must_use]
    pub fn load(path: Option<PathBuf>) -> Self {
        let mut hosts = Self {
            path,
            entries: std::collections::BTreeSet::new(),
        };
        let Some(path) = hosts.path.as_deref() else {
            return hosts;
        };
        if path.is_symlink() || path.parent().is_some_and(Path::is_symlink) {
            return hosts;
        }
        let Ok(contents) = fs::read_to_string(path) else {
            return hosts;
        };
        if let Ok(entries) = serde_json::from_str::<Vec<ApprovedSecretHostEntry>>(&contents) {
            hosts.entries = entries
                .into_iter()
                .map(|entry| (entry.vault_root, entry.secret_ref, entry.host))
                .collect();
        }
        hosts
    }

    /// Load approvals from the default per-user config location.
    #[must_use]
    pub fn load_default() -> Self {
        Self::load(default_approved_secret_hosts_path())
    }

    /// Whether `(vault_root, secret_ref, host)` is locally approved.
    #[must_use]
    pub fn is_approved(&self, vault_root: &str, secret_ref: &str, host: &str) -> bool {
        self.entries.contains(&(
            vault_root.to_owned(),
            secret_ref.to_owned(),
            host.to_owned(),
        ))
    }

    /// Record and persist one `(vault_root, secret_ref, host)` approval.
    ///
    /// # Errors
    ///
    /// Returns a message when the file or parent is symlinked or cannot be
    /// persisted with owner-only permissions.
    pub fn approve(
        &mut self,
        vault_root: &str,
        secret_ref: &str,
        host: &str,
    ) -> Result<(), String> {
        let mut entries = self.entries.clone();
        entries.insert((
            vault_root.to_owned(),
            secret_ref.to_owned(),
            host.to_owned(),
        ));
        self.persist_entries(&entries)?;
        self.entries = entries;
        Ok(())
    }

    fn persist_entries(
        &self,
        entries: &std::collections::BTreeSet<(String, String, String)>,
    ) -> Result<(), String> {
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        if path.is_symlink() || path.parent().is_some_and(Path::is_symlink) {
            return Err(format!(
                "refusing to write approved secret hosts through a symlink: {}",
                path.display()
            ));
        }
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            create_private_dir(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
        }
        let entries = entries
            .iter()
            .map(|(vault_root, secret_ref, host)| ApprovedSecretHostEntry {
                vault_root: vault_root.clone(),
                secret_ref: secret_ref.clone(),
                host: host.clone(),
            })
            .collect::<Vec<_>>();
        let contents = serde_json::to_string_pretty(&entries)
            .map_err(|error| format!("cannot serialize approved secret hosts: {error}"))?;
        write_private_atomic(path, format!("{contents}\n").as_bytes())
            .map_err(|error| error.to_string())
    }
}

/// Reject `path` when its final component is a symlink (a missing path is
/// left for callers to handle as absence).
pub(crate) fn reject_if_symlink(path: &Path) -> Result<(), VaultError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(VaultError::SymlinkNotAllowed(path.to_path_buf()))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error(path, error)),
    }
}

/// Canonicalise `path`, resolving the deepest existing ancestor and re-applying
/// the components that do not exist yet.
pub(crate) fn normalize(path: &Path) -> Result<PathBuf, VaultError> {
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

    reject_if_symlink(path)?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|error| io_error(path, error))?;
    reject_if_symlink(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|error| io_error(path, error))
}

#[cfg(not(unix))]
pub(crate) fn create_private_dir(path: &Path) -> Result<(), VaultError> {
    reject_if_symlink(path)?;
    fs::create_dir_all(path).map_err(|error| io_error(path, error))?;
    reject_if_symlink(path)
}

/// Atomically write `contents` to `path` as an owner-only file.
///
/// The temp file gets a random 64-bit hex suffix, is created with
/// `create_new(true)` and mode `0600`, is tightened via
/// `set_permissions(0o600)` on the open handle before rename, and is
/// cleaned up on any error.
pub(crate) fn write_private_atomic(path: &Path, contents: &[u8]) -> Result<(), VaultError> {
    reject_if_symlink(path)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    reject_if_symlink(parent)?;
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "private-file".to_owned());

    let mut temp_path: Option<PathBuf> = None;
    let mut handle: Option<fs::File> = None;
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
                handle = Some(opened);
                break;
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(io_error(&candidate, error)),
        }
    }
    let (temp_path, mut handle) = match (temp_path, handle) {
        (Some(temp_path), Some(handle)) => (temp_path, handle),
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

            handle
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|error| io_error(&temp_path, error))?;
        }
        handle
            .write_all(contents)
            .map_err(|error| io_error(&temp_path, error))?;
        handle
            .flush()
            .map_err(|error| io_error(&temp_path, error))?;
        handle
            .sync_all()
            .map_err(|error| io_error(&temp_path, error))?;
        Ok(())
    })();
    drop(handle);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }
    if let Err(error) = reject_if_symlink(path) {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }
    #[cfg(windows)]
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    if let Err(error) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(io_error(path, error));
    }
    reject_if_symlink(path)?;
    restrict_file(path)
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
            git_auth: GitAuthConfig::default(),
        }
    }

    #[test]
    fn git_auth_round_trips_and_default_is_omitted() {
        let mut overlay = sample_overlay();
        // Default serializes without a git_auth key and reloads as default.
        let encoded = to_canonical_json(&overlay).expect("canonical");
        assert!(!encoded.contains("git_auth"), "{encoded}");
        let decoded: LocalOverlay = serde_json::from_str(&encoded).expect("decode");
        assert!(decoded.git_auth.is_system_default());

        let pid = Uuid::from_u128(42);
        overlay.git_auth = GitAuthConfig::SshKey {
            identity_file: Some("~/.ssh/id_work".to_owned()),
            personal_identity_id: Some(pid),
            ssh_agent_ref: Some("ssh-agent://work".to_owned()),
        };
        let encoded = to_canonical_json(&overlay).expect("canonical");
        assert!(encoded.contains("\"mode\": \"ssh-key\""), "{encoded}");
        let decoded: LocalOverlay = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(decoded.git_auth, overlay.git_auth);
        assert!(!decoded.git_auth.is_system_default());

        // Legacy overlay JSON without git_auth still loads.
        let legacy: LocalOverlay =
            serde_json::from_str("{\"vault_id\":\"12345678-9abc-def0-1234-56789abcdef0\"}")
                .expect("legacy overlay");
        assert!(legacy.git_auth.is_system_default());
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
            git_auth: GitAuthConfig::default(),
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

    fn registry_fixture() -> (TempDir, PathBuf, PathBuf, PathBuf) {
        let temp = TempDir::new("vault-registry");
        let root_a = temp.path().join("vault-a");
        let root_b = temp.path().join("vault-b");
        fs::create_dir_all(&root_a).expect("create vault a");
        fs::create_dir_all(&root_b).expect("create vault b");
        let registry_path = temp.path().join("pylora").join("vault-registry.json");
        (temp, root_a, root_b, registry_path)
    }

    #[test]
    fn vault_registry_registers_and_reloads_a_pin() {
        let (_temp, root_a, _root_b, registry_path) = registry_fixture();
        let id = vault_id();

        let mut registry = VaultRegistry::load(&registry_path).expect("load empty registry");
        registry
            .verify_or_register(&root_a, id, true)
            .expect("register");
        // Re-verifying the same root, id, and mode is idempotent.
        registry
            .verify_or_register(&root_a, id, true)
            .expect("re-verify");
        assert_eq!(
            registry.pin_for(&root_a),
            Some(&VaultPin {
                vault_id: id,
                encrypted: true,
                ..VaultPin::default()
            })
        );

        let reloaded = VaultRegistry::load(&registry_path).expect("reload registry");
        assert_eq!(
            reloaded.pin_for(&root_a),
            Some(&VaultPin {
                vault_id: id,
                encrypted: true,
                ..VaultPin::default()
            })
        );
        assert_eq!(reloaded.pins().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn vault_registry_file_and_directory_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let (_temp, root_a, _root_b, registry_path) = registry_fixture();
        let mut registry = VaultRegistry::new(&registry_path);
        registry
            .verify_or_register(&root_a, vault_id(), false)
            .expect("register");

        let dir_mode = fs::metadata(registry_path.parent().expect("parent"))
            .expect("dir metadata")
            .permissions()
            .mode();
        let file_mode = fs::metadata(&registry_path)
            .expect("file metadata")
            .permissions()
            .mode();
        assert_eq!(dir_mode & 0o777, 0o700);
        assert_eq!(file_mode & 0o777, 0o600);
    }

    #[test]
    fn vault_registry_rejects_encryption_downgrade() {
        let (_temp, root_a, _root_b, registry_path) = registry_fixture();
        let id = vault_id();
        let mut registry = VaultRegistry::new(&registry_path);
        registry
            .verify_or_register(&root_a, id, true)
            .expect("register encrypted");

        assert!(matches!(
            registry.verify_or_register(&root_a, id, false),
            Err(VaultError::EncryptionDowngrade)
        ));
        // The pin (and its on-disk form) stay encrypted.
        assert_eq!(
            registry.pin_for(&root_a),
            Some(&VaultPin {
                vault_id: id,
                encrypted: true,
                ..VaultPin::default()
            })
        );
        let reloaded = VaultRegistry::load(&registry_path).expect("reload");
        assert_eq!(
            reloaded.pin_for(&root_a).map(|pin| pin.encrypted),
            Some(true)
        );
    }

    #[test]
    fn vault_registry_rejects_vault_id_collision_across_roots() {
        let (_temp, root_a, root_b, registry_path) = registry_fixture();
        let id = vault_id();
        let mut registry = VaultRegistry::new(&registry_path);
        registry
            .verify_or_register(&root_a, id, false)
            .expect("register vault a");

        // A second root claiming the same vault_id would hijack the first
        // vault's overlays/keychain/logs.
        assert!(matches!(
            registry.verify_or_register(&root_b, id, false),
            Err(VaultError::VaultRegistryConflict(_))
        ));
        assert_eq!(registry.pin_for(&root_b), None);

        // The same root claiming a different vault_id is rejected too.
        assert!(matches!(
            registry.verify_or_register(&root_a, Uuid::from_u128(99), false),
            Err(VaultError::VaultRegistryConflict(_))
        ));
    }

    #[test]
    fn vault_registry_upgrades_plaintext_pin_to_encrypted() {
        let (_temp, root_a, _root_b, registry_path) = registry_fixture();
        let id = vault_id();
        let mut registry = VaultRegistry::new(&registry_path);
        registry
            .verify_or_register(&root_a, id, false)
            .expect("register plaintext");
        assert_eq!(
            registry.pin_for(&root_a).map(|pin| pin.encrypted),
            Some(false)
        );

        registry
            .verify_or_register(&root_a, id, true)
            .expect("upgrade to encrypted");
        assert_eq!(
            registry.pin_for(&root_a),
            Some(&VaultPin {
                vault_id: id,
                encrypted: true,
                ..VaultPin::default()
            })
        );
        let reloaded = VaultRegistry::load(&registry_path).expect("reload");
        assert_eq!(
            reloaded.pin_for(&root_a).map(|pin| pin.encrypted),
            Some(true)
        );
        // After upgrading, a plaintext claim is a downgrade.
        let mut reloaded = reloaded;
        assert!(matches!(
            reloaded.verify_or_register(&root_a, id, false),
            Err(VaultError::EncryptionDowngrade)
        ));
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
    fn linked_personal_identity_supplies_auth_method() {
        let mut vault_identity = shared_identity(Uuid::from_u128(84));
        vault_identity.auth_method = IdentityAuthMethod::SshKey;
        let personal = IdentityEntry {
            id: Uuid::from_u128(85),
            name: "My Password Login".to_owned(),
            auth_method: IdentityAuthMethod::Password,
            share_bindings: true,
            username: Some(FieldValue::Text("bob".to_owned())),
            secret_ref: Some(SecretRef::Keychain("pylora/bob-password".to_owned())),
            identity_file: None,
            custom_fields: BTreeMap::new(),
        };
        let overlay = LocalOverlay {
            vault_id: vault_id(),
            identity_overrides: BTreeMap::from([(
                vault_identity.id,
                IdentityLocalOverride {
                    linked_personal_identity_id: Some(personal.id),
                    ..IdentityLocalOverride::default()
                },
            )]),
            ..LocalOverlay::default()
        };

        let resolved = resolve_identity_with_personal(
            &vault_identity,
            &overlay,
            std::slice::from_ref(&personal),
        );
        assert_eq!(resolved.auth_method, IdentityAuthMethod::Password);
        assert_eq!(resolved.auth_method, personal.auth_method);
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
