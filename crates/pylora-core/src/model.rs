//! Vault domain models shared by every Pylora crate.
//!
//! Models are plain data: no I/O, no OS paths, no UI types. Connection fields
//! carry [`SecretRef`] references only, never secret material.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use uuid::Uuid;

use crate::validation::ValidationError;

/// Transport protocol of a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolKind {
    Ssh,
    Rdp,
    Vnc,
    Custom(String),
}

/// URI reference to a secret held by an external provider.
///
/// Only the vetted schemes can be constructed, and deserialization goes
/// through [`SecretRef::parse`], so a plaintext password can never sneak into a
/// vault file as a "secret reference".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretRef {
    OnePassword(String),
    Keychain(String),
    SshAgent(String),
    Bitwarden(String),
    KeePassXc(String),
    Pass(String),
    Keeper(String),
    ProtonPass(String),
    Dashlane(String),
    Doppler(String),
    Infisical(String),
    Variable(String),
}

impl SecretRef {
    /// Parse a `scheme://path` secret reference.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::InvalidSecretRef`] for an empty path, a path
    /// with leading/trailing whitespace, or a path containing control
    /// characters or non-space whitespace (`\t`, `\r`, `\n`, ...), and
    /// [`ValidationError::UnsupportedSecretScheme`] for any scheme other than
    /// `op`, `keychain`, `ssh-agent`, `bw`, `keepassxc`, `pass`, `keeper`,
    /// `protonpass`, `dashlane`, `doppler`, `infisical`, or `var`.
    ///
    /// Internal ASCII spaces are allowed because real password-manager item
    /// names contain them (`op://Team Infra/Prod Server/password`).
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        let (scheme, path) = raw
            .split_once("://")
            .ok_or(ValidationError::InvalidSecretRef)?;
        if path.is_empty()
            || path.trim() != path
            || path
                .chars()
                .any(|ch| ch.is_control() || (ch.is_whitespace() && ch != ' '))
        {
            return Err(ValidationError::InvalidSecretRef);
        }

        match scheme {
            "op" => Ok(Self::OnePassword(path.to_owned())),
            "keychain" => Ok(Self::Keychain(path.to_owned())),
            "ssh-agent" => Ok(Self::SshAgent(path.to_owned())),
            "bw" => Ok(Self::Bitwarden(path.to_owned())),
            "keepassxc" => Ok(Self::KeePassXc(path.to_owned())),
            "pass" => Ok(Self::Pass(path.to_owned())),
            "keeper" => Ok(Self::Keeper(path.to_owned())),
            "protonpass" => Ok(Self::ProtonPass(path.to_owned())),
            "dashlane" => Ok(Self::Dashlane(path.to_owned())),
            "doppler" => Ok(Self::Doppler(path.to_owned())),
            "infisical" => Ok(Self::Infisical(path.to_owned())),
            "var" => Ok(Self::Variable(path.to_owned())),
            other => Err(ValidationError::UnsupportedSecretScheme(other.to_owned())),
        }
    }

    /// Provider scheme (`op`, `keychain`, `ssh-agent`, `bw`, `keepassxc`,
    /// `pass`, `keeper`, `protonpass`, `dashlane`, `doppler`, `infisical`,
    /// `var`).
    #[must_use]
    pub fn scheme(&self) -> &'static str {
        match self {
            Self::OnePassword(_) => "op",
            Self::Keychain(_) => "keychain",
            Self::SshAgent(_) => "ssh-agent",
            Self::Bitwarden(_) => "bw",
            Self::KeePassXc(_) => "keepassxc",
            Self::Pass(_) => "pass",
            Self::Keeper(_) => "keeper",
            Self::ProtonPass(_) => "protonpass",
            Self::Dashlane(_) => "dashlane",
            Self::Doppler(_) => "doppler",
            Self::Infisical(_) => "infisical",
            Self::Variable(_) => "var",
        }
    }

    /// Provider-specific path portion of the reference.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::OnePassword(path)
            | Self::Keychain(path)
            | Self::SshAgent(path)
            | Self::Bitwarden(path)
            | Self::KeePassXc(path)
            | Self::Pass(path)
            | Self::Keeper(path)
            | Self::ProtonPass(path)
            | Self::Dashlane(path)
            | Self::Doppler(path)
            | Self::Infisical(path)
            | Self::Variable(path) => path,
        }
    }

    /// Canonical URI form, used for storage and provider lookup.
    #[must_use]
    pub fn as_uri(&self) -> String {
        format!("{}://{}", self.scheme(), self.path())
    }
}

impl Serialize for SecretRef {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.as_uri())
    }
}

impl<'de> Deserialize<'de> for SecretRef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(de::Error::custom)
    }
}

/// How a connection authenticates.
///
/// `SharedIdentity` defers every credential binding to a vault
/// [`IdentityEntry`], so a team can share one identity across connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthMethod {
    #[default]
    SshAgent,
    SshKey,
    Password,
    SharedIdentity,
}

/// How a vault [`IdentityEntry`] authenticates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IdentityAuthMethod {
    #[default]
    SshKey,
    Password,
    SshAgent,
}

/// One identity field: non-secret text, or a reference to a secret provider.
///
/// A plaintext password can never be stored here as text without being
/// explicit about it, and secret-bearing fields always carry a [`SecretRef`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
pub enum FieldValue {
    /// Non-secret value such as a username or an identity file path.
    Text(String),
    /// Password-manager-backed value such as `op://Team/Prod/username`.
    SecretRef(SecretRef),
}

/// One shared identity in the vault (`identities/<id>.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentityEntry {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub auth_method: IdentityAuthMethod,
    /// Whether this identity's bindings may be pushed to a shared Git vault.
    /// When `false` they stay in the local overlay only.
    #[serde(default)]
    pub share_bindings: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<FieldValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<FieldValue>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom_fields: BTreeMap<String, FieldValue>,
}

impl IdentityEntry {
    /// This identity as it may be written to a Git-tracked vault file.
    ///
    /// A private identity (`share_bindings == false`) keeps its name and auth
    /// method in Git for team visibility, but every personal binding is
    /// stripped so it can only ever live in the local overlay.
    #[must_use]
    pub fn for_vault_storage(&self) -> Self {
        if self.share_bindings {
            return self.clone();
        }
        Self {
            id: self.id,
            name: self.name.clone(),
            auth_method: self.auth_method,
            share_bindings: self.share_bindings,
            username: None,
            secret_ref: None,
            identity_file: None,
            custom_fields: BTreeMap::new(),
        }
    }
}

/// One connection in the vault (`connections/<id>.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionEntry {
    pub id: Uuid,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<Uuid>,
    pub protocol: ProtocolKind,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<SecretRef>,
    /// SSH `ProxyJump` target (`[user@]host[:port]`, comma-separated hops).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump_host: Option<String>,
    /// SSH private key path passed via `-i`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    /// Authentication method, or `None` for the adapter's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<AuthMethod>,
    /// Shared [`IdentityEntry`] this connection binds to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default)]
    pub logging_enabled: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// One folder in the vault (`folders/<id>.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FolderEntry {
    pub id: Uuid,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<Uuid>,
    /// Manual position among sibling folders; ties break by name.
    #[serde(default)]
    pub sort_order: i32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub defaults: BTreeMap<String, String>,
}

/// How the desktop shell keeps one vault in sync with its Git remote.
///
/// Stored per-vault in `vault.json` so every team member inherits the
/// shared choice; personal bindings (Git SSH auth) stay in the local
/// overlay instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GitSyncMode {
    /// Commit locally, then pull and push the moment a vault edit lands.
    #[default]
    Instant,
    /// Only sync when the user asks, from the Git toolbar.
    Manual,
}

impl GitSyncMode {
    /// Stable identifier used over IPC (`instant`, `manual`).
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::Instant => "instant",
            Self::Manual => "manual",
        }
    }

    /// Pill label in the Git Sync settings card.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Instant => "Instant (Auto pull & push on change)",
            Self::Manual => "Manual",
        }
    }
}

/// Default background auto-pull interval for a vault manifest (minutes).
#[must_use]
pub fn default_git_auto_pull_mins() -> u32 {
    5
}

/// Vault root manifest (`vault.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultManifest {
    pub vault_id: Uuid,
    pub name: String,
    pub schema_version: u32,
    pub encrypted: bool,
    /// Per-vault Git sync mode; absent in legacy manifests (defaults to
    /// [`GitSyncMode::Instant`]).
    #[serde(default)]
    pub git_sync_mode: GitSyncMode,
    /// Background auto-pull interval in minutes; `0` disables it. Absent in
    /// legacy manifests (defaults to 5).
    #[serde(default = "default_git_auto_pull_mins")]
    pub git_auto_pull_mins: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_manifest_legacy_json_defaults_git_sync_fields() {
        let id = Uuid::from_u128(7);
        let legacy = format!(
            "{{\"vault_id\":\"{id}\",\"name\":\"team\",\"schema_version\":1,\"encrypted\":false}}"
        );
        let manifest: VaultManifest = serde_json::from_str(&legacy).expect("legacy manifest");
        assert_eq!(manifest.git_sync_mode, GitSyncMode::Instant);
        assert_eq!(manifest.git_sync_mode.id(), "instant");
        assert_eq!(manifest.git_auto_pull_mins, 5);

        let manual = format!(
            "{{\"vault_id\":\"{id}\",\"name\":\"team\",\"schema_version\":1,\"encrypted\":true,\"git_sync_mode\":\"manual\",\"git_auto_pull_mins\":0}}"
        );
        let manifest: VaultManifest = serde_json::from_str(&manual).expect("manual manifest");
        assert_eq!(manifest.git_sync_mode, GitSyncMode::Manual);
        assert_eq!(manifest.git_sync_mode.id(), "manual");
        assert!(!manifest.git_sync_mode.label().is_empty());
        assert_eq!(manifest.git_auto_pull_mins, 0);
        assert_eq!(default_git_auto_pull_mins(), 5);
    }

    #[test]
    fn parses_every_supported_scheme() {
        assert_eq!(
            SecretRef::parse("op://vault/item/password"),
            Ok(SecretRef::OnePassword("vault/item/password".to_owned()))
        );
        assert_eq!(
            SecretRef::parse("keychain://team/ssh"),
            Ok(SecretRef::Keychain("team/ssh".to_owned()))
        );
        assert_eq!(
            SecretRef::parse("ssh-agent://pylora/prod"),
            Ok(SecretRef::SshAgent("pylora/prod".to_owned()))
        );
        assert_eq!(
            SecretRef::parse("bw://prod-db/password"),
            Ok(SecretRef::Bitwarden("prod-db/password".to_owned()))
        );
        assert_eq!(
            SecretRef::parse("keepassxc:///vaults/team.kdbx#prod-db"),
            Ok(SecretRef::KeePassXc("/vaults/team.kdbx#prod-db".to_owned()))
        );
        assert_eq!(
            SecretRef::parse("pass://infra/prod-db"),
            Ok(SecretRef::Pass("infra/prod-db".to_owned()))
        );
        assert_eq!(
            SecretRef::parse("keeper://record-uid/password"),
            Ok(SecretRef::Keeper("record-uid/password".to_owned()))
        );
        assert_eq!(
            SecretRef::parse("protonpass://Private/prod-db/password"),
            Ok(SecretRef::ProtonPass("Private/prod-db/password".to_owned()))
        );
        assert_eq!(
            SecretRef::parse("dashlane://prod-db/password"),
            Ok(SecretRef::Dashlane("prod-db/password".to_owned()))
        );
        assert_eq!(
            SecretRef::parse("doppler://acme-infra/prod/DATABASE_URL"),
            Ok(SecretRef::Doppler(
                "acme-infra/prod/DATABASE_URL".to_owned()
            ))
        );
        assert_eq!(
            SecretRef::parse("infisical://proj-1/prod/db/DATABASE_URL"),
            Ok(SecretRef::Infisical(
                "proj-1/prod/db/DATABASE_URL".to_owned()
            ))
        );
        assert_eq!(
            SecretRef::parse("var://user.prod_ssh_user"),
            Ok(SecretRef::Variable("user.prod_ssh_user".to_owned()))
        );
    }

    #[test]
    fn rejects_plaintext_and_unknown_schemes() {
        assert_eq!(
            SecretRef::parse("hunter2"),
            Err(ValidationError::InvalidSecretRef)
        );
        assert_eq!(
            SecretRef::parse("file:///tmp/secret"),
            Err(ValidationError::UnsupportedSecretScheme("file".to_owned()))
        );
        assert_eq!(
            SecretRef::parse("op://"),
            Err(ValidationError::InvalidSecretRef)
        );
        assert_eq!(
            SecretRef::parse("op://vault/item\nnewline"),
            Err(ValidationError::InvalidSecretRef)
        );
        assert_eq!(
            SecretRef::parse("bw://"),
            Err(ValidationError::InvalidSecretRef)
        );
        assert_eq!(
            SecretRef::parse("keepassxc://"),
            Err(ValidationError::InvalidSecretRef)
        );
        assert_eq!(
            SecretRef::parse("pass://"),
            Err(ValidationError::InvalidSecretRef)
        );
        for raw in [
            "keeper://",
            "protonpass://",
            "dashlane://",
            "doppler://",
            "infisical://",
        ] {
            assert_eq!(
                SecretRef::parse(raw),
                Err(ValidationError::InvalidSecretRef),
                "{raw}"
            );
        }
    }

    #[test]
    fn accepts_internal_spaces_in_item_names() {
        assert_eq!(
            SecretRef::parse("op://Team Infra/Prod Server/password"),
            Ok(SecretRef::OnePassword(
                "Team Infra/Prod Server/password".to_owned()
            ))
        );
        assert_eq!(
            SecretRef::parse("bw://Prod SSH/password"),
            Ok(SecretRef::Bitwarden("Prod SSH/password".to_owned()))
        );
        assert_eq!(
            SecretRef::parse("pass://work/prod ssh"),
            Ok(SecretRef::Pass("work/prod ssh".to_owned()))
        );
    }

    #[test]
    fn rejects_control_and_non_space_whitespace() {
        for raw in [
            "op:// vault/item",
            "op://vault/item ",
            "op://vault/item\twith tab",
            "op://vault/item\nwith newline",
            "op://vault/item\rwith return",
            "op://vault/item\u{7f}del",
            "op://vault\u{a0}item",
            "bw://Prod\u{a0}Bastion/password",
        ] {
            assert_eq!(
                SecretRef::parse(raw),
                Err(ValidationError::InvalidSecretRef),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn uri_round_trips() {
        let reference = SecretRef::OnePassword("vault/item".to_owned());
        assert_eq!(reference.as_uri(), "op://vault/item");
        assert_eq!(reference.scheme(), "op");
        assert_eq!(reference.path(), "vault/item");
        assert_eq!(SecretRef::parse(&reference.as_uri()), Ok(reference));
    }

    #[test]
    fn password_manager_references_round_trip() {
        for (raw, scheme, path) in [
            ("bw://prod-db", "bw", "prod-db"),
            ("bw://prod-db/notes", "bw", "prod-db/notes"),
            (
                "keepassxc:///vaults/team.kdbx#prod-db",
                "keepassxc",
                "/vaults/team.kdbx#prod-db",
            ),
            ("pass://infra/prod-db", "pass", "infra/prod-db"),
            ("keeper://record-uid", "keeper", "record-uid"),
            (
                "keeper://record-uid/username",
                "keeper",
                "record-uid/username",
            ),
            (
                "protonpass://Private/prod-db/password",
                "protonpass",
                "Private/prod-db/password",
            ),
            ("dashlane://prod-db", "dashlane", "prod-db"),
            ("dashlane://prod-db/notes", "dashlane", "prod-db/notes"),
            (
                "doppler://acme-infra/prod/API_KEY",
                "doppler",
                "acme-infra/prod/API_KEY",
            ),
            (
                "infisical://proj-1/prod/API_KEY",
                "infisical",
                "proj-1/prod/API_KEY",
            ),
        ] {
            let reference = SecretRef::parse(raw).expect("parse ref");
            assert_eq!(reference.scheme(), scheme, "{raw}");
            assert_eq!(reference.path(), path, "{raw}");
            assert_eq!(reference.as_uri(), raw, "{raw}");
        }
    }

    #[test]
    fn serializes_as_uri_and_rejects_plaintext_on_deserialize() {
        let reference = SecretRef::OnePassword("vault/item".to_owned());
        assert_eq!(
            serde_json::to_string(&reference).expect("serialize"),
            "\"op://vault/item\""
        );
        assert_eq!(
            serde_json::from_str::<SecretRef>("\"op://vault/item\"").expect("deserialize"),
            reference
        );
        assert!(serde_json::from_str::<SecretRef>("\"hunter2\"").is_err());
        assert!(serde_json::from_str::<SecretRef>("\"op://\"").is_err());
    }

    #[test]
    fn connection_json_contains_only_secret_references() {
        let connection = ConnectionEntry {
            id: Uuid::nil(),
            name: "prod".to_owned(),
            folder_id: None,
            protocol: ProtocolKind::Ssh,
            host: "example.com".to_owned(),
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
        };

        let json = serde_json::to_string(&connection).expect("serialize connection");
        assert!(json.contains("\"op://vault/item\""));
        assert!(!json.contains("hunter2"));
        assert_eq!(
            serde_json::from_str::<ConnectionEntry>(&json).expect("round trip"),
            connection
        );
    }

    #[test]
    fn protocol_kind_round_trips() {
        for protocol in [
            ProtocolKind::Ssh,
            ProtocolKind::Rdp,
            ProtocolKind::Vnc,
            ProtocolKind::Custom("serial".to_owned()),
        ] {
            let json = serde_json::to_string(&protocol).expect("serialize protocol");
            assert_eq!(
                serde_json::from_str::<ProtocolKind>(&json).expect("deserialize protocol"),
                protocol
            );
        }
    }

    fn shared_identity() -> IdentityEntry {
        IdentityEntry {
            id: Uuid::nil(),
            name: "prod-team".to_owned(),
            auth_method: IdentityAuthMethod::Password,
            share_bindings: true,
            username: Some(FieldValue::Text("alice".to_owned())),
            secret_ref: Some(SecretRef::OnePassword("Team/Prod/password".to_owned())),
            identity_file: Some(FieldValue::Text("~/.ssh/id_ed25519".to_owned())),
            custom_fields: BTreeMap::from([(
                "passphrase".to_owned(),
                FieldValue::SecretRef(SecretRef::Keychain("pylora/team-key".to_owned())),
            )]),
        }
    }

    #[test]
    fn identity_round_trips_with_secret_references_only() {
        let identity = shared_identity();
        let json = serde_json::to_string(&identity).expect("serialize identity");

        assert!(json.contains("op://Team/Prod/password"));
        assert!(json.contains("keychain://pylora/team-key"));
        assert!(json.contains("{\"kind\":\"text\",\"value\":\"alice\"}"));
        assert!(!json.contains("hunter2"));
        assert_eq!(
            serde_json::from_str::<IdentityEntry>(&json).expect("round trip"),
            identity
        );
    }

    #[test]
    fn private_identity_strips_personal_bindings_for_vault_storage() {
        let mut identity = shared_identity();
        identity.share_bindings = false;

        let stored = identity.for_vault_storage();
        assert_eq!(stored.id, identity.id);
        assert_eq!(stored.name, identity.name);
        assert_eq!(stored.auth_method, identity.auth_method);
        assert!(!stored.share_bindings);
        assert_eq!(stored.username, None);
        assert_eq!(stored.secret_ref, None);
        assert_eq!(stored.identity_file, None);
        assert!(stored.custom_fields.is_empty());

        let json = serde_json::to_string(&stored).expect("serialize identity");
        assert!(!json.contains("alice"), "{json}");
        assert!(!json.contains("op://"), "{json}");
        assert!(!json.contains("keychain://"), "{json}");
        assert!(!json.contains("id_ed25519"), "{json}");

        // A shared identity keeps every binding it was given.
        assert_eq!(shared_identity().for_vault_storage(), shared_identity());
    }

    #[test]
    fn auth_methods_use_kebab_case_and_defaults() {
        assert_eq!(AuthMethod::default(), AuthMethod::SshAgent);
        assert_eq!(IdentityAuthMethod::default(), IdentityAuthMethod::SshKey);

        for (method, wire) in [
            (AuthMethod::SshAgent, "ssh-agent"),
            (AuthMethod::SshKey, "ssh-key"),
            (AuthMethod::Password, "password"),
            (AuthMethod::SharedIdentity, "shared-identity"),
        ] {
            assert_eq!(
                serde_json::to_string(&method).expect("serialize auth method"),
                format!("\"{wire}\"")
            );
            assert_eq!(
                serde_json::from_str::<AuthMethod>(&format!("\"{wire}\"")).expect("deserialize"),
                method
            );
        }

        for (method, wire) in [
            (IdentityAuthMethod::SshKey, "ssh-key"),
            (IdentityAuthMethod::Password, "password"),
            (IdentityAuthMethod::SshAgent, "ssh-agent"),
        ] {
            assert_eq!(
                serde_json::to_string(&method).expect("serialize identity auth method"),
                format!("\"{wire}\"")
            );
            assert_eq!(
                serde_json::from_str::<IdentityAuthMethod>(&format!("\"{wire}\""))
                    .expect("deserialize"),
                method
            );
        }
    }

    #[test]
    fn connections_written_before_shared_identities_still_load() {
        let legacy = serde_json::json!({
            "id": "00000000-0000-0000-0000-000000000001",
            "name": "prod",
            "protocol": "ssh",
            "host": "example.com",
            "port": 22,
            "username": "alice",
            "tags": ["prod"],
            "logging_enabled": false,
        });

        let connection: ConnectionEntry =
            serde_json::from_value(legacy).expect("deserialize legacy connection");
        assert_eq!(connection.auth_method, None);
        assert_eq!(connection.identity_id, None);

        // And absent fields never show up in canonical output.
        let json = serde_json::to_string(&connection).expect("serialize connection");
        assert!(!json.contains("auth_method"), "{json}");
        assert!(!json.contains("identity_id"), "{json}");
    }

    #[test]
    fn shared_identity_connection_links_round_trip() {
        let identity = shared_identity();
        let mut connection = ConnectionEntry {
            id: Uuid::nil(),
            name: "prod".to_owned(),
            folder_id: None,
            protocol: ProtocolKind::Ssh,
            host: "example.com".to_owned(),
            port: Some(22),
            username: None,
            secret_ref: None,
            jump_host: None,
            identity_file: None,
            auth_method: Some(AuthMethod::SharedIdentity),
            identity_id: Some(identity.id),
            tags: Vec::new(),
            logging_enabled: false,
            extra: BTreeMap::new(),
        };

        let json = serde_json::to_string(&connection).expect("serialize connection");
        assert!(json.contains("\"shared-identity\""), "{json}");
        assert_eq!(
            serde_json::from_str::<ConnectionEntry>(&json).expect("round trip"),
            connection
        );

        connection.auth_method = None;
        connection.identity_id = None;
        let json = serde_json::to_string(&connection).expect("serialize connection");
        assert!(!json.contains("shared-identity"), "{json}");
    }

    #[test]
    fn legacy_folder_json_without_sort_order_defaults_to_zero() {
        let id = Uuid::from_u128(0x1234);
        let json = format!(r#"{{"id":"{id}","name":"Production"}}"#);
        let folder: FolderEntry = serde_json::from_str(&json).expect("legacy folder");
        assert_eq!(folder.sort_order, 0);
        assert_eq!(folder.parent_id, None);
        assert!(folder.defaults.is_empty());
    }
}
