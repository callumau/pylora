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
    /// `op`, `keychain`, `ssh-agent`, `bw`, `keepassxc`, `pass`, or `var`.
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
            "var" => Ok(Self::Variable(path.to_owned())),
            other => Err(ValidationError::UnsupportedSecretScheme(other.to_owned())),
        }
    }

    /// Provider scheme (`op`, `keychain`, `ssh-agent`, `bw`, `keepassxc`,
    /// `pass`, `var`).
    #[must_use]
    pub fn scheme(&self) -> &'static str {
        match self {
            Self::OnePassword(_) => "op",
            Self::Keychain(_) => "keychain",
            Self::SshAgent(_) => "ssh-agent",
            Self::Bitwarden(_) => "bw",
            Self::KeePassXc(_) => "keepassxc",
            Self::Pass(_) => "pass",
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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub defaults: BTreeMap<String, String>,
}

/// Vault root manifest (`vault.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultManifest {
    pub vault_id: Uuid,
    pub name: String,
    pub schema_version: u32,
    pub encrypted: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
