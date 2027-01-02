//! Vault domain models shared by every Pylora crate.
//!
//! Models are plain data: no I/O, no OS paths, no UI types. Connection fields
//! carry [`SecretRef`] references only, never secret material.

use std::collections::{BTreeMap, BTreeSet};

use crate::Uuid;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha3::{Digest, Sha3_256};

use crate::overlay::{OverlayError, VariableLayers, resolve_template};
use crate::validation::ValidationError;

/// Transport protocol of a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolKind {
    Ssh,
    Rdp,
    Vnc,
    #[serde(rename = "serial")]
    Serial,
    Custom(String),
}

/// Serial line parity setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SerialParity {
    #[default]
    None,
    Odd,
    Even,
}

impl SerialParity {
    /// Wire/CLI name used by serial terminal clients.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Odd => "odd",
            Self::Even => "even",
        }
    }
}

/// Serial line flow-control mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SerialFlowControl {
    #[default]
    None,
    Hardware,
    Software,
}

impl SerialFlowControl {
    /// Wire/CLI name used by serial terminal clients.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Hardware => "hardware",
            Self::Software => "software",
        }
    }
}

fn default_serial_baud_rate() -> u32 {
    115_200
}

fn default_serial_data_bits() -> u8 {
    8
}

fn default_serial_stop_bits() -> u8 {
    1
}

/// Serial/UART connection parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerialConfig {
    /// Device path (`/dev/ttyUSB0`, `/dev/cu.usbserial-...`) or Windows `COM3`.
    pub device: String,
    #[serde(default = "default_serial_baud_rate")]
    pub baud_rate: u32,
    #[serde(default = "default_serial_data_bits")]
    pub data_bits: u8,
    #[serde(default)]
    pub parity: SerialParity,
    #[serde(default = "default_serial_stop_bits")]
    pub stop_bits: u8,
    #[serde(default)]
    pub flow_control: SerialFlowControl,
}

impl Default for SerialConfig {
    fn default() -> Self {
        Self {
            device: String::new(),
            baud_rate: default_serial_baud_rate(),
            data_bits: default_serial_data_bits(),
            parity: SerialParity::default(),
            stop_bits: default_serial_stop_bits(),
            flow_control: SerialFlowControl::default(),
        }
    }
}

/// Preferred native RDP client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RdpClientKind {
    #[default]
    Auto,
    #[serde(rename = "freerdp", alias = "free-rdp")]
    FreeRdp,
    Mstsc,
    Remmina,
    #[serde(alias = "windowsapp")]
    WindowsApp,
}

/// Kind of vault-defined command that requires explicit trust approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustedCommandKind {
    ProxyCommand,
    InitScript,
    CustomCommand,
}

impl TrustedCommandKind {
    /// Stable identifier bound into the canonical approval digest.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProxyCommand => "proxy-command",
            Self::InitScript => "init-script",
            Self::CustomCommand => "custom-command",
        }
    }
}

impl std::fmt::Display for TrustedCommandKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A vault-defined command awaiting explicit user trust.
///
/// The canonical digest binds the vault, connection, command kind and exact
/// command payload so changing any of them requires fresh approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedCommandRequest {
    pub vault_id: Uuid,
    pub connection_id: Uuid,
    pub command_kind: TrustedCommandKind,
    pub command_payload: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_signature: Option<String>,
}

impl TrustedCommandRequest {
    /// Construct a request from its canonical binding fields.
    #[must_use]
    pub fn new(
        vault_id: Uuid,
        connection_id: Uuid,
        command_kind: TrustedCommandKind,
        command_payload: impl Into<String>,
    ) -> Self {
        Self {
            vault_id,
            connection_id,
            command_kind,
            command_payload: command_payload.into(),
            command_signature: None,
        }
    }

    /// Build a request for one trusted-command field on `connection` using
    /// its raw (possibly templated) payload.
    #[must_use]
    pub fn from_connection(
        vault_id: Uuid,
        connection: &ConnectionEntry,
        command_kind: TrustedCommandKind,
    ) -> Option<Self> {
        let payload = canonical_command_payload(connection, command_kind)?;
        let mut request = Self::new(vault_id, connection.id, command_kind, payload);
        request.command_signature = connection.command_signature.clone();
        Some(request)
    }

    /// Build a request bound to an already-resolved command payload.
    #[must_use]
    pub fn from_resolved_payload(
        vault_id: Uuid,
        connection: &ConnectionEntry,
        command_kind: TrustedCommandKind,
        payload: impl Into<String>,
    ) -> Self {
        let mut request = Self::new(vault_id, connection.id, command_kind, payload);
        request.command_signature = connection.command_signature.clone();
        request
    }

    /// Canonical SHA3-256 digest bound into approvals.
    #[must_use]
    pub fn canonical_digest(&self) -> String {
        canonical_command_digest(
            self.vault_id,
            self.connection_id,
            self.command_kind,
            &self.command_payload,
        )
    }

    /// Alias for [`Self::canonical_digest`].
    #[must_use]
    pub fn digest(&self) -> String {
        self.canonical_digest()
    }
}

/// Canonical text payload for a trusted-command field on `connection`.
///
/// Custom commands are encoded as canonical JSON argv arrays so argument
/// boundaries remain unambiguous in the digest.
#[must_use]
pub fn canonical_command_payload(
    connection: &ConnectionEntry,
    command_kind: TrustedCommandKind,
) -> Option<String> {
    match command_kind {
        TrustedCommandKind::ProxyCommand => connection.proxy_command.clone(),
        TrustedCommandKind::InitScript => connection.init_script.clone(),
        TrustedCommandKind::CustomCommand => connection
            .custom_command
            .as_ref()
            .and_then(|argv| serde_json::to_string(argv).ok()),
    }
}

/// Resolve a trusted-command field's templates through `layers` into the
/// canonical payload used for trust approval.
///
/// Custom commands are resolved element-wise and encoded as canonical JSON argv
/// arrays so argument boundaries remain unambiguous. Returns `None` when the
/// connection does not define `command_kind`.
///
/// # Errors
///
/// Returns [`OverlayError`] when a referenced template variable is unbound or
/// malformed.
pub fn resolved_command_payload(
    connection: &ConnectionEntry,
    command_kind: TrustedCommandKind,
    layers: &VariableLayers,
) -> Result<Option<String>, OverlayError> {
    match command_kind {
        TrustedCommandKind::ProxyCommand => connection
            .proxy_command
            .as_deref()
            .map(|template| resolve_template(template, layers))
            .transpose(),
        TrustedCommandKind::InitScript => connection
            .init_script
            .as_deref()
            .map(|template| resolve_template(template, layers))
            .transpose(),
        TrustedCommandKind::CustomCommand => {
            let Some(argv) = connection.custom_command.as_ref() else {
                return Ok(None);
            };
            let mut resolved = Vec::with_capacity(argv.len());
            for arg in argv {
                resolved.push(resolve_template(arg, layers)?);
            }
            serde_json::to_string(&resolved)
                .map(Some)
                .map_err(|_| OverlayError::MalformedTemplate)
        }
    }
}

/// Compute the canonical SHA3-256 approval digest for a vault command.
#[must_use]
pub fn canonical_command_digest(
    vault_id: Uuid,
    connection_id: Uuid,
    command_kind: TrustedCommandKind,
    command_payload: &str,
) -> String {
    fn hash_field(hasher: &mut Sha3_256, bytes: &[u8]) {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }

    let mut hasher = Sha3_256::new();
    hash_field(&mut hasher, b"pylora.trusted-command.v1");
    hash_field(&mut hasher, vault_id.as_bytes());
    hash_field(&mut hasher, connection_id.as_bytes());
    hash_field(&mut hasher, command_kind.as_str().as_bytes());
    hash_field(&mut hasher, command_payload.as_bytes());
    let digest = hasher.finalize();
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut encoded, "{byte:02x}");
    }
    encoded
}

/// Local allow-list of explicitly approved trusted-command digests.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandTrustPolicy {
    #[serde(default)]
    approved_digests: BTreeSet<String>,
}

/// Alias emphasizing the approval role of [`CommandTrustPolicy`].
pub type CommandTrustApproval = CommandTrustPolicy;

impl CommandTrustPolicy {
    /// Empty policy: every vault-defined command is untrusted.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Approve the exact canonical request.
    pub fn approve(&mut self, request: &TrustedCommandRequest) {
        self.approved_digests.insert(request.canonical_digest());
    }

    /// Approve an already-computed canonical digest.
    pub fn approve_digest(&mut self, digest: impl Into<String>) {
        self.approved_digests.insert(digest.into());
    }

    /// Whether this exact request has been approved.
    #[must_use]
    pub fn is_approved(&self, request: &TrustedCommandRequest) -> bool {
        self.approved_digests.contains(&request.canonical_digest())
    }

    /// Whether a canonical digest has been approved.
    #[must_use]
    pub fn is_digest_approved(&self, digest: &str) -> bool {
        self.approved_digests.contains(digest)
    }

    /// Approved canonical digests (read-only view).
    #[must_use]
    pub fn approved_digests(&self) -> &BTreeSet<String> {
        &self.approved_digests
    }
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
            "keychain" => {
                let service = path.split('/').next().unwrap_or(path);
                if service
                    .get(.."pylora-".len())
                    .is_some_and(|head| head.eq_ignore_ascii_case("pylora-"))
                {
                    return Err(ValidationError::ReservedKeychainService { prefix: "pylora-" });
                }
                Ok(Self::Keychain(path.to_owned()))
            }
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

/// Direction of an SSH port-forwarding tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelKind {
    Local,
    Remote,
    Dynamic,
}

/// One SSH port-forwarding tunnel definition attached to a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshTunnel {
    pub kind: TunnelKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_address: Option<String>,
    pub bind_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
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
    /// Serial/UART parameters when `protocol` is serial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<SerialConfig>,
    /// SSH port-forwarding tunnels established when the connection launches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_tunnels: Vec<SshTunnel>,
    /// Preferred native RDP client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdp_client: Option<RdpClientKind>,
    /// SSH `ProxyCommand` requiring explicit trust approval before launch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_command: Option<String>,
    /// Init script / remote command requiring explicit trust approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init_script: Option<String>,
    /// Custom protocol argv array (never a shell string), requiring approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_command: Option<Vec<String>>,
    /// Optional hybrid signature reference for shared-vault approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_signature: Option<String>,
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
    fn rejects_reserved_internal_keychain_services() {
        for raw in [
            "keychain://pylora-vmk/foo",
            "keychain://PYLORA-cache/bar",
            "keychain://Pylora-Vault/0dd00000-0000-0000-0000-000000000000",
        ] {
            assert_eq!(
                SecretRef::parse(raw),
                Err(ValidationError::ReservedKeychainService { prefix: "pylora-" }),
                "{raw}"
            );
        }
        assert_eq!(
            SecretRef::parse("keychain://pylora/prod-db"),
            Ok(SecretRef::Keychain("pylora/prod-db".to_owned()))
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
            serial: None,
            ssh_tunnels: Vec::new(),
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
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
            ProtocolKind::Serial,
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
            serial: None,
            ssh_tunnels: Vec::new(),
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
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
    fn connection_json_omits_empty_ssh_tunnels() {
        let connection = ConnectionEntry {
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
            auth_method: None,
            identity_id: None,
            tags: Vec::new(),
            logging_enabled: false,
            serial: None,
            ssh_tunnels: Vec::new(),
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            extra: BTreeMap::new(),
        };

        let json = serde_json::to_string(&connection).expect("serialize connection");
        assert!(!json.contains("ssh_tunnels"), "{json}");
    }

    #[test]
    fn connection_with_ssh_tunnels_round_trips() {
        let tunnels = vec![
            SshTunnel {
                kind: TunnelKind::Local,
                bind_address: Some("127.0.0.1".to_owned()),
                bind_port: 5432,
                target_host: Some("db.internal".to_owned()),
                target_port: Some(5432),
                label: Some("postgres".to_owned()),
            },
            SshTunnel {
                kind: TunnelKind::Remote,
                bind_address: None,
                bind_port: 8080,
                target_host: Some("web.internal".to_owned()),
                target_port: Some(80),
                label: None,
            },
            SshTunnel {
                kind: TunnelKind::Dynamic,
                bind_address: Some("::1".to_owned()),
                bind_port: 1080,
                target_host: None,
                target_port: None,
                label: None,
            },
        ];
        let connection = ConnectionEntry {
            id: Uuid::nil(),
            name: "prod".to_owned(),
            folder_id: None,
            protocol: ProtocolKind::Ssh,
            host: "example.com".to_owned(),
            port: Some(22),
            username: Some("alice".to_owned()),
            secret_ref: None,
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: Vec::new(),
            logging_enabled: false,
            serial: None,
            ssh_tunnels: tunnels,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            extra: BTreeMap::new(),
        };

        let json = serde_json::to_string(&connection).expect("serialize connection");
        assert!(json.contains("\"ssh_tunnels\""), "{json}");
        assert!(json.contains("\"kind\":\"local\""), "{json}");
        assert!(json.contains("\"kind\":\"remote\""), "{json}");
        assert!(json.contains("\"kind\":\"dynamic\""), "{json}");
        assert_eq!(
            serde_json::from_str::<ConnectionEntry>(&json).expect("round trip"),
            connection
        );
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

    #[test]
    fn serial_config_defaults_and_round_trips() {
        let config: SerialConfig =
            serde_json::from_str(r#"{"device":"/dev/ttyUSB0"}"#).expect("minimal serial config");
        assert_eq!(config.device, "/dev/ttyUSB0");
        assert_eq!(config.baud_rate, 115_200);
        assert_eq!(config.data_bits, 8);
        assert_eq!(config.parity, SerialParity::None);
        assert_eq!(config.stop_bits, 1);
        assert_eq!(config.flow_control, SerialFlowControl::None);
        assert_eq!(
            serde_json::from_str::<RdpClientKind>("\"auto\"").expect("auto rdp"),
            RdpClientKind::Auto
        );
        assert_eq!(RdpClientKind::default(), RdpClientKind::Auto);

        let full = SerialConfig {
            device: "COM3".to_owned(),
            baud_rate: 57_600,
            data_bits: 7,
            parity: SerialParity::Even,
            stop_bits: 2,
            flow_control: SerialFlowControl::Software,
        };
        let json = serde_json::to_string(&full).expect("serialize serial config");
        assert_eq!(
            serde_json::from_str::<SerialConfig>(&json).expect("deserialize serial config"),
            full
        );
    }

    #[test]
    fn trusted_command_digest_binds_vault_connection_kind_and_payload() {
        let vault_id = Uuid::from_u128(1);
        let connection_id = Uuid::from_u128(2);
        let base = canonical_command_digest(
            vault_id,
            connection_id,
            TrustedCommandKind::ProxyCommand,
            "nc %h %p",
        );
        assert_eq!(base.len(), 64);
        assert_ne!(
            base,
            canonical_command_digest(
                Uuid::from_u128(9),
                connection_id,
                TrustedCommandKind::ProxyCommand,
                "nc %h %p"
            )
        );
        assert_ne!(
            base,
            canonical_command_digest(
                vault_id,
                Uuid::from_u128(9),
                TrustedCommandKind::ProxyCommand,
                "nc %h %p"
            )
        );
        assert_ne!(
            base,
            canonical_command_digest(
                vault_id,
                connection_id,
                TrustedCommandKind::InitScript,
                "nc %h %p"
            )
        );
        assert_ne!(
            base,
            canonical_command_digest(
                vault_id,
                connection_id,
                TrustedCommandKind::ProxyCommand,
                "nc %h %p "
            )
        );

        let request = TrustedCommandRequest::new(
            vault_id,
            connection_id,
            TrustedCommandKind::ProxyCommand,
            "nc %h %p",
        );
        assert_eq!(request.canonical_digest(), base);
        let mut policy = CommandTrustPolicy::new();
        assert!(!policy.is_approved(&request));
        policy.approve(&request);
        assert!(policy.is_approved(&request));
        let changed = TrustedCommandRequest::new(
            vault_id,
            connection_id,
            TrustedCommandKind::ProxyCommand,
            "nc evil %p",
        );
        assert!(!policy.is_approved(&changed));
    }
}
