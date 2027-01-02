//! Headless application state for the Pylora desktop shell.
//!
//! The demo catalog, filtering, variable-layer resolution, launch-spec
//! building, lock state, provider summaries and session-log listings all live
//! here so they can be unit-tested without GPUI, a window, or a display. The
//! view layer only renders this state.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;

use pylora_core::Uuid;
use pylora_core::{
    AuthMethod, CommandTrustPolicy, ConnectionEntry, CoreError, DeviceDiscovery, DiscoveredDevice,
    FieldValue, FolderEntry, GitSyncMode, IdentityAuthMethod, IdentityEntry, LaunchContext,
    LaunchSpec, ProtocolAdapter, ProtocolKind, SecretProvider, SecretRef, SerialConfig,
    TerminalAdapter, TrustedCommandKind, TrustedCommandRequest, VariableLayers, VaultManifest,
    resolve_template, resolved_command_payload, validate_hostname, validate_serial_config,
    validate_username,
};
use pylora_core::{ExposeSecret, SecretString};
use pylora_git::{CommitSummary, GitError, GitRepo, GitSshAuth, StatusEntry};
#[cfg(not(unix))]
use pylora_launcher::attach_ssh_askpass;
#[cfg(unix)]
use pylora_launcher::{
    AskpassExpectation, AskpassServer, SessionTarget, attach_session_broker_arg,
    attach_ssh_askpass_with_expectation, launch_in_terminal_with_info,
};
use pylora_launcher::{
    DEFAULT_RDP_PORT, DEFAULT_VNC_PORT, GhosttyAdapter, RdpProtocolAdapter, ReuseOutcome,
    SerialProtocolAdapter, SessionBroker, SshConfigDiscovery, SshProtocolAdapter, TerminalKind,
    VncProtocolAdapter, detect_available_terminals, discover_local_ssh_keys,
    enable_rdp_stdin_password, is_freerdp_spec, launch_in_terminal, spawn_vnc_with_secret,
    spawn_with_stdin_secret,
};
use pylora_logging::{
    DEFAULT_FILENAME_TEMPLATE, LogFolderLayout, SessionLogStore, SessionLogSummary,
    format_session_id_now,
};
use pylora_secrets::{
    BitwardenProvider, CompositeSecretProvider, DashlaneProvider, DopplerProvider,
    InfisicalProvider, KeePassXcProvider, KeeperProvider, KeychainProvider, OnePasswordProvider,
    PassProvider, ProtonPassProvider, ProviderStatus, SecretCatalogItem, SshAgentProvider,
    format_secret_resolution_error,
};
use pylora_vault::crypto::{
    Argon2Params, HybridKemKeypair, HybridKemPublicKey, VaultMasterKey, recipient_key_fingerprint,
};
use pylora_vault::{
    ApprovedSecretHosts, GitAuthConfig, IdentityLocalOverride, ImportReport, LocalOverlay,
    MAX_NOTIFICATIONS, ManifestSignatureStatus, NotificationEntry, NotificationStore,
    NotificationTone, OverlayStore, PersonalIdentityStore, RecipientInfo, ResolvedIdentity,
    VaultError, VaultRegistry, VaultRepository, export_to_csv, export_to_json, import_into_vault,
    parse_import_csv, parse_import_json, resolve_identity, resolve_identity_with_personal,
    sha3_256_hex,
};
use zeroize::Zeroizing;

use crate::dialogs::{
    ConfirmAction, ConfirmDialogState, ConnectionFormState, EncryptionField, FormField,
    IdentityFormField, IdentityFormState, IdentityOverrideState, SecretAttributeKind,
    SecretPickerInput, SecretPickerItem, SecretPickerState, UnlockDialogState, VaultCloneField,
    VaultCloneState, VaultCreateField, VaultCreateState, VaultEncryptionState,
};
use crate::palette::PaletteAction;
use crate::settings::{AppSettings, AppearanceSettings, PasswordManagerChoice};
use crate::text_input::{
    backspace_at, delete_at, delete_word_back, insert_str_at, move_end, move_home, move_left,
    move_right,
};
use crate::theme::{ThemePalette, ThemePreset};
use crate::tour::TourState;

/// Vault-owned paths staged by Git sync actions.
///
/// Stray files elsewhere in the working tree are never staged; `"."` is never
/// used as a pathspec.
const VAULT_TRACKED_PATHS: [&str; 6] = [
    "vault.json",
    "vault.key.json",
    ".gitignore",
    "folders",
    "connections",
    "identities",
];

/// The subset of [`VAULT_TRACKED_PATHS`] that exists on a freshly initialised
/// plaintext vault (`vault.key.json` only appears once encryption is enabled).
const INITIAL_VAULT_PATHS: [&str; 5] = [
    "vault.json",
    ".gitignore",
    "folders",
    "connections",
    "identities",
];

/// Remote the GUI Git sync buttons fetch from, pull from and push to.
const GIT_REMOTE: &str = "origin";

/// Commit subject used by the GUI "Commit Changes" action.
const SYNC_COMMIT_MESSAGE: &str = "chore(vault): sync changes from Pylora";

/// Colour-coded meaning of a status message or provider pill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Idle,
    Success,
    Warning,
    Error,
}

/// One line of ambient status shown in the bottom bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusMessage {
    pub text: String,
    pub tone: Tone,
    pub details: Option<String>,
}

impl StatusMessage {
    fn idle(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            tone: Tone::Idle,
            details: None,
        }
    }

    fn success(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            tone: Tone::Success,
            details: None,
        }
    }

    fn warning(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            tone: Tone::Warning,
            details: None,
        }
    }

    fn info(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            tone: Tone::Idle,
            details: None,
        }
    }

    pub(crate) fn error(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            tone: Tone::Error,
            details: None,
        }
    }

    /// Attach a fuller error breakdown to this status message.
    #[must_use]
    pub fn with_details(mut self, details: impl Into<String>) -> Self {
        self.details = Some(details.into());
        self
    }
}

/// User-facing failure from launch-time secret resolution.
///
/// `summary` is the concise status-bar line; `details` carries the provider
/// breakdown when a secret backend failed. No secret value ever appears here.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SecretResolutionFailure {
    summary: String,
    details: Option<String>,
}

impl From<String> for SecretResolutionFailure {
    fn from(summary: String) -> Self {
        Self {
            summary,
            details: None,
        }
    }
}

impl std::fmt::Display for SecretResolutionFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.summary)
    }
}

impl std::ops::Deref for SecretResolutionFailure {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.summary
    }
}

/// One provider row in the Password Manager settings card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderSummary {
    /// Provider name shown in the card.
    pub name: &'static str,
    /// Secret-reference URI scheme the provider resolves.
    pub scheme: &'static str,
    /// Short status word (`Connected`, `Locked`, `bw missing`, …).
    pub label: String,
    /// Longer human-readable status (never a secret).
    pub status: String,
    /// Colour-coded health of the provider.
    pub tone: Tone,
}

/// Snapshot of every secret backend's live status.
///
/// Probing spawns provider CLIs, so it runs on a background executor and the
/// result is applied with [`AppState::apply_provider_probes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderProbes {
    pub onepassword: ProviderStatus,
    pub ssh_agent: ProviderStatus,
    pub keychain: ProviderStatus,
    pub bitwarden: ProviderStatus,
    pub keepassxc: ProviderStatus,
    pub pass: ProviderStatus,
    pub keeper: ProviderStatus,
    pub protonpass: ProviderStatus,
    pub dashlane: ProviderStatus,
    pub doppler: ProviderStatus,
    pub infisical: ProviderStatus,
}

/// A mounted vault in the navigator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSummary {
    pub id: Uuid,
    pub name: String,
    pub branch: String,
    pub active: bool,
    /// Working-tree root of the vault on disk.
    pub root: PathBuf,
    /// Whether the vault is encrypted at rest.
    pub encrypted: bool,
}

/// Unwrapped vault master key held while an encrypted vault stays open.
///
/// The VMK has no `Debug`/`Clone` of its own by design; this wrapper adds a
/// redacted `Debug` and a copy that both zeroize on drop, so [`AppState`] can
/// keep deriving `Debug` and `Clone` without leaking key material.
pub struct UnlockedKey {
    key: VaultMasterKey,
}

impl UnlockedKey {
    /// Wrap a freshly unwrapped VMK.
    #[must_use]
    pub fn new(key: VaultMasterKey) -> Self {
        Self { key }
    }

    /// Borrow the VMK for authenticated vault reads and writes.
    #[must_use]
    pub fn key(&self) -> &VaultMasterKey {
        &self.key
    }
}

impl Clone for UnlockedKey {
    fn clone(&self) -> Self {
        Self::new(VaultMasterKey::from_bytes(*self.key.as_bytes()))
    }
}

impl std::fmt::Debug for UnlockedKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("UnlockedKey(<redacted>)")
    }
}

/// Protocol filter pills in the command bar.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ProtocolFilter {
    #[default]
    All,
    Ssh,
    Rdp,
    Vnc,
}

impl ProtocolFilter {
    /// Every filter pill, left to right.
    #[allow(dead_code)]
    pub const ALL: [Self; 4] = [Self::All, Self::Ssh, Self::Rdp, Self::Vnc];

    /// Pill label.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Ssh => "SSH",
            Self::Rdp => "RDP",
            Self::Vnc => "VNC",
        }
    }

    /// The next filter pill, wrapping back to `All`.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn next(self) -> Self {
        match self {
            Self::All => Self::Ssh,
            Self::Ssh => Self::Rdp,
            Self::Rdp => Self::Vnc,
            Self::Vnc => Self::All,
        }
    }

    fn matches(self, protocol: &ProtocolKind) -> bool {
        match self {
            Self::All => true,
            Self::Ssh => matches!(protocol, ProtocolKind::Ssh),
            Self::Rdp => matches!(protocol, ProtocolKind::Rdp),
            Self::Vnc => matches!(protocol, ProtocolKind::Vnc),
        }
    }
}

/// Horizontal split widths of the three-pane shell, in logical pixels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PaneLayout {
    pub sidebar_width: f32,
    pub inspector_width: f32,
}

impl Default for PaneLayout {
    fn default() -> Self {
        Self {
            sidebar_width: Self::DEFAULT_SIDEBAR_WIDTH,
            inspector_width: Self::DEFAULT_INSPECTOR_WIDTH,
        }
    }
}

impl PaneLayout {
    /// Default navigator width (`268px`).
    pub const DEFAULT_SIDEBAR_WIDTH: f32 = 268.0;
    /// Default inspector width (`340px`).
    pub const DEFAULT_INSPECTOR_WIDTH: f32 = 340.0;
    /// Narrowest navigator width that keeps the folder tree readable.
    #[cfg_attr(not(test), allow(dead_code))]
    pub const MIN_SIDEBAR_WIDTH: f32 = 220.0;
    /// Widest navigator width that keeps the center table usable.
    #[cfg_attr(not(test), allow(dead_code))]
    pub const MAX_SIDEBAR_WIDTH: f32 = 420.0;
    /// Narrowest inspector width that keeps `field_row` labels readable.
    #[cfg_attr(not(test), allow(dead_code))]
    pub const MIN_INSPECTOR_WIDTH: f32 = 260.0;
    /// Widest inspector width that keeps the center table usable.
    #[cfg_attr(not(test), allow(dead_code))]
    pub const MAX_INSPECTOR_WIDTH: f32 = 560.0;

    /// Clamp and store the navigator width.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_sidebar_width(&mut self, width: f32) {
        self.sidebar_width = width.clamp(Self::MIN_SIDEBAR_WIDTH, Self::MAX_SIDEBAR_WIDTH);
    }

    /// Clamp and store the inspector width.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_inspector_width(&mut self, width: f32) {
        self.inspector_width = width.clamp(Self::MIN_INSPECTOR_WIDTH, Self::MAX_INSPECTOR_WIDTH);
    }

    /// Restore the navigator to its default width.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn reset_sidebar_width(&mut self) {
        self.sidebar_width = Self::DEFAULT_SIDEBAR_WIDTH;
    }

    /// Restore the inspector to its default width.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn reset_inspector_width(&mut self) {
        self.inspector_width = Self::DEFAULT_INSPECTOR_WIDTH;
    }
}

/// Tabs in the right-hand inspector.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum InspectorTab {
    #[default]
    Details,
    #[allow(dead_code)]
    LocalOverlay,
    #[allow(dead_code)]
    Git,
    #[allow(dead_code)]
    Logs,
}

impl InspectorTab {
    /// Every inspector tab, left to right.
    #[allow(dead_code)]
    pub const ALL: [Self; 4] = [Self::Details, Self::LocalOverlay, Self::Git, Self::Logs];

    /// Tab label.
    #[must_use]
    #[allow(dead_code)]
    pub fn label(self) -> &'static str {
        match self {
            Self::Details => "Details",
            Self::LocalOverlay => "Local Overlay",
            Self::Git => "Git",
            Self::Logs => "Logs",
        }
    }
}

/// Which history the Git inspector is scoped to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GitHistoryScope {
    /// Commits that touched the selected connection's entity file.
    #[default]
    SelectedConnection,
    /// Every commit in the vault repository.
    EntireVault,
}

impl GitHistoryScope {
    /// Scope label used by the inspector's toggle pills.
    #[must_use]
    #[allow(dead_code)]
    pub fn label(self) -> &'static str {
        match self {
            Self::SelectedConnection => "Selected Connection",
            Self::EntireVault => "Entire Vault",
        }
    }
}

/// Sections of the Settings popup, in left-rail order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsSection {
    /// Terminal emulator choice.
    #[default]
    Terminal,
    /// Vendor-agnostic password-manager backend.
    #[cfg_attr(not(test), allow(dead_code))]
    PasswordManager,
    /// PTY session logging.
    #[cfg_attr(not(test), allow(dead_code))]
    Logging,
    /// Vault Git repository and sync actions.
    GitVault,
    /// Theme, font and colours (deliberately near the bottom).
    #[cfg_attr(not(test), allow(dead_code))]
    Appearance,
    /// Version, licence and the welcome tour.
    #[cfg_attr(not(test), allow(dead_code))]
    About,
}

impl SettingsSection {
    /// Every section, top to bottom in the rail.
    #[cfg_attr(not(test), allow(dead_code))]
    pub const ALL: [Self; 6] = [
        Self::Terminal,
        Self::PasswordManager,
        Self::Logging,
        Self::GitVault,
        Self::Appearance,
        Self::About,
    ];

    /// Section heading.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn label(self) -> &'static str {
        match self {
            Self::Terminal => "Terminal & Launch",
            Self::PasswordManager => "Password Manager",
            Self::Logging => "Session Logging",
            Self::GitVault => "Vault & Git",
            Self::Appearance => "Appearance",
            Self::About => "About & Tour",
        }
    }

    /// One-line caption under the section heading.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn subtitle(self) -> &'static str {
        match self {
            Self::Terminal => "Where SSH sessions open",
            Self::PasswordManager => "Secret references resolved at launch",
            Self::Logging => "Lossless session transcripts",
            Self::GitVault => "Pull, commit, push and encrypt the vault",
            Self::Appearance => "Themes, fonts and colours",
            Self::About => "Version, licence and the welcome tour",
        }
    }
}

/// Tabs of the workspace Identities modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IdentitiesTab {
    /// This user's reusable identities, shared across every vault.
    #[default]
    Personal,
    /// Identities scoped to the active vault.
    #[cfg_attr(not(test), allow(dead_code))]
    Vault,
}

impl IdentitiesTab {
    /// Every tab, left to right.
    #[allow(dead_code)]
    pub const ALL: [Self; 2] = [Self::Personal, Self::Vault];

    /// Tab label, naming the active vault on the vault tab.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn label(self, vault_name: &str) -> String {
        match self {
            Self::Personal => "Personal Identities (All Vaults)".to_owned(),
            Self::Vault => format!("Vault Identities ({vault_name})"),
        }
    }
}

/// One local-overlay binding with the layer it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayBinding {
    pub key: String,
    pub value: String,
    pub provenance: String,
}

/// One row of the navigator's hierarchical folder tree.
///
/// `Eq` is unavailable here because the shared [`FolderEntry`] model only
/// derives `PartialEq`.
#[derive(Debug, Clone, PartialEq)]
pub struct FolderTreeNode {
    pub folder: FolderEntry,
    pub depth: usize,
    pub has_children: bool,
    pub expanded: bool,
    pub count: usize,
}

/// One SSH connection queued for a bulk cipher probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkSshProbeTarget {
    pub connection_id: Uuid,
    pub name: String,
    pub host: String,
    pub port: Option<u16>,
    pub folder_name: Option<String>,
    pub current_tier: Option<String>,
    pub resolve_error: Option<String>,
}

/// Provenance of one completed bulk SSH probe, recorded at probe time so
/// [`AppState::apply_bulk_ssh_probes`] can reject tiers applied against a
/// different vault, host, port or tier than the one actually probed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedBulkProbe {
    pub vault_root: PathBuf,
    pub host: String,
    pub port: Option<u16>,
    pub tier: pylora_launcher::ssh_probe::SshSecurityTier,
}

/// Floating right-click menu anchored at the pointer's window coordinates.
#[derive(Debug, Clone)]
pub struct ContextMenuState {
    #[cfg_attr(not(test), allow(dead_code))]
    pub x: f32,
    #[cfg_attr(not(test), allow(dead_code))]
    pub y: f32,
    #[cfg_attr(not(test), allow(dead_code))]
    pub target: ContextMenuTarget,
}

/// Vault, folder or connection the floating context menu acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextMenuTarget {
    #[cfg_attr(not(test), allow(dead_code))]
    Vault(PathBuf),
    #[cfg_attr(not(test), allow(dead_code))]
    Folder(Uuid),
    #[cfg_attr(not(test), allow(dead_code))]
    Connection(Uuid),
}

/// Display label for a protocol badge or column.
#[must_use]
pub fn protocol_label(protocol: &ProtocolKind) -> &str {
    match protocol {
        ProtocolKind::Ssh => "SSH",
        ProtocolKind::Rdp => "RDP",
        ProtocolKind::Vnc => "VNC",
        ProtocolKind::Serial => "Serial",
        ProtocolKind::Custom(name) => name.as_str(),
    }
}

/// OS-specific install hint when a protocol client binary is missing.
#[cfg(target_os = "macos")]
fn missing_client_hint(protocol: ProtocolKind, program: &str) -> String {
    match protocol {
        ProtocolKind::Rdp => {
            format!("RDP client '{program}' not found — install with: brew install freerdp")
        }
        ProtocolKind::Vnc => format!(
            "VNC client '{program}' not found — install with: brew install --cask tigervnc-viewer"
        ),
        ProtocolKind::Ssh => format!(
            "SSH client '{program}' not found — install Xcode Command Line Tools (xcode-select --install)"
        ),
        ProtocolKind::Serial => format!("Serial client '{program}' not found on PATH"),
        ProtocolKind::Custom(_) => format!("client '{program}' not found on PATH"),
    }
}

/// OS-specific install hint when a protocol client binary is missing.
#[cfg(target_os = "linux")]
fn missing_client_hint(protocol: ProtocolKind, program: &str) -> String {
    match protocol {
        ProtocolKind::Rdp => format!(
            "RDP client '{program}' not found — install FreeRDP (e.g. freerdp / freerdp3-x11)"
        ),
        ProtocolKind::Vnc => {
            format!("VNC client '{program}' not found — install TigerVNC (vncviewer)")
        }
        ProtocolKind::Ssh => format!("SSH client '{program}' not found — install openssh-client"),
        ProtocolKind::Serial => format!("Serial client '{program}' not found on PATH"),
        ProtocolKind::Custom(_) => format!("client '{program}' not found on PATH"),
    }
}

/// OS-specific install hint when a protocol client binary is missing.
#[cfg(target_os = "windows")]
fn missing_client_hint(protocol: ProtocolKind, program: &str) -> String {
    match protocol {
        ProtocolKind::Rdp => {
            format!("RDP client '{program}' not found — install FreeRDP (wfreerdp)")
        }
        ProtocolKind::Vnc => {
            format!("VNC client '{program}' not found — install TigerVNC (vncviewer.exe)")
        }
        ProtocolKind::Ssh => format!(
            "SSH client '{program}' not found — enable OpenSSH Client in Windows Optional Features"
        ),
        ProtocolKind::Serial => format!("Serial client '{program}' not found on PATH"),
        ProtocolKind::Custom(_) => format!("client '{program}' not found on PATH"),
    }
}

/// Generic install hint for platforms without a specific package manager.
#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn missing_client_hint(protocol: ProtocolKind, program: &str) -> String {
    let _ = protocol;
    format!("client '{program}' not found on PATH")
}

/// Whether `program` resolves to an existing file as an absolute/relative path
/// or through `PATH`.
fn program_available(program: &str) -> bool {
    if program.is_empty() {
        return true;
    }
    let path = Path::new(program);
    if path.is_absolute() || program.contains('/') || program.contains('\\') {
        return path.is_file();
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    #[cfg(target_os = "windows")]
    let found = std::env::split_paths(&path_var)
        .any(|dir| dir.join(program).is_file() || dir.join(format!("{program}.exe")).is_file());
    #[cfg(not(target_os = "windows"))]
    let found = std::env::split_paths(&path_var).any(|dir| dir.join(program).is_file());
    found
}

/// Map a failed client spawn into a user-facing install hint when the binary
/// is missing.
fn spawn_error(protocol: ProtocolKind, program: &str, error: &std::io::Error) -> CoreError {
    if error.kind() == std::io::ErrorKind::NotFound {
        CoreError::Adapter(missing_client_hint(protocol, program))
    } else {
        CoreError::Adapter(format!("failed to spawn '{program}': {error}"))
    }
}

/// Spawn a client launch spec directly, without a shell.
fn spawn_detached(protocol: ProtocolKind, spec: &LaunchSpec) -> Result<Child, CoreError> {
    if spec.program.is_empty() {
        return Err(CoreError::Adapter(
            "launch spec has no program to spawn".to_owned(),
        ));
    }
    Command::new(&spec.program)
        .args(&spec.args)
        .envs(&spec.env)
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .spawn()
        .map_err(|error| spawn_error(protocol, &spec.program, &error))
}

/// Sort sibling folders by manual `sort_order`, then case-insensitively by name.
fn sort_sibling_folders(folders: &mut [FolderEntry]) {
    folders.sort_by(|left, right| {
        left.sort_order
            .cmp(&right.sort_order)
            .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
    });
}

/// Full `Parent / Child / Leaf` path of a folder, for pills and pickers.
///
/// Cycles and dangling parents stop the walk, so a hand-edited vault can never
/// hang the navigator.
#[must_use]
pub fn folder_path(folders: &[FolderEntry], folder_id: Uuid) -> String {
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();
    let mut cursor = Some(folder_id);
    while let Some(id) = cursor {
        if !seen.insert(id) {
            break;
        }
        let Some(folder) = folders.iter().find(|folder| folder.id == id) else {
            break;
        };
        names.push(folder.name.as_str());
        cursor = folder.parent_id;
    }
    if names.is_empty() {
        return "missing folder".to_owned();
    }
    names.reverse();
    names.join(" / ")
}

/// Locally approved vault-defined command digests (proxy command, init script,
/// custom command). Persisted owner-only beside the vault registry, outside
/// every Git working tree, so a shared vault can never execute a command the
/// operator has not explicitly approved on this machine.
#[derive(Debug, Clone, Default)]
struct ApprovedCommands {
    path: Option<PathBuf>,
    policy: CommandTrustPolicy,
}

impl ApprovedCommands {
    fn load(path: Option<PathBuf>) -> Self {
        let mut approved = Self {
            path,
            policy: CommandTrustPolicy::new(),
        };
        let Some(path) = approved.path.as_deref() else {
            return approved;
        };
        if path.is_symlink() || path.parent().is_some_and(Path::is_symlink) {
            return approved;
        }
        let Ok(contents) = std::fs::read_to_string(path) else {
            return approved;
        };
        if let Ok(digests) = serde_json::from_str::<Vec<String>>(&contents) {
            for digest in digests {
                approved.policy.approve_digest(digest);
            }
        }
        approved
    }

    fn policy(&self) -> CommandTrustPolicy {
        self.policy.clone()
    }

    fn approve_connection(
        &mut self,
        vault_id: Uuid,
        connection: &ConnectionEntry,
        layers: &VariableLayers,
    ) -> Result<bool, String> {
        let mut next = self.policy.clone();
        let mut changed = false;
        for kind in [
            TrustedCommandKind::ProxyCommand,
            TrustedCommandKind::InitScript,
            TrustedCommandKind::CustomCommand,
        ] {
            let Some(payload) = resolved_command_payload(connection, kind, layers)
                .map_err(|error| format!("cannot resolve {kind} template: {error}"))?
            else {
                continue;
            };
            let request =
                TrustedCommandRequest::from_resolved_payload(vault_id, connection, kind, payload);
            if !next.is_approved(&request) {
                next.approve(&request);
                changed = true;
            }
        }
        if changed {
            self.persist_policy(&next)?;
            self.policy = next;
        }
        Ok(changed)
    }

    fn persist_policy(&self, policy: &CommandTrustPolicy) -> Result<(), String> {
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        if path.is_symlink() || path.parent().is_some_and(Path::is_symlink) {
            return Err(format!(
                "refusing to write approved commands through a symlink: {}",
                path.display()
            ));
        }
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            create_private_dir(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
        }
        let digests = policy
            .approved_digests()
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        let contents = serde_json::to_string_pretty(&digests)
            .map_err(|error| format!("cannot serialize approved commands: {error}"))?;
        write_private_file(path, &format!("{contents}\n"))
    }
}

/// Resolved trusted-command preview shown to the user before approval.
///
/// Carries the exact resolved payloads and the canonical approval digest
/// `approve_connection_command` expects, so hidden shared defaults cannot
/// change what runs between review and approval.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CommandApprovalPreview {
    pub resolved_proxy_command: Option<String>,
    pub resolved_init_script: Option<String>,
    pub resolved_custom_command: Option<String>,
    pub command_approval_digest: Option<String>,
    pub command_uses_shared_defaults: bool,
}

/// Everything the desktop shell needs, produced headlessly.
#[derive(Debug, Clone)]
pub struct AppState {
    /// Active vault's `vault.json` manifest (source of truth for the
    /// per-vault Git sync settings).
    pub manifest: VaultManifest,
    pub active_vault: VaultSummary,
    pub vaults: Vec<VaultSummary>,
    pub folders: Vec<FolderEntry>,
    pub connections: Vec<ConnectionEntry>,
    /// Shared identities written to `identities/*.json` (or `.enc`).
    pub identities: Vec<IdentityEntry>,
    /// This user's reusable identities, stored outside every Git vault.
    pub personal_identities: Vec<IdentityEntry>,
    /// Owner-only personal identity store (never inside a vault working tree).
    pub personal_identity_store: Option<PersonalIdentityStore>,
    pub overlay: LocalOverlay,
    /// Local newest-first notification history for the active vault.
    pub notifications: Vec<NotificationEntry>,
    pub discovered: Vec<DiscoveredDevice>,
    pub discovery_error: Option<String>,
    pub protocol_filter: ProtocolFilter,
    pub folder_filter: Option<Uuid>,
    pub tag_filters: BTreeSet<String>,
    /// Live text filter typed into the navigator search bar.
    pub search_query: String,
    /// Byte cursor inside the navigator search bar.
    pub search_cursor: usize,
    /// True while the navigator search bar owns typing.
    pub search_focused: bool,
    /// Name buffer of the inline folder editor, if it is open.
    pub new_folder_input: Option<String>,
    /// Parent the inline folder editor creates under (`None` = top level).
    pub new_folder_parent_id: Option<Uuid>,
    /// Open confirmation modal for one destructive action, if any.
    pub confirm_dialog: Option<ConfirmDialogState>,
    /// Folders whose subtrees are folded shut in the navigator.
    pub collapsed_folders: BTreeSet<Uuid>,
    /// Vaults whose folder tree is folded shut in the navigator.
    pub collapsed_vaults: BTreeSet<PathBuf>,
    /// Floating right-click context menu, anchored at the pointer.
    pub context_menu: Option<ContextMenuState>,
    /// Hovered navigator action, shown as a hint in the status bar.
    pub hovered_hint: Option<String>,
    /// True while the virtual `Discovered (SSH)` folder is selected.
    pub show_discovered_folder: bool,
    /// Whether the navigator's vaults section is unfolded.
    #[cfg_attr(not(test), allow(dead_code))]
    pub vaults_expanded: bool,
    /// Whether the navigator's tag chips are unfolded.
    #[cfg_attr(not(test), allow(dead_code))]
    pub tags_expanded: bool,
    pub selected: Option<Uuid>,
    pub selected_discovered: Option<String>,
    pub inspector_tab: InspectorTab,
    /// Resizable navigator and inspector widths.
    #[cfg_attr(not(test), allow(dead_code))]
    pub panes: PaneLayout,
    pub locked: bool,
    /// Whether the vault on disk is encrypted at rest.
    pub vault_encrypted: bool,
    /// Whether this vault's key handle is cached in the OS keychain.
    pub keychain_passphrase: bool,
    /// Folder count retained from the filenames while an encrypted vault is locked.
    pub locked_folder_count: usize,
    /// Connection count retained from the filenames while an encrypted vault is locked.
    pub locked_connection_count: usize,
    /// Active manifest signature status (`unsigned`, `verified` or `invalid`).
    pub manifest_signature_status: String,
    /// Verified manifest signer id, when signed.
    pub manifest_signer_id: Option<String>,
    /// Number of enrolled team recipients in the active vault keyring.
    pub recipient_count: usize,
    /// Inline shared-identity editor inside the Identities modal, if open.
    pub identity_form: Option<IdentityFormState>,
    /// Inline personal-identity editor inside the Identities modal, if open.
    pub personal_identity_form: Option<IdentityFormState>,
    /// Inline local-override editor for one identity, if open.
    pub identity_override: Option<IdentityOverrideState>,
    /// Whether the workspace Identities modal is open.
    pub show_identities_modal: bool,
    /// Tab highlighted in the Identities modal.
    #[cfg_attr(not(test), allow(dead_code))]
    pub identities_tab: IdentitiesTab,
    /// Open `+ New Vault` modal, if any.
    pub vault_create: Option<VaultCreateState>,
    /// Open `+ Clone Git Vault` modal, if any.
    pub vault_clone: Option<VaultCloneState>,
    /// Zeroizing buffers of the "Enable Password Encryption" card.
    pub encryption: VaultEncryptionState,
    /// Open add/edit connection modal, if any.
    pub connection_form: Option<ConnectionFormState>,
    /// Whether the inline SSH identity-file list is expanded.
    pub key_picker_open: bool,
    /// SSH private keys found under `~/.ssh` when the key picker opened.
    pub local_ssh_keys: Vec<String>,
    /// Open vault-password modal, if any.
    pub unlock_dialog: Option<UnlockDialogState>,
    /// Unwrapped VMK held while an encrypted vault is unlocked.
    pub(crate) unlocked_key: Option<UnlockedKey>,
    pub status: StatusMessage,
    /// Connection whose SSH cipher probe is running off-thread, if any.
    pub probing_connection_id: Option<Uuid>,
    /// `(vault_root, connection_id, host)` captured when the in-flight SSH
    /// probe started, so a result landing after a vault/host change is
    /// discarded instead of being persisted against the wrong target.
    pub probing_target: Option<(PathBuf, Uuid, String)>,
    /// Bulk-probe results recorded in this review session, keyed by
    /// connection. Cleared on (re)prepare, lock, vault switch and apply.
    pub bulk_probe_results: HashMap<Uuid, RecordedBulkProbe>,
    /// Local vault registry pinning canonical roots to vault ids/encryption.
    pub vault_registry: Option<VaultRegistry>,
    /// Locally approved `(vault_root, secret_ref, host)` launch approvals.
    approved_secret_hosts: ApprovedSecretHosts,
    /// Locally approved trusted-command digests for vault-defined commands.
    approved_commands: ApprovedCommands,
    /// One-off runtime variable overrides active only for the current launch.
    launch_runtime_overrides: BTreeMap<String, String>,
    pub onepassword: ProviderStatus,
    pub ssh_agent: ProviderStatus,
    pub keychain_status: ProviderStatus,
    pub bitwarden_status: ProviderStatus,
    pub keepassxc_status: ProviderStatus,
    pub pass_status: ProviderStatus,
    pub keeper_status: ProviderStatus,
    pub protonpass_status: ProviderStatus,
    pub dashlane_status: ProviderStatus,
    pub doppler_status: ProviderStatus,
    pub infisical_status: ProviderStatus,
    pub sessions: Vec<SessionLogSummary>,
    pub sessions_error: Option<String>,
    /// Root of the on-disk Git-backed vault this shell is bound to.
    pub vault_root: PathBuf,
    /// Owner-only (`0600`) overlay store, outside the shared working tree.
    pub overlay_store: Option<OverlayStore>,
    /// Newest-first commits from the vault repository.
    pub git_history: Vec<CommitSummary>,
    /// Which history the Git inspector lists.
    pub git_scope: GitHistoryScope,
    /// Newest-first commits that touched the selected connection's entity.
    pub connection_git_history: Vec<CommitSummary>,
    /// Working-tree status records from the vault repository.
    pub git_status: Vec<StatusEntry>,
    /// Configured `origin` URL of the active vault, if any.
    pub git_remote_url: Option<String>,
    /// `origin` URL buffer, `Some` while the Settings input is focused.
    pub git_remote_input: Option<String>,
    /// Commit whose changed-file list is expanded in the Git inspector.
    pub expanded_commit_hash: Option<String>,
    /// `git show --stat` summary lines of [`Self::expanded_commit_hash`].
    pub expanded_commit_files: Vec<String>,
    /// Whether the dedicated Vault Git History modal is open.
    pub show_vault_git_modal: bool,
    /// Commit selected in the Vault Git History modal.
    pub vault_git_selected_hash: Option<String>,
    /// Colour-coded patch lines of the modal's selected commit.
    pub vault_git_diff_lines: Vec<String>,
    /// Destination/source path typed into the Settings import/export card.
    pub transfer_path_input: String,
    /// True while the import/export path input owns typing.
    pub transfer_input_active: bool,
    /// Colour-coded feedback from the last zero-secret export or import.
    pub transfer_feedback: Option<StatusMessage>,
    /// Colour-coded feedback from the last Git sync action.
    pub git_sync_message: Option<StatusMessage>,
    /// Persisted desktop preferences (terminal choice, log layout).
    pub settings: AppSettings,
    /// Filename-template buffer, `Some` while the Settings input is focused.
    pub filename_template_editor: Option<String>,
    /// Where `settings` is written, when a config directory is resolvable.
    pub settings_path: Option<PathBuf>,
    /// Whether the Settings popup is open over the workspace.
    pub show_settings: bool,
    /// Section highlighted in the Settings popup rail.
    pub settings_section: SettingsSection,
    /// Terminal emulators detected in `PATH` at startup.
    pub available_terminals: Vec<TerminalKind>,
    /// Resolved `<log root>/<vault id>` directory shown in the UI.
    pub log_dir_display: String,
    /// `pylora` CLI beside this executable, used to wrap recorded sessions.
    pylora_bin: Option<PathBuf>,
    /// Live-session broker for focus/reconnect reuse (Unix; `None` until the
    /// shell starts it, and on platforms without Unix sockets).
    pub session_broker: Option<Arc<SessionBroker>>,
    /// First-launch welcome guide overlay.
    pub tour: TourState,
    /// Verified pending update held only in Rust until explicitly installed.
    pub pending_update: Option<crate::updater::PendingVerifiedUpdate>,
}

const MAX_IMPORT_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;

fn read_import_bundle_bounded(path: &Path) -> std::io::Result<String> {
    let file = std::fs::File::open(path)?;
    let mut limited = file.take(MAX_IMPORT_BUNDLE_BYTES + 1);
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_IMPORT_BUNDLE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds 64 MiB limit",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

impl AppState {
    /// Open (or create on first launch) the default on-disk Git-backed vault.
    #[must_use]
    pub fn load_default() -> Self {
        let vault_root = default_vault_root();
        let overlay_store = OverlayStore::default_xdg()
            .unwrap_or_else(|_| OverlayStore::new(vault_root.with_file_name("overlays")));
        let mut state = Self::load_from_paths(vault_root, overlay_store);
        let (discovered, discovery_error) = discover_ssh_hosts();
        state.discovered = discovered;
        state.discovery_error = discovery_error;
        state
    }

    /// Open the vault at `vault_root`, creating, seeding and committing it on
    /// first launch, and read the local overlay from `overlay_store`.
    #[must_use]
    pub fn load_from_paths(vault_root: PathBuf, overlay_store: OverlayStore) -> Self {
        #[cfg(test)]
        pylora_launcher::disable_host_focus_for_tests();
        match Self::open_or_initialize(&vault_root, &overlay_store) {
            Ok(state) => {
                // Startup also honours a passphrase the user saved in the OS
                // keychain; unit tests keep the locked-vault behaviour.
                #[cfg(not(test))]
                let state = {
                    let mut state = state;
                    state.unlock_from_keychain_if_saved();
                    state
                };
                state
            }
            Err(error) => {
                let mut state = Self::build(Vec::new(), None);
                state.vault_root = vault_root;
                state.overlay_store = Some(overlay_store);
                state.personal_identity_store =
                    PersonalIdentityStore::default_path().map(PersonalIdentityStore::new);
                state.personal_identities = state
                    .personal_identity_store
                    .as_ref()
                    .and_then(|store| store.load().ok())
                    .unwrap_or_default();
                state.status = StatusMessage::error(error);
                state
            }
        }
    }

    fn open_or_initialize(vault_root: &Path, overlay_store: &OverlayStore) -> Result<Self, String> {
        let first_launch = !vault_root.join("vault.json").is_file();

        if first_launch {
            let git = GitRepo::init(vault_root, Some("main"))
                .map_err(|error| format!("cannot initialise vault Git repository: {error}"))?;
            #[cfg(test)]
            {
                let _ = git.config_local("commit.gpgsign", "false");
                let _ = git.config_local("tag.gpgsign", "false");
            }
            git.ensure_vault_gitignore()
                .map_err(|error| format!("cannot write vault .gitignore: {error}"))?;

            let repository = VaultRepository::init_plaintext(vault_root, "default")
                .map_err(|error| format!("cannot create vault: {error}"))?;
            let (folders, connections, seed_overlay) = seed_vault();
            for folder in &folders {
                repository
                    .save_folder(folder, None)
                    .map_err(|error| format!("cannot write folder '{}': {error}", folder.name))?;
            }
            for connection in &connections {
                repository
                    .save_connection(connection, None)
                    .map_err(|error| {
                        format!("cannot write connection '{}': {error}", connection.name)
                    })?;
            }

            let overlay = LocalOverlay {
                vault_id: repository.manifest().vault_id,
                ..seed_overlay
            };
            overlay_store
                .save(vault_root, &overlay)
                .map_err(|error| format!("cannot write local overlay: {error}"))?;

            commit_vault(
                &git,
                &INITIAL_VAULT_PATHS,
                "vault: initialize default vault",
            )?;
        }

        let repository = VaultRepository::open(vault_root)
            .map_err(|error| format!("cannot open vault: {error}"))?;
        let git = GitRepo::open(vault_root)
            .map_err(|error| format!("cannot open vault Git repository: {error}"))?;
        git.ensure_vault_gitignore()
            .map_err(|error| format!("cannot write vault .gitignore: {error}"))?;

        // Pin this root to its vault id/encryption locally, outside Git, so a
        // shared commit flipping `encrypted: true -> false` or claiming
        // another vault's id is rejected before anything is loaded.
        let registry_path =
            vault_registry_path(overlay_store, repository.manifest().vault_id, None);
        let vault_registry = match registry_path.as_deref() {
            Some(path) => {
                let mut registry = VaultRegistry::load(path)
                    .map_err(|error| format!("cannot load vault registry: {error}"))?;
                registry
                    .verify_or_register(
                        vault_root,
                        repository.manifest().vault_id,
                        repository.manifest().encrypted,
                    )
                    .map_err(|error| format!("vault registry verification failed: {error}"))?;
                Some(registry)
            }
            None => None,
        };
        let approved_secret_hosts = ApprovedSecretHosts::load(
            registry_path
                .as_deref()
                .and_then(Path::parent)
                .map(|dir| dir.join("approved-secret-hosts.json")),
        );
        let approved_commands = ApprovedCommands::load(
            registry_path
                .as_deref()
                .and_then(Path::parent)
                .map(|dir| dir.join("approved-commands.json")),
        );
        let pinned_manifest_signer = vault_registry
            .as_ref()
            .and_then(|registry| registry.pin_for(vault_root))
            .and_then(|pin| pin.pinned_manifest_signer.clone());
        let manifest_signature = repository
            .verify_manifest_signature_with_pin(pinned_manifest_signer.as_deref())
            .map_err(|error| format!("cannot verify vault manifest signature: {error}"))?;
        let manifest_signature_status =
            manifest_signature_status_id(&manifest_signature).to_owned();
        let manifest_signer_id = match manifest_signature {
            ManifestSignatureStatus::Verified { signer_id, .. }
            | ManifestSignatureStatus::VerifiedUnpinned { signer_id, .. } => Some(signer_id),
            ManifestSignatureStatus::Unsigned => None,
        };
        let recipient_count = repository
            .keyring()
            .map(|keyring| {
                keyring
                    .recipient_wraps
                    .iter()
                    .map(|wrapped| wrapped.recipient_id.as_str())
                    .collect::<BTreeSet<_>>()
                    .len()
            })
            .unwrap_or(0);

        let (
            folders,
            connections,
            identities,
            locked,
            locked_folder_count,
            locked_connection_count,
            note,
        ) = match repository.load_all(None) {
            Ok(catalog) => {
                let note = format!(
                    "Ready — {} connections in {}",
                    catalog.connections.len(),
                    vault_root.display()
                );
                (
                    catalog.folders,
                    catalog.connections,
                    catalog.identities,
                    false,
                    0,
                    0,
                    note,
                )
            }
            Err(VaultError::VaultLocked) => {
                let (folder_ids, connection_ids) = repository
                    .list_entity_ids()
                    .map_err(|error| format!("cannot list locked vault entities: {error}"))?;
                let folders = folder_ids.len();
                let connections = connection_ids.len();
                (
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    true,
                    folders,
                    connections,
                    format!(
                        "Vault locked — {folders} folders and {connections} connections visible as structure only"
                    ),
                )
            }
            Err(error) => return Err(format!("cannot read vault: {error}")),
        };

        let overlay = overlay_store
            .load(repository.manifest().vault_id)
            .map_err(|error| format!("cannot read local overlay: {error}"))?
            .unwrap_or_else(|| LocalOverlay {
                vault_id: repository.manifest().vault_id,
                ..LocalOverlay::default()
            });

        let active_vault = VaultSummary {
            id: repository.manifest().vault_id,
            name: repository.manifest().name.clone(),
            branch: git
                .current_branch()
                .unwrap_or_else(|_| "detached".to_owned()),
            active: true,
            root: vault_root.to_path_buf(),
            encrypted: repository.manifest().encrypted,
        };
        let vault_encrypted = repository.manifest().encrypted;
        let (settings, settings_path) = load_settings();
        let tour = TourState::new(!settings.welcome_tour_completed);
        let log_dir_display =
            log_dir_display(settings.logging.custom_dir.as_deref(), active_vault.id);
        let personal_identity_store =
            PersonalIdentityStore::default_path().map(PersonalIdentityStore::new);
        let personal_identities = personal_identity_store
            .as_ref()
            .and_then(|store| store.load().ok())
            .unwrap_or_default();

        let notifications = if locked {
            Vec::new()
        } else {
            NotificationStore::new(overlay_store.base_dir())
                .load(vault_root, repository.manifest().vault_id, None)
                .map_err(|error| format!("cannot read local notification history: {error}"))?
        };

        let manifest = repository.manifest().clone();
        let mut state = Self {
            manifest,
            vaults: Vec::new(),
            active_vault,
            folders,
            connections,
            identities,
            personal_identities,
            personal_identity_store,
            overlay,
            notifications,
            discovered: Vec::new(),
            discovery_error: None,
            protocol_filter: ProtocolFilter::All,
            folder_filter: None,
            tag_filters: BTreeSet::new(),
            search_query: String::new(),
            search_cursor: 0,
            search_focused: false,
            new_folder_input: None,
            new_folder_parent_id: None,
            confirm_dialog: None,
            collapsed_folders: BTreeSet::new(),
            collapsed_vaults: BTreeSet::new(),
            context_menu: None,
            hovered_hint: None,
            show_discovered_folder: false,
            vaults_expanded: true,
            tags_expanded: false,
            selected: None,
            selected_discovered: None,
            inspector_tab: InspectorTab::Details,
            panes: PaneLayout::default(),
            locked,
            vault_encrypted,
            keychain_passphrase: false,
            locked_folder_count,
            locked_connection_count,
            manifest_signature_status,
            manifest_signer_id,
            recipient_count,
            identity_form: None,
            personal_identity_form: None,
            identity_override: None,
            show_identities_modal: false,
            identities_tab: IdentitiesTab::default(),
            vault_create: None,
            vault_clone: None,
            encryption: VaultEncryptionState::new(),
            connection_form: None,
            key_picker_open: false,
            local_ssh_keys: Vec::new(),
            unlock_dialog: None,
            unlocked_key: None,
            status: if locked {
                StatusMessage::warning(note)
            } else {
                StatusMessage::idle(note)
            },
            probing_connection_id: None,
            probing_target: None,
            bulk_probe_results: HashMap::new(),
            vault_registry,
            approved_secret_hosts,
            approved_commands,
            launch_runtime_overrides: BTreeMap::new(),
            onepassword: ProviderStatus::Unavailable("not probed".to_owned()),
            ssh_agent: ProviderStatus::Unavailable("not probed".to_owned()),
            keychain_status: ProviderStatus::Unavailable("not probed".to_owned()),
            bitwarden_status: ProviderStatus::Unavailable("not probed".to_owned()),
            keepassxc_status: ProviderStatus::Unavailable("not probed".to_owned()),
            pass_status: ProviderStatus::Unavailable("not probed".to_owned()),
            keeper_status: ProviderStatus::Unavailable("not probed".to_owned()),
            protonpass_status: ProviderStatus::Unavailable("not probed".to_owned()),
            dashlane_status: ProviderStatus::Unavailable("not probed".to_owned()),
            doppler_status: ProviderStatus::Unavailable("not probed".to_owned()),
            infisical_status: ProviderStatus::Unavailable("not probed".to_owned()),
            sessions: Vec::new(),
            sessions_error: None,
            vault_root: vault_root.to_path_buf(),
            overlay_store: Some(overlay_store.clone()),
            // A locked vault exposes no Git history, status or remote (and
            // no sessions, above) until it is unlocked.
            git_history: if locked {
                Vec::new()
            } else {
                git.log(20).unwrap_or_default()
            },
            git_scope: GitHistoryScope::default(),
            connection_git_history: Vec::new(),
            git_status: if locked {
                Vec::new()
            } else {
                git.status().unwrap_or_default()
            },
            git_remote_url: if locked {
                None
            } else {
                git.remote_url(GIT_REMOTE).ok().flatten()
            },
            git_remote_input: None,
            expanded_commit_hash: None,
            expanded_commit_files: Vec::new(),
            show_vault_git_modal: false,
            vault_git_selected_hash: None,
            vault_git_diff_lines: Vec::new(),
            transfer_path_input: String::new(),
            transfer_input_active: false,
            transfer_feedback: None,
            git_sync_message: None,
            settings,
            settings_path,
            filename_template_editor: None,
            show_settings: false,
            settings_section: SettingsSection::default(),
            available_terminals: detect_available_terminals(),
            log_dir_display,
            pylora_bin: sibling_pylora_binary(),
            session_broker: None,
            tour,
            pending_update: None,
        };
        state.refresh_vaults();
        if !state.locked {
            state.refresh_selected_connection_git();
        }
        Ok(state)
    }

    /// Seed the demo catalog with an explicit discovery result.
    fn build(discovered: Vec<DiscoveredDevice>, discovery_error: Option<String>) -> Self {
        #[cfg(test)]
        pylora_launcher::disable_host_focus_for_tests();
        let (folders, connections, overlay) = seed_vault();
        let active_vault = VaultSummary {
            id: overlay.vault_id,
            name: "acme-infra".to_owned(),
            branch: "main".to_owned(),
            active: true,
            root: PathBuf::new(),
            encrypted: false,
        };
        let selected = connections.first().map(|connection| connection.id);
        let (settings, settings_path) = load_settings();
        let log_dir_display =
            log_dir_display(settings.logging.custom_dir.as_deref(), active_vault.id);

        Self {
            manifest: VaultManifest {
                vault_id: overlay.vault_id,
                name: "acme-infra".to_owned(),
                schema_version: 1,
                encrypted: false,
                git_sync_mode: GitSyncMode::default(),
                git_auto_pull_mins: pylora_core::default_git_auto_pull_mins(),
            },
            vaults: vec![
                active_vault.clone(),
                VaultSummary {
                    id: Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0002),
                    name: "personal".to_owned(),
                    branch: "main".to_owned(),
                    active: false,
                    root: PathBuf::new(),
                    encrypted: false,
                },
            ],
            active_vault,
            folders,
            connections,
            identities: Vec::new(),
            personal_identities: Vec::new(),
            personal_identity_store: None,
            overlay,
            notifications: Vec::new(),
            discovered,
            discovery_error,
            protocol_filter: ProtocolFilter::All,
            folder_filter: None,
            tag_filters: BTreeSet::new(),
            search_query: String::new(),
            search_cursor: 0,
            search_focused: false,
            new_folder_input: None,
            new_folder_parent_id: None,
            confirm_dialog: None,
            collapsed_folders: BTreeSet::new(),
            collapsed_vaults: BTreeSet::new(),
            context_menu: None,
            hovered_hint: None,
            show_discovered_folder: false,
            vaults_expanded: true,
            tags_expanded: false,
            selected,
            selected_discovered: None,
            inspector_tab: InspectorTab::Details,
            panes: PaneLayout::default(),
            locked: false,
            vault_encrypted: false,
            keychain_passphrase: false,
            locked_folder_count: 0,
            locked_connection_count: 0,
            manifest_signature_status: "unsigned".to_owned(),
            manifest_signer_id: None,
            recipient_count: 0,
            identity_form: None,
            personal_identity_form: None,
            identity_override: None,
            show_identities_modal: false,
            identities_tab: IdentitiesTab::default(),
            vault_create: None,
            vault_clone: None,
            encryption: VaultEncryptionState::new(),
            connection_form: None,
            key_picker_open: false,
            local_ssh_keys: Vec::new(),
            unlock_dialog: None,
            unlocked_key: None,
            status: StatusMessage::idle(
                "Ready — pick a connection and launch it into Ghostty / FreeRDP / TigerVNC",
            ),
            probing_connection_id: None,
            probing_target: None,
            bulk_probe_results: HashMap::new(),
            vault_registry: None,
            approved_secret_hosts: ApprovedSecretHosts::default(),
            approved_commands: ApprovedCommands::default(),
            launch_runtime_overrides: BTreeMap::new(),
            onepassword: ProviderStatus::Unavailable("not probed".to_owned()),
            ssh_agent: ProviderStatus::Unavailable("not probed".to_owned()),
            keychain_status: ProviderStatus::Unavailable("not probed".to_owned()),
            bitwarden_status: ProviderStatus::Unavailable("not probed".to_owned()),
            keepassxc_status: ProviderStatus::Unavailable("not probed".to_owned()),
            pass_status: ProviderStatus::Unavailable("not probed".to_owned()),
            keeper_status: ProviderStatus::Unavailable("not probed".to_owned()),
            protonpass_status: ProviderStatus::Unavailable("not probed".to_owned()),
            dashlane_status: ProviderStatus::Unavailable("not probed".to_owned()),
            doppler_status: ProviderStatus::Unavailable("not probed".to_owned()),
            infisical_status: ProviderStatus::Unavailable("not probed".to_owned()),
            sessions: Vec::new(),
            sessions_error: None,
            vault_root: PathBuf::new(),
            overlay_store: None,
            git_history: Vec::new(),
            git_scope: GitHistoryScope::default(),
            connection_git_history: Vec::new(),
            git_status: Vec::new(),
            git_remote_url: None,
            git_remote_input: None,
            expanded_commit_hash: None,
            expanded_commit_files: Vec::new(),
            show_vault_git_modal: false,
            vault_git_selected_hash: None,
            vault_git_diff_lines: Vec::new(),
            transfer_path_input: String::new(),
            transfer_input_active: false,
            transfer_feedback: None,
            git_sync_message: None,
            settings,
            settings_path,
            filename_template_editor: None,
            show_settings: false,
            settings_section: SettingsSection::default(),
            available_terminals: detect_available_terminals(),
            log_dir_display,
            pylora_bin: sibling_pylora_binary(),
            session_broker: None,
            tour: TourState::new(false),
            pending_update: None,
        }
    }

    /// Apply a completed background provider probe.
    pub fn apply_provider_probes(&mut self, probes: ProviderProbes) {
        self.keychain_status = probes.keychain;
        self.onepassword = probes.onepassword;
        self.bitwarden_status = probes.bitwarden;
        self.keepassxc_status = probes.keepassxc;
        self.pass_status = probes.pass;
        self.keeper_status = probes.keeper;
        self.protonpass_status = probes.protonpass;
        self.dashlane_status = probes.dashlane;
        self.doppler_status = probes.doppler;
        self.infisical_status = probes.infisical;
        self.ssh_agent = probes.ssh_agent;
    }

    /// Re-run live SSH-config discovery, replacing the discovered list and
    /// any previous discovery error. A selection pointing at a host that
    /// no longer appears in `~/.ssh/config` is cleared.
    pub fn refresh_discovered(&mut self) {
        match SshConfigDiscovery::new().discover() {
            Ok(devices) => {
                self.discovered = devices;
                self.discovery_error = None;
            }
            Err(error) => {
                self.discovered = Vec::new();
                self.discovery_error = Some(error.to_string());
            }
        }
        if let Some(selected) = &self.selected_discovered
            && !self.discovered.iter().any(|device| &device.id == selected)
        {
            self.selected_discovered = None;
        }
    }

    /// Directory that holds every vault (`vaults_root` of the active vault).
    #[must_use]
    pub fn vaults_root(&self) -> PathBuf {
        self.vault_root
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map_or_else(|| self.vault_root.clone(), Path::to_path_buf)
    }

    /// Rescan `vaults_root` and rebuild the navigator's vault list.
    pub(crate) fn refresh_vaults(&mut self) {
        if self.vault_root.as_os_str().is_empty() {
            return;
        }
        let mut vaults = discover_vaults(&self.vaults_root(), &self.vault_root);
        if !vaults.iter().any(|vault| vault.root == self.vault_root) {
            let mut active = self.active_vault.clone();
            active.active = true;
            active.root = self.vault_root.clone();
            active.encrypted = self.vault_encrypted;
            vaults.insert(0, active);
        }
        self.vaults = vaults;
    }

    /// Open another vault from the navigator.
    ///
    /// Every in-memory trace of the previous vault is dropped first — the
    /// unwrapped VMK, catalog, overlay, sessions, Git state and open forms — so
    /// no entity can leak across a vault boundary.
    pub fn switch_vault(&mut self, vault_root: PathBuf) {
        if vault_root == self.vault_root {
            self.status = StatusMessage::idle(format!(
                "Vault '{}' is already active",
                self.active_vault.name
            ));
            return;
        }
        let _ = self.activate_vault(vault_root, None);
    }

    /// Replace the active vault, optionally unlocking it with a fresh VMK.
    ///
    /// Returns `true` only when the target vault actually became active.
    fn activate_vault(&mut self, vault_root: PathBuf, key: Option<VaultMasterKey>) -> bool {
        if vault_root.as_os_str().is_empty() {
            self.wipe_decrypted_state();
            self.status = StatusMessage::error("Cannot switch vault: its root is unknown");
            return false;
        }
        if !vault_root.join("vault.json").is_file() {
            self.wipe_decrypted_state();
            self.status = StatusMessage::error(format!(
                "Cannot switch vault: {} has no vault.json manifest",
                vault_root.display()
            ));
            self.refresh_vaults();
            return false;
        }
        let Some(store) = self.overlay_store.clone() else {
            self.wipe_decrypted_state();
            self.status =
                StatusMessage::error("Cannot switch vault: no local overlay store is configured");
            return false;
        };

        // Drop the key first: the old VMK must never outlive the switch.
        self.wipe_decrypted_state();
        self.keychain_passphrase = false;
        self.sessions.clear();
        self.sessions_error = None;
        self.git_history.clear();
        self.git_scope = GitHistoryScope::default();
        self.connection_git_history.clear();
        self.git_status.clear();
        self.git_sync_message = None;
        self.git_remote_url = None;
        self.git_remote_input = None;
        self.expanded_commit_hash = None;
        self.expanded_commit_files.clear();
        self.transfer_path_input.clear();
        self.transfer_input_active = false;
        self.transfer_feedback = None;
        self.selected = None;
        self.selected_discovered = None;
        self.folder_filter = None;
        self.tag_filters.clear();
        self.search_query.clear();
        self.search_cursor = 0;
        self.search_focused = false;
        self.new_folder_input = None;
        self.new_folder_parent_id = None;
        self.confirm_dialog = None;
        self.context_menu = None;
        self.hovered_hint = None;
        self.show_vault_git_modal = false;
        self.vault_git_selected_hash = None;
        self.vault_git_diff_lines.clear();
        self.show_discovered_folder = false;
        self.connection_form = None;
        self.identity_form = None;
        self.personal_identity_form = None;
        self.identity_override = None;
        self.show_identities_modal = false;
        self.vault_create = None;
        self.vault_clone = None;
        self.unlock_dialog = None;
        self.key_picker_open = false;
        self.encryption.reset();
        self.probing_connection_id = None;
        self.probing_target = None;
        self.bulk_probe_results.clear();
        self.local_ssh_keys.clear();
        self.filename_template_editor = None;
        self.vault_root = vault_root.clone();

        match Self::open_or_initialize(&vault_root, &store) {
            Ok(mut next) => {
                // Personal identities and discovery results are global, not
                // vault-scoped, so they survive the switch untouched.
                if self.personal_identity_store.is_some() {
                    next.personal_identities = std::mem::take(&mut self.personal_identities);
                    next.personal_identity_store = self.personal_identity_store.clone();
                }
                next.discovered = std::mem::take(&mut self.discovered);
                next.discovery_error = self.discovery_error.clone();
                next.tour = self.tour.clone();
                // The vault being switched to always opens expanded.
                next.collapsed_vaults = std::mem::take(&mut self.collapsed_vaults);
                next.collapsed_vaults.remove(&vault_root);
                next.collapsed_folders = std::mem::take(&mut self.collapsed_folders);
                // The broker is process-global, not vault-scoped: carry it
                // across the switch so live sessions stay reusable (their
                // reconnect auth re-checks the active vault root).
                next.session_broker = self.session_broker.clone();
                *self = next;

                let unlock_attempted = key.is_some();
                if let Some(key) = key {
                    self.unlocked_key = Some(UnlockedKey::new(key));
                    self.locked = false;
                    if let Err(error) = self
                        .reload_catalog()
                        .and_then(|()| self.reload_overlay())
                        .and_then(|()| self.reload_notifications())
                    {
                        self.wipe_decrypted_state();
                        self.status =
                            StatusMessage::error(format!("Cannot read the new vault: {error}"));
                        return false;
                    }
                }
                // An encrypted vault whose passphrase this user already saved in
                // the OS keychain opens without a prompt. Unit tests skip the
                // keychain entirely so locked-vault behaviour stays
                // deterministic.
                #[cfg(not(test))]
                self.unlock_from_keychain_if_saved();
                self.refresh_vaults();
                if !self.locked {
                    self.load_sessions();
                    self.refresh_git();
                }
                if unlock_attempted {
                    self.status = StatusMessage::success(format!(
                        "Switched to vault '{}' — unlocked",
                        self.active_vault.name
                    ));
                }
                true
            }
            Err(error) => {
                self.wipe_decrypted_state();
                self.refresh_vaults();
                self.status = StatusMessage::error(format!("Cannot switch vault: {error}"));
                false
            }
        }
    }

    /// Refresh this vault's keychain flag and unlock it from a saved key handle.
    ///
    /// Runs only in real builds: unit tests must stay deterministic about a
    /// locked vault never opening on its own.
    #[cfg(not(test))]
    fn unlock_from_keychain_if_saved(&mut self) {
        let vault_id = self.active_vault.id;
        self.keychain_passphrase = crate::vault_keychain::has_stored_vault_vmk(vault_id);
        if !self.vault_encrypted || !self.locked {
            return;
        }
        match crate::vault_keychain::load_vault_vmk(vault_id) {
            Ok(Some(vmk)) => {
                if self.unlock_with_vmk(vmk).is_ok() {
                    self.status = StatusMessage::success(format!(
                        "Vault '{}' unlocked from the OS keychain",
                        self.active_vault.name
                    ));
                }
            }
            Ok(None) => {
                self.keychain_passphrase = false;
            }
            Err(error) => {
                self.keychain_passphrase = false;
                self.status = StatusMessage::warning(error);
            }
        }
    }

    /// Open the `+ New Vault` modal (encrypted by default).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_vault_create(&mut self) {
        self.show_settings = false;
        self.show_identities_modal = false;
        self.filename_template_editor = None;
        self.git_remote_input = None;
        self.encryption.reset();
        self.connection_form = None;
        self.vault_clone = None;
        self.vault_create = Some(VaultCreateState::new());
        self.status = StatusMessage::idle(
            "New vault — encrypted by default; Enter creates, Esc cancels, Tab moves focus",
        );
    }

    /// Close the `+ New Vault` modal and zeroize its password buffers.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn cancel_vault_create(&mut self) {
        if let Some(mut form) = self.vault_create.take() {
            form.reset();
        }
        self.status = StatusMessage::idle("New vault cancelled");
    }

    /// Focus one row of the `+ New Vault` modal.
    #[allow(dead_code)]
    pub fn focus_vault_create_field(&mut self, field: VaultCreateField) {
        if let Some(form) = self.vault_create.as_mut() {
            form.focus(field);
        }
    }

    /// Flip the `Encrypt at rest` switch (on by default).
    #[allow(dead_code)]
    pub fn toggle_vault_create_encryption(&mut self) {
        if let Some(form) = self.vault_create.as_mut() {
            form.active_field = VaultCreateField::Encrypt;
            form.encrypt = !form.encrypt;
            form.error = None;
        }
    }

    /// Validate the new-vault form, create it, commit it, and switch to it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn create_vault(&mut self) {
        let Some(mut form) = self.vault_create.take() else {
            return;
        };
        let outcome = self.create_vault_inner(&mut form);
        form.reset();
        match outcome {
            Ok((root, key)) => {
                self.refresh_vaults();
                let _ = self.activate_vault(root, key);
            }
            Err(error) => {
                form.error = Some(error.clone());
                self.vault_create = Some(form);
                self.status = StatusMessage::error(format!("Cannot create vault: {error}"));
            }
        }
    }

    fn create_vault_inner(
        &self,
        form: &mut VaultCreateState,
    ) -> Result<(PathBuf, Option<VaultMasterKey>), String> {
        let name = form.name.trim().to_owned();
        if name.is_empty() {
            return Err("Vault name must not be empty".to_owned());
        }
        let slug = vault_slug(&name)
            .ok_or_else(|| "Vault name must contain ASCII letters or digits".to_owned())?;
        if self
            .vaults
            .iter()
            .any(|vault| vault.name.eq_ignore_ascii_case(&name))
        {
            return Err(format!("a vault named '{name}' already exists"));
        }
        let root = self.vaults_root().join(&slug);
        if root.exists() {
            return Err(format!(
                "a vault directory already exists at {}",
                root.display()
            ));
        }

        // Validate and move the password before touching the filesystem, so a
        // too-short or mismatched password never leaves a half-created vault.
        let password = if form.encrypt {
            Some(form.take_password()?)
        } else {
            None
        };

        let outcome = (|| -> Result<Option<VaultMasterKey>, String> {
            let git = GitRepo::init(&root, Some("main"))
                .map_err(|error| format!("cannot initialise Git repository: {error}"))?;
            #[cfg(test)]
            {
                let _ = git.config_local("commit.gpgsign", "false");
                let _ = git.config_local("tag.gpgsign", "false");
            }
            git.ensure_vault_gitignore()
                .map_err(|error| format!("cannot write vault .gitignore: {error}"))?;

            let key = match password {
                Some(password) => {
                    let (_, key) = VaultRepository::init_encrypted_password(
                        &root,
                        &name,
                        &password,
                        Argon2Params::default(),
                    )
                    .map_err(|error| format!("cannot create encrypted vault: {error}"))?;
                    commit_vault(
                        &git,
                        &["vault.json", "vault.key.json", ".gitignore"],
                        "vault: initialize encrypted vault",
                    )?;
                    Some(key)
                }
                None => {
                    VaultRepository::init_plaintext(&root, &name)
                        .map_err(|error| format!("cannot create vault: {error}"))?;
                    commit_vault(&git, &INITIAL_VAULT_PATHS, "vault: initialize vault")?;
                    None
                }
            };

            let remote = form.remote_url.trim();
            if !remote.is_empty() {
                git.set_remote(GIT_REMOTE, remote).map_err(|error| {
                    format!(
                        "cannot configure Git remote: {}",
                        redact_url_credentials(&error.to_string())
                    )
                })?;
            }
            Ok(key)
        })();

        match outcome {
            Ok(key) => Ok((root, key)),
            Err(error) => {
                // The directory did not exist before this call, so a failed
                // creation must not leave a half-initialised vault behind.
                let _ = std::fs::remove_dir_all(&root);
                Err(error)
            }
        }
    }

    /// Open the `+ Clone Git Vault` modal.
    #[allow(dead_code)]
    pub fn open_vault_clone(&mut self) {
        self.show_settings = false;
        self.show_identities_modal = false;
        self.filename_template_editor = None;
        self.git_remote_input = None;
        self.encryption.reset();
        self.connection_form = None;
        self.vault_create = None;
        self.vault_clone = Some(VaultCloneState::default());
        self.status =
            StatusMessage::idle("Clone a Git vault — Enter clones, Esc cancels, Tab moves focus");
    }

    /// Close the clone modal without touching the filesystem.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn cancel_vault_clone(&mut self) {
        if self.vault_clone.as_ref().is_some_and(|form| form.cloning) {
            self.status = StatusMessage::warning("The clone is still running");
            return;
        }
        self.vault_clone = None;
        self.status = StatusMessage::idle("Clone cancelled");
    }

    /// Focus one row of the `+ Clone Git Vault` modal.
    #[allow(dead_code)]
    pub fn focus_vault_clone_field(&mut self, field: VaultCloneField) {
        if let Some(form) = self.vault_clone.as_mut() {
            form.focus(field);
        }
    }

    /// Validate the clone form and return the URL and destination to clone.
    ///
    /// The returned values are handed to a background executor by the view;
    /// [`Self::finish_clone_vault`] applies the result back on the UI thread.
    pub fn begin_clone_vault(&mut self) -> Option<(String, PathBuf)> {
        let form = self.vault_clone.as_ref()?;
        if form.cloning {
            return None;
        }
        let url = form.url.trim().to_owned();
        if url.is_empty() {
            if let Some(form) = self.vault_clone.as_mut() {
                form.error = Some("Repository URL must not be empty".to_owned());
            }
            return None;
        }
        let name = if form.name.trim().is_empty() {
            clone_repo_name(&url)
        } else {
            form.name.trim().to_owned()
        };
        let Some(slug) = vault_slug(&name) else {
            if let Some(form) = self.vault_clone.as_mut() {
                form.error = Some("Vault name must contain ASCII letters or digits".to_owned());
            }
            return None;
        };
        if self
            .vaults
            .iter()
            .any(|vault| vault.name.eq_ignore_ascii_case(&name))
        {
            if let Some(form) = self.vault_clone.as_mut() {
                form.error = Some(format!("a vault named '{name}' already exists"));
            }
            return None;
        }
        let dest = self.vaults_root().join(&slug);
        if dest.exists() {
            if let Some(form) = self.vault_clone.as_mut() {
                form.error = Some(format!(
                    "a vault directory already exists at {}",
                    dest.display()
                ));
            }
            return None;
        }

        if let Some(form) = self.vault_clone.as_mut() {
            form.name = name;
            form.cloning = true;
            form.error = None;
        }
        Some((url, dest))
    }

    /// Apply a completed background `git clone` and switch to the new vault.
    pub fn finish_clone_vault(&mut self, dest: PathBuf, result: Result<(), GitError>) {
        match result {
            Ok(()) => {
                if !dest.join("vault.json").is_file() {
                    let _ = std::fs::remove_dir_all(&dest);
                    let message =
                        "the cloned repository is not a Pylora vault (no vault.json)".to_owned();
                    if let Some(form) = self.vault_clone.as_mut() {
                        form.cloning = false;
                        form.error = Some(message.clone());
                    }
                    self.status = StatusMessage::error(format!("Clone failed: {message}"));
                    return;
                }
                self.vault_clone = None;
                let activated = self.activate_vault(dest, None);
                if activated && !self.locked {
                    self.status = StatusMessage::success(format!(
                        "Cloned Git vault into {}",
                        self.vault_root.display()
                    ));
                }
            }
            Err(error) => {
                let message = redact_url_credentials(&error.to_string());
                // `git clone` can leave a partial working tree behind; remove
                // it so the same name can be retried.
                if dest.exists() {
                    let _ = std::fs::remove_dir_all(&dest);
                }
                if let Some(form) = self.vault_clone.as_mut() {
                    form.cloning = false;
                    form.error = Some(message.clone());
                }
                self.status = StatusMessage::error(format!("Clone failed: {message}"));
            }
        }
    }

    /// Load this vault's recorded sessions from the local log store.
    pub fn load_sessions(&mut self) {
        if self.locked {
            self.sessions.clear();
            self.sessions_error = None;
            return;
        }
        let result = self.log_store().and_then(|store| {
            store
                .list_sessions(self.active_vault.id)
                .map_err(|error| error.to_string())
        });
        match result {
            Ok(sessions) => {
                self.sessions = sessions;
                self.sessions_error = None;
            }
            Err(error) => {
                self.sessions.clear();
                self.sessions_error = Some(error);
            }
        }
    }

    /// Session-log store rooted at the configured directory, else the XDG default.
    pub(crate) fn log_store(&self) -> Result<SessionLogStore, String> {
        match &self.settings.logging.custom_dir {
            Some(dir) => Ok(SessionLogStore::new(dir)),
            None => SessionLogStore::default_xdg().map_err(|error| error.to_string()),
        }
    }

    /// Connections matching every active filter, in catalog order.
    #[must_use]
    pub fn visible_connections(&self) -> Vec<&ConnectionEntry> {
        let folder_scope = self.folder_filter.map(|root| self.folder_subtree(root));
        let trimmed = self.search_query.trim();
        let needle_lower = if trimmed.is_empty() {
            None
        } else {
            let lower = trimmed.to_lowercase();
            let stripped = lower.strip_prefix('#').unwrap_or(&lower);
            (!stripped.is_empty()).then(|| stripped.to_owned())
        };
        let folder_names: Option<std::collections::HashMap<Uuid, &str>> =
            needle_lower.as_ref().map(|_| {
                self.folders
                    .iter()
                    .map(|folder| (folder.id, folder.name.as_str()))
                    .collect()
            });
        self.connections
            .iter()
            .filter(|conn| {
                self.matches_filters_prepared(
                    conn,
                    folder_scope.as_ref(),
                    needle_lower.as_deref(),
                    folder_names.as_ref(),
                )
            })
            .collect()
    }

    fn matches_filters_prepared(
        &self,
        conn: &ConnectionEntry,
        folder_scope: Option<&BTreeSet<Uuid>>,
        needle_lower: Option<&str>,
        folder_names: Option<&std::collections::HashMap<Uuid, &str>>,
    ) -> bool {
        let folder_matches = folder_scope.is_none_or(|scope| {
            conn.folder_id
                .is_some_and(|folder_id| scope.contains(&folder_id))
        });
        let tag_matches = self
            .tag_filters
            .iter()
            .all(|tag| conn.tags.iter().any(|candidate| candidate == tag));
        if !(self.protocol_filter.matches(&conn.protocol) && folder_matches && tag_matches) {
            return false;
        }
        let Some(needle) = needle_lower else {
            return true;
        };
        let folder_name = conn
            .folder_id
            .and_then(|id| folder_names.and_then(|map| map.get(&id).copied()))
            .unwrap_or_default();
        contains_case_insensitive(&conn.name, needle)
            || contains_case_insensitive(&conn.host, needle)
            || conn
                .username
                .as_deref()
                .is_some_and(|username| contains_case_insensitive(username, needle))
            || contains_case_insensitive(folder_name, needle)
            || conn
                .tags
                .iter()
                .any(|tag| contains_case_insensitive(tag, needle))
    }

    /// `root` plus every folder nested beneath it, guarding against cycles.
    fn folder_subtree(&self, root: Uuid) -> BTreeSet<Uuid> {
        let mut scope = BTreeSet::from([root]);
        let mut pending = vec![root];
        while let Some(current) = pending.pop() {
            for folder in &self.folders {
                if folder.parent_id == Some(current) && scope.insert(folder.id) {
                    pending.push(folder.id);
                }
            }
        }
        scope
    }

    /// Flattened folder tree for the navigator, hiding collapsed subtrees.
    ///
    /// Roots are folders without a parent (or whose parent is missing), walked
    /// depth-first with siblings sorted by `sort_order` then name. `count` is
    /// recursive: connections in the folder plus every descendant folder.
    #[must_use]
    pub fn folder_tree(&self) -> Vec<FolderTreeNode> {
        let index: BTreeMap<Uuid, &FolderEntry> = self
            .folders
            .iter()
            .map(|folder| (folder.id, folder))
            .collect();
        let mut children: BTreeMap<Uuid, Vec<Uuid>> = BTreeMap::new();
        let mut roots = Vec::new();
        for folder in &self.folders {
            match folder
                .parent_id
                .filter(|parent| *parent != folder.id && index.contains_key(parent))
            {
                Some(parent) => children.entry(parent).or_default().push(folder.id),
                None => roots.push(folder.id),
            }
        }

        let by_display_order = |ids: &mut Vec<Uuid>| {
            ids.sort_by_key(|id| {
                index
                    .get(id)
                    .map(|folder| (folder.sort_order, folder.name.to_lowercase()))
            });
        };
        by_display_order(&mut roots);
        for ids in children.values_mut() {
            by_display_order(ids);
        }

        let mut direct_counts: std::collections::HashMap<Uuid, usize> =
            std::collections::HashMap::with_capacity(self.folders.len());
        for conn in &self.connections {
            if let Some(folder_id) = conn.folder_id {
                *direct_counts.entry(folder_id).or_insert(0) += 1;
            }
        }

        let mut nodes = Vec::new();
        let mut visited = BTreeSet::new();
        for root in roots {
            self.push_folder_branch(
                root,
                0,
                &children,
                &index,
                &direct_counts,
                &mut visited,
                &mut nodes,
            );
        }
        nodes
    }

    /// Depth-first walk of one folder branch; returns its recursive count.
    #[allow(clippy::too_many_arguments)]
    fn push_folder_branch(
        &self,
        id: Uuid,
        depth: usize,
        children: &BTreeMap<Uuid, Vec<Uuid>>,
        index: &BTreeMap<Uuid, &FolderEntry>,
        direct_counts: &std::collections::HashMap<Uuid, usize>,
        visited: &mut BTreeSet<Uuid>,
        nodes: &mut Vec<FolderTreeNode>,
    ) -> usize {
        let Some(folder) = index.get(&id) else {
            return 0;
        };
        if !visited.insert(id) {
            return 0;
        }

        let child_ids = children.get(&id).map(Vec::as_slice).unwrap_or_default();
        let direct = direct_counts.get(&id).copied().unwrap_or(0);
        let expanded = !self.collapsed_folders.contains(&id);
        let position = nodes.len();
        nodes.push(FolderTreeNode {
            folder: FolderEntry::clone(folder),
            depth,
            has_children: !child_ids.is_empty(),
            expanded,
            count: direct,
        });

        let mut total = direct;
        if expanded {
            for child in child_ids {
                total += self.push_folder_branch(
                    *child,
                    depth + 1,
                    children,
                    index,
                    direct_counts,
                    visited,
                    nodes,
                );
            }
        }
        if let Some(node) = nodes.get_mut(position) {
            node.count = total;
        }
        total
    }

    /// Switch the protocol filter pill and keep the selection on a visible row.
    pub fn set_protocol_filter(&mut self, filter: ProtocolFilter) {
        self.protocol_filter = filter;
        self.sync_selection();
    }

    /// Filter to one folder (or `None` for all connections).
    pub fn set_folder_filter(&mut self, folder_id: Option<Uuid>) {
        self.folder_filter = folder_id;
    }

    /// Clamp and store the navigator pane width.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_sidebar_width(&mut self, width: f32) {
        self.panes.set_sidebar_width(width);
    }

    /// Clamp and store the inspector pane width.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_inspector_width(&mut self, width: f32) {
        self.panes.set_inspector_width(width);
    }

    /// Restore the navigator to its default width (splitter double-click).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn reset_sidebar_width(&mut self) {
        self.panes.reset_sidebar_width();
    }

    /// Restore the inspector to its default width (splitter double-click).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn reset_inspector_width(&mut self) {
        self.panes.reset_inspector_width();
    }

    /// Drop the protocol, folder and tag filters and show every connection.
    pub fn clear_filters(&mut self) {
        self.protocol_filter = ProtocolFilter::All;
        self.tag_filters.clear();
        self.set_folder_filter(None);
        self.show_discovered_folder = false;
        self.sync_selection();
        self.status = StatusMessage::idle(format!(
            "Filters cleared — showing all {} connections",
            self.connections.len()
        ));
    }

    /// Run one command-palette quick action.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn run_palette_action(&mut self, action: PaletteAction) {
        match action {
            PaletteAction::ToggleSettings => self.toggle_settings(),
            PaletteAction::RefreshSessions => self.load_sessions(),
            PaletteAction::GitPull => self.git_pull(),
            PaletteAction::GitPush => self.git_push(),
            PaletteAction::GitCommit => self.git_commit_all(),
            PaletteAction::GitRefresh => self.git_refresh(),
            PaletteAction::ClearFilters => self.clear_filters(),
            PaletteAction::CycleProtocolFilter => {
                let next = self.protocol_filter.next();
                self.set_protocol_filter(next);
                self.sync_selection();
                self.status = StatusMessage::idle(format!("Protocol filter: {}", next.label()));
            }
        }
    }

    /// Fold or unfold one folder's subtree in the navigator.
    pub fn toggle_folder_expanded(&mut self, id: Uuid) {
        if !self.collapsed_folders.remove(&id) {
            self.collapsed_folders.insert(id);
        }
    }

    /// Fold or unfold one vault's folder tree in the navigator.
    pub fn toggle_vault_expanded(&mut self, root: PathBuf) {
        self.context_menu = None;
        if !self.collapsed_vaults.remove(&root) {
            self.collapsed_vaults.insert(root);
        }
    }

    /// True while `root`'s folder tree is unfolded in the navigator.
    #[must_use]
    pub fn vault_expanded(&self, root: &Path) -> bool {
        !self.collapsed_vaults.contains(root)
    }

    /// Full `Parent / Child` label of one folder, for pills and menus.
    #[must_use]
    pub fn folder_path(&self, folder_id: Uuid) -> String {
        folder_path(&self.folders, folder_id)
    }

    /// Open the floating context menu at the pointer, replacing any open one.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_context_menu(&mut self, x: f32, y: f32, target: ContextMenuTarget) {
        self.context_menu = Some(ContextMenuState { x, y, target });
    }

    /// Close the floating context menu, if it is open.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn close_context_menu(&mut self) {
        self.context_menu = None;
    }

    /// True while the floating context menu acts on `target`.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn context_menu_target_is(&self, target: &ContextMenuTarget) -> bool {
        self.context_menu
            .as_ref()
            .is_some_and(|menu| &menu.target == target)
    }

    /// Record which icon action the pointer is hovering (or clear it).
    #[allow(dead_code)]
    pub fn set_hovered_hint(&mut self, hint: Option<String>) {
        self.hovered_hint = hint;
    }

    /// Switch to the vault at `root` first, so every menu action targets it.
    ///
    /// Returns `true` when that vault is active afterwards.
    #[cfg_attr(not(test), allow(dead_code))]
    fn activate_vault_for_action(&mut self, root: PathBuf) -> bool {
        self.context_menu = None;
        if root != self.vault_root {
            let target = root.clone();
            self.switch_vault(root);
            return self.vault_root == target;
        }
        true
    }

    /// `⚙` / context menu: switch to the vault and open Settings → Vault & Git.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_vault_settings(&mut self, root: PathBuf) {
        if self.activate_vault_for_action(root) {
            self.open_settings_section(SettingsSection::GitVault);
        }
    }

    /// Context menu: switch to the vault and open the Identities modal.
    ///
    /// The personal (default) vault opens on the Personal tab, every team
    /// vault on the Vault tab; both tabs stay one click away.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_vault_identities(&mut self, root: PathBuf) {
        if self.activate_vault_for_action(root) {
            self.open_identities_modal();
            let personal = self.active_vault.name == "default";
            self.set_identities_tab(if personal {
                IdentitiesTab::Personal
            } else {
                IdentitiesTab::Vault
            });
        }
    }

    /// Context menu: switch to the vault and open the Vault Git History modal.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_vault_git_history(&mut self, root: PathBuf) {
        if self.activate_vault_for_action(root) {
            self.open_vault_git_modal();
        }
    }

    /// Open the dedicated Vault Git History modal on the newest commit.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_vault_git_modal(&mut self) {
        self.context_menu = None;
        self.refresh_git();
        self.show_vault_git_modal = true;
        let latest = self.git_history.first().map(|commit| commit.hash.clone());
        self.select_vault_git_commit(latest);
    }

    /// Close the Vault Git History modal, dropping its loaded patch.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn close_vault_git_modal(&mut self) {
        self.show_vault_git_modal = false;
        self.vault_git_selected_hash = None;
        self.vault_git_diff_lines.clear();
    }

    /// Select one commit in the Vault Git History modal and load its patch.
    ///
    /// The patch is read straight from `git show --no-color`, so ciphertext
    /// hunks of encrypted entities arrive as a placeholder and never as noise.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn select_vault_git_commit(&mut self, hash: Option<String>) {
        self.vault_git_diff_lines.clear();
        self.vault_git_selected_hash = hash.clone();
        let Some(hash) = hash else {
            return;
        };
        match self.git_repo().and_then(|git| {
            git.show_commit_diff(&hash, None)
                .map_err(|error| format!("Cannot read commit diff: {error}"))
        }) {
            Ok(lines) => self.vault_git_diff_lines = lines,
            Err(message) => self.status = StatusMessage::error(message),
        }
    }

    /// Context menu: switch to the vault and start a top-level folder.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_vault_new_folder(&mut self, root: PathBuf) {
        if self.activate_vault_for_action(root) {
            self.open_new_folder();
        }
    }

    /// Show every vault connection (leaving the discovered folder, if open).
    pub fn select_all_connections(&mut self) {
        self.set_folder_filter(None);
        self.show_discovered_folder = false;
        self.sync_selection();
    }

    /// Click a vault row: switch to that vault if needed, then show all of its
    /// connections (the vault row doubles as the tree's `All Connections` row).
    pub fn select_vault_all_connections(&mut self, root: PathBuf) {
        self.context_menu = None;
        if root != self.vault_root {
            self.switch_vault(root);
        }
        self.select_all_connections();
    }

    /// Filter the table to one folder and everything nested below it.
    pub fn select_folder(&mut self, id: Uuid) {
        self.set_folder_filter(Some(id));
        self.show_discovered_folder = false;
        self.sync_selection();
    }

    /// Switch the table to the virtual `Discovered (SSH)` folder.
    pub fn select_discovered_folder(&mut self) {
        self.show_discovered_folder = true;
        self.set_folder_filter(None);
        self.selected = None;
        self.selected_discovered = self.discovered.first().map(|device| device.id.clone());
        self.status = if let Some(error) = &self.discovery_error {
            StatusMessage::warning(format!("Discovery failed: {error}"))
        } else if self.discovered.is_empty() {
            StatusMessage::idle("No hosts found in ~/.ssh/config")
        } else {
            StatusMessage::idle(format!(
                "{} discovered host(s) in ~/.ssh/config — Import or Launch from the table",
                self.discovered.len()
            ))
        };
    }

    /// Fold the tag chips open or shut (collapsed by default).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn toggle_tags_section(&mut self) {
        self.tags_expanded = !self.tags_expanded;
    }

    /// Fold the vault list open or shut (unfolded by default).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn toggle_vaults_section(&mut self) {
        self.vaults_expanded = !self.vaults_expanded;
    }

    /// Show or hide the Settings popup.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn toggle_settings(&mut self) {
        if self.show_settings {
            self.close_settings();
        } else {
            self.show_identities_modal = false;
            self.personal_identity_form = None;
            self.identity_form = None;
            self.identity_override = None;
            self.show_settings = true;
        }
    }

    /// Open the Settings popup on one section.
    pub fn open_settings_section(&mut self, section: SettingsSection) {
        self.show_identities_modal = false;
        self.personal_identity_form = None;
        self.identity_form = None;
        self.identity_override = None;
        self.show_settings = true;
        self.settings_section = section;
        self.git_remote_input = None;
        self.transfer_input_active = false;
    }

    /// Switch the visible Settings section without closing the popup.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_settings_section(&mut self, section: SettingsSection) {
        self.settings_section = section;
        self.git_remote_input = None;
        self.transfer_input_active = false;
    }

    /// Close the Settings popup (Escape, backdrop click or Close button).
    ///
    /// Any inline editor is dismissed as well, so its key handling can never
    /// leak past the closed popup — and the vault-password buffers are wiped
    /// instead of lingering in the heap behind a closed card.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn close_settings(&mut self) {
        self.show_settings = false;
        self.filename_template_editor = None;
        self.git_remote_input = None;
        self.expanded_commit_hash = None;
        self.expanded_commit_files.clear();
        self.transfer_path_input.clear();
        self.transfer_input_active = false;
        self.transfer_feedback = None;
        self.identity_form = None;
        self.identity_override = None;
        self.encryption.reset();
    }

    /// Advance the welcome tour one step.
    pub fn tour_next(&mut self) {
        self.tour.next();
    }

    /// Go back one step in the welcome tour.
    pub fn tour_prev(&mut self) {
        self.tour.prev();
    }

    /// Close the welcome tour and remember that it was completed.
    pub fn dismiss_tour(&mut self) {
        self.tour.skip();
        self.settings.welcome_tour_completed = true;
        if let Some(error) = self.persist_settings() {
            self.status = StatusMessage::error(format!("Cannot save settings: {error}"));
        }
    }

    /// Reopen the welcome tour at the first step (Replay from Settings).
    pub fn open_tour(&mut self) {
        self.tour.restart();
    }

    /// Persist the session-log subfolder layout and report it.
    pub fn set_log_layout(&mut self, layout: LogFolderLayout) {
        self.settings.logging.layout = layout;
        self.status = match self.persist_settings() {
            Some(error) => StatusMessage::error(format!("Cannot save settings: {error}")),
            None => {
                StatusMessage::success(format!("Session log layout: {}", log_layout_label(layout)))
            }
        };
    }

    /// Toggle asciicast v2 (`.cast`) capture and persist it.
    pub fn toggle_log_cast(&mut self) {
        self.settings.logging.enable_cast = !self.settings.logging.enable_cast;
        self.status = match self.persist_settings() {
            Some(error) => StatusMessage::error(format!("Cannot save settings: {error}")),
            None => StatusMessage::success(if self.settings.logging.enable_cast {
                "Asciicast v2 (.cast) capture enabled"
            } else {
                "Asciicast v2 (.cast) capture disabled"
            }),
        };
    }

    /// Toggle the master session-logging switch and persist it.
    pub fn toggle_logging_enabled(&mut self) {
        self.settings.logging.enabled = !self.settings.logging.enabled;
        self.status = match self.persist_settings() {
            Some(error) => StatusMessage::error(format!("Cannot save settings: {error}")),
            None => StatusMessage::success(if self.settings.logging.enabled {
                "Session logging enabled"
            } else {
                "Session logging disabled"
            }),
        };
    }

    /// Toggle the lossless `.raw` stream and persist it.
    pub fn toggle_store_raw(&mut self) {
        self.settings.logging.store_raw = !self.settings.logging.store_raw;
        self.status = match self.persist_settings() {
            Some(error) => StatusMessage::error(format!("Cannot save settings: {error}")),
            None => StatusMessage::success(if self.settings.logging.store_raw {
                "Raw stream (.raw) enabled"
            } else {
                "Raw stream (.raw) disabled"
            }),
        };
    }

    /// Toggle the clean VT100 `.log` transcript and persist it.
    pub fn toggle_store_clean(&mut self) {
        self.settings.logging.store_clean = !self.settings.logging.store_clean;
        self.status = match self.persist_settings() {
            Some(error) => StatusMessage::error(format!("Cannot save settings: {error}")),
            None => StatusMessage::success(if self.settings.logging.store_clean {
                "Clean transcript (.log) enabled"
            } else {
                "Clean transcript (.log) disabled"
            }),
        };
    }

    /// Start editing the session filename template in the Settings card.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn start_editing_filename_template(&mut self) {
        self.filename_template_editor = Some(self.settings.logging.filename_template.clone());
        self.status =
            StatusMessage::idle("Filename template — Enter saves, Esc cancels, Reset restores");
    }

    /// Route one keystroke to the filename-template input.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn filename_template_key(&mut self, key: &str, typed: Option<&str>) {
        match key {
            "enter" => return self.save_filename_template(),
            "escape" => {
                self.filename_template_editor = None;
                self.status = StatusMessage::idle("Filename template edit cancelled");
                return;
            }
            _ => {}
        }
        let Some(buffer) = self.filename_template_editor.as_mut() else {
            return;
        };
        match key {
            "backspace" => {
                buffer.pop();
            }
            _ => {
                if let Some(text) = typed {
                    buffer.push_str(text);
                }
            }
        }
    }

    /// Commit the edited filename template, falling back to the default.
    pub fn save_filename_template(&mut self) {
        let Some(edit) = self.filename_template_editor.take() else {
            return;
        };
        let trimmed = edit.trim();
        let template = if trimmed.is_empty() {
            DEFAULT_FILENAME_TEMPLATE.to_owned()
        } else {
            trimmed.to_owned()
        };
        self.settings.logging.filename_template = template.clone();
        self.status = match self.persist_settings() {
            Some(error) => StatusMessage::error(format!("Cannot save settings: {error}")),
            None => StatusMessage::success(format!("Session filename template: {template}")),
        };
    }

    /// Restore the default session filename template and persist it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn reset_filename_template(&mut self) {
        self.filename_template_editor = None;
        self.settings.logging.filename_template = DEFAULT_FILENAME_TEMPLATE.to_owned();
        self.status = match self.persist_settings() {
            Some(error) => StatusMessage::error(format!("Cannot save settings: {error}")),
            None => StatusMessage::success(format!(
                "Session filename template reset to {DEFAULT_FILENAME_TEMPLATE}"
            )),
        };
    }

    /// Toggle secret redaction in session artifacts and persist it.
    pub fn toggle_redact_secrets(&mut self) {
        self.settings.logging.redact_secrets = !self.settings.logging.redact_secrets;
        self.status = match self.persist_settings() {
            Some(error) => StatusMessage::error(format!("Cannot save settings: {error}")),
            None => StatusMessage::success(if self.settings.logging.redact_secrets {
                "Secret redaction enabled"
            } else {
                "Secret redaction disabled"
            }),
        };
    }

    /// Choose the terminal emulator (`None` restores auto-detection).
    pub fn set_preferred_terminal(&mut self, terminal: Option<String>) {
        let label = terminal.as_deref().map_or_else(
            || "Auto-detect".to_owned(),
            |name| {
                TerminalKind::from_name(name)
                    .map_or_else(|| name.to_owned(), |kind| kind.display_name().to_owned())
            },
        );
        self.settings.preferred_terminal = terminal;
        self.status = match self.persist_settings() {
            Some(error) => StatusMessage::error(format!("Cannot save settings: {error}")),
            None => StatusMessage::success(format!("Preferred terminal: {label}")),
        };
    }

    /// Resolved colour palette: the chosen preset plus any custom overrides.
    #[must_use]
    pub fn palette(&self) -> ThemePalette {
        let appearance = &self.settings.appearance;
        appearance
            .theme
            .palette()
            .with_overrides(appearance.custom_bg, appearance.custom_text)
    }

    /// Select a bundled theme preset and persist it.
    pub fn set_theme(&mut self, theme: ThemePreset) {
        self.settings.appearance.theme = theme;
        self.persist_appearance(format!("Theme: {}", theme.label()));
    }

    /// Choose the UI font family (`None` restores the system default).
    pub fn set_font_family(&mut self, family: Option<String>) {
        let label = family.as_deref().unwrap_or("System Default").to_owned();
        self.settings.appearance.font_family = family;
        self.persist_appearance(format!("Font: {label}"));
    }

    /// Set the base font size, clamped to `10..=20` px, and persist it.
    pub fn set_font_size(&mut self, size: u16) {
        let size = size.clamp(10, 20);
        self.settings.appearance.font_size = size;
        self.persist_appearance(format!("Font size: {size}px"));
    }

    /// Override the window background (`None` restores the preset colour).
    pub fn set_custom_bg(&mut self, color: Option<u32>) {
        self.settings.appearance.custom_bg = color;
        let label = color.map_or_else(
            || "theme default".to_owned(),
            |color| format!("#{color:06x}"),
        );
        self.persist_appearance(format!("Background colour: {label}"));
    }

    /// Override the primary text colour (`None` restores the preset colour).
    pub fn set_custom_text(&mut self, color: Option<u32>) {
        self.settings.appearance.custom_text = color;
        let label = color.map_or_else(
            || "theme default".to_owned(),
            |color| format!("#{color:06x}"),
        );
        self.persist_appearance(format!("Text colour: {label}"));
    }

    /// Restore every appearance preference to its default and persist it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn reset_appearance(&mut self) {
        self.settings.appearance = AppearanceSettings::default();
        self.persist_appearance("Appearance reset to defaults".to_owned());
    }

    /// Persist the appearance change and report it in the status bar.
    fn persist_appearance(&mut self, status: String) {
        self.status = match self.persist_settings() {
            Some(error) => StatusMessage::error(format!("Cannot save settings: {error}")),
            None => StatusMessage::success(status),
        };
    }

    /// Open one recorded session log with the OS launcher (non-blocking).
    ///
    /// The path is passed strictly as an argument (never through a shell), so a
    /// crafted session filename cannot inject a command.
    pub fn open_session_log(&mut self, path: &Path) {
        if self.locked {
            self.status =
                StatusMessage::error("Cannot open session log: vault is locked — unlock it first");
            return;
        }
        if !path.is_file() {
            self.status = StatusMessage::error(format!(
                "Cannot open session log: {} is missing",
                path.display()
            ));
            return;
        }
        match Command::new(FILE_MANAGER)
            .arg(path)
            .env_remove("PYLORA_VAULT_PASSPHRASE")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(_child) => {
                self.status = StatusMessage::success(format!("Opened {}", path.display()));
            }
            Err(error) => {
                self.status = StatusMessage::error(format!(
                    "Cannot open {} with {FILE_MANAGER}: {error}",
                    path.display()
                ));
            }
        }
    }

    /// Open this vault's log directory in the OS file manager (non-blocking).
    ///
    /// When `session_id` is supplied, reveal that session's exact `.log` file
    /// instead of the directory. The directory is created owner-only (`0700`)
    /// and, unless it already sits outside the vault working tree, refused:
    /// logs are never written inside a Git vault.
    pub fn open_logs_folder(&mut self, session_id: Option<&str>) {
        if self.locked {
            self.status =
                StatusMessage::error("Cannot open logs folder: vault is locked — unlock it first");
            return;
        }
        let store = match self.log_store() {
            Ok(store) => store,
            Err(error) => {
                self.status =
                    StatusMessage::error(format!("Cannot resolve log directory: {error}"));
                return;
            }
        };
        if !self.vault_root.as_os_str().is_empty()
            && let Err(error) = store.assert_outside_vault(&self.vault_root)
        {
            self.status = StatusMessage::error(format!("Refusing to open log directory: {error}"));
            return;
        }

        if let Some(session_id) = session_id {
            let path = match store.clean_log_path(self.active_vault.id, session_id) {
                Ok(path) => path,
                Err(error) => {
                    self.status =
                        StatusMessage::error(format!("Cannot locate session log: {error}"));
                    return;
                }
            };
            match reveal_file_in_manager(&path) {
                Ok(message) => {
                    self.status = StatusMessage::success(message);
                }
                Err(error) => {
                    self.status = StatusMessage::error(error);
                }
            }
            return;
        }

        let dir = store.base_dir().join(self.active_vault.id.to_string());
        if let Err(error) = create_private_dir(&dir) {
            self.status = StatusMessage::error(format!("Cannot create {}: {error}", dir.display()));
            return;
        }
        self.log_dir_display = dir.display().to_string();

        match Command::new(FILE_MANAGER)
            .arg(&dir)
            .env_remove("PYLORA_VAULT_PASSPHRASE")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(_child) => {
                self.status = StatusMessage::success(format!("Opened {}", dir.display()));
            }
            Err(error) => {
                self.status = StatusMessage::error(format!(
                    "Cannot open {} with {FILE_MANAGER}: {error}",
                    dir.display()
                ));
            }
        }
    }

    /// Persist `settings` when a settings file is configured; report the error.
    fn persist_settings(&self) -> Option<String> {
        let path = self.settings_path.as_ref()?;
        self.settings.save_to_path(path).err()
    }

    /// Move the table selection one row down (`j` / `Down`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn select_next(&mut self) {
        self.step_selection(true);
    }

    /// Move the table selection one row up (`k` / `Up`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn select_prev(&mut self) {
        self.step_selection(false);
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn step_selection(&mut self, forward: bool) {
        if self.show_discovered_folder {
            if self.discovered.is_empty() {
                self.status = StatusMessage::idle("No hosts found in ~/.ssh/config");
                return;
            }
            let next = match self.selected_discovered_index() {
                Some(index) if forward => (index + 1).min(self.discovered.len() - 1),
                Some(index) => index.saturating_sub(1),
                None => 0,
            };
            let id = self.discovered[next].id.clone();
            self.select_discovered(&id);
            return;
        }

        let ids = self
            .visible_connections()
            .iter()
            .map(|conn| conn.id)
            .collect::<Vec<_>>();
        if ids.is_empty() {
            self.selected = None;
            self.status = StatusMessage::idle("No connections match these filters");
            return;
        }
        let next = match self
            .selected
            .and_then(|selected| ids.iter().position(|id| *id == selected))
        {
            Some(index) if forward => (index + 1).min(ids.len() - 1),
            Some(index) => index.saturating_sub(1),
            None => 0,
        };
        self.select_connection(ids[next]);
    }

    /// Keep the current selection when it is still visible, else pick the first row.
    ///
    /// The virtual `Discovered (SSH)` table has its own selection, so it is
    /// left untouched while that folder is open.
    fn sync_selection(&mut self) {
        if self.show_discovered_folder {
            return;
        }
        let visible = self.visible_connections();
        let next = self
            .selected
            .filter(|id| visible.iter().any(|conn| conn.id == *id))
            .or_else(|| visible.first().map(|conn| conn.id));
        let changed = self.selected != next;
        self.selected = next;
        self.selected_discovered = None;
        if changed {
            self.refresh_selected_connection_git();
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn selected_discovered_index(&self) -> Option<usize> {
        self.selected_discovered
            .as_deref()
            .and_then(|id| self.discovered.iter().position(|device| device.id == id))
    }

    /// Click a tag chip: a normal click selects only that tag (a second click
    /// clears it), while `multi` (Ctrl/Cmd+click) toggles it in a multi-select.
    pub fn select_tag(&mut self, tag: &str, multi: bool) {
        if multi {
            if !self.tag_filters.remove(tag) {
                self.tag_filters.insert(tag.to_owned());
            }
            self.sync_selection();
            return;
        }

        let only_this = self.tag_filters.len() == 1 && self.tag_filters.contains(tag);
        self.tag_filters.clear();
        if !only_this {
            self.tag_filters.insert(tag.to_owned());
        }
        self.sync_selection();
    }

    /// Focus the navigator search bar from a click or `Ctrl+F`.
    #[allow(dead_code)]
    pub fn focus_search(&mut self) {
        self.search_focused = true;
        self.search_cursor = self.search_query.len();
        self.status = StatusMessage::idle(
            "Search hosts, folders and #tags — Esc clears, Enter keeps the filter",
        );
    }

    /// Clear the live search query and restore the full visible catalog.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn clear_search(&mut self) {
        self.search_query.clear();
        self.search_cursor = 0;
        self.sync_selection();
    }

    /// Apply one keystroke while the search bar is focused.
    #[allow(dead_code)]
    pub fn search_key(&mut self, key: &str, typed: Option<&str>) {
        match key {
            "escape" => {
                self.search_query.clear();
                self.search_cursor = 0;
                self.search_focused = false;
                self.status = StatusMessage::idle("Search cleared");
            }
            "enter" => {
                self.search_focused = false;
                self.status = if self.search_query.trim().is_empty() {
                    StatusMessage::idle("Search cleared")
                } else {
                    StatusMessage::idle(format!(
                        "Filtering by '{}' — {} match(es)",
                        self.search_query.trim(),
                        self.visible_connections().len()
                    ))
                };
            }
            "left" => move_left(&self.search_query, &mut self.search_cursor),
            "right" => move_right(&self.search_query, &mut self.search_cursor),
            "home" => move_home(&mut self.search_cursor),
            "end" => move_end(&self.search_query, &mut self.search_cursor),
            "delete" => delete_at(&mut self.search_query, &mut self.search_cursor),
            "backspace" => backspace_at(&mut self.search_query, &mut self.search_cursor),
            _ => {
                if let Some(text) = typed {
                    let text = text
                        .chars()
                        .filter(|ch| !ch.is_control())
                        .collect::<String>();
                    insert_str_at(&mut self.search_query, &mut self.search_cursor, &text);
                }
            }
        }
        self.sync_selection();
    }

    /// Delete the word before the search cursor (`Ctrl+Backspace`).
    #[allow(dead_code)]
    pub fn search_delete_word_back(&mut self) {
        delete_word_back(&mut self.search_query, &mut self.search_cursor);
        self.sync_selection();
    }

    /// Select a vault connection for the inspector.
    ///
    /// Ignored while the vault is locked: the inspector must not surface a
    /// (decrypted) connection row that the locked vault has wiped.
    pub fn select_connection(&mut self, id: Uuid) {
        if self.locked {
            return;
        }
        self.selected = Some(id);
        self.selected_discovered = None;
        self.refresh_selected_connection_git();
    }

    /// Preview a discovered device that is not in the vault yet.
    pub fn select_discovered(&mut self, id: &str) {
        if let Some(device) = self.discovered.iter().find(|device| device.id == id) {
            self.selected = None;
            self.selected_discovered = Some(device.id.clone());
            self.status = StatusMessage::idle(format!(
                "Previewing discovered host '{}' — not yet in vault",
                device.label
            ));
        }
    }

    /// Import one discovered host as a real vault connection and commit it.
    pub fn import_discovered(&mut self, index: usize) {
        let Some(device) = self.discovered.get(index).cloned() else {
            self.status = StatusMessage::error("Import failed: no discovered host at that index");
            return;
        };

        let (username, host, port) = split_endpoint(&device.endpoint);
        let connection = ConnectionEntry {
            id: Uuid::new_v4(),
            name: device.label.clone(),
            folder_id: None,
            protocol: device.protocol,
            host,
            port,
            username,
            secret_ref: None,
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: vec!["ssh".to_owned(), "imported".to_owned()],
            logging_enabled: true,
            serial: None,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            ssh_tunnels: Vec::new(),
            extra: BTreeMap::new(),
        };

        match self.persist_connection(&connection, &format!("vault: import {}", connection.name)) {
            Ok(_) => {
                self.selected = Some(connection.id);
                self.selected_discovered = None;
                // Fall back to the vault table so the new row is visible.
                self.show_discovered_folder = false;
                self.set_folder_filter(None);
                self.inspector_tab = InspectorTab::Details;
                self.refresh_selected_connection_git();
                self.status = StatusMessage::success(format!(
                    "Imported '{}' into the vault and committed it to Git",
                    connection.name
                ));
            }
            Err(error) => {
                self.status = StatusMessage::error(format!("Import failed: {error}"));
            }
        }
    }

    /// Start a non-blocking SSH cipher probe for the selected connection.
    ///
    /// Returns the connection id, resolved host and port so the view can run
    /// [`pylora_launcher::probe_ssh_algorithms`] off-thread and hand the result
    /// back to [`Self::finish_ssh_probe`].
    pub fn begin_ssh_probe(&mut self) -> Option<(Uuid, String, Option<u16>)> {
        if self.locked {
            self.status =
                StatusMessage::error("Probe blocked: vault is locked — unlock it before probing");
            return None;
        }
        if self.probing_connection_id.is_some() {
            self.status = StatusMessage::idle("SSH probe already running…");
            return None;
        }

        let Some(connection) = self.selected_connection().cloned() else {
            self.status = StatusMessage::error("Probe failed: no vault connection selected");
            return None;
        };
        if !matches!(connection.protocol, ProtocolKind::Ssh) {
            self.status = StatusMessage::error("Probe failed: selected connection is not SSH");
            return None;
        }

        let host = match resolve_template(&connection.host, &self.variable_layers(&connection)) {
            Ok(host) => host,
            Err(error) => {
                self.status =
                    StatusMessage::error(format!("Probe failed: cannot resolve host: {error}"));
                return None;
            }
        };

        self.probing_connection_id = Some(connection.id);
        self.probing_target = Some((self.vault_root.clone(), connection.id, host.clone()));
        self.status = StatusMessage::idle(format!("Probing SSH ciphers for {host}…"));
        Some((connection.id, host, connection.port))
    }

    /// Apply a completed SSH probe, persist the winning profile, and commit it.
    pub fn finish_ssh_probe(
        &mut self,
        connection_id: Uuid,
        result: Result<pylora_launcher::SshProbeResult, CoreError>,
    ) {
        let probe_was_current = self.probing_connection_id == Some(connection_id);
        // Only the current probe may clear the in-flight markers: an
        // obsolete probe finishing late must not clobber a newer probe
        // that is still running.
        let probing_target = if probe_was_current {
            self.probing_target.take()
        } else {
            None
        };
        if probe_was_current {
            self.probing_connection_id = None;
        }

        let probe_result = match result {
            Ok(probe_result) => probe_result,
            Err(error) => {
                self.status = StatusMessage::error(format!("SSH probe failed: {error}"));
                return;
            }
        };

        // Discard a result that lands after the vault was locked/switched or
        // the connection's host changed while the probe was in flight:
        // persisting it would pin cipher settings to the wrong target.
        let stale = !probe_was_current
            || self.locked
            || match probing_target.as_ref() {
                Some((probed_root, probed_id, probed_host)) => {
                    self.vault_root != *probed_root || *probed_id != connection_id || {
                        match self
                            .connections
                            .iter()
                            .find(|conn| conn.id == connection_id)
                        {
                            Some(current) => {
                                let layers = self.variable_layers(current);
                                let current_host = resolve_template(&current.host, &layers)
                                    .unwrap_or_else(|_| current.host.clone());
                                current_host != *probed_host && current.host != *probed_host
                            }
                            None => true,
                        }
                    }
                }
                None => true,
            };
        if stale {
            self.status =
                StatusMessage::error("SSH probe discarded: vault or host changed while probing");
            return;
        }

        let Some(mut connection) = self
            .connections
            .iter()
            .find(|conn| conn.id == connection_id)
            .cloned()
        else {
            self.status = StatusMessage::error("SSH probe failed: connection not found");
            return;
        };

        pylora_launcher::ssh_probe::apply_profile_to_extra(
            &mut connection.extra,
            &probe_result.profile,
        );
        let message = format!("vault: probe ssh ciphers for {}", connection.name);
        if let Err(error) = self.persist_connection(&connection, &message) {
            self.status = StatusMessage::error(format!("SSH probe failed: {error}"));
            return;
        }

        let tier = probe_result.profile.tier.as_str();
        self.status = match probe_result.warnings.first() {
            Some(warning) => {
                StatusMessage::warning(format!("Probed {}: {tier} — {warning}", probe_result.host))
            }
            None => StatusMessage::success(format!("Probed {}: {tier} (saved)", probe_result.host)),
        };
    }

    /// Collect SSH connections in the whole vault or a folder subtree for a
    /// bulk cipher probe, sorted by `(folder_name, name, connection_id)`.
    pub fn prepare_bulk_ssh_probe(
        &mut self,
        folder_id: Option<Uuid>,
    ) -> Result<Vec<BulkSshProbeTarget>, String> {
        // A fresh review session invalidates every probe recorded for the
        // previous one; only probes recorded after this point may apply.
        self.bulk_probe_results.clear();
        if self.locked {
            return Err("Probe blocked: vault is locked — unlock it before probing".to_owned());
        }
        let allowed_folders: HashSet<Uuid> = match folder_id {
            Some(root_id) => {
                if !self.folders.iter().any(|folder| folder.id == root_id) {
                    return Err("Probe failed: folder not found".to_owned());
                }
                let mut allowed = HashSet::new();
                let mut stack = vec![root_id];
                while let Some(id) = stack.pop() {
                    if !allowed.insert(id) {
                        continue;
                    }
                    for folder in &self.folders {
                        if folder.parent_id == Some(id) {
                            stack.push(folder.id);
                        }
                    }
                }
                allowed
            }
            None => HashSet::new(),
        };
        let mut targets: Vec<BulkSshProbeTarget> = Vec::new();
        for conn in &self.connections {
            if !matches!(&conn.protocol, ProtocolKind::Ssh) {
                continue;
            }
            if folder_id.is_some()
                && !conn
                    .folder_id
                    .is_some_and(|id| allowed_folders.contains(&id))
            {
                continue;
            }
            let (host, resolve_error) =
                match resolve_template(&conn.host, &self.variable_layers(conn)) {
                    Ok(host) => (host, None),
                    Err(error) => (conn.host.clone(), Some(error.to_string())),
                };
            targets.push(BulkSshProbeTarget {
                connection_id: conn.id,
                name: conn.name.clone(),
                host,
                port: conn.port,
                folder_name: conn
                    .folder_id
                    .and_then(|id| self.folders.iter().find(|f| f.id == id))
                    .map(|folder| folder.name.clone()),
                current_tier: conn
                    .extra
                    .get("ssh_security_tier")
                    .and_then(|value| value.as_str())
                    .map(ToOwned::to_owned),
                resolve_error,
            });
        }
        targets.sort_by(|left, right| {
            left.folder_name
                .cmp(&right.folder_name)
                .then_with(|| left.name.cmp(&right.name))
                .then_with(|| left.connection_id.cmp(&right.connection_id))
        });
        Ok(targets)
    }

    /// Resolve `(host, port)` for one SSH connection without mutating state.
    pub fn resolve_ssh_probe_target(
        &self,
        connection_id: Uuid,
    ) -> Result<(String, Option<u16>), String> {
        if self.locked {
            return Err("Probe blocked: vault is locked — unlock it before probing".to_owned());
        }
        let conn = self
            .connections
            .iter()
            .find(|conn| conn.id == connection_id)
            .ok_or_else(|| "Probe failed: connection not found".to_owned())?;
        if !matches!(&conn.protocol, ProtocolKind::Ssh) {
            return Err("Probe failed: connection is not SSH".to_owned());
        }
        let host = resolve_template(&conn.host, &self.variable_layers(conn))
            .map_err(|error| format!("Probe failed: cannot resolve host: {error}"))?;
        Ok((host, conn.port))
    }

    /// Record a completed bulk probe dry-run so [`Self::apply_bulk_ssh_probes`]
    /// can verify provenance (vault, resolved host/port and tier) at apply time.
    pub fn record_bulk_ssh_probe(
        &mut self,
        connection_id: Uuid,
        vault_root: PathBuf,
        host: String,
        port: Option<u16>,
        tier: pylora_launcher::ssh_probe::SshSecurityTier,
    ) {
        self.bulk_probe_results.insert(
            connection_id,
            RecordedBulkProbe {
                vault_root,
                host,
                port,
                tier,
            },
        );
    }

    /// Persist probed tiers for many connections in a single Git commit.
    pub fn apply_bulk_ssh_probes(
        &mut self,
        vault_root: &Path,
        items: &[(Uuid, pylora_launcher::ssh_probe::SshSecurityTier)],
    ) -> Result<usize, String> {
        if self.locked || self.vault_root != vault_root {
            return Err("Vault changed or locked while reviewing probes".to_owned());
        }
        let profiles = pylora_launcher::ssh_probe::security_profiles();
        let mut updated: Vec<ConnectionEntry> = Vec::new();
        let mut originals: Vec<ConnectionEntry> = Vec::new();
        for (connection_id, tier) in items {
            let Some(profile) = profiles.iter().find(|profile| profile.tier == *tier) else {
                return Err(format!("Unknown SSH security tier: {tier:?}"));
            };
            // Provenance guard: every tier must come from a probe recorded
            // in this review session, against this vault, and the
            // connection's currently-resolved host/port must still match
            // what was probed. Anything else is stale (TOCTOU) and applies
            // nothing.
            let Some(recorded) = self.bulk_probe_results.get(connection_id) else {
                return Err(format!(
                    "Bulk SSH probe apply rejected: no recorded probe for connection {connection_id} \u{2014} re-run the probe"
                ));
            };
            if recorded.vault_root != vault_root || recorded.tier != *tier {
                return Err(format!(
                    "Bulk SSH probe apply rejected: recorded probe for connection {connection_id} is stale \u{2014} re-run the probe"
                ));
            }
            let recorded_host = recorded.host.clone();
            let recorded_port = recorded.port;
            let Some(existing) = self
                .connections
                .iter()
                .find(|conn| conn.id == *connection_id)
                .filter(|conn| matches!(conn.protocol, ProtocolKind::Ssh))
            else {
                return Err(format!(
                    "Bulk SSH probe apply rejected: connection {connection_id} not found \u{2014} re-run the probe"
                ));
            };
            let (current_host, current_port) = match self.resolve_ssh_probe_target(*connection_id) {
                Ok(target) => target,
                Err(_) => {
                    return Err(format!(
                        "Bulk SSH probe apply rejected: cannot resolve host for connection {} \u{2014} re-run the probe",
                        existing.name
                    ));
                }
            };
            if current_host != recorded_host || current_port != recorded_port {
                return Err(format!(
                    "Bulk SSH probe apply rejected: host or port for connection '{}' changed since probing \u{2014} re-run the probe",
                    existing.name
                ));
            }
            if !originals.iter().any(|conn| conn.id == *connection_id) {
                originals.push(existing.clone());
            }
            let mut conn = existing.clone();
            pylora_launcher::ssh_probe::apply_profile_to_extra(&mut conn.extra, profile);
            if let Some(slot) = updated.iter_mut().find(|conn| conn.id == *connection_id) {
                *slot = conn;
            } else {
                updated.push(conn);
            }
        }
        let applied = updated.len();
        if applied == 0 {
            self.bulk_probe_results.clear();
            return Ok(0);
        }
        let write_result = (|| -> Result<(), String> {
            let repository = self.repository()?;
            let key = self.unlocked_key.as_ref().map(UnlockedKey::key);
            let mut paths: Vec<String> = Vec::with_capacity(applied);
            for conn in &updated {
                paths.push(
                    repository
                        .save_connection(conn, key)
                        .map_err(|error| format!("cannot write connection: {error}"))?,
                );
            }
            let git = self.git_repo()?;
            let path_refs: Vec<&str> = paths.iter().map(String::as_str).collect();
            commit_vault(
                &git,
                &path_refs,
                &format!("vault: apply ssh cipher probes ({applied} connections)"),
            )?;
            Ok(())
        })();
        if let Err(error) = write_result {
            // Best-effort rollback: restore every pre-edit clone on disk so
            // a partial write never leaves a half-applied batch behind.
            if let Ok(repository) = self.repository() {
                let key = self.unlocked_key.as_ref().map(UnlockedKey::key);
                for original in &originals {
                    let _ = repository.save_connection(original, key);
                }
            }
            let _ = self.reload_catalog();
            return Err(error);
        }
        self.bulk_probe_results.clear();
        self.reload_catalog()?;
        self.refresh_git();
        self.status = StatusMessage::success(format!(
            "Applied SSH cipher probes to {applied} connection(s)"
        ));
        Ok(applied)
    }

    /// Ask for confirmation before deleting one connection.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn request_delete_connection(&mut self, id: Uuid) {
        if self.locked {
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        let Some(connection) = self.connections.iter().find(|conn| conn.id == id) else {
            self.status = StatusMessage::error("Delete failed: connection not found");
            return;
        };
        self.confirm_dialog = Some(ConfirmDialogState::new(ConfirmAction::DeleteConnection {
            id,
            name: connection.name.clone(),
        }));
        self.status = StatusMessage::warning(format!(
            "Confirm delete of '{}' — Enter or Delete Connection removes it",
            connection.name
        ));
    }

    /// Ask for confirmation before deleting the selected connection.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn request_delete_selected_connection(&mut self) {
        let Some(connection) = self.selected_connection().cloned() else {
            self.status = StatusMessage::error("Delete failed: no vault connection selected");
            return;
        };
        self.request_delete_connection(connection.id);
    }

    /// Delete one connection from the vault and commit the removal.
    pub fn delete_connection(&mut self, id: Uuid) {
        if self.locked {
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        let Some(connection) = self.connections.iter().find(|conn| conn.id == id).cloned() else {
            self.status = StatusMessage::error("Delete failed: connection not found");
            return;
        };

        let deleted = (|| -> Result<(), String> {
            let repository = self.repository()?;
            let path = repository
                .delete_connection(connection.id)
                .map_err(|error| format!("cannot delete connection: {error}"))?;
            if let Some(path) = path.as_deref() {
                let git = self.git_repo()?;
                commit_vault(&git, &[path], &format!("vault: remove {}", connection.name))?;
            }
            Ok(())
        })();

        match deleted.and_then(|()| self.reload_catalog()) {
            Ok(()) => {
                self.refresh_git();
                self.selected = self.connections.first().map(|conn| conn.id);
                self.refresh_selected_connection_git();
                self.status = StatusMessage::success(format!(
                    "Removed '{}' from the vault and committed it to Git",
                    connection.name
                ));
            }
            Err(error) => {
                self.status = StatusMessage::error(format!("Delete failed: {error}"));
            }
        }
    }

    /// Open the inline `+ Folder` editor for a new top-level folder.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_new_folder(&mut self) {
        self.open_folder_editor(None);
    }

    /// Open the inline `+` editor for a subfolder of `parent`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_new_subfolder(&mut self, parent: Uuid) {
        self.open_folder_editor(Some(parent));
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn open_folder_editor(&mut self, parent_id: Option<Uuid>) {
        if self.locked {
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        if let Some(parent) = parent_id
            && !self.folders.iter().any(|folder| folder.id == parent)
        {
            self.status = StatusMessage::error("New folder failed: parent folder not found");
            return;
        }
        // A fresh editor always opens the parent that owns it.
        self.collapsed_folders.retain(|id| Some(*id) != parent_id);
        self.new_folder_parent_id = parent_id;
        self.new_folder_input = Some(String::new());
        let parent_name = parent_id
            .and_then(|id| self.folder_name(id))
            .map(str::to_owned);
        self.status = match parent_name {
            Some(name) => StatusMessage::idle(format!(
                "New subfolder in '{name}' — Enter saves, Esc cancels"
            )),
            None => StatusMessage::idle("New folder — Enter saves, Esc cancels"),
        };
    }

    /// Apply one keystroke while the inline `+ Folder` editor is open.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new_folder_key(&mut self, key: &str, typed: Option<&str>) {
        match key {
            "enter" => {
                self.save_new_folder();
                return;
            }
            "escape" => {
                self.cancel_new_folder();
                return;
            }
            _ => {}
        }
        let Some(buffer) = self.new_folder_input.as_mut() else {
            return;
        };
        match key {
            "backspace" => {
                buffer.pop();
            }
            _ => {
                if let Some(text) = typed {
                    buffer.extend(text.chars().filter(|ch| !ch.is_control()));
                }
            }
        }
    }

    /// Close the inline folder editor without writing anything.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn cancel_new_folder(&mut self) {
        self.new_folder_input = None;
        self.new_folder_parent_id = None;
        self.status = StatusMessage::idle("Folder creation cancelled");
    }

    /// Validate the inline folder name, persist it, commit it and reload.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn save_new_folder(&mut self) {
        if self.locked {
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        let Some(buffer) = self.new_folder_input.clone() else {
            return;
        };
        let name = match self.validate_folder_name(&buffer) {
            Ok(name) => name,
            Err(error) => {
                self.status = StatusMessage::error(error);
                return;
            }
        };
        let folder = FolderEntry {
            id: Uuid::new_v4(),
            name,
            parent_id: self.new_folder_parent_id,
            sort_order: 0,
            defaults: BTreeMap::new(),
        };
        let message = format!("vault: add folder {}", folder.name);
        match self.persist_folder(&folder, &message) {
            Ok(_) => {
                self.new_folder_input = None;
                self.new_folder_parent_id = None;
                self.status = StatusMessage::success(format!(
                    "Created folder '{}' and committed it to Git",
                    folder.name
                ));
            }
            Err(error) => {
                self.status = StatusMessage::error(format!("Save failed: {error}"));
            }
        }
    }

    /// Validate a new folder name: non-empty, no control characters, unique.
    fn validate_folder_name(&self, raw: &str) -> Result<String, String> {
        let name = raw.trim();
        if name.is_empty() {
            return Err("Folder name must not be empty".to_owned());
        }
        if name.chars().any(char::is_control) {
            return Err("Folder name must not contain control characters".to_owned());
        }
        if self
            .folders
            .iter()
            .any(|folder| folder.name.eq_ignore_ascii_case(name))
        {
            return Err(format!("a folder named '{name}' already exists"));
        }
        Ok(name.to_owned())
    }

    /// Move one folder up or down among its siblings and persist the order.
    ///
    /// Sibling `sort_order` values are normalized to `0, 1, 2, …` first, so a
    /// hand-edited vault with duplicate or gapped values still reorders
    /// deterministically. Every folder whose order changed is saved, and all
    /// of them land in one commit before the catalog is reloaded.
    pub fn move_folder(&mut self, folder_id: Uuid, up: bool) {
        if self.locked {
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        let Some(target) = self
            .folders
            .iter()
            .find(|folder| folder.id == folder_id)
            .cloned()
        else {
            self.status = StatusMessage::error("Move failed: folder not found");
            return;
        };
        let mut siblings = self
            .folders
            .iter()
            .filter(|folder| folder.parent_id == target.parent_id)
            .cloned()
            .collect::<Vec<_>>();
        sort_sibling_folders(&mut siblings);
        let Some(position) = siblings.iter().position(|folder| folder.id == folder_id) else {
            self.status = StatusMessage::error("Move failed: folder not found");
            return;
        };
        let neighbour = if up {
            position.checked_sub(1)
        } else {
            (position + 1 < siblings.len()).then_some(position + 1)
        };
        let Some(neighbour) = neighbour else {
            self.status = StatusMessage::warning(if up {
                format!("Folder '{}' is already first", target.name)
            } else {
                format!("Folder '{}' is already last", target.name)
            });
            return;
        };
        siblings.swap(position, neighbour);

        let mut changed = Vec::new();
        for (index, mut folder) in siblings.into_iter().enumerate() {
            let order = i32::try_from(index).unwrap_or(i32::MAX);
            if folder.sort_order != order {
                folder.sort_order = order;
                changed.push(folder);
            }
        }

        let message = format!("vault: reorder folder {}", target.name);
        let result = (|| -> Result<(), String> {
            let repository = self.repository()?;
            let vmk = self.unlocked_key.as_ref().map(UnlockedKey::key);
            let mut paths = Vec::with_capacity(changed.len());
            for folder in &changed {
                let path = repository
                    .save_folder(folder, vmk)
                    .map_err(|error| format!("cannot write folder: {error}"))?;
                paths.push(path);
            }
            let git = self.git_repo()?;
            let paths = paths.iter().map(String::as_str).collect::<Vec<_>>();
            commit_vault(&git, &paths, &message)?;
            Ok(())
        })();

        match result.and_then(|()| self.reload_catalog()) {
            Ok(()) => {
                self.refresh_git();
                self.status = StatusMessage::success(format!(
                    "Moved folder '{}' {}",
                    target.name,
                    if up { "up" } else { "down" }
                ));
            }
            Err(error) => {
                self.status = StatusMessage::error(format!("Move failed: {error}"));
            }
        }
    }

    /// Drop `dragged_id` onto `target_id`'s sibling slot (drag and drop).
    ///
    /// Only folders sharing the same `parent_id` reorder: the dragged folder
    /// lands directly before the drop target. `sort_order` is normalized to
    /// `0, 1, 2, …`, every folder whose order changed is saved, and all of them
    /// land in one commit before the catalog is reloaded.
    pub fn reorder_folder_before(&mut self, dragged_id: Uuid, target_id: Uuid) {
        if self.locked {
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        if dragged_id == target_id {
            return;
        }
        let Some(dragged) = self
            .folders
            .iter()
            .find(|folder| folder.id == dragged_id)
            .cloned()
        else {
            self.status = StatusMessage::error("Reorder failed: folder not found");
            return;
        };
        let Some(target) = self
            .folders
            .iter()
            .find(|folder| folder.id == target_id)
            .cloned()
        else {
            self.status = StatusMessage::error("Reorder failed: folder not found");
            return;
        };
        if dragged.parent_id != target.parent_id {
            self.status = StatusMessage::error("Reorder failed: folders must share a parent");
            return;
        }

        let mut siblings = self
            .folders
            .iter()
            .filter(|folder| folder.parent_id == dragged.parent_id)
            .cloned()
            .collect::<Vec<_>>();
        sort_sibling_folders(&mut siblings);
        let Some(from) = siblings.iter().position(|folder| folder.id == dragged_id) else {
            self.status = StatusMessage::error("Reorder failed: folder not found");
            return;
        };
        let Some(to) = siblings.iter().position(|folder| folder.id == target_id) else {
            self.status = StatusMessage::error("Reorder failed: folder not found");
            return;
        };
        let moved = siblings.remove(from);
        // Indices shift left once the dragged folder leaves the list.
        let insert_at = if from < to { to - 1 } else { to };
        siblings.insert(insert_at, moved);

        let mut changed = Vec::new();
        for (index, mut folder) in siblings.into_iter().enumerate() {
            let order = i32::try_from(index).unwrap_or(i32::MAX);
            if folder.sort_order != order {
                folder.sort_order = order;
                changed.push(folder);
            }
        }
        if changed.is_empty() {
            self.status = StatusMessage::warning(format!(
                "Folder '{}' is already before '{}'",
                dragged.name, target.name
            ));
            return;
        }

        let message = "vault: reorder folders";
        let result = (|| -> Result<(), String> {
            let repository = self.repository()?;
            let vmk = self.unlocked_key.as_ref().map(UnlockedKey::key);
            let mut paths = Vec::with_capacity(changed.len());
            for folder in &changed {
                let path = repository
                    .save_folder(folder, vmk)
                    .map_err(|error| format!("cannot write folder: {error}"))?;
                paths.push(path);
            }
            let git = self.git_repo()?;
            let paths = paths.iter().map(String::as_str).collect::<Vec<_>>();
            commit_vault(&git, &paths, message)?;
            Ok(())
        })();

        match result.and_then(|()| self.reload_catalog()) {
            Ok(()) => {
                self.refresh_git();
                self.status = StatusMessage::success(format!(
                    "Moved folder '{}' before '{}'",
                    dragged.name, target.name
                ));
            }
            Err(error) => {
                self.status = StatusMessage::error(format!("Reorder failed: {error}"));
            }
        }
    }

    /// Move `folder_id` under `new_parent_id` (`None` = vault root) and
    /// commit the move.
    ///
    /// The folder lands after the destination's existing children. Moving a
    /// folder into itself or one of its subfolders, or into a parent that
    /// already has a sibling with the same name (case-insensitive), is
    /// rejected without touching the vault on disk.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is locked, either folder
    /// is unknown, the move would create a cycle or a duplicate sibling name,
    /// or the write or commit fails.
    pub fn reparent_folder(
        &mut self,
        folder_id: Uuid,
        new_parent_id: Option<Uuid>,
    ) -> Result<(), String> {
        if self.locked {
            return Err("Unlock the vault before moving folders".to_owned());
        }
        let Some(folder) = self
            .folders
            .iter()
            .find(|folder| folder.id == folder_id)
            .cloned()
        else {
            return Err("Folder not found".to_owned());
        };
        if folder.parent_id == new_parent_id {
            return Ok(());
        }
        if let Some(target_parent) = new_parent_id {
            if !self.folders.iter().any(|folder| folder.id == target_parent) {
                return Err("Target folder not found".to_owned());
            }
            // Walk the target's ancestor chain: landing on the dragged folder
            // itself (or inside one of its own subtrees) would create a cycle.
            let mut visited = BTreeSet::new();
            let mut cursor = Some(target_parent);
            while let Some(id) = cursor {
                if id == folder_id {
                    return Err(
                        "Cannot move a folder into itself or one of its subfolders".to_owned()
                    );
                }
                if !visited.insert(id) {
                    break;
                }
                cursor = self
                    .folders
                    .iter()
                    .find(|folder| folder.id == id)
                    .and_then(|folder| folder.parent_id);
            }
        }
        if self.folders.iter().any(|candidate| {
            candidate.id != folder_id
                && candidate.parent_id == new_parent_id
                && candidate.name.eq_ignore_ascii_case(&folder.name)
        }) {
            return Err("A folder with that name already exists in the destination".to_owned());
        }
        let next_sort_order = self
            .folders
            .iter()
            .filter(|candidate| candidate.parent_id == new_parent_id)
            .map(|candidate| candidate.sort_order)
            .max()
            .map_or(0, |max| max.saturating_add(1));

        let mut moved = folder.clone();
        moved.parent_id = new_parent_id;
        moved.sort_order = next_sort_order;
        let message = format!("vault: move folder {}", folder.name);
        self.persist_folder(&moved, &message)?;
        if let Some(parent_id) = new_parent_id {
            self.collapsed_folders.remove(&parent_id);
        }
        let destination = new_parent_id
            .and_then(|parent_id| self.folder_name(parent_id))
            .map_or_else(|| "Root".to_owned(), |name| format!("'{name}'"));
        self.status =
            StatusMessage::success(format!("Moved folder '{}' to {destination}", folder.name));
        Ok(())
    }

    /// Ask for confirmation before deleting a folder.
    ///
    /// Subfolders and direct connections are reparented, never deleted, so the
    /// confirmation states how many connections move up one level.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn request_delete_folder(&mut self, id: Uuid) {
        if self.locked {
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        let Some(folder) = self.folders.iter().find(|folder| folder.id == id).cloned() else {
            self.status = StatusMessage::error("Delete failed: folder not found");
            return;
        };
        let affected_connections = self
            .connections
            .iter()
            .filter(|conn| conn.folder_id == Some(id))
            .count();
        self.confirm_dialog = Some(ConfirmDialogState::new(ConfirmAction::DeleteFolder {
            id,
            name: folder.name.clone(),
            affected_connections,
        }));
        self.status = StatusMessage::warning(format!(
            "Confirm delete of folder '{}' — Enter or Delete Folder reparents its contents",
            folder.name
        ));
    }

    /// Delete one folder, reparenting its contents to its own parent.
    pub fn delete_folder(&mut self, id: Uuid) {
        if self.locked {
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        let Some(folder) = self.folders.iter().find(|folder| folder.id == id).cloned() else {
            self.status = StatusMessage::error("Delete failed: folder not found");
            return;
        };

        // Nothing may be orphaned: child subfolders and direct connections
        // both move up to the deleted folder's parent (Root for a top level).
        let destination = folder.parent_id;
        let subfolders = self
            .folders
            .iter()
            .filter(|candidate| candidate.parent_id == Some(id))
            .cloned()
            .collect::<Vec<_>>();
        let connections = self
            .connections
            .iter()
            .filter(|conn| conn.folder_id == Some(id))
            .cloned()
            .collect::<Vec<_>>();
        let moved = connections.len();
        let moved_folders = subfolders.len();
        let deleted = (|| -> Result<(), String> {
            let repository = self.repository()?;
            let vmk = self.unlocked_key.as_ref().map(UnlockedKey::key);
            let mut paths = Vec::with_capacity(connections.len() + subfolders.len() + 1);
            for mut subfolder in subfolders {
                subfolder.parent_id = destination;
                let path = repository
                    .save_folder(&subfolder, vmk)
                    .map_err(|error| format!("cannot reparent subfolder: {error}"))?;
                paths.push(path);
            }
            for mut connection in connections {
                connection.folder_id = destination;
                let path = repository
                    .save_connection(&connection, vmk)
                    .map_err(|error| format!("cannot move connection up a level: {error}"))?;
                paths.push(path);
            }
            if let Some(path) = repository
                .delete_folder(id)
                .map_err(|error| format!("cannot delete folder: {error}"))?
            {
                paths.push(path);
            }
            if !paths.is_empty() {
                let git = self.git_repo()?;
                let paths = paths.iter().map(String::as_str).collect::<Vec<_>>();
                commit_vault(
                    &git,
                    &paths,
                    &format!("vault: remove folder {}", folder.name),
                )?;
            }
            Ok(())
        })();

        match deleted.and_then(|()| self.reload_catalog()) {
            Ok(()) => {
                if self.folder_filter == Some(id) {
                    self.folder_filter = None;
                }
                self.collapsed_folders.remove(&id);
                if self.new_folder_parent_id == Some(id) {
                    self.new_folder_parent_id = None;
                    self.new_folder_input = None;
                }
                self.refresh_git();
                self.sync_selection();
                let destination_name = destination
                    .and_then(|parent| self.folder_name(parent))
                    .map(str::to_owned);
                let destination = match destination_name {
                    Some(name) => format!("'{name}'"),
                    None => "Root".to_owned(),
                };
                self.status = StatusMessage::success(format!(
                    "Removed folder '{}' — moved {moved} connection(s) and {moved_folders} subfolder(s) to {destination}",
                    folder.name
                ));
            }
            Err(error) => {
                self.status = StatusMessage::error(format!("Delete failed: {error}"));
            }
        }
    }

    /// Switch inspector tab.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_inspector_tab(&mut self, tab: InspectorTab) {
        self.inspector_tab = tab;
    }

    /// Accept the open confirmation modal and run its destructive action.
    pub fn confirm_pending_action(&mut self) {
        let Some(dialog) = self.confirm_dialog.take() else {
            return;
        };
        match dialog.action {
            ConfirmAction::DeleteConnection { id, .. } => self.delete_connection(id),
            ConfirmAction::DeleteFolder { id, .. } => self.delete_folder(id),
            ConfirmAction::DeleteVaultIdentity { id, .. } => self.delete_identity(id),
            ConfirmAction::DeletePersonalIdentity { id, .. } => self.delete_personal_identity(id),
            ConfirmAction::RevertCommit { hash, .. } => self.confirm_revert_commit(&hash),
        }
    }

    /// Dismiss the confirmation modal without touching the vault or Git.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn cancel_confirm_dialog(&mut self) {
        if self.confirm_dialog.take().is_some() {
            self.status = StatusMessage::idle("Cancelled — nothing was changed");
        }
    }

    /// True while a modal dialog owns the keyboard.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn dialog_open(&self) -> bool {
        self.confirm_dialog.is_some()
            || self.connection_form.is_some()
            || self.unlock_dialog.is_some()
            || self.vault_create.is_some()
            || self.vault_clone.is_some()
            || self.show_identities_modal
    }

    /// True while a text input owns the keyboard.
    ///
    /// The caret timer only blinks while this holds, so an idle workspace
    /// costs no repaints.
    #[must_use]
    #[allow(dead_code)]
    pub fn text_input_active(&self) -> bool {
        self.dialog_open()
            || self.search_focused
            || self.new_folder_input.is_some()
            || self.filename_template_editor.is_some()
            || self.settings_editor_active()
    }

    /// Open the add-connection modal, pre-scoped to the selected folder.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_add_connection(&mut self) {
        if self.locked {
            self.open_unlock_dialog();
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        let mut form = ConnectionFormState::new_add(self.folder_filter);
        form.secret_picker = SecretPickerState::new(SecretPickerState::scheme_for(
            self.settings.password_manager,
        ));
        self.connection_form = Some(form);
        self.key_picker_open = false;
        self.status =
            StatusMessage::idle("New connection — Enter saves, Esc cancels, Tab moves focus");
    }

    /// Open the edit modal for the selected connection.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_edit_connection(&mut self) {
        if self.locked {
            self.open_unlock_dialog();
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        let Some(connection) = self.selected_connection().cloned() else {
            self.status = StatusMessage::error("Edit failed: no vault connection selected");
            return;
        };
        let mut form = ConnectionFormState::new_edit(&connection);
        form.secret_picker = SecretPickerState::from_secret_ref(
            SecretPickerState::scheme_for(self.settings.password_manager),
            &form.secret_ref,
        );
        self.connection_form = Some(form);
        self.key_picker_open = false;
        self.status = StatusMessage::idle(format!(
            "Editing '{}' — Enter saves, Esc cancels",
            connection.name
        ));
    }

    /// Close the add/edit modal without writing anything.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn cancel_connection_form(&mut self) {
        self.connection_form = None;
        self.key_picker_open = false;
        self.status = StatusMessage::idle("Connection edit cancelled");
    }

    /// Focus one form field (click or programmatic focus).
    #[allow(dead_code)]
    pub fn focus_form_field(&mut self, field: FormField) {
        if let Some(form) = self.connection_form.as_mut() {
            form.focus_field(field);
        }
    }

    /// Choose the form protocol, which follows its default port.
    #[allow(dead_code)]
    pub fn set_form_protocol(&mut self, protocol: ProtocolKind) {
        if let Some(form) = self.connection_form.as_mut() {
            form.active_field = FormField::Protocol;
            form.error = None;
            form.set_protocol(protocol);
        }
    }

    /// Choose the form folder (`None` = Root).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_form_folder(&mut self, folder_id: Option<Uuid>) {
        if let Some(form) = self.connection_form.as_mut() {
            form.active_field = FormField::Folder;
            form.folder_id = folder_id;
        }
    }

    /// Invert the form's session-logging switch.
    #[allow(dead_code)]
    pub fn toggle_form_logging(&mut self) {
        if let Some(form) = self.connection_form.as_mut() {
            form.active_field = FormField::Logging;
            form.logging_enabled = !form.logging_enabled;
        }
    }

    /// Toggle the inline secret picker, prefilling it from the current
    /// reference whenever it opens.
    #[allow(dead_code)]
    pub fn toggle_secret_picker(&mut self) {
        if self
            .connection_form
            .as_ref()
            .is_some_and(|form| form.secret_picker.open)
        {
            self.close_secret_picker();
        } else {
            self.open_secret_picker();
        }
    }

    /// Open the inline secret picker, prefilled from the current reference.
    ///
    /// Opening lists the references already stored in this vault; `Refresh`
    /// also queries the provider's live catalog.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_secret_picker(&mut self) {
        let Some(secret_ref) = self
            .connection_form
            .as_ref()
            .map(|form| form.secret_ref.clone())
        else {
            return;
        };
        let scheme = SecretPickerState::scheme_for(self.settings.password_manager);
        let mut picker = SecretPickerState::from_secret_ref(scheme, &secret_ref);
        picker.items = self.vault_secret_picker_items(&picker.provider_scheme);
        picker.open = true;
        if let Some(form) = self.connection_form.as_mut() {
            form.secret_picker = picker;
        }
        self.status = StatusMessage::idle("Secret picker — Esc closes, Enter uses the reference");
    }

    /// Close the inline secret picker without touching the reference.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn close_secret_picker(&mut self) {
        if let Some(form) = self.connection_form.as_mut() {
            form.secret_picker.open = false;
        }
    }

    /// Choose a provider pill and list that provider's items into the picker.
    ///
    /// The live catalog is never listed here: callers follow this with
    /// [`Self::begin_secret_picker_load`] and drive the actual listing on a
    /// background thread so the modal never freezes.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_secret_picker_scheme(&mut self, scheme: &str) {
        if let Some(form) = self.connection_form.as_mut() {
            form.secret_picker.set_scheme(scheme);
        }
    }

    /// Focus one input of the secret picker.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn focus_secret_picker_input(&mut self, input: SecretPickerInput) {
        if let Some(form) = self.connection_form.as_mut() {
            form.secret_picker.focus_input(input);
        }
    }

    /// Choose the attribute pill written into the reference URI.
    #[allow(dead_code)]
    pub fn set_secret_picker_attribute(&mut self, kind: SecretAttributeKind) {
        if let Some(form) = self.connection_form.as_mut() {
            form.secret_picker.attribute_kind = kind;
            form.secret_picker.active_input = if kind == SecretAttributeKind::Custom {
                SecretPickerInput::CustomAttribute
            } else {
                SecretPickerInput::ItemName
            };
        }
    }

    /// Fill the picker fields from one discovered item.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn apply_secret_picker_item(&mut self, item: &SecretPickerItem) {
        if let Some(form) = self.connection_form.as_mut() {
            form.secret_picker.apply_item(item);
        }
    }

    /// Start a live picker load, returning the scheme and generation a
    /// background thread must finish.
    ///
    /// The vault's stored references are listed immediately so the picker is
    /// never blank, then `Some((scheme, generation))` asks the caller to fetch
    /// the provider's live catalog and hand it to
    /// [`Self::finish_secret_picker_load`]. Schemes without a listing CLI
    /// finish synchronously and return `None`.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn begin_secret_picker_load(&mut self) -> Option<(String, u64)> {
        let scheme = {
            let form = self.connection_form.as_ref()?;
            if !form.secret_picker.open {
                return None;
            }
            form.secret_picker.provider_scheme.clone()
        };
        let fallback = self.vault_secret_picker_items(&scheme);

        let form = self.connection_form.as_mut()?;
        let picker = &mut form.secret_picker;
        picker.loading = true;
        picker.status_note = None;
        picker.load_generation = picker.load_generation.wrapping_add(1);
        picker.items = fallback;
        let generation = picker.load_generation;
        if has_live_secret_catalog(&scheme) {
            Some((scheme, generation))
        } else {
            picker.loading = false;
            None
        }
    }

    /// Apply a background catalog result, discarding results whose picker was
    /// closed, switched provider, or superseded by a newer load.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn finish_secret_picker_load(
        &mut self,
        scheme: &str,
        generation: u64,
        result: Result<Vec<SecretCatalogItem>, CoreError>,
    ) {
        let current = {
            let Some(form) = self.connection_form.as_ref() else {
                return;
            };
            let picker = &form.secret_picker;
            (
                picker.open,
                picker.provider_scheme.clone(),
                picker.load_generation,
            )
        };
        let (open, current_scheme, current_generation) = current;
        if !open || current_scheme != scheme || current_generation != generation {
            return;
        }

        let (live_items, note) = match result {
            Ok(catalog) => (
                catalog
                    .into_iter()
                    .map(picker_item_from_catalog)
                    .collect::<Vec<_>>(),
                None,
            ),
            Err(error) => (
                Vec::new(),
                Some(format!(
                    "Could not list live items ({error}) — you can still type a name manually"
                )),
            ),
        };
        let items = self.merge_secret_picker_items(scheme, live_items);
        let count = items.len();

        let Some(form) = self.connection_form.as_mut() else {
            return;
        };
        form.secret_picker.loading = false;
        form.secret_picker.items = items;
        form.secret_picker.status_note = note.clone();

        self.status = match note {
            Some(note) => StatusMessage::warning(note),
            None => StatusMessage::idle(format!("Secret picker — {count} item(s) for {scheme}")),
        };
    }

    /// Merge the provider's live catalog ahead of this vault's stored
    /// references, collapsing duplicates and sorting by reference.
    #[cfg_attr(not(test), allow(dead_code))]
    fn merge_secret_picker_items(
        &self,
        scheme: &str,
        live: Vec<SecretPickerItem>,
    ) -> Vec<SecretPickerItem> {
        let mut items = live;
        // Live catalog entries come first so the dedupe below keeps the clean
        // parsed item instead of a stored reference with an attribute suffix.
        items.extend(self.vault_secret_picker_items(scheme));
        let mut seen: BTreeSet<(String, Option<String>, String)> = BTreeSet::new();
        items.retain(|item| seen.insert(picker_item_key(item)));
        items.sort_by(|a, b| a.reference_base.cmp(&b.reference_base));
        items
    }

    /// References in this vault stored with `scheme`, offered as picker items.
    #[cfg_attr(not(test), allow(dead_code))]
    fn vault_secret_picker_items(&self, scheme: &str) -> Vec<SecretPickerItem> {
        self.connections
            .iter()
            .filter_map(|connection| connection.secret_ref.as_ref())
            .filter(|reference| reference.scheme() == scheme)
            .filter_map(SecretPickerItem::from_reference)
            .collect()
    }

    /// Write the picker's live URI into the secret-ref field and close it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn apply_secret_picker(&mut self) {
        let Some(form) = self.connection_form.as_mut() else {
            return;
        };
        let Some(uri) = form.secret_picker.build_uri() else {
            form.error = Some("Pick a secret name first — the reference is incomplete".to_owned());
            return;
        };
        form.secret_ref = uri.clone();
        form.active_field = FormField::SecretRef;
        form.secret_picker.open = false;
        form.error = None;
        self.status = StatusMessage::idle(format!("Secret reference set to {uri}"));
    }

    /// Toggle the inline SSH identity-file list, scanning `~/.ssh` on open.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn toggle_key_picker(&mut self) {
        if self.key_picker_open {
            self.key_picker_open = false;
            return;
        }
        self.local_ssh_keys = discover_local_ssh_keys();
        self.key_picker_open = true;
        self.status = if self.local_ssh_keys.is_empty() {
            StatusMessage::warning("No SSH private keys found under ~/.ssh — type the path instead")
        } else {
            StatusMessage::idle("Pick an SSH private key from ~/.ssh")
        };
    }

    /// Fill the identity-file field from the key picker and close it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn pick_identity_file(&mut self, key: &str) {
        if let Some(form) = self.connection_form.as_mut() {
            form.identity_file = key.to_owned();
            form.active_field = FormField::IdentityFile;
            form.error = None;
        }
        self.key_picker_open = false;
        self.status = StatusMessage::idle(format!("Identity file set to {key}"));
    }

    /// Insert clipboard text into the focused dialog input.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn dialog_paste(&mut self, text: &str) {
        let cleaned = text
            .chars()
            .filter(|ch| !matches!(ch, '\r' | '\n'))
            .collect::<String>();
        if cleaned.is_empty() {
            return;
        }
        if let Some(form) = self.connection_form.as_mut() {
            if form.secret_picker.open {
                form.secret_picker.insert_str(&cleaned);
            } else {
                form.paste(&cleaned);
            }
        } else if let Some(dialog) = self.unlock_dialog.as_mut() {
            dialog.push_str(&cleaned);
        } else if let Some(form) = self.vault_create.as_mut() {
            form.insert_str(&cleaned);
        } else if let Some(form) = self.vault_clone.as_mut() {
            form.insert_str(&cleaned);
        } else if let Some(form) = self.personal_identity_form.as_mut() {
            form.insert_str(&cleaned);
        } else if let Some(form) = self.identity_form.as_mut() {
            form.insert_str(&cleaned);
        } else if let Some(editor) = self.identity_override.as_mut() {
            editor.insert_str(&cleaned);
        }
    }

    /// Clear the focused dialog input (`Ctrl+U` / `Ctrl+Backspace`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn dialog_clear_active_field(&mut self) {
        if let Some(form) = self.connection_form.as_mut() {
            if form.secret_picker.open {
                form.secret_picker.clear_active();
            } else {
                form.clear_active_field();
            }
        } else if let Some(dialog) = self.unlock_dialog.as_mut() {
            dialog.clear();
        } else if let Some(form) = self.vault_create.as_mut() {
            form.clear_active_field();
        } else if let Some(form) = self.vault_clone.as_mut() {
            form.clear_active_field();
        } else if let Some(form) = self.personal_identity_form.as_mut() {
            form.clear_active_field();
        } else if let Some(form) = self.identity_form.as_mut() {
            form.clear_active_field();
        } else if let Some(editor) = self.identity_override.as_mut() {
            editor.clear_active_field();
        }
    }

    /// Delete the word before the cursor of the focused dialog input.
    #[allow(dead_code)]
    pub fn dialog_delete_word_back(&mut self) {
        if self
            .connection_form
            .as_ref()
            .is_some_and(|form| form.secret_picker.open)
        {
            if let Some(form) = self.connection_form.as_mut() {
                form.secret_picker.delete_word_back();
            }
        } else if let Some(form) = self.connection_form.as_mut() {
            form.delete_word_back();
        } else if self.unlock_dialog.is_some() {
            // The unlock prompt has no cursor: Ctrl+Backspace keeps its old
            // whole-buffer behaviour.
            self.dialog_clear_active_field();
        } else if let Some(form) = self.vault_create.as_mut() {
            form.delete_word_back();
        } else if let Some(form) = self.vault_clone.as_mut() {
            form.delete_word_back();
        } else if let Some(form) = self.personal_identity_form.as_mut() {
            form.delete_word_back();
        } else if let Some(form) = self.identity_form.as_mut() {
            form.delete_word_back();
        } else if let Some(editor) = self.identity_override.as_mut() {
            editor.delete_word_back();
        }
    }

    /// Delete the word before the cursor of the focused Settings editor.
    #[allow(dead_code)]
    pub fn settings_editor_delete_word_back(&mut self) {
        if let Some(form) = self.identity_form.as_mut() {
            form.delete_word_back();
        } else if let Some(editor) = self.identity_override.as_mut() {
            editor.delete_word_back();
        } else if let Some(input) = self.git_remote_input.as_mut() {
            let mut cursor = input.len();
            delete_word_back(input, &mut cursor);
        } else if self.transfer_input_active {
            let mut cursor = self.transfer_path_input.len();
            delete_word_back(&mut self.transfer_path_input, &mut cursor);
        } else {
            self.encryption.delete_word_back();
        }
    }

    /// Delete the word before the cursor of the filename-template input.
    #[allow(dead_code)]
    pub fn filename_template_delete_word_back(&mut self) {
        if let Some(buffer) = self.filename_template_editor.as_mut() {
            let mut cursor = buffer.len();
            delete_word_back(buffer, &mut cursor);
        }
    }

    /// Validate the open form, write it through the vault repository, commit
    /// it to Git, then select the saved connection and close the modal.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn save_connection_form(&mut self) {
        let Some(form) = self.connection_form.clone() else {
            return;
        };
        let existing = form
            .editing_id
            .and_then(|id| self.connections.iter().find(|conn| conn.id == id))
            .cloned();
        let connection = match form.to_connection(existing.as_ref()) {
            Ok(connection) => connection,
            Err(error) => {
                self.form_error(error);
                return;
            }
        };
        let message = if form.is_edit() {
            format!("vault: update {}", connection.name)
        } else {
            format!("vault: add {}", connection.name)
        };

        match self.persist_connection(&connection, &message) {
            Ok(_) => {
                self.connection_form = None;
                self.key_picker_open = false;
                self.selected = Some(connection.id);
                self.selected_discovered = None;
                self.show_discovered_folder = false;
                self.inspector_tab = InspectorTab::Details;
                self.refresh_selected_connection_git();
                self.status = StatusMessage::success(format!(
                    "Saved '{}' to the vault and committed it to Git",
                    connection.name
                ));
            }
            Err(error) => self.form_error(error),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn form_error(&mut self, error: String) {
        if let Some(form) = self.connection_form.as_mut() {
            form.error = Some(error.clone());
        }
        self.status = StatusMessage::error(format!("Save failed: {error}"));
    }

    /// Choose the connection form's auth method; shared identity keeps a binding.
    #[allow(dead_code)]
    pub fn set_form_auth_method(&mut self, method: Option<AuthMethod>) {
        if let Some(form) = self.connection_form.as_mut() {
            form.active_field = FormField::AuthMethod;
            form.error = None;
            form.set_auth_method(method);
        }
    }

    /// Bind one shared identity to the connection being edited.
    #[allow(dead_code)]
    pub fn set_form_identity(&mut self, identity_id: Uuid) {
        if let Some(form) = self.connection_form.as_mut() {
            form.active_field = FormField::Identity;
            form.error = None;
            form.set_identity(identity_id);
        }
    }

    /// Left/right arrows on a non-text form row.
    #[cfg_attr(not(test), allow(dead_code))]
    fn form_adjust(&mut self, forward: bool) {
        let identity_ids = self
            .identities
            .iter()
            .chain(self.personal_identities.iter())
            .map(|identity| identity.id)
            .collect::<Vec<_>>();
        let folders = self
            .folders
            .iter()
            .map(|folder| folder.id)
            .collect::<Vec<_>>();
        let Some(form) = self.connection_form.as_mut() else {
            return;
        };
        match form.active_field {
            FormField::Identity => form.cycle_identity(forward, &identity_ids),
            _ => form.adjust(forward, &folders),
        }
    }

    /// Identity with `id`, if the catalog holds it.
    #[must_use]
    pub fn identity(&self, id: Uuid) -> Option<&IdentityEntry> {
        self.identities.iter().find(|identity| identity.id == id)
    }

    /// Name of an identity, for pills and inspector rows.
    #[must_use]
    pub fn identity_name(&self, id: Uuid) -> Option<&str> {
        self.identity(id).map(|identity| identity.name.as_str())
    }

    /// True when this user holds private bindings for `id` in the overlay.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn has_identity_override(&self, id: Uuid) -> bool {
        self.overlay.identity_overrides.contains_key(&id)
    }

    /// Open the workspace Identities modal (sidebar and connection modal).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_identities_modal(&mut self) {
        self.connection_form = None;
        self.key_picker_open = false;
        self.show_settings = false;
        self.filename_template_editor = None;
        self.git_remote_input = None;
        self.encryption.reset();
        self.vault_create = None;
        self.vault_clone = None;
        self.show_identities_modal = true;
        self.status =
            StatusMessage::idle("Identities — Esc closes; personal identities never enter Git");
    }

    /// Close the Identities modal and clear every open inline editor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn close_identities_modal(&mut self) {
        self.show_identities_modal = false;
        self.identity_form = None;
        self.personal_identity_form = None;
        self.identity_override = None;
        self.status = StatusMessage::idle("Identities closed");
    }

    /// Switch the Identities modal tab, dismissing any open editor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_identities_tab(&mut self, tab: IdentitiesTab) {
        self.identities_tab = tab;
        self.identity_form = None;
        self.personal_identity_form = None;
        self.identity_override = None;
        self.status = StatusMessage::idle(tab.label(&self.active_vault.name));
    }

    /// Sidebar label with both personal and active-vault identity counts.
    #[must_use]
    pub fn identities_summary(&self) -> String {
        format!(
            "Identities · {} personal · {} vault",
            self.personal_identities.len(),
            self.identities.len()
        )
    }

    /// This user's reusable identity with `id`, if any.
    #[must_use]
    pub fn personal_identity(&self, id: Uuid) -> Option<&IdentityEntry> {
        self.personal_identities
            .iter()
            .find(|identity| identity.id == id)
    }

    /// Resolve one active-vault identity with this user's overlay and personal
    /// links applied, for the Identities modal's status badges.
    #[must_use]
    pub fn resolved_identity(&self, id: Uuid) -> Option<ResolvedIdentity> {
        self.identity(id).map(|identity| {
            resolve_identity_with_personal(identity, &self.overlay, &self.personal_identities)
        })
    }

    /// Open the inline editor for a new personal identity.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_personal_identity_form_add(&mut self) {
        self.identity_form = None;
        self.personal_identity_form = Some(IdentityFormState::new_add());
        self.status = StatusMessage::idle(
            "New personal identity — stored locally (0600), never pushed to Git",
        );
    }

    /// Open the inline editor for an existing personal identity.
    #[allow(dead_code)]
    pub fn open_personal_identity_form_edit(&mut self, id: Uuid) {
        let Some(identity) = self.personal_identity(id).cloned() else {
            self.status = StatusMessage::error("Edit failed: personal identity not found");
            return;
        };
        self.identity_form = None;
        self.personal_identity_form = Some(IdentityFormState::new_edit(
            &identity,
            identity.username.as_ref(),
            identity.secret_ref.as_ref(),
            identity.identity_file.as_ref(),
            identity.custom_fields.clone(),
        ));
        self.status = StatusMessage::idle(format!(
            "Editing personal identity '{}' — Enter saves, Esc cancels",
            identity.name
        ));
    }

    /// Close the personal-identity editor without writing anything.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn cancel_personal_identity_form(&mut self) {
        self.personal_identity_form = None;
        self.status = StatusMessage::idle("Personal identity edit cancelled");
    }

    /// Focus one row of the personal-identity editor.
    #[allow(dead_code)]
    pub fn focus_personal_identity_field(&mut self, field: IdentityFormField) {
        if let Some(form) = self.personal_identity_form.as_mut() {
            form.focus_field(field);
        }
    }

    /// Choose a personal-identity editor auth-method pill.
    #[allow(dead_code)]
    pub fn set_personal_identity_form_auth_method(
        &mut self,
        method: pylora_core::IdentityAuthMethod,
    ) {
        if let Some(form) = self.personal_identity_form.as_mut() {
            form.active_field = IdentityFormField::AuthMethod;
            form.auth_method = method;
            form.error = None;
        }
    }

    /// Validate the personal-identity editor and write it to the 0600 store.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn save_personal_identity_form(&mut self) {
        let Some(form) = self.personal_identity_form.clone() else {
            return;
        };
        let existing = form
            .editing_id
            .and_then(|id| self.personal_identity(id))
            .cloned();
        let identity = match form.to_identity(existing.as_ref()) {
            Ok(identity) => identity,
            Err(error) => {
                if let Some(form) = self.personal_identity_form.as_mut() {
                    form.error = Some(error.clone());
                }
                self.status = StatusMessage::error(format!("Save failed: {error}"));
                return;
            }
        };
        let Some(store) = self.personal_identity_store.clone() else {
            self.status =
                StatusMessage::error("Cannot save: no personal identity store is configured");
            return;
        };
        match store.upsert(identity.clone()) {
            Ok(identities) => {
                self.personal_identities = identities;
                self.personal_identity_form = None;
                self.status = StatusMessage::success(format!(
                    "Saved personal identity '{}' — local 0600 file, never in Git",
                    identity.name
                ));
            }
            Err(error) => {
                if let Some(form) = self.personal_identity_form.as_mut() {
                    form.error = Some(error.to_string());
                }
                self.status = StatusMessage::error(format!("Save failed: {error}"));
            }
        }
    }

    /// Ask for confirmation before deleting one personal identity.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn request_delete_personal_identity(&mut self, id: Uuid) {
        let Some(name) = self
            .personal_identity(id)
            .map(|identity| identity.name.clone())
        else {
            self.status = StatusMessage::error("Delete failed: personal identity not found");
            return;
        };
        self.confirm_dialog = Some(ConfirmDialogState::new(
            ConfirmAction::DeletePersonalIdentity {
                id,
                name: name.clone(),
            },
        ));
        self.status = StatusMessage::warning(format!(
            "Confirm delete of '{name}' — this only touches your local identity file, never Git"
        ));
    }

    /// Delete one personal identity from its 0600 store (never from Git).
    pub fn delete_personal_identity(&mut self, id: Uuid) {
        let Some(name) = self
            .personal_identity(id)
            .map(|identity| identity.name.clone())
        else {
            self.status = StatusMessage::error("Delete failed: personal identity not found");
            return;
        };
        let Some(store) = self.personal_identity_store.clone() else {
            self.status =
                StatusMessage::error("Delete failed: no personal identity store is configured");
            return;
        };
        match store.delete(id) {
            Ok(identities) => {
                self.personal_identities = identities;
                if self
                    .personal_identity_form
                    .as_ref()
                    .is_some_and(|form| form.editing_id == Some(id))
                {
                    self.personal_identity_form = None;
                }
                self.status = StatusMessage::success(format!(
                    "Removed personal identity '{name}' from your local file — Git untouched"
                ));
            }
            Err(error) => {
                self.status = StatusMessage::error(format!("Delete failed: {error}"));
            }
        }
    }

    /// Link (or unlink) a vault identity to one of this user's personal ones.
    ///
    /// Only [`LocalOverlay`] is written: the vault file, Git index and shared
    /// repository never see the personal identity id or its bindings.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn link_vault_identity_to_personal(&mut self, vault_id: Uuid, personal_id: Option<Uuid>) {
        let Some(identity) = self.identity(vault_id).cloned() else {
            self.status = StatusMessage::error("Link failed: vault identity not found");
            return;
        };
        if let Some(personal_id) = personal_id
            && self.personal_identity(personal_id).is_none()
        {
            self.status = StatusMessage::error("Link failed: personal identity not found");
            return;
        }
        let personal_name = personal_id
            .and_then(|id| self.personal_identity(id))
            .map(|identity| identity.name.clone());

        let existing = self
            .overlay
            .identity_overrides
            .get(&vault_id)
            .cloned()
            .unwrap_or_default();
        let override_entry = IdentityLocalOverride {
            linked_personal_identity_id: personal_id,
            username: existing.username,
            secret_ref: existing.secret_ref,
            identity_file: existing.identity_file,
            custom_fields: existing.custom_fields,
        };
        let empty = override_entry.username.is_none()
            && override_entry.secret_ref.is_none()
            && override_entry.identity_file.is_none()
            && override_entry.custom_fields.is_empty();
        if personal_id.is_none() && empty {
            self.overlay.identity_overrides.remove(&vault_id);
        } else {
            self.overlay
                .identity_overrides
                .insert(vault_id, override_entry);
        }

        match self.persist_overlay() {
            Ok(()) => {
                // Deliberately no bulk approval here: binding a personal
                // identity must not silently approve its secret for every
                // host referencing this vault identity. Each host requires
                // explicit per-host approval on first launch.
                self.status = StatusMessage::success(match personal_name {
                    Some(name) => format!(
                        "Linked '{}' → '{name}' in your local overlay only (never in Git)",
                        identity.name
                    ),
                    None => format!(
                        "Cleared the personal link for '{}' — nothing was written to Git",
                        identity.name
                    ),
                });
            }
            Err(error) => {
                self.status = StatusMessage::error(format!("Link failed: {error}"));
            }
        }
    }

    /// Open the inline editor for a new shared identity.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_identity_form_add(&mut self) {
        if self.locked {
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        self.identity_override = None;
        self.personal_identity_form = None;
        self.identity_form = Some(IdentityFormState::new_add());
        self.status =
            StatusMessage::idle("New identity — Enter saves, Esc cancels, Tab moves focus");
    }

    /// Open the inline editor for an existing identity.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_identity_form_edit(&mut self, id: Uuid) {
        if self.locked {
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        let Some(identity) = self.identity(id).cloned() else {
            self.status = StatusMessage::error("Edit failed: identity not found");
            return;
        };
        // Editing a vault identity only ever touches the Git-tracked fields.
        // Merging this user's overlay or linked personal identity here would
        // write Bob's private bindings into the team-visible vault file.
        let form = IdentityFormState::new_edit(
            &identity,
            identity.username.as_ref(),
            identity.secret_ref.as_ref(),
            identity.identity_file.as_ref(),
            identity.custom_fields.clone(),
        );
        self.identity_override = None;
        self.personal_identity_form = None;
        self.identity_form = Some(form);
        self.status = StatusMessage::idle(format!(
            "Editing identity '{}' — Enter saves, Esc cancels",
            identity.name
        ));
    }

    /// Close the identity editor without writing anything.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn cancel_identity_form(&mut self) {
        self.identity_form = None;
        self.status = StatusMessage::idle("Identity edit cancelled");
    }

    /// Choose an identity editor auth-method pill.
    #[allow(dead_code)]
    pub fn set_identity_form_auth_method(&mut self, method: pylora_core::IdentityAuthMethod) {
        if let Some(form) = self.identity_form.as_mut() {
            form.active_field = IdentityFormField::AuthMethod;
            form.auth_method = method;
            form.error = None;
        }
    }

    /// Flip the editor's `Enable Share` switch.
    #[allow(dead_code)]
    pub fn toggle_identity_form_share(&mut self) {
        if let Some(form) = self.identity_form.as_mut() {
            form.active_field = IdentityFormField::Share;
            form.share_bindings = !form.share_bindings;
            form.error = None;
        }
    }

    /// Focus one row of the identity editor.
    #[allow(dead_code)]
    pub fn focus_identity_field(&mut self, field: IdentityFormField) {
        if let Some(form) = self.identity_form.as_mut() {
            form.focus_field(field);
        }
    }

    /// Focus one row of the local-override editor.
    #[allow(dead_code)]
    pub fn focus_identity_override_field(&mut self, field: IdentityFormField) {
        if let Some(editor) = self.identity_override.as_mut() {
            editor.focus_field(field);
        }
    }

    /// Validate the identity editor, write it, and commit it to Git.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn save_identity_form(&mut self) {
        if self.locked {
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        let Some(form) = self.identity_form.clone() else {
            return;
        };
        let existing = form.editing_id.and_then(|id| self.identity(id)).cloned();
        let identity = match form.to_identity(existing.as_ref()) {
            Ok(identity) => identity,
            Err(error) => {
                self.identity_form_error(error);
                return;
            }
        };
        let message = if form.is_edit() {
            format!("vault: update identity {}", identity.name)
        } else {
            format!("vault: add identity {}", identity.name)
        };

        match self.persist_identity(&identity, &message, form.is_edit()) {
            Ok(()) => {
                self.identity_form = None;
                self.status = StatusMessage::success(format!(
                    "Saved identity '{}'{}",
                    identity.name,
                    if identity.share_bindings {
                        " to the vault and Git"
                    } else {
                        " — bindings kept in your local overlay only"
                    }
                ));
            }
            Err(error) => self.identity_form_error(error),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn identity_form_error(&mut self, error: String) {
        if let Some(form) = self.identity_form.as_mut() {
            form.error = Some(error.clone());
        }
        self.status = StatusMessage::error(format!("Save failed: {error}"));
    }

    /// Ask for confirmation before deleting one shared vault identity.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn request_delete_identity(&mut self, id: Uuid) {
        if self.locked {
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        let Some(name) = self.identity_name(id).map(str::to_owned) else {
            self.status = StatusMessage::error("Delete failed: identity not found");
            return;
        };
        self.confirm_dialog = Some(ConfirmDialogState::new(
            ConfirmAction::DeleteVaultIdentity {
                id,
                name: name.clone(),
            },
        ));
        self.status = StatusMessage::warning(format!(
            "Confirm delete of '{name}' — Enter or Delete Identity removes it from the vault"
        ));
    }

    /// Delete one identity, its file, and this user's private bindings.
    pub fn delete_identity(&mut self, id: Uuid) {
        if self.locked {
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        let Some(name) = self.identity_name(id).map(str::to_owned) else {
            self.status = StatusMessage::error("Delete failed: identity not found");
            return;
        };

        let deleted = (|| -> Result<(), String> {
            let repository = self.repository()?;
            let path = repository
                .delete_identity(id)
                .map_err(|error| format!("cannot delete identity: {error}"))?;
            if let Some(path) = path.as_deref() {
                let git = self.git_repo()?;
                commit_vault(&git, &[path], &format!("vault: remove identity {name}"))?;
            }
            if self.overlay.identity_overrides.remove(&id).is_some() {
                self.persist_overlay()?;
            }
            Ok(())
        })();

        match deleted.and_then(|()| self.reload_catalog()) {
            Ok(()) => {
                if self
                    .identity_form
                    .as_ref()
                    .is_some_and(|form| form.editing_id == Some(id))
                {
                    self.identity_form = None;
                }
                if self
                    .identity_override
                    .as_ref()
                    .is_some_and(|editor| editor.identity_id == id)
                {
                    self.identity_override = None;
                }
                self.refresh_git();
                self.status = StatusMessage::success(format!(
                    "Removed identity '{name}' from the vault and committed it to Git"
                ));
            }
            Err(error) => {
                self.status = StatusMessage::error(format!("Delete failed: {error}"));
            }
        }
    }

    /// Open the inline editor for this user's private identity bindings.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_identity_override(&mut self, id: Uuid) {
        if self.locked {
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        let Some(identity) = self.identity(id).cloned() else {
            self.status = StatusMessage::error("Override failed: identity not found");
            return;
        };
        let resolved = resolve_identity(&identity, &self.overlay);
        self.identity_form = None;
        self.identity_override = Some(IdentityOverrideState::new(
            identity.id,
            identity.name.clone(),
            resolved.username.as_ref(),
            resolved.secret_ref.as_ref(),
            resolved.identity_file.as_ref(),
        ));
        self.status = StatusMessage::idle(format!(
            "Local override for '{}' — saved to your overlay, never to Git",
            identity.name
        ));
    }

    /// Close the local-override editor without writing anything.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn cancel_identity_override(&mut self) {
        self.identity_override = None;
        self.status = StatusMessage::idle("Local identity override cancelled");
    }

    /// Write the local-override editor into this user's overlay file.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn save_identity_override(&mut self) {
        if self.locked {
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        let Some(editor) = self.identity_override.clone() else {
            return;
        };
        let bindings = match editor.to_bindings() {
            Ok(bindings) => bindings,
            Err(error) => {
                if let Some(editor) = self.identity_override.as_mut() {
                    editor.error = Some(error.clone());
                }
                self.status = StatusMessage::error(format!("Save failed: {error}"));
                return;
            }
        };
        // The editor only owns username, secret reference and key path, so any
        // `custom_fields` or personal-identity link this user already bound
        // must survive the save.
        let existing = self.overlay.identity_overrides.get(&editor.identity_id);
        let custom_fields = existing
            .map(|local| local.custom_fields.clone())
            .unwrap_or_default();
        let linked_personal_identity_id =
            existing.and_then(|local| local.linked_personal_identity_id);
        self.overlay.identity_overrides.insert(
            editor.identity_id,
            IdentityLocalOverride {
                linked_personal_identity_id,
                username: bindings.username,
                secret_ref: bindings.secret_ref,
                identity_file: bindings.identity_file,
                custom_fields,
            },
        );
        match self.persist_overlay() {
            Ok(()) => {
                // Deliberately no bulk approval here: saving a local
                // identity override must not silently approve its secret
                // for every host referencing this identity. Each host
                // requires explicit per-host approval on first launch.
                self.identity_override = None;
                self.status = StatusMessage::success(format!(
                    "Local override for '{}' saved to your overlay (never in Git)",
                    editor.name
                ));
            }
            Err(error) => {
                if let Some(editor) = self.identity_override.as_mut() {
                    editor.error = Some(error.clone());
                }
                self.status = StatusMessage::error(format!("Save failed: {error}"));
            }
        }
    }

    /// Drop this user's private bindings for one identity.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn clear_identity_override(&mut self, id: Uuid) {
        let name = self.identity_name(id).unwrap_or("identity").to_owned();
        if self.overlay.identity_overrides.remove(&id).is_none() {
            self.status = StatusMessage::idle(format!("No local override for '{name}'"));
            return;
        }
        match self.persist_overlay() {
            Ok(()) => {
                if self
                    .identity_override
                    .as_ref()
                    .is_some_and(|editor| editor.identity_id == id)
                {
                    self.identity_override = None;
                }
                self.status = StatusMessage::success(format!(
                    "Local override for '{name}' cleared — the shared bindings apply again"
                ));
            }
            Err(error) => {
                self.status = StatusMessage::error(format!("Cannot clear override: {error}"));
            }
        }
    }

    /// Paste clipboard text into the open inline Settings editor.
    #[allow(dead_code)]
    pub fn settings_editor_paste(&mut self, text: &str) {
        let cleaned = text
            .chars()
            .filter(|ch| !matches!(ch, '\r' | '\n'))
            .collect::<String>();
        if cleaned.is_empty() {
            return;
        }
        if let Some(form) = self.identity_form.as_mut() {
            form.insert_str(&cleaned);
        } else if let Some(editor) = self.identity_override.as_mut() {
            editor.insert_str(&cleaned);
        } else if let Some(input) = self.git_remote_input.as_mut() {
            input.push_str(&cleaned);
        } else if self.transfer_input_active {
            self.transfer_path_input.push_str(&cleaned);
        } else {
            self.encryption.insert_str(&cleaned);
        }
    }

    /// Clear the focused inline Settings editor row (`Ctrl+U`).
    #[allow(dead_code)]
    pub fn settings_editor_clear(&mut self) {
        if let Some(form) = self.identity_form.as_mut() {
            form.clear_active_field();
        } else if let Some(editor) = self.identity_override.as_mut() {
            editor.clear_active_field();
        } else if let Some(input) = self.git_remote_input.as_mut() {
            input.clear();
        } else if self.transfer_input_active {
            self.transfer_path_input.clear();
        } else {
            self.encryption.reset();
        }
    }

    /// Route one keystroke to an inline editor inside the Settings popup.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn settings_editor_key(&mut self, key: &str, typed: Option<&str>, shift: bool) {
        if self.identity_form.is_some() {
            self.identity_form_key(key, typed, shift);
        } else if self.identity_override.is_some() {
            self.identity_override_key(key, typed, shift);
        } else if self.git_remote_input.is_some() {
            self.git_remote_key(key, typed);
        } else if self.transfer_input_active {
            self.transfer_input_key(key, typed);
        } else if self.encryption.is_active() {
            self.encryption_key(key, typed);
        }
    }

    /// True while an inline Settings editor owns typing.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn settings_editor_active(&self) -> bool {
        self.identity_form.is_some()
            || self.identity_override.is_some()
            || self.git_remote_input.is_some()
            || self.transfer_input_active
            || self.encryption.is_active()
    }

    /// Start typing a source/destination path for the Import/Export card.
    #[allow(dead_code)]
    pub fn focus_transfer_input(&mut self) {
        self.transfer_input_active = true;
        self.status = StatusMessage::idle(
            "Import/Export path — Enter keeps it, Esc leaves the input, Ctrl+U clears it",
        );
    }

    /// Start editing the active vault's `origin` URL.
    #[allow(dead_code)]
    pub fn start_editing_git_remote(&mut self) {
        let current = self.git_remote_url.clone().unwrap_or_default();
        // Never put credentials from the current URL back into an editable
        // buffer: the display row only ever shows the redacted form.
        self.git_remote_input = Some(if redact_url_credentials(&current) == current {
            current
        } else {
            String::new()
        });
        self.status = StatusMessage::idle(
            "Git remote — Enter saves `origin`, Esc cancels, Ctrl+U clears the input",
        );
    }

    /// Keep the remote input focused when its row is clicked.
    #[allow(dead_code)]
    pub fn focus_git_remote(&mut self) {
        if self.git_remote_input.is_none() {
            self.start_editing_git_remote();
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn transfer_input_key(&mut self, key: &str, typed: Option<&str>) {
        match key {
            "escape" => {
                self.transfer_input_active = false;
                self.status = StatusMessage::idle("Import/Export path edit cancelled");
                return;
            }
            "enter" => return, // Four explicit buttons, so Enter never acts here.
            _ => {}
        }
        match key {
            "backspace" => {
                self.transfer_path_input.pop();
            }
            _ => {
                if let Some(text) = typed {
                    self.transfer_path_input.push_str(text);
                }
            }
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn git_remote_key(&mut self, key: &str, typed: Option<&str>) {
        match key {
            "enter" => {
                self.save_git_remote();
                return;
            }
            "escape" => {
                self.cancel_git_remote();
                return;
            }
            _ => {}
        }
        let Some(input) = self.git_remote_input.as_mut() else {
            return;
        };
        match key {
            "backspace" => {
                input.pop();
            }
            _ => {
                if let Some(text) = typed {
                    input.push_str(text);
                }
            }
        }
    }

    /// Point `origin` at the typed URL (never echoed with credentials).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn save_git_remote(&mut self) {
        let Some(input) = self.git_remote_input.clone() else {
            return;
        };
        let url = input.trim().to_owned();
        if url.is_empty() {
            self.status = StatusMessage::error("Git remote URL must not be empty");
            return;
        }
        let result = self.git_repo().and_then(|git| {
            git.set_remote(GIT_REMOTE, &url)
                .map_err(|error| error.to_string())
        });
        match result {
            Ok(()) => {
                self.git_remote_url = Some(url.clone());
                self.git_remote_input = None;
                self.status = StatusMessage::success(format!(
                    "Git remote origin set to {}",
                    redact_url_credentials(&url)
                ));
            }
            Err(error) => {
                self.status = StatusMessage::error(format!(
                    "Cannot save Git remote: {}",
                    redact_url_credentials(&error)
                ));
            }
        }
    }

    /// Close the Git remote editor without writing anything.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn cancel_git_remote(&mut self) {
        self.git_remote_input = None;
        self.status = StatusMessage::idle("Git remote edit cancelled");
    }

    /// `origin` URL for display, with any embedded credentials redacted.
    #[must_use]
    pub fn git_remote_display(&self) -> String {
        self.git_remote_url
            .as_deref()
            .map_or_else(|| "No remote configured".to_owned(), redact_url_credentials)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn identity_form_key(&mut self, key: &str, typed: Option<&str>, shift: bool) {
        match key {
            "escape" => {
                self.cancel_identity_form();
                return;
            }
            "enter" => {
                self.save_identity_form();
                return;
            }
            _ => {}
        }
        let Some(form) = self.identity_form.as_mut() else {
            return;
        };
        match key {
            "tab" => {
                if shift {
                    form.focus_prev();
                } else {
                    form.focus_next();
                }
            }
            "backspace" => form.backspace(),
            "delete" => form.delete(),
            "home" => form.move_cursor_home(),
            "end" => form.move_cursor_end(),
            "left" if form.active_field.is_text_field() => form.move_cursor_left(),
            "right" if form.active_field.is_text_field() => form.move_cursor_right(),
            "left" => form.adjust(false),
            "right" => form.adjust(true),
            "space" => match form.active_field {
                IdentityFormField::Share => form.share_bindings = !form.share_bindings,
                IdentityFormField::AuthMethod => form.adjust(true),
                _ => {
                    if let Some(text) = typed {
                        form.insert_str(text);
                    }
                }
            },
            _ => {
                if let Some(text) = typed {
                    form.insert_str(text);
                }
            }
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn identity_override_key(&mut self, key: &str, typed: Option<&str>, shift: bool) {
        match key {
            "escape" => {
                self.cancel_identity_override();
                return;
            }
            "enter" => {
                self.save_identity_override();
                return;
            }
            _ => {}
        }
        let Some(editor) = self.identity_override.as_mut() else {
            return;
        };
        match key {
            "tab" => {
                if shift {
                    editor.focus_prev();
                } else {
                    editor.focus_next();
                }
            }
            "backspace" => editor.backspace(),
            "delete" => editor.delete(),
            "left" => editor.move_cursor_left(),
            "right" => editor.move_cursor_right(),
            "home" => editor.move_cursor_home(),
            "end" => editor.move_cursor_end(),
            _ => {
                if let Some(text) = typed {
                    editor.insert_str(text);
                }
            }
        }
    }

    /// Save one identity, commit it to Git, and store personal bindings locally.
    fn persist_identity(
        &mut self,
        identity: &IdentityEntry,
        message: &str,
        editing: bool,
    ) -> Result<(), String> {
        let repository = self.repository()?;
        let path = repository
            .save_identity(identity, self.unlocked_key.as_ref().map(UnlockedKey::key))
            .map_err(|error| format!("cannot write identity: {error}"))?;
        self.persist_identity_bindings(identity, editing)?;
        let git = self.git_repo()?;
        commit_vault(&git, &[path.as_str()], message)?;
        self.reload_catalog()?;
        self.refresh_git();
        Ok(())
    }

    /// Keep personal identity bindings out of Git: only the overlay may hold them.
    fn persist_identity_bindings(
        &mut self,
        identity: &IdentityEntry,
        editing: bool,
    ) -> Result<(), String> {
        if identity.share_bindings {
            // Shared bindings live in the vault file now, so any stale local
            // overlay copies must go or they would shadow shared rotations.
            // The linked personal identity (and custom fields) survive.
            let Some(entry) = self.overlay.identity_overrides.get_mut(&identity.id) else {
                return Ok(());
            };
            entry.username = None;
            entry.identity_file = None;
            entry.secret_ref = None;
            let empty =
                entry.linked_personal_identity_id.is_none() && entry.custom_fields.is_empty();
            if empty {
                self.overlay.identity_overrides.remove(&identity.id);
            }
            return self.persist_overlay();
        }
        // Editing an existing vault identity only touches its Git fields. When
        // this user already holds private bindings, leave them alone: the form
        // deliberately starts from the stripped vault copy, and copying those
        // empty fields over the overlay would destroy personal credentials.
        if editing && self.overlay.identity_overrides.contains_key(&identity.id) {
            return Ok(());
        }
        self.overlay.identity_overrides.insert(
            identity.id,
            IdentityLocalOverride {
                linked_personal_identity_id: self
                    .overlay
                    .identity_overrides
                    .get(&identity.id)
                    .and_then(|local| local.linked_personal_identity_id),
                username: identity.username.clone(),
                secret_ref: identity.secret_ref.clone(),
                identity_file: identity.identity_file.clone(),
                custom_fields: identity.custom_fields.clone(),
            },
        );
        self.persist_overlay()
    }

    /// Write this user's overlay through its owner-only store.
    fn persist_overlay(&mut self) -> Result<(), String> {
        let Some(store) = self.overlay_store.clone() else {
            return Err("no local overlay store is configured".to_owned());
        };
        store
            .save(&self.vault_root, &self.overlay)
            .map_err(|error| format!("cannot write local overlay: {error}"))?;
        Ok(())
    }

    /// Focus one masked input of the vault-encryption card.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn focus_encryption_field(&mut self, field: EncryptionField) {
        self.encryption.focus(field);
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn encryption_key(&mut self, key: &str, typed: Option<&str>) {
        match key {
            "escape" => {
                self.encryption.reset();
                return;
            }
            "enter" => {
                self.submit_vault_encryption();
                return;
            }
            _ => {}
        }
        match key {
            "tab" => {
                let next = match self.encryption.active {
                    Some(EncryptionField::Password) => EncryptionField::Confirm,
                    _ => EncryptionField::Password,
                };
                self.encryption.focus(next);
            }
            "backspace" => self.encryption.backspace(),
            "delete" => self.encryption.delete(),
            "left" => self.encryption.move_cursor_left(),
            "right" => self.encryption.move_cursor_right(),
            "home" => self.encryption.move_cursor_home(),
            "end" => self.encryption.move_cursor_end(),
            _ => {
                if let Some(text) = typed {
                    self.encryption.insert_str(text);
                }
            }
        }
    }

    /// Seal every vault entity with a new password and commit the result.
    pub fn submit_vault_encryption(&mut self) {
        if self.locked {
            self.status = StatusMessage::error("Unlock the vault first");
            return;
        }
        if self.vault_encrypted {
            self.encryption.error = Some("This vault is already encrypted".to_owned());
            self.status = StatusMessage::warning("Vault is already encrypted at rest");
            return;
        }

        let password = match self.encryption.take_password() {
            Ok(password) => password,
            Err(error) => {
                self.status = StatusMessage::error(format!("Cannot encrypt vault: {error}"));
                return;
            }
        };

        let sealed = (|| -> Result<(), String> {
            let mut repository = self.repository()?;
            repository
                .enable_password_encryption(&password)
                .map_err(|error| format!("cannot encrypt the vault: {error}"))?;
            let key = repository
                .unlock_with_password(&password)
                .map_err(|error| format!("cannot open the encrypted vault: {error}"))?;
            self.unlocked_key = Some(UnlockedKey::new(key));
            self.vault_encrypted = true;
            self.locked_folder_count = 0;
            self.locked_connection_count = 0;
            self.persist_notifications()?;
            // Pin the encryption upgrade locally before committing it.
            self.verify_vault_registry(self.active_vault.id, true)?;
            let git = self.git_repo()?;
            let status = git
                .status()
                .map_err(|error| format!("Cannot read Git status: {error}"))?;
            let candidates = VAULT_TRACKED_PATHS.map(str::to_owned);
            let paths = self.stageable_vault_paths(&candidates, &status);
            if paths.is_empty() {
                return Ok(());
            }
            let paths = paths.iter().map(String::as_str).collect::<Vec<_>>();
            commit_vault(&git, &paths, "vault: enable password encryption")?;
            self.reload_catalog()?;
            self.refresh_git();
            Ok(())
        })();
        // The password never outlives the key derivation: zeroize it now.
        drop(password);

        match sealed {
            Ok(()) => {
                self.encryption.reset();
                self.status = StatusMessage::success("Vault encrypted and committed");
            }
            Err(error) => {
                self.encryption.error = Some(error.clone());
                self.status = StatusMessage::error(format!("Cannot encrypt vault: {error}"));
            }
        }
    }

    /// Open the vault-password modal while the vault is locked.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open_unlock_dialog(&mut self) {
        if !self.locked {
            self.status = StatusMessage::idle("Vault is already unlocked");
            return;
        }
        self.unlock_dialog = Some(UnlockDialogState::new());
        self.status = StatusMessage::idle(
            "Vault locked — type the vault password, Enter unlocks, Esc cancels",
        );
    }

    /// Close the unlock modal, leaving the vault locked.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn cancel_unlock_dialog(&mut self) {
        self.unlock_dialog = None;
        self.status = StatusMessage::idle("Unlock cancelled — the vault stays locked");
    }

    /// Unwrap the VMK with the password typed into the unlock modal, then
    /// reload the decrypted catalog and Git history.
    pub fn submit_unlock(&mut self) {
        let Some(password) = self
            .unlock_dialog
            .as_mut()
            .and_then(UnlockDialogState::take_password)
        else {
            if self.unlock_dialog.is_some() {
                self.unlock_error("the vault password is required".to_owned());
            }
            return;
        };

        let repository = match VaultRepository::open(&self.vault_root) {
            Ok(repository) => repository,
            Err(error) => {
                self.unlock_error(format!("cannot open the vault: {error}"));
                return;
            }
        };
        let unlocked = repository.unlock_with_password(&password);
        // The password never outlives the key derivation: zeroize it now.
        drop(password);

        let key = match unlocked {
            Ok(key) => key,
            Err(VaultError::MissingKeyring) => {
                self.unlock_error(
                    "This vault can't be unlocked with a password — use a recipient key".to_owned(),
                );
                return;
            }
            Err(_) => {
                self.unlock_error("wrong password or the vault could not be unlocked".to_owned());
                return;
            }
        };

        if let Err(error) = self.apply_unlocked_vmk(key) {
            self.unlock_error(format!("cannot read the vault: {error}"));
        }
    }

    /// Finish an unlock once the vault key is verified: reload the catalog,
    /// overlay, Git state and sessions, and clear the lock flag only on success.
    fn apply_unlocked_vmk(&mut self, key: VaultMasterKey) -> Result<(), String> {
        self.unlocked_key = Some(UnlockedKey::new(key));
        self.locked = false;
        match self
            .reload_catalog()
            .and_then(|()| self.reload_overlay())
            .and_then(|()| self.reload_notifications())
        {
            Ok(()) => {
                self.locked_folder_count = 0;
                self.locked_connection_count = 0;
                self.unlock_dialog = None;
                self.refresh_git();
                self.sync_selection();
                self.load_sessions();
                self.status = StatusMessage::success("Vault unlocked.");
                Ok(())
            }
            Err(error) => {
                self.wipe_decrypted_state();
                Err(error)
            }
        }
    }

    /// Unlock an encrypted vault with a team recipient secret key JSON file.
    ///
    /// The keypair is parsed from the zeroizing JSON string, used once against
    /// the vault keyring, and dropped. On success the decrypted catalog, local
    /// overlay and Git history are loaded and the vault is marked unlocked.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is already unlocked, the
    /// key JSON is invalid, no wrap matches the recipient, or the decrypted
    /// catalog cannot be loaded.
    pub fn unlock_with_recipient_key_json(&mut self, secret_key_json: &str) -> Result<(), String> {
        if !self.locked {
            return Err("Vault is already unlocked".to_owned());
        }
        let keypair = HybridKemKeypair::from_secret_key_json(secret_key_json)
            .map_err(|error| format!("Invalid recipient key file: {error}"))?;
        let repository = VaultRepository::open(&self.vault_root)
            .map_err(|error| format!("cannot open the vault: {error}"))?;
        let vmk = repository
            .unlock_with_recipient(&keypair)
            .map_err(|error| match error {
                VaultError::MissingKeyring => {
                    "This vault has no key wrap for that recipient".to_owned()
                }
                VaultError::AuthenticationFailed => {
                    "Recipient key does not unlock this vault".to_owned()
                }
                other => format!("cannot unlock the vault: {other}"),
            })?;
        self.apply_unlocked_vmk(vmk)
    }

    /// Unlock an encrypted vault with a cached master-key handle.
    ///
    /// Used by OS-keychain unlock and team-key flows; the handle is verified
    /// against the vault's keyring before any state is marked unlocked.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is not locked, the key does
    /// not belong to this vault, or the decrypted catalog cannot be loaded.
    pub fn unlock_with_vmk(&mut self, vmk: VaultMasterKey) -> Result<(), String> {
        if !self.locked {
            return Err("Vault is already unlocked".to_owned());
        }
        let mut repository = VaultRepository::open(&self.vault_root)
            .map_err(|error| format!("cannot open the vault: {error}"))?;
        repository
            .unlock_with_vmk(vmk)
            .map_err(|error| match error {
                VaultError::AuthenticationFailed => {
                    "Saved key does not unlock this vault — unlock with your password".to_owned()
                }
                other => format!("cannot unlock the vault: {other}"),
            })?;
        let key = repository
            .vmk_clone()
            .map_err(|error| format!("cannot open the vault: {error}"))?;
        self.apply_unlocked_vmk(key)
    }

    /// Export the active vault's 32-byte master-key handle for keychain caching.
    ///
    /// The repository verifies the handle against the keyring before exporting,
    /// and the returned bytes are wrapped in [`Zeroizing`].
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is not encrypted or locked,
    /// or the handle cannot be verified.
    pub fn export_vmk_bytes_for_keychain(&self) -> Result<Zeroizing<[u8; 32]>, String> {
        if !self.vault_encrypted {
            return Err("This vault is not encrypted".to_owned());
        }
        let key = self
            .unlocked_key
            .as_ref()
            .ok_or_else(|| "Vault is locked — unlock it first".to_owned())?;
        let mut repository = self.repository()?;
        repository
            .unlock_with_vmk(VaultMasterKey::from_bytes(*key.key().as_bytes()))
            .map_err(|error| format!("cannot verify the vault key: {error}"))?;
        repository
            .export_vmk_bytes_for_keychain()
            .map_err(|error| format!("cannot export the vault key: {error}"))
    }

    fn unlock_error(&mut self, error: String) {
        if let Some(dialog) = self.unlock_dialog.as_mut() {
            dialog.error = Some(error.clone());
        }
        self.status = StatusMessage::error(format!("Unlock failed: {error}"));
    }

    /// Route one keystroke to the open modal.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn dialog_key(&mut self, key: &str, typed: Option<&str>, shift: bool) {
        if self.confirm_dialog.is_some() {
            match key {
                "enter" => self.confirm_pending_action(),
                "escape" => self.cancel_confirm_dialog(),
                _ => {}
            }
        } else if self
            .connection_form
            .as_ref()
            .is_some_and(|form| form.secret_picker.open)
        {
            self.secret_picker_key(key, typed, shift);
        } else if self.connection_form.is_some() {
            self.form_key(key, typed, shift);
        } else if self.unlock_dialog.is_some() {
            self.unlock_key(key, typed);
        } else if self.vault_create.is_some() {
            self.vault_create_key(key, typed);
        } else if self.vault_clone.is_some() {
            self.vault_clone_key(key, typed);
        } else if self.show_identities_modal {
            self.identities_key(key, typed, shift);
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn vault_create_key(&mut self, key: &str, typed: Option<&str>) {
        match key {
            "escape" => {
                self.cancel_vault_create();
                return;
            }
            "enter" => {
                self.create_vault();
                return;
            }
            _ => {}
        }
        let Some(form) = self.vault_create.as_mut() else {
            return;
        };
        match key {
            "tab" => form.focus_next(),
            "backspace" => form.backspace(),
            "delete" => form.delete(),
            "home" => form.move_cursor_home(),
            "end" => form.move_cursor_end(),
            "space" | "left" | "right" if form.active_field == VaultCreateField::Encrypt => {
                form.encrypt = !form.encrypt;
                form.error = None;
            }
            "left" => form.move_cursor_left(),
            "right" => form.move_cursor_right(),
            _ => {
                if let Some(text) = typed {
                    form.insert_str(text);
                }
            }
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn vault_clone_key(&mut self, key: &str, typed: Option<&str>) {
        match key {
            "escape" => {
                self.cancel_vault_clone();
                return;
            }
            "enter" => {
                // The view owns the background executor and starts the clone;
                // never flip `cloning` here without a task to finish it.
                return;
            }
            _ => {}
        }
        let Some(form) = self.vault_clone.as_mut() else {
            return;
        };
        match key {
            "tab" => form.focus_next(),
            "backspace" => form.backspace(),
            "delete" => form.delete(),
            "left" => form.move_cursor_left(),
            "right" => form.move_cursor_right(),
            "home" => form.move_cursor_home(),
            "end" => form.move_cursor_end(),
            _ => {
                if let Some(text) = typed {
                    form.insert_str(text);
                }
            }
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn identities_key(&mut self, key: &str, typed: Option<&str>, shift: bool) {
        if key == "escape"
            && self.personal_identity_form.is_none()
            && self.identity_form.is_none()
            && self.identity_override.is_none()
        {
            self.close_identities_modal();
            return;
        }
        if self.personal_identity_form.is_some() {
            self.personal_identity_form_key(key, typed, shift);
        } else if self.identity_form.is_some() {
            self.identity_form_key(key, typed, shift);
        } else if self.identity_override.is_some() {
            self.identity_override_key(key, typed, shift);
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn personal_identity_form_key(&mut self, key: &str, typed: Option<&str>, shift: bool) {
        match key {
            "escape" => {
                self.cancel_personal_identity_form();
                return;
            }
            "enter" => {
                self.save_personal_identity_form();
                return;
            }
            _ => {}
        }
        let Some(form) = self.personal_identity_form.as_mut() else {
            return;
        };
        match key {
            "tab" => {
                if shift {
                    form.focus_prev_in(&IdentityFormField::PERSONAL);
                } else {
                    form.focus_next_in(&IdentityFormField::PERSONAL);
                }
            }
            "backspace" => form.backspace(),
            "delete" => form.delete(),
            "home" => form.move_cursor_home(),
            "end" => form.move_cursor_end(),
            "left" if form.active_field.is_text_field() => form.move_cursor_left(),
            "right" if form.active_field.is_text_field() => form.move_cursor_right(),
            "left" => form.adjust(false),
            "right" => form.adjust(true),
            _ => {
                if let Some(text) = typed {
                    form.insert_str(text);
                }
            }
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn form_key(&mut self, key: &str, typed: Option<&str>, shift: bool) {
        match key {
            "escape" => {
                if self.key_picker_open {
                    self.key_picker_open = false;
                    self.status = StatusMessage::idle("Identity key picker closed");
                    return;
                }
                self.cancel_connection_form();
                return;
            }
            "enter" => {
                self.save_connection_form();
                return;
            }
            _ => {}
        }

        let folders = self
            .folders
            .iter()
            .map(|folder| folder.id)
            .collect::<Vec<_>>();
        // The shared-identity row cycles the vault identities, which only the
        // app state knows about; every other pill row cycles a local value.
        if matches!(key, "left" | "right")
            && self
                .connection_form
                .as_ref()
                .is_some_and(|form| form.active_field == FormField::Identity)
        {
            self.form_adjust(key == "right");
            return;
        }
        let Some(form) = self.connection_form.as_mut() else {
            return;
        };
        match key {
            "tab" => {
                if shift {
                    form.focus_prev();
                } else {
                    form.focus_next();
                }
            }
            "backspace" => form.backspace(),
            "delete" => form.delete(),
            "home" => form.move_cursor_home(),
            "end" => form.move_cursor_end(),
            "left" if form.active_field.is_text_field() => form.move_cursor_left(),
            "right" if form.active_field.is_text_field() => form.move_cursor_right(),
            "left" => form.adjust(false, &folders),
            "right" => form.adjust(true, &folders),
            "space" if form.active_field == FormField::Logging => {
                form.logging_enabled = !form.logging_enabled;
            }
            "space" if form.active_field == FormField::AuthMethod => form.cycle_auth_method(true),
            _ => {
                if let Some(text) = typed {
                    form.insert_str(text);
                }
            }
        }
    }

    /// Route one keystroke to the open secret picker.
    #[cfg_attr(not(test), allow(dead_code))]
    fn secret_picker_key(&mut self, key: &str, typed: Option<&str>, shift: bool) {
        match key {
            "escape" => {
                self.close_secret_picker();
                return;
            }
            "enter" => {
                self.apply_secret_picker();
                return;
            }
            _ => {}
        }
        let Some(form) = self.connection_form.as_mut() else {
            return;
        };
        match key {
            "tab" => form.secret_picker.cycle_input(!shift),
            "backspace" => form.secret_picker.backspace(),
            "delete" => form.secret_picker.delete(),
            "left" => form.secret_picker.move_cursor_left(),
            "right" => form.secret_picker.move_cursor_right(),
            "home" => form.secret_picker.move_cursor_home(),
            "end" => form.secret_picker.move_cursor_end(),
            _ => {
                if let Some(text) = typed {
                    form.secret_picker.insert_str(text);
                }
            }
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn unlock_key(&mut self, key: &str, typed: Option<&str>) {
        match key {
            "escape" => {
                self.cancel_unlock_dialog();
                return;
            }
            "enter" => {
                self.submit_unlock();
                return;
            }
            _ => {}
        }
        let Some(dialog) = self.unlock_dialog.as_mut() else {
            return;
        };
        match key {
            "backspace" => dialog.backspace(),
            _ => {
                if let Some(text) = typed {
                    dialog.push_str(text);
                }
            }
        }
    }

    /// Drop the unwrapped VMK and every decrypted vault copy from memory.
    ///
    /// Leaves the vault locked, so a failed unlock or vault switch can never
    /// expose a partially reloaded catalog, overlay or notification history.
    fn wipe_decrypted_state(&mut self) {
        self.unlocked_key = None;
        self.locked = true;
        self.connections.clear();
        self.folders.clear();
        self.identities.clear();
        self.overlay = LocalOverlay {
            vault_id: self.active_vault.id,
            ..LocalOverlay::default()
        };
        self.notifications.clear();
    }

    /// Lock the vault, wiping the unwrapped VMK and decrypted catalog.
    ///
    /// A plaintext vault cannot be locked: there is no key to drop, so locking
    /// would only hide data behind a password prompt that can never succeed.
    /// That case routes the user to the encryption card instead.
    pub fn lock_vault(&mut self) {
        if !self.vault_encrypted {
            self.open_settings_section(SettingsSection::GitVault);
            self.status = StatusMessage::warning(
                "Enable password encryption in Settings → Vault & Git before locking",
            );
            return;
        }

        if !self.locked {
            self.locked_folder_count = self.folders.len();
            self.locked_connection_count = self.connections.len();
        }
        // Drop the VMK (zeroizing on drop) and every decrypted copy with it;
        // `submit_unlock` reloads the catalog from disk after the wipe.
        self.wipe_decrypted_state();
        self.unlock_dialog = None;
        self.connection_form = None;
        self.identity_form = None;
        self.identity_override = None;
        self.encryption.reset();
        self.sessions.clear();
        self.git_history.clear();
        self.git_scope = GitHistoryScope::default();
        self.connection_git_history.clear();
        self.git_status.clear();
        self.git_remote_url = None;
        self.git_remote_input = None;
        self.git_sync_message = None;
        self.probing_connection_id = None;
        self.probing_target = None;
        self.bulk_probe_results.clear();
        self.expanded_commit_hash = None;
        self.expanded_commit_files.clear();
        self.show_vault_git_modal = false;
        self.vault_git_selected_hash = None;
        self.vault_git_diff_lines.clear();
        self.context_menu = None;
        self.hovered_hint = None;
        self.transfer_path_input.clear();
        self.transfer_input_active = false;
        self.transfer_feedback = None;
        self.selected = None;
        self.selected_discovered = None;
        self.confirm_dialog = None;
        self.new_folder_input = None;
        self.search_query.clear();
        self.search_focused = false;
        self.key_picker_open = false;
        self.local_ssh_keys.clear();
        self.status = StatusMessage::idle("Vault locked.");
    }

    /// Lock an encrypted vault, or open the unlock prompt when already locked.
    ///
    /// Unlocking never happens here: only [`Self::submit_unlock`] may restore a
    /// VMK, so no code path can flip the lock flag without a real key.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn toggle_lock(&mut self) {
        if self.locked {
            self.open_unlock_dialog();
            return;
        }
        self.lock_vault();
    }

    /// Header pill text for the current lock and encryption state.
    #[must_use]
    pub fn vault_lock_label(&self) -> &'static str {
        if self.locked {
            "Locked · Unlock"
        } else if self.vault_encrypted {
            "Unlocked · Encrypted"
        } else {
            "Plaintext · Encrypt"
        }
    }

    /// Header pill colour: green only for an encrypted, unlocked vault.
    #[must_use]
    pub fn vault_lock_tone(&self) -> Tone {
        if self.vault_encrypted && !self.locked {
            Tone::Success
        } else {
            Tone::Warning
        }
    }

    /// Status-bar label naming the vault's at-rest encryption mode.
    #[must_use]
    pub fn vault_mode_label(&self) -> &'static str {
        if self.vault_encrypted {
            "Encrypted Vault"
        } else {
            "Plaintext Vault"
        }
    }

    /// SSH agent pill text.
    #[must_use]
    pub fn ssh_agent_label(&self) -> String {
        provider_label("SSH Agent", &self.ssh_agent)
    }

    /// Live status and tone of one password-manager backend.
    ///
    /// `Auto` names the first connected backend, or the first locked one, and
    /// otherwise reports "not configured" in a neutral tone so an optional
    /// integration never looks like a hard error.
    #[must_use]
    pub fn password_manager_status(&self, choice: PasswordManagerChoice) -> (String, Tone) {
        let probe = if choice == PasswordManagerChoice::Auto {
            self.auto_password_manager().map(|(_, status)| status)
        } else {
            self.password_manager_probe(choice)
        };
        match probe {
            Some(status) => (status_label(status), provider_tone(status)),
            None => ("not configured".to_owned(), Tone::Idle),
        }
    }

    /// Vendor-agnostic password-manager pill text.
    ///
    /// `Auto` never reports a scary error: it names the first connected
    /// backend, falls back to the first locked one, and otherwise says the
    /// feature is simply not configured.
    #[must_use]
    pub fn password_manager_label(&self) -> String {
        let choice = self.settings.password_manager;
        let probe = if choice == PasswordManagerChoice::Auto {
            self.auto_password_manager()
        } else {
            self.password_manager_probe(choice)
                .map(|status| (choice, status))
        };
        let Some((backend, status)) = probe else {
            return "Password Mgr: Not configured".to_owned();
        };
        match status {
            ProviderStatus::Connected { .. } => {
                format!("Password Mgr: {}", pill_backend_name(backend))
            }
            other => format!(
                "Password Mgr: {} · {}",
                pill_backend_name(backend),
                status_label(other)
            ),
        }
    }

    /// Live probe of one concrete password-manager backend.
    ///
    /// `Auto` has no probe of its own; see [`Self::auto_password_manager`].
    fn password_manager_probe(&self, choice: PasswordManagerChoice) -> Option<&ProviderStatus> {
        match choice {
            PasswordManagerChoice::Auto => None,
            PasswordManagerChoice::Keychain => Some(&self.keychain_status),
            PasswordManagerChoice::OnePassword => Some(&self.onepassword),
            PasswordManagerChoice::Bitwarden => Some(&self.bitwarden_status),
            PasswordManagerChoice::KeePassXc => Some(&self.keepassxc_status),
            PasswordManagerChoice::Pass => Some(&self.pass_status),
            PasswordManagerChoice::Keeper => Some(&self.keeper_status),
            PasswordManagerChoice::ProtonPass => Some(&self.protonpass_status),
            PasswordManagerChoice::Dashlane => Some(&self.dashlane_status),
            PasswordManagerChoice::Doppler => Some(&self.doppler_status),
            PasswordManagerChoice::Infisical => Some(&self.infisical_status),
        }
    }

    /// `Auto` resolution: the first connected backend, else the first locked
    /// one, in `PasswordManagerChoice::ALL` priority order.
    fn auto_password_manager(&self) -> Option<(PasswordManagerChoice, &ProviderStatus)> {
        let mut locked = None;
        for choice in PasswordManagerChoice::ALL {
            let Some(status) = self.password_manager_probe(choice) else {
                continue;
            };
            match status {
                ProviderStatus::Connected { .. } => return Some((choice, status)),
                ProviderStatus::Locked if locked.is_none() => locked = Some((choice, status)),
                _ => {}
            }
        }
        locked
    }

    /// Password-manager pill tone.
    #[must_use]
    pub fn password_manager_tone(&self) -> Tone {
        self.password_manager_status(self.settings.password_manager)
            .1
    }

    /// One row per selectable password-manager backend plus the SSH agent.
    #[must_use]
    pub fn provider_summaries(&self) -> Vec<ProviderSummary> {
        let mut rows = PasswordManagerChoice::ALL
            .into_iter()
            .filter(|choice| *choice != PasswordManagerChoice::Auto)
            .map(|choice| {
                let (label, status, tone) = match self.password_manager_probe(choice) {
                    Some(probe) => (
                        status_label(probe),
                        provider_detail_for(choice.scheme(), probe),
                        provider_tone(probe),
                    ),
                    None => (
                        NOT_CONFIGURED.to_owned(),
                        NOT_CONFIGURED.to_owned(),
                        Tone::Idle,
                    ),
                };
                ProviderSummary {
                    name: choice.label(),
                    scheme: choice.scheme(),
                    label,
                    status,
                    tone,
                }
            })
            .collect::<Vec<_>>();
        rows.push(ProviderSummary {
            name: "SSH Agent",
            scheme: "ssh-agent://",
            label: status_label(&self.ssh_agent),
            status: provider_detail_for("ssh-agent://", &self.ssh_agent),
            tone: provider_tone(&self.ssh_agent),
        });
        rows
    }

    /// Announce that the background provider probe is running.
    pub fn provider_probe_started(&mut self) {
        self.status = StatusMessage::idle("Probing secret providers…");
    }

    /// Report the probed provider statuses in the status bar.
    pub fn provider_notice(&mut self) {
        self.status = StatusMessage::idle(format!(
            "{} · {}",
            self.password_manager_label(),
            self.ssh_agent_label()
        ));
    }

    /// Choose the password-manager backend and persist it.
    pub fn set_password_manager(&mut self, choice: PasswordManagerChoice) {
        self.settings.password_manager = choice;
        self.status = match self.persist_settings() {
            Some(error) => StatusMessage::error(format!("Cannot save settings: {error}")),
            None => StatusMessage::success(format!("Password manager: {}", choice.label())),
        };
    }

    /// SSH agent pill tone.
    #[must_use]
    pub fn ssh_agent_tone(&self) -> Tone {
        provider_tone(&self.ssh_agent)
    }

    /// Selected vault connection, if any.
    #[must_use]
    pub fn selected_connection(&self) -> Option<&ConnectionEntry> {
        self.selected
            .and_then(|id| self.connections.iter().find(|conn| conn.id == id))
    }

    /// Selected discovered device, if any.
    #[must_use]
    #[allow(dead_code)]
    pub fn selected_discovered_device(&self) -> Option<&DiscoveredDevice> {
        self.selected_discovered
            .as_deref()
            .and_then(|id| self.discovered.iter().find(|device| device.id == id))
    }

    /// Vault paths that `git add --` can actually stage.
    ///
    /// [`VAULT_TRACKED_PATHS`] names paths that may not exist yet: a vault
    /// created before shared identities shipped has no `identities/`
    /// directory, and `vault.key.json` only appears once encryption is
    /// enabled. Staging a missing pathspec aborts the whole `git add` with
    /// "pathspec ... did not match any files", so missing paths are dropped.
    /// A tracked deletion stays stageable even though the file is gone, and
    /// `git status` reports it as tracked, so it is kept.
    fn stageable_vault_paths(&self, candidates: &[String], status: &[StatusEntry]) -> Vec<String> {
        candidates
            .iter()
            .filter(|path| {
                let path = path.as_str();
                self.vault_root.join(path).exists()
                    || status
                        .iter()
                        .any(|entry| entry.index_status != '?' && entry.path == path)
            })
            .cloned()
            .collect()
    }

    /// Vault repository handle for the bound root.
    fn repository(&self) -> Result<VaultRepository, String> {
        VaultRepository::open(&self.vault_root)
            .map_err(|error| format!("vault unavailable: {error}"))
    }

    /// Git working-tree handle for the bound vault.
    fn git_repo(&self) -> Result<GitRepo, String> {
        GitRepo::open(&self.vault_root).map_err(|error| format!("Git unavailable: {error}"))
    }

    /// Reject a restore/revert whose target commit downgrades encryption or
    /// belongs to a different vault, before the working tree is mutated.
    ///
    /// Only encrypted (locally pinned) vaults are checked: their target
    /// `vault.json` must remain encrypted and carry the pinned `vault_id`.
    ///
    /// When `parent_commit` is true, the manifest of `hash`'s parent is checked
    /// instead, because reverting `hash` restores the parent's state. A root
    /// commit has no parent and is therefore rejected on an encrypted vault.
    fn validate_commit_manifest_not_downgrade(
        &self,
        git: &GitRepo,
        hash: &str,
        parent_commit: bool,
    ) -> Result<(), String> {
        let Some(pin) = self
            .vault_registry
            .as_ref()
            .and_then(|registry| registry.pin_for(&self.vault_root))
            .filter(|pin| pin.encrypted)
        else {
            return Ok(());
        };
        let valid_sha =
            (7..=40).contains(&hash.len()) && hash.bytes().all(|byte| byte.is_ascii_hexdigit());
        if !valid_sha {
            return Err(format!("invalid commit SHA: {hash}"));
        }
        let short = short_commit(hash);
        let hooks_path = if cfg!(windows) {
            "core.hooksPath=NUL"
        } else {
            "core.hooksPath=/dev/null"
        };
        let revision = if parent_commit {
            let parent = format!("{hash}^");
            let output = Command::new("git")
                .current_dir(git.root())
                .args([
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    hooks_path,
                    "rev-parse",
                    "--verify",
                    "--quiet",
                    &parent,
                ])
                .env("GIT_TERMINAL_PROMPT", "0")
                .env_remove("PYLORA_VAULT_PASSPHRASE")
                .output()
                .map_err(|error| format!("cannot inspect commit {short}: {error}"))?;
            if !output.status.success() || output.stdout.trim_ascii().is_empty() {
                return Err(format!(
                    "refusing encryption downgrade: commit {short} has no parent commit"
                ));
            }
            parent
        } else {
            hash.to_owned()
        };
        let spec = format!("{revision}:vault.json");
        let output = Command::new("git")
            .current_dir(git.root())
            .args([
                "-c",
                "core.fsmonitor=false",
                "-c",
                hooks_path,
                "--no-pager",
                "show",
                &spec,
            ])
            .env("GIT_TERMINAL_PROMPT", "0")
            .env_remove("PYLORA_VAULT_PASSPHRASE")
            .output()
            .map_err(|error| format!("cannot inspect commit {short}: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "cannot inspect commit {short}: vault.json is missing or unreadable"
            ));
        }
        let manifest: VaultManifest = serde_json::from_slice(&output.stdout)
            .map_err(|error| format!("cannot parse vault.json at {short}: {error}"))?;
        if !manifest.encrypted {
            return Err(format!(
                "refusing encryption downgrade: commit {short} has an unencrypted vault.json"
            ));
        }
        if manifest.vault_id != pin.vault_id {
            return Err(format!(
                "refusing vault mismatch: commit {short} belongs to vault {}, not {}",
                manifest.vault_id, pin.vault_id
            ));
        }
        Ok(())
    }

    /// Git handle carrying this vault's saved SSH auth (from the local
    /// overlay), for pull/push/sync and other network operations.
    fn git_repo_with_auth(&self) -> Result<GitRepo, String> {
        Ok(self.git_repo()?.with_ssh_auth(self.git_ssh_auth()))
    }

    /// Resolve the active vault's [`GitSshAuth`] from `LocalOverlay.git_auth`.
    ///
    /// A `personal_identity_id` wins: the linked personal identity's text
    /// `identity_file` is used when present. Otherwise the directly saved
    /// `identity_file` is used. `SystemDefault` yields no pinned key.
    #[must_use]
    pub fn git_ssh_auth(&self) -> Option<GitSshAuth> {
        git_ssh_auth_from(&self.overlay.git_auth, &self.personal_identities)
    }

    /// Resolve SSH auth from explicit test inputs, falling back to the
    /// vault's saved auth when neither input is given.
    pub fn git_ssh_auth_for_test(
        &self,
        identity_file: Option<&str>,
        personal_identity_id: Option<Uuid>,
    ) -> Option<GitSshAuth> {
        if let Some(id) = personal_identity_id
            && let Some(identity) = self.personal_identity(id)
            && let Some(path) = field_value_text(identity.identity_file.as_ref())
            && !path.trim().is_empty()
        {
            return Some(GitSshAuth::new(Some(PathBuf::from(path))));
        }
        if let Some(path) = identity_file
            && !path.trim().is_empty()
        {
            return Some(GitSshAuth::new(Some(PathBuf::from(path))));
        }
        if identity_file.is_none() && personal_identity_id.is_none() {
            return self.git_ssh_auth();
        }
        None
    }

    /// Update the active vault's per-vault Git sync settings in `vault.json`
    /// and commit the manifest locally.
    ///
    /// # Errors
    ///
    /// Returns a message when the vault is locked, has no manifest on disk,
    /// or the write/commit fails.
    pub fn update_vault_git_sync(
        &mut self,
        git_sync_mode: Option<GitSyncMode>,
        git_auto_pull_mins: Option<u32>,
    ) -> Result<(), String> {
        if self.locked {
            return Err("Vault is locked — unlock it before changing Git sync settings".to_owned());
        }
        let mut repository = self.repository()?;
        if let Some(mode) = git_sync_mode {
            repository.manifest_mut().git_sync_mode = mode;
        }
        if let Some(mins) = git_auto_pull_mins {
            repository.manifest_mut().git_auto_pull_mins = mins;
        }
        repository
            .save_manifest()
            .map_err(|error| format!("cannot save vault manifest: {error}"))?;
        self.manifest = repository.manifest().clone();
        // Also mirror into legacy app settings so existing settings-channel
        // readers stay consistent until they migrate to the manifest.
        if let Some(mode) = git_sync_mode {
            self.settings.git_sync_mode = mode;
        }
        if let Some(mins) = git_auto_pull_mins {
            self.settings.git_auto_pull_mins = mins;
        }
        let git = self.git_repo()?;
        commit_vault(
            &git,
            &["vault.json"],
            "chore(vault): update Git sync settings",
        )?;
        self.refresh_git();
        Ok(())
    }

    /// Save this vault's Git SSH auth into the strictly-local overlay.
    /// Never touches Git-tracked files.
    ///
    /// # Errors
    ///
    /// Returns a message when no overlay store is configured or the write
    /// fails.
    pub fn set_vault_git_auth(&mut self, config: GitAuthConfig) -> Result<(), String> {
        if self.locked {
            return Err("Vault is locked — unlock it before changing Git SSH auth".to_owned());
        }
        self.overlay.git_auth = config;
        self.persist_overlay()
    }

    /// Remove the `origin` remote from the active vault.
    ///
    /// # Errors
    ///
    /// Returns a message when locked or Git fails.
    pub fn remove_git_remote(&mut self) -> Result<(), String> {
        if self.locked {
            return Err("Vault is locked — unlock it before removing the Git remote".to_owned());
        }
        self.git_repo()?
            .remote_remove(GIT_REMOTE)
            .map_err(|error| redact_url_credentials(&error.to_string()))?;
        self.git_remote_url = None;
        self.refresh_git();
        Ok(())
    }

    /// Point `origin` at `url`, optionally pushing the current branch with
    /// `-u` using the vault's saved SSH auth.
    ///
    /// # Errors
    ///
    /// Returns a message when locked, the URL is unsafe, or Git fails.
    pub fn connect_git_remote(&mut self, url: &str, push_initial: bool) -> Result<(), String> {
        if self.locked {
            return Err("Vault is locked — unlock it before connecting a Git remote".to_owned());
        }
        // Reuse the validating setter (which also updates state), then push.
        self.set_git_remote_url(url)?;
        if push_initial {
            let git = self.git_repo_with_auth()?;
            let branch = git
                .current_branch()
                .map_err(|error| git_sync_error("push", &error))?;
            git.push_set_upstream(GIT_REMOTE, &branch)
                .map_err(|error| git_sync_error("push", &error))?;
        }
        self.refresh_git();
        Ok(())
    }

    /// Test `url` reachability with `git ls-remote` using the given auth
    /// (or the vault's saved auth when no override is given). Credentials
    /// in any error message are redacted.
    #[must_use]
    pub fn test_git_remote(
        &self,
        url: &str,
        identity_file: Option<&str>,
        personal_identity_id: Option<Uuid>,
    ) -> GitRemoteTestResult {
        if self.locked {
            return GitRemoteTestResult {
                ok: false,
                message: "Vault is locked — unlock it before testing a Git remote".to_owned(),
            };
        }
        let url = url.trim();
        if url.is_empty() {
            return GitRemoteTestResult {
                ok: false,
                message: "Git remote URL must not be empty".to_owned(),
            };
        }
        let auth = self.git_ssh_auth_for_test(identity_file, personal_identity_id);
        let dir = if self.vault_root.is_dir() {
            self.vault_root.clone()
        } else {
            std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
        };
        let display_url = redact_url_credentials(url);
        match pylora_git::ls_remote_at(&dir, url, auth.as_ref()) {
            Ok(output) => {
                let refs = output.stdout.lines().count();
                GitRemoteTestResult {
                    ok: true,
                    message: if refs == 0 {
                        format!("Connected to {display_url} (empty repository)")
                    } else {
                        format!("Connected to {display_url} ({refs} ref(s))")
                    },
                }
            }
            Err(error) => GitRemoteTestResult {
                ok: false,
                message: redact_url_credentials(&error.to_string()),
            },
        }
    }

    /// Verify the active vault against the local registry pin, loading the
    /// registry from its isolated path on first use. A silent encryption
    /// downgrade or a `vault_id` already owned by another root is rejected.
    fn verify_vault_registry(&mut self, vault_id: Uuid, encrypted: bool) -> Result<(), String> {
        if self.vault_root.as_os_str().is_empty() {
            return Ok(());
        }
        if self.vault_registry.is_none()
            && let Some(store) = self.overlay_store.clone()
        {
            let path = vault_registry_path(&store, vault_id, self.settings_path.as_deref());
            if let Some(path) = path {
                // Fail closed: a registry file that exists on disk but
                // cannot be loaded (corrupt, symlinked, unreadable) is an
                // error, never a silently empty registry that would skip
                // pin/downgrade verification.
                self.vault_registry = Some(
                    VaultRegistry::load(&path)
                        .map_err(|error| format!("cannot load vault registry: {error}"))?,
                );
            }
        }
        if let Some(registry) = self.vault_registry.as_mut() {
            registry
                .verify_or_register(&self.vault_root, vault_id, encrypted)
                .map_err(|error| format!("vault registry verification failed: {error}"))?;
        }
        Ok(())
    }

    /// Reload folders, connections and identities from the vault on disk.
    fn reload_catalog(&mut self) -> Result<(), String> {
        let repository = self.repository()?;
        self.verify_vault_registry(
            repository.manifest().vault_id,
            repository.manifest().encrypted,
        )?;
        let pinned_manifest_signer = self
            .vault_registry
            .as_ref()
            .and_then(|registry| registry.pin_for(&self.vault_root))
            .and_then(|pin| pin.pinned_manifest_signer.clone());
        let signature_status = repository
            .verify_manifest_signature_with_pin(pinned_manifest_signer.as_deref())
            .map_err(|error| format!("cannot verify vault manifest signature: {error}"))?;
        let catalog = repository
            .load_all(self.unlocked_key.as_ref().map(UnlockedKey::key))
            .map_err(|error| format!("cannot reload vault: {error}"))?;
        self.folders = catalog.folders;
        self.connections = catalog.connections;
        self.identities = catalog.identities;
        self.manifest = catalog.manifest.clone();
        self.vault_encrypted = repository.manifest().encrypted;
        self.manifest_signature_status = manifest_signature_status_id(&signature_status).to_owned();
        self.manifest_signer_id = match signature_status {
            ManifestSignatureStatus::Verified { signer_id, .. }
            | ManifestSignatureStatus::VerifiedUnpinned { signer_id, .. } => Some(signer_id),
            ManifestSignatureStatus::Unsigned => None,
        };
        Ok(())
    }

    /// Reload this user's local overlay from its owner-only store.
    fn reload_overlay(&mut self) -> Result<(), String> {
        let Some(store) = self.overlay_store.clone() else {
            return Ok(());
        };
        let overlay = store
            .load(self.active_vault.id)
            .map_err(|error| format!("cannot read local overlay: {error}"))?
            .unwrap_or_else(|| LocalOverlay {
                vault_id: self.active_vault.id,
                ..LocalOverlay::default()
            });
        self.overlay = overlay;
        Ok(())
    }

    /// Reload this vault's notification history from its local store.
    fn reload_notifications(&mut self) -> Result<(), String> {
        if self.vault_encrypted && self.unlocked_key.is_none() {
            self.notifications.clear();
            return Ok(());
        }
        let Some(store) = self.overlay_store.as_ref() else {
            self.notifications.clear();
            return Ok(());
        };
        if self.vault_root.as_os_str().is_empty() {
            self.notifications.clear();
            return Ok(());
        }
        let notifications = NotificationStore::new(store.base_dir())
            .load(
                &self.vault_root,
                self.active_vault.id,
                self.unlocked_key.as_ref().map(UnlockedKey::key),
            )
            .map_err(|error| format!("cannot read local notification history: {error}"))?;
        self.notifications = notifications;
        Ok(())
    }

    /// Persist the notification history only while its at-rest format is safe.
    ///
    /// Plaintext vaults store canonical JSON; encrypted vaults only write the
    /// sealed form while unlocked with a VMK. A locked encrypted vault never
    /// writes a plaintext notification file.
    fn persist_notifications(&mut self) -> Result<(), String> {
        if self.vault_encrypted && (self.locked || self.unlocked_key.is_none()) {
            return Ok(());
        }
        let Some(store) = self.overlay_store.as_ref() else {
            return Ok(());
        };
        if self.vault_root.as_os_str().is_empty() {
            return Ok(());
        }
        let vmk = if self.vault_encrypted {
            self.unlocked_key.as_ref().map(UnlockedKey::key)
        } else {
            None
        };
        NotificationStore::new(store.base_dir())
            .save(
                &self.vault_root,
                self.active_vault.id,
                &self.notifications,
                vmk,
            )
            .map_err(|error| format!("cannot write local notification history: {error}"))
    }

    /// Record one local notification at the top of the history and persist it.
    pub fn record_notification(
        &mut self,
        tone: NotificationTone,
        message: String,
        details: Option<String>,
    ) {
        if self.vault_encrypted && (self.locked || self.unlocked_key.is_none()) {
            return;
        }
        let timestamp_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            });
        self.notifications.insert(
            0,
            NotificationEntry {
                id: Uuid::new_v4().to_string(),
                tone,
                message,
                details,
                timestamp_ms,
                read: false,
            },
        );
        self.notifications.truncate(MAX_NOTIFICATIONS);
        if let Err(error) = self.persist_notifications() {
            self.status =
                StatusMessage::error(format!("Cannot save notification history: {error}"));
        }
    }

    /// Mark every notification in the active vault as read and persist it.
    pub fn mark_notifications_read(&mut self) {
        for notification in &mut self.notifications {
            notification.read = true;
        }
        if let Err(error) = self.persist_notifications() {
            self.status =
                StatusMessage::error(format!("Cannot save notification history: {error}"));
        }
    }

    /// Clear the active vault's notification history and persist it.
    pub fn clear_notifications(&mut self) {
        self.notifications.clear();
        if let Err(error) = self.persist_notifications() {
            self.status =
                StatusMessage::error(format!("Cannot save notification history: {error}"));
        }
    }

    /// Remove one notification from the active vault's history and persist it.
    pub fn dismiss_notification(&mut self, id: &str) {
        let before = self.notifications.len();
        self.notifications
            .retain(|notification| notification.id != id);
        if self.notifications.len() != before
            && let Err(error) = self.persist_notifications()
        {
            self.status =
                StatusMessage::error(format!("Cannot save notification history: {error}"));
        }
    }

    /// Refresh commit history and working-tree status from Git.
    fn refresh_git(&mut self) {
        if self.locked {
            self.git_history.clear();
            self.connection_git_history.clear();
            self.git_status.clear();
            self.git_remote_url = None;
            self.expanded_commit_hash = None;
            self.expanded_commit_files.clear();
            self.vault_git_selected_hash = None;
            self.vault_git_diff_lines.clear();
            return;
        }
        let Ok(git) = self.git_repo() else {
            self.git_history.clear();
            self.connection_git_history.clear();
            self.git_status.clear();
            self.git_remote_url = None;
            return;
        };
        self.active_vault.branch = git
            .current_branch()
            .unwrap_or_else(|_| "detached".to_owned());
        if let Some(summary) = self
            .vaults
            .iter_mut()
            .find(|vault| vault.root == self.vault_root)
        {
            summary.branch = self.active_vault.branch.clone();
        }
        self.git_history = git.log(20).unwrap_or_default();
        self.git_status = git.status().unwrap_or_default();
        self.git_remote_url = git.remote_url(GIT_REMOTE).ok().flatten();
        self.refresh_selected_connection_git();
        // A dropped commit can no longer be inspected or reverted.
        if let Some(hash) = self.expanded_commit_hash.as_deref()
            && !self
                .active_git_history()
                .iter()
                .any(|commit| commit.hash == hash)
        {
            self.expanded_commit_hash = None;
            self.expanded_commit_files.clear();
        }
        // The Vault Git History modal only lists the newest commits, so a
        // dropped commit can no longer stay selected there either.
        if let Some(hash) = self.vault_git_selected_hash.clone()
            && !self.git_history.iter().any(|commit| commit.hash == hash)
        {
            self.vault_git_selected_hash = None;
            self.vault_git_diff_lines.clear();
        }
    }

    /// Relative entity path of one connection in this vault's at-rest format.
    fn connection_rel_path(&self, id: Uuid) -> String {
        let extension = if self.vault_encrypted { "enc" } else { "json" };
        format!("connections/{id}.{extension}")
    }

    /// Relative entity path of the selected connection, if one is selected.
    fn selected_connection_rel_path(&self) -> Option<String> {
        let id = self.selected?;
        Some(self.connection_rel_path(id))
    }

    /// Read the commits that touched the selected connection's entity file.
    ///
    /// Only the framework pathspec is handed to Git, so the history of one
    /// connection never includes commits that touched another entity. A
    /// missing selection clears the list instead of guessing a path.
    pub fn refresh_selected_connection_git(&mut self) {
        if self.locked {
            self.connection_git_history.clear();
            return;
        }
        let Some(path) = self.selected_connection_rel_path() else {
            self.connection_git_history.clear();
            return;
        };
        self.connection_git_history = match self.git_repo() {
            Ok(git) => git.log_for_path(&path, 30).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
    }

    /// Commits the Git inspector lists for the current scope.
    #[must_use]
    pub fn active_git_history(&self) -> &[CommitSummary] {
        match self.git_scope {
            GitHistoryScope::SelectedConnection => &self.connection_git_history,
            GitHistoryScope::EntireVault => &self.git_history,
        }
    }

    /// Switch the Git inspector between per-connection and whole-vault history.
    pub fn set_git_scope(&mut self, scope: GitHistoryScope) {
        self.git_scope = scope;
        self.expanded_commit_hash = None;
        self.expanded_commit_files.clear();
        if scope == GitHistoryScope::SelectedConnection {
            self.refresh_selected_connection_git();
        }
    }

    /// Record the outcome of a Git sync action in its own status line.
    fn report_git_sync(&mut self, message: StatusMessage) {
        self.git_sync_message = Some(message.clone());
        self.status = message;
    }

    /// Re-read Git history and status, reporting the result in the status bar.
    pub fn git_refresh(&mut self) {
        if self.locked {
            self.refresh_git();
            self.report_git_sync(StatusMessage::error(
                "Vault is locked — unlock it before refreshing Git",
            ));
            return;
        }
        self.refresh_git();
        self.report_git_sync(StatusMessage::success(format!(
            "Git refreshed — {} changed file(s)",
            self.git_status.len()
        )));
    }

    /// `git fetch` + `git pull --ff-only` from `origin`, then reload the vault.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn git_pull(&mut self) {
        match self.begin_git_sync("pull") {
            Ok((repo_root, branch)) => {
                let result = pull_vault_blocking(&repo_root, &branch, self.git_ssh_auth());
                self.finish_git_pull(branch, result);
            }
            Err(message) => self.report_git_sync(StatusMessage::error(message)),
        }
    }

    /// `git push` the current branch to `origin`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn git_push(&mut self) {
        match self.begin_git_sync("push") {
            Ok((repo_root, branch)) => {
                let result = push_vault_blocking(&repo_root, &branch, self.git_ssh_auth());
                self.finish_git_push(branch, result);
            }
            Err(message) => self.report_git_sync(StatusMessage::error(message)),
        }
    }

    /// Resolve the vault root and current branch for a Git sync.
    ///
    /// The caller runs the blocking network operation off the UI/IPC thread and
    /// hands the outcome to [`Self::finish_git_pull`] or [`Self::finish_git_push`].
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is not a Git repository or
    /// its branch cannot be read.
    pub fn begin_git_sync(&self, action: &str) -> Result<(PathBuf, String), String> {
        if self.locked {
            return Err("Vault is locked — unlock it before Git sync".to_owned());
        }
        let _ = action;
        let git = self.git_repo()?;
        let branch = git
            .current_branch()
            .map_err(|error| git_sync_error(action, &error))?;
        Ok((self.vault_root.clone(), branch))
    }

    /// Apply a completed background `git pull`: refresh the catalog and Git state.
    pub fn finish_git_pull(&mut self, branch: String, result: Result<(), String>) {
        match result {
            Ok(()) => {
                self.active_vault.branch = branch.clone();
                self.refresh_git();
                let message = match self.reload_catalog() {
                    Ok(()) => StatusMessage::success(format!(
                        "Pulled {GIT_REMOTE}/{branch} — {} connection(s) loaded",
                        self.connections.len()
                    )),
                    Err(_) => StatusMessage::idle(format!(
                        "Pulled {GIT_REMOTE}/{branch} (unlock vault to reload)"
                    )),
                };
                self.report_git_sync(message);
            }
            Err(message) => {
                self.report_git_sync(StatusMessage::error(message));
            }
        }
    }

    /// Apply a completed background `git push` and refresh the Git state.
    pub fn finish_git_push(&mut self, branch: String, result: Result<(), String>) {
        match result {
            Ok(()) => {
                self.active_vault.branch = branch.clone();
                self.refresh_git();
                self.report_git_sync(StatusMessage::success(format!(
                    "Pushed {GIT_REMOTE}/{branch}"
                )));
            }
            Err(message) => {
                self.report_git_sync(StatusMessage::error(message));
            }
        }
    }

    /// Stage the vault's own paths and commit them with Pylora's sync subject.
    ///
    /// Only [`VAULT_TRACKED_PATHS`] are ever staged, so a stray file in the
    /// working tree (for example a hand-written `.env`) can never end up in a
    /// vault commit.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn git_commit_all(&mut self) {
        let result = (|| -> Result<Option<usize>, String> {
            let git = self.git_repo()?;
            let status = git
                .status()
                .map_err(|error| format!("Cannot read Git status: {error}"))?;
            if status.is_empty() {
                return Ok(None);
            }
            let candidates = vault_status_paths(&status);
            if candidates.is_empty() {
                return Ok(Some(0));
            }
            let paths = self.stageable_vault_paths(&candidates, &status);
            if paths.is_empty() {
                return Ok(Some(0));
            }
            let paths = paths.iter().map(String::as_str).collect::<Vec<_>>();
            commit_vault(&git, &paths, SYNC_COMMIT_MESSAGE)?;
            Ok(Some(paths.len()))
        })();
        match result {
            Ok(None) => {
                self.report_git_sync(StatusMessage::idle("Working tree is already clean"));
            }
            Ok(Some(0)) => {
                self.report_git_sync(StatusMessage::idle("No vault changes to commit"));
            }
            Ok(Some(_)) => {
                self.refresh_git();
                self.report_git_sync(StatusMessage::success(format!(
                    "Committed vault changes: {SYNC_COMMIT_MESSAGE}"
                )));
            }
            Err(message) => {
                self.report_git_sync(StatusMessage::error(message));
            }
        }
    }

    /// Expand or collapse the patch of `hash` in the Git inspector.
    ///
    /// `GitRepo::show_commit_diff` emits plain patch lines (no colour codes);
    /// ciphertext hunks of encrypted entities are replaced by a placeholder, so
    /// the inspector never renders base64 or binary noise. In
    /// [`GitHistoryScope::SelectedConnection`] mode the diff is restricted to
    /// the selected connection's entity file.
    pub fn toggle_inspect_commit(&mut self, hash: String) {
        if self.locked {
            self.status =
                StatusMessage::error("Vault is locked — unlock it before inspecting a commit");
            return;
        }
        if self.expanded_commit_hash.as_deref() == Some(hash.as_str()) {
            self.expanded_commit_hash = None;
            self.expanded_commit_files.clear();
            return;
        }
        self.expanded_commit_files.clear();
        self.expanded_commit_hash = Some(hash.clone());
        let scoped_path = if self.git_scope == GitHistoryScope::SelectedConnection {
            self.selected_connection_rel_path()
        } else {
            None
        };
        match self.git_repo().and_then(|git| {
            git.show_commit_diff(&hash, scoped_path.as_deref())
                .map_err(|error| format!("Cannot inspect commit: {error}"))
        }) {
            Ok(lines) => self.expanded_commit_files = lines,
            Err(message) => self.status = StatusMessage::error(message),
        }
    }

    /// Ask for confirmation before reverting one commit.
    pub fn request_revert_commit(&mut self, hash: String) {
        if self.locked {
            self.status =
                StatusMessage::error("Vault is locked — unlock it before reverting a commit");
            return;
        }
        let short = short_commit(&hash);
        let subject = self
            .git_history
            .iter()
            .chain(self.connection_git_history.iter())
            .find(|commit| commit.hash == hash)
            .map_or_else(
                || format!("commit {short}"),
                |commit| commit.subject.clone(),
            );
        self.confirm_dialog = Some(ConfirmDialogState::new(ConfirmAction::RevertCommit {
            hash,
            subject,
        }));
        self.status = StatusMessage::warning(format!(
            "Confirm revert of {short} — this restores the vault as a new commit"
        ));
    }

    /// Revert `hash` as a new commit once the confirmation modal is accepted.
    ///
    /// `GitRepo::revert_commit` always follows a failed revert with
    /// `git revert --abort`, so a conflict leaves the working tree usable and
    /// is reported instead of half-applying the reverse patch.
    fn confirm_revert_commit(&mut self, hash: &str) {
        if self.locked {
            self.status =
                StatusMessage::error("Vault is locked — unlock it before reverting a commit");
            return;
        }
        let short = short_commit(hash);
        let result = self.git_repo().and_then(|git| {
            self.validate_commit_manifest_not_downgrade(&git, hash, true)?;
            git.revert_commit(hash).map_err(|error| match error {
                GitError::RevertFailed { stderr, .. } => format!(
                    "Cannot revert {short}: the revert conflicted and was aborted — {}",
                    redact_url_credentials(stderr.trim())
                ),
                error => format!(
                    "Cannot revert {short}: {}",
                    redact_url_credentials(&error.to_string())
                ),
            })
        });
        match result {
            Ok(()) => {
                self.expanded_commit_hash = None;
                self.expanded_commit_files.clear();
                self.refresh_git();
                let message = match self.reload_catalog() {
                    Ok(()) => StatusMessage::success(format!(
                        "Reverted {short} — vault restored and committed ({} connection(s))",
                        self.connections.len()
                    )),
                    Err(error) => StatusMessage::warning(format!(
                        "Reverted {short} — unlock the vault to reload it: {error}"
                    )),
                };
                self.report_git_sync(message);
            }
            Err(message) => {
                self.refresh_git();
                self.report_git_sync(StatusMessage::error(message));
            }
        }
    }

    /// Restore the entire vault to the tree at `hash` as a new commit.
    pub fn restore_vault_to_commit(&mut self, hash: &str) {
        if self.locked {
            self.status =
                StatusMessage::error("Vault is locked — unlock it before restoring a commit");
            return;
        }
        let short = short_commit(hash);
        let result = self.git_repo().and_then(|git| {
            self.validate_commit_manifest_not_downgrade(&git, hash, false)?;
            git.restore_tree_to_commit(hash, &format!("Restore vault to {short}"))
                .map_err(|error| error.to_string())
        });
        match result {
            Ok(true) => {
                self.expanded_commit_hash = None;
                self.expanded_commit_files.clear();
                self.refresh_git();
                match self.reload_catalog() {
                    Ok(()) => self.report_git_sync(StatusMessage::success(format!(
                        "Restored vault to {short}"
                    ))),
                    Err(error) => self.report_git_sync(StatusMessage::warning(format!(
                        "Restored vault to {short} — unlock the vault to reload it: {error}"
                    ))),
                }
            }
            Ok(false) => {
                self.report_git_sync(StatusMessage::info(format!(
                    "Vault already matches {short}"
                )));
            }
            Err(error) => {
                self.refresh_git();
                self.report_git_sync(StatusMessage::error(format!("Restore failed: {error}")));
            }
        }
    }

    /// Restore one connection entity to its state at `hash` as a new commit.
    pub fn restore_connection_to_commit(&mut self, id: Uuid, hash: &str) {
        if self.locked {
            self.status =
                StatusMessage::error("Vault is locked — unlock it before restoring a commit");
            return;
        }
        let label = self
            .connections
            .iter()
            .find(|connection| connection.id == id)
            .map_or_else(|| id.to_string(), |connection| connection.name.clone());
        let short = short_commit(hash);
        let rel_path = self.connection_rel_path(id);
        let result = self.git_repo().and_then(|git| {
            git.restore_path_to_commit(
                hash,
                &rel_path,
                &format!("Restore connection {label} to {short}"),
            )
            .map_err(|error| error.to_string())
        });
        match result {
            Ok(true) => {
                self.expanded_commit_hash = None;
                self.expanded_commit_files.clear();
                self.refresh_git();
                match self.reload_catalog() {
                    Ok(()) => self.report_git_sync(StatusMessage::success(format!(
                        "Restored {label} to {short}"
                    ))),
                    Err(error) => self.report_git_sync(StatusMessage::warning(format!(
                        "Restored {label} to {short} — unlock the vault to reload it: {error}"
                    ))),
                }
            }
            Ok(false) => {
                self.report_git_sync(StatusMessage::info(format!(
                    "{label} already matches {short}"
                )));
            }
            Err(error) => {
                self.refresh_git();
                self.report_git_sync(StatusMessage::error(format!("Restore failed: {error}")));
            }
        }
    }

    /// Default owner-only destination for a zero-secret export.
    #[cfg_attr(not(test), allow(dead_code))]
    fn default_export_path(&self, csv: bool) -> PathBuf {
        let extension = if csv { "csv" } else { "json" };
        let name = format!(
            "pylora-{}.{extension}",
            export_file_stem(&self.active_vault.name)
        );
        let data_dir = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(|home| PathBuf::from(home).join(".local").join("share"))
            })
            .unwrap_or_else(std::env::temp_dir);
        data_dir.join("pylora").join("exports").join(name)
    }

    /// Record the outcome of an import/export in its card and the status bar.
    #[cfg_attr(not(test), allow(dead_code))]
    fn report_transfer(&mut self, message: StatusMessage) {
        self.transfer_feedback = Some(message.clone());
        self.status = message;
    }

    /// Export the unlocked catalog as a zero-secret JSON or CSV bundle.
    ///
    /// The destination file is written owner-only (`0600`) inside an
    /// owner-only directory (`0700`). `export_to_json`/`export_to_csv`
    /// deliberately never serialize secrets or secret references, and Pylora
    /// only ever stages its own tracked vault paths, so an export can never be
    /// committed.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn export_vault(&mut self, csv: bool) {
        if self.locked {
            self.report_transfer(StatusMessage::error(
                "Vault is locked — unlock it before exporting connections",
            ));
            return;
        }
        let requested = self.transfer_path_input.trim().to_owned();
        let path = if requested.is_empty() {
            self.default_export_path(csv)
        } else {
            PathBuf::from(requested)
        };
        let result = (|| -> Result<String, String> {
            let contents = if csv {
                export_to_csv(&self.folders, &self.connections)
            } else {
                export_to_json(&self.folders, &self.connections)
                    .map_err(|error| format!("Cannot serialize export: {error}"))?
            };
            if let Some(parent) = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
            {
                create_private_dir(parent)
                    .map_err(|error| format!("{}: {error}", parent.display()))?;
            }
            write_private_file(&path, &contents)?;
            Ok(path.display().to_string())
        })();
        let message = match result {
            Ok(saved) => StatusMessage::success(format!(
                "Exported {} connection(s) and {} folder(s) to {saved} (no secrets)",
                self.connections.len(),
                self.folders.len()
            )),
            Err(error) => StatusMessage::error(format!("Export failed: {error}")),
        };
        self.report_transfer(message);
    }

    /// Import a zero-secret JSON or CSV bundle into the unlocked vault.
    ///
    /// The file is untrusted input: `parse_import_json`/`parse_import_csv`
    /// validate every row with the same injection guards used before launch,
    /// and `import_into_vault` validates the whole bundle before writing, so a
    /// rejected row never leaves a partial import behind.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn import_vault(&mut self, csv: bool) {
        if self.locked {
            self.report_transfer(StatusMessage::error(
                "Vault is locked — unlock it before importing connections",
            ));
            return;
        }
        let requested = self.transfer_path_input.trim().to_owned();
        if requested.is_empty() {
            self.report_transfer(StatusMessage::error(
                "Enter the path of a .json or .csv bundle to import",
            ));
            return;
        }
        let path = PathBuf::from(&requested);
        let result = (|| -> Result<ImportReport, String> {
            let raw = read_import_bundle_bounded(&path)
                .map_err(|error| format!("Cannot read {}: {error}", path.display()))?;
            let bundle = if csv {
                parse_import_csv(&raw)
            } else {
                parse_import_json(&raw)
            }
            .map_err(|error| format!("Cannot parse {}: {error}", path.display()))?;
            let repository = self.repository()?;
            let key = self.unlocked_key.as_ref().map(UnlockedKey::key);
            let report = import_into_vault(&repository, key, &bundle)
                .map_err(|error| format!("Cannot import into vault: {error}"))?;
            self.commit_vault_changes(&format!(
                "vault: import {} connection(s) and {} folder(s)",
                report.connections_imported, report.folders_created
            ))?;
            Ok(report)
        })();
        match result {
            Ok(report) => {
                self.refresh_git();
                let reload = self.reload_catalog();
                let text = format!(
                    "Imported {} connections, created {} folders, skipped {} duplicates",
                    report.connections_imported, report.folders_created, report.connections_skipped
                );
                let message = match reload {
                    Ok(()) => StatusMessage::success(text),
                    Err(error) => {
                        StatusMessage::warning(format!("{text} — reload failed: {error}"))
                    }
                };
                self.report_transfer(message);
            }
            Err(error) => {
                self.refresh_git();
                self.report_transfer(StatusMessage::error(error));
            }
        }
    }

    /// Stage and commit every tracked vault path that changed.
    ///
    /// Returns `true` when a commit was created. Only [`VAULT_TRACKED_PATHS`]
    /// are ever staged, so stray files can never reach a vault commit.
    fn commit_vault_changes(&mut self, message: &str) -> Result<bool, String> {
        let git = self.git_repo()?;
        let status = git
            .status()
            .map_err(|error| format!("Cannot read Git status: {error}"))?;
        let candidates = vault_status_paths(&status);
        if candidates.is_empty() {
            return Ok(false);
        }
        let paths = self.stageable_vault_paths(&candidates, &status);
        if paths.is_empty() {
            return Ok(false);
        }
        let refs = paths.iter().map(String::as_str).collect::<Vec<_>>();
        commit_vault(&git, &refs, message)?;
        Ok(true)
    }

    /// Save one connection, commit it, and reload catalog plus Git state.
    fn persist_connection(
        &mut self,
        connection: &ConnectionEntry,
        message: &str,
    ) -> Result<String, String> {
        let repository = self.repository()?;
        let path = repository
            .save_connection(connection, self.unlocked_key.as_ref().map(UnlockedKey::key))
            .map_err(|error| format!("cannot write connection: {error}"))?;
        let git = self.git_repo()?;
        commit_vault(&git, &[path.as_str()], message)?;
        self.reload_catalog()?;
        self.refresh_git();
        Ok(path)
    }

    /// Save one folder, commit it, and reload catalog plus Git state.
    fn persist_folder(&mut self, folder: &FolderEntry, message: &str) -> Result<String, String> {
        let repository = self.repository()?;
        let path = repository
            .save_folder(folder, self.unlocked_key.as_ref().map(UnlockedKey::key))
            .map_err(|error| format!("cannot write folder: {error}"))?;
        let git = self.git_repo()?;
        commit_vault(&git, &[path.as_str()], message)?;
        self.reload_catalog()?;
        self.refresh_git();
        Ok(path)
    }

    /// Folder name for a folder UUID.
    #[must_use]
    pub fn folder_name(&self, folder_id: Uuid) -> Option<&str> {
        self.folders
            .iter()
            .find(|folder| folder.id == folder_id)
            .map(|folder| folder.name.as_str())
    }

    /// Tag counts across the whole catalog, for the navigator chips.
    #[must_use]
    pub fn tag_counts(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for conn in &self.connections {
            for tag in &conn.tags {
                *counts.entry(tag.clone()).or_insert(0) += 1;
            }
        }
        counts
    }

    /// Resolve both display host and display username in a single pass,
    /// skipping `variable_layers` construction entirely when neither field
    /// contains a `{{` template placeholder.
    #[must_use]
    pub(crate) fn display_host_and_username(
        &self,
        conn: &ConnectionEntry,
    ) -> (String, Option<String>) {
        if self.locked {
            return (
                "[locked]".to_owned(),
                conn.username.as_ref().map(|_| "[locked]".to_owned()),
            );
        }
        let host_needs = conn.host.contains("{{");
        let user_needs = conn
            .username
            .as_deref()
            .is_some_and(|template| template.contains("{{"));
        if !host_needs && !user_needs {
            return (conn.host.clone(), conn.username.clone());
        }
        let layers = self.variable_layers(conn);
        let host = if host_needs {
            resolve_template(&conn.host, &layers).unwrap_or_else(|_| conn.host.clone())
        } else {
            conn.host.clone()
        };
        let username = conn.username.as_deref().map(|template| {
            if user_needs {
                resolve_template(template, &layers)
                    .unwrap_or_else(|_| format!("unresolved: {template}"))
            } else {
                template.to_owned()
            }
        });
        (host, username)
    }

    /// Host shown in the table and inspector (`[locked]` when locked).
    #[cfg_attr(not(test), allow(dead_code))]
    #[must_use]
    pub fn display_host(&self, conn: &ConnectionEntry) -> String {
        if self.locked {
            return "[locked]".to_owned();
        }
        resolve_template(&conn.host, &self.variable_layers(conn))
            .unwrap_or_else(|_| conn.host.clone())
    }

    /// Username shown in the table and inspector (`[locked]` when locked).
    #[cfg_attr(not(test), allow(dead_code))]
    #[must_use]
    pub fn display_username(&self, conn: &ConnectionEntry) -> Option<String> {
        if self.locked {
            return conn.username.as_ref().map(|_| "[locked]".to_owned());
        }
        self.resolved_username(conn)
    }

    /// Resolve `username` through the four variable layers.
    #[cfg_attr(not(test), allow(dead_code))]
    #[must_use]
    pub fn resolved_username(&self, conn: &ConnectionEntry) -> Option<String> {
        let template = conn.username.as_deref()?;
        Some(
            resolve_template(template, &self.variable_layers(conn))
                .unwrap_or_else(|_| format!("unresolved: {template}")),
        )
    }

    /// Port actually used by the client, including protocol defaults.
    #[must_use]
    pub fn effective_port(&self, conn: &ConnectionEntry) -> u16 {
        conn.port.unwrap_or(match conn.protocol {
            ProtocolKind::Ssh => 22,
            ProtocolKind::Rdp => DEFAULT_RDP_PORT,
            ProtocolKind::Vnc => DEFAULT_VNC_PORT,
            ProtocolKind::Serial => 0,
            ProtocolKind::Custom(_) => 0,
        })
    }

    /// Effective SSH keep-alive interval for `conn`: its own valid extra value,
    /// otherwise the global settings default.
    fn effective_ssh_keepalive_secs(&self, conn: &ConnectionEntry) -> u16 {
        conn.extra
            .get("ssh_keepalive_secs")
            .and_then(parse_keepalive_secs_value)
            .unwrap_or(self.settings.ssh_keepalive_interval_secs)
    }

    /// Effective PTY anti-idle configuration for `conn`: `(enabled, interval_secs, max_idle_mins)`.
    fn effective_pty_anti_idle(&self, conn: &ConnectionEntry) -> (bool, u16, u32) {
        let enabled = match conn
            .extra
            .get("pty_anti_idle")
            .and_then(serde_json::Value::as_str)
        {
            Some("true") => true,
            Some("false") => false,
            _ => self.settings.pty_anti_idle_enabled,
        };
        let mut interval_secs = self.effective_ssh_keepalive_secs(conn);
        if interval_secs == 0 && enabled {
            interval_secs = 30;
        }
        let max_idle_mins = conn
            .extra
            .get("keepalive_max_idle_mins")
            .and_then(parse_max_idle_mins_value)
            .unwrap_or(self.settings.keepalive_max_idle_mins);
        (enabled, interval_secs, max_idle_mins)
    }

    /// Clone `conn` with the effective keep-alive interval injected when the
    /// connection has no explicit `ssh_keepalive_secs` extra value.
    fn connection_with_effective_keepalive(&self, conn: &ConnectionEntry) -> ConnectionEntry {
        let mut effective = conn.clone();
        if !effective.extra.contains_key("ssh_keepalive_secs") {
            effective.extra.insert(
                "ssh_keepalive_secs".to_owned(),
                serde_json::Value::String(self.effective_ssh_keepalive_secs(conn).to_string()),
            );
        }
        effective
    }

    /// Build the launch spec for a connection (SSH wrapped in Ghostty).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when template resolution or validation fails, or
    /// when the connection's protocol has no adapter.
    pub fn build_launch_spec(&self, conn: &ConnectionEntry) -> Result<LaunchSpec, CoreError> {
        let layers = self.variable_layers(conn);
        let context = self.launch_context();
        match &conn.protocol {
            ProtocolKind::Ssh => {
                let effective = self.connection_with_effective_keepalive(conn);
                SshProtocolAdapter
                    .build_launch_spec_with_context(&effective, &layers, &context)
                    .and_then(|inner| GhosttyAdapter.wrap_command(&inner, Some(&conn.name)))
            }
            ProtocolKind::Rdp => RdpProtocolAdapter::detect().build_launch_spec(conn, &layers),
            ProtocolKind::Vnc => VncProtocolAdapter::detect().build_launch_spec(conn, &layers),
            ProtocolKind::Serial => SerialProtocolAdapter::detect()
                .build_launch_spec(conn, &layers)
                .and_then(|inner| GhosttyAdapter.wrap_command(&inner, Some(&conn.name))),
            ProtocolKind::Custom(name) => Err(CoreError::Adapter(format!(
                "no launcher adapter for custom protocol '{name}'"
            ))),
        }
    }

    /// Exactly what will run for a connection, or a masked/error preview.
    #[must_use]
    pub fn launch_command_preview(&self, conn: &ConnectionEntry) -> String {
        if self.locked {
            return "[locked] — unlock the vault to inspect argv".to_owned();
        }
        match self.build_launch_spec(conn) {
            Ok(spec) => format_launch_command(&spec),
            Err(error) => format!("cannot build launch spec: {error}"),
        }
    }

    /// Wrap `inner` in `pylora record` when the connection logs sessions.
    ///
    /// Falls back to `inner` when logging is switched off globally or for the
    /// connection, when every log format is disabled, when the vault root is
    /// unknown, or when no sibling `pylora` binary is available.
    fn wrap_with_session_recording(&self, conn: &ConnectionEntry, inner: LaunchSpec) -> LaunchSpec {
        if !self.settings.logging.enabled
            || !conn.logging_enabled
            || !self.settings.logging.any_sink_enabled()
            || self.vault_root.as_os_str().is_empty()
        {
            return inner;
        }
        let Some(pylora_bin) = self.pylora_bin.as_deref() else {
            return inner;
        };

        let short_id: String = Uuid::new_v4()
            .simple()
            .to_string()
            .chars()
            .take(6)
            .collect();
        let session_id = format_session_id_now(
            &self.settings.logging.filename_template,
            &conn.name,
            &conn.host,
            &short_id,
        );

        let mut args = vec![
            "record".to_owned(),
            "--vault-root".to_owned(),
            self.vault_root.display().to_string(),
            "--vault-id".to_owned(),
            self.active_vault.id.to_string(),
            "--session-id".to_owned(),
            session_id,
            "--layout".to_owned(),
            log_layout_arg(self.settings.logging.layout).to_owned(),
        ];
        if let Some(dir) = &self.settings.logging.custom_dir {
            args.push("--log-dir".to_owned());
            args.push(dir.display().to_string());
        }
        if self.settings.logging.enable_cast {
            args.push("--cast".to_owned());
        }
        if !self.settings.logging.store_raw {
            args.push("--no-raw".to_owned());
        }
        if !self.settings.logging.store_clean {
            args.push("--no-clean".to_owned());
        }
        if !self.settings.logging.redact_secrets {
            args.push("--no-redact".to_owned());
        }
        let (pty_enabled, pty_interval, pty_max_idle) = self.effective_pty_anti_idle(conn);
        if matches!(&conn.protocol, ProtocolKind::Ssh) && pty_enabled {
            args.push("--keepalive-secs".to_owned());
            args.push(pty_interval.to_string());
            args.push("--keepalive-max-idle-mins".to_owned());
            args.push(pty_max_idle.to_string());
        }
        args.push("--".to_owned());
        args.push(inner.program.clone());
        args.extend(inner.args.iter().cloned());

        LaunchSpec {
            program: pylora_bin.display().to_string(),
            args,
            env: inner.env.clone(),
        }
    }

    /// Resolve everything a launch (initial or reconnect) may use: the
    /// effective connection plus its auto-login secret, if any.
    ///
    /// Enforces the vault lock, connection existence, the shared-vault
    /// secret-host approval gate, and secret resolution — the exact checks
    /// both the first launch and a broker reconnect re-resolution need. The
    /// returned secret is dropped by the caller after hand-off; nothing here
    /// retains plaintext.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message (never a secret value) for each refusal.
    fn prepare_connection_auth(
        &self,
        connection_id: Uuid,
    ) -> Result<(ConnectionEntry, Option<SecretString>), SecretResolutionFailure> {
        if self.locked {
            return Err(
                "Launch blocked: vault is locked — unlock it before launching a connection"
                    .to_owned()
                    .into(),
            );
        }

        let conn = self
            .connections
            .iter()
            .find(|conn| conn.id == connection_id)
            .cloned()
            .ok_or_else(|| "connection not found".to_owned())?;

        let conn = self.effective_connection(&conn)?;

        // Shared/remote-backed vaults: a vault-authored secret reference may
        // only resolve against a host the operator has locally approved for
        // that exact reference. Both the host template and any `var://`
        // reference are resolved first, so approval is checked against the
        // concrete destination and concrete secret URI that would actually
        // be used — a shared vault can neither redirect either through a
        // template/variable binding nor inherit an approval minted for a
        // different host or secret. Personal/local vaults are unaffected.
        if self.git_remote_url.is_some()
            && let Some(secret_ref) = conn.secret_ref.as_ref()
        {
            let resolved_host = self.resolved_host_for_connection(&conn)?;
            let resolved_secret_ref = self.resolve_secret_ref(&conn, secret_ref)?;
            let secret_uri = resolved_secret_ref.as_uri();
            let vault_root = canonical_vault_root_str(&self.vault_root);
            if !self
                .approved_secret_hosts
                .is_approved(&vault_root, &secret_uri, &resolved_host)
            {
                return Err(format!(
                    "Shared vault secret '{secret_uri}' is not approved for host '{resolved_host}'; approve it before launching"
                )
                .into());
            }
        }

        let secret = self.resolve_launch_secret(&conn)?;
        Ok((conn, secret))
    }

    /// Host and username with templates resolved through `layers`.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when a template variable is unbound.
    #[cfg(unix)]
    fn resolved_target_host_username(
        conn: &ConnectionEntry,
        layers: &VariableLayers,
    ) -> Result<(String, Option<String>), String> {
        let host = resolve_template(&conn.host, layers)
            .map_err(|error| format!("cannot resolve host: {error}"))?;
        let username = conn
            .username
            .as_deref()
            .map(|template| resolve_template(template, layers))
            .transpose()
            .map_err(|error| format!("cannot resolve username: {error}"))?;
        Ok((host, username))
    }

    /// Re-resolve askpass credentials for a broker reconnect (`AUTH_REQUEST`).
    ///
    /// A reconnect is a fresh act of trust, so it re-checks everything the
    /// original launch checked against the *current* state: the vault must be
    /// unlocked and still active, the connection must still resolve to the
    /// exact host/username captured at launch, shared-vault secret-host
    /// approvals must still hold, and only then is a brand-new one-shot
    /// askpass handoff minted. Nothing plaintext is retained: the secret
    /// moves straight into the detached one-shot server and is dropped after
    /// serving (or after its 30 s reaper).
    ///
    /// # Errors
    ///
    /// Returns a secret-free refusal reason for the broker to relay.
    #[cfg(unix)]
    pub fn resolve_reconnect_askpass(
        &self,
        target: &SessionTarget,
    ) -> Result<Option<PathBuf>, String> {
        if self.locked {
            return Err("vault is locked — unlock Pylora to reuse credentials".to_owned());
        }
        if self.vault_root != target.vault_root {
            return Err("active vault changed".to_owned());
        }
        let (conn, secret) = self
            .prepare_connection_auth(target.connection_id)
            .map_err(|failure| failure.summary)?;
        let layers = self.variable_layers(&conn);
        let (host, username) = Self::resolved_target_host_username(&conn, &layers)
            .map_err(|_| "connection host or user changed since launch".to_owned())?;
        if host != target.resolved_host || username != target.resolved_username {
            return Err("connection host or user changed since launch".to_owned());
        }
        let Some(secret) = secret else {
            return Ok(None);
        };
        let expectation =
            Self::ssh_askpass_expectation(&conn, &layers).map_err(|error| error.to_string())?;
        let pylora_bin = self.pylora_bin.clone().ok_or_else(|| {
            "SSH password auto-login requires the 'pylora' CLI helper binary".to_owned()
        })?;
        let mut server = AskpassServer::with_expectation(secret, expectation)
            .map_err(|error| error.to_string())?;
        let handoff = server
            .write_handoff_file(&pylora_bin)
            .map_err(|error| error.to_string())?;
        // Detached one-shot serving with the same 30 s reaper new launches
        // use: an unconsumed handoff never keeps its secret alive.
        let socket = server.socket_path().to_path_buf();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(30));
            let _ = std::os::unix::net::UnixStream::connect(&socket);
        });
        std::thread::spawn(move || {
            let _ = server.serve_once();
        });
        Ok(Some(handoff))
    }

    /// Build the spec and spawn it, updating the status bar with the outcome.
    ///
    /// SSH goes through [`launch_in_terminal`], which opens a new tab in the
    /// user's installed terminal (auto-detected across Linux, macOS, and
    /// Windows) and wraps the command in `pylora exec --hold-on-error` so a
    /// failed login stays on screen for copying. Connections with logging
    /// enabled run inside `pylora record` first.
    /// Anything holding a resolved secret is dropped before this returns.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn launch(&mut self, connection_id: Uuid) {
        self.launch_with_options(connection_id, false);
    }

    /// Launch a connection, reusing its live session unless `force_new`.
    ///
    /// Without `force_new`, an SSH connection with a live broker session is
    /// focused (or told to reconnect in place when waiting) instead of
    /// spawning a duplicate terminal. `force_new` (Shift+Click / "Open New
    /// Session") always opens a fresh session.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn launch_with_options(&mut self, connection_id: Uuid, force_new: bool) {
        self.launch_with_options_and_overrides(connection_id, force_new, BTreeMap::new());
    }

    /// Launch a connection with one-off runtime variable overrides applied to
    /// the highest-precedence [`VariableLayers`] scope.
    pub fn launch_with_options_and_overrides(
        &mut self,
        connection_id: Uuid,
        force_new: bool,
        runtime_overrides: BTreeMap<String, String>,
    ) {
        if self.locked {
            self.status = StatusMessage::error(
                "Launch blocked: vault is locked — unlock it before launching a connection",
            );
            return;
        }

        if let Err(error) = validate_runtime_overrides(&runtime_overrides) {
            self.status = StatusMessage::error(format!("Launch failed: {error}"));
            return;
        }

        let Some(existing) = self
            .connections
            .iter()
            .find(|conn| conn.id == connection_id)
            .cloned()
        else {
            self.status = StatusMessage::error("Launch failed: connection not found");
            return;
        };

        if !force_new && existing.protocol == ProtocolKind::Ssh {
            let outcome = self
                .session_broker
                .as_ref()
                .and_then(|broker| broker.reuse_session(&self.vault_root, existing.id));
            match outcome {
                Some(ReuseOutcome::Focused) => {
                    self.status = StatusMessage::success(format!(
                        "Focused existing session: {}",
                        existing.name
                    ));
                    return;
                }
                Some(ReuseOutcome::Reconnecting) => {
                    self.status = StatusMessage::success(format!(
                        "Reconnecting existing session: {}",
                        existing.name
                    ));
                    return;
                }
                None => {}
            }
        }

        self.launch_runtime_overrides = runtime_overrides;
        let prepared = self.prepare_connection_auth(connection_id);
        let (conn, secret) = match prepared {
            Ok(prepared) => prepared,
            Err(failure) => {
                self.launch_runtime_overrides.clear();
                let SecretResolutionFailure { summary, details } = failure;
                let status = if summary.starts_with("Shared vault secret") {
                    StatusMessage::error(summary)
                } else {
                    StatusMessage::error(format!("Launch failed: {summary}"))
                };
                self.status = match details {
                    Some(details) => status.with_details(details),
                    None => status,
                };
                return;
            }
        };

        let outcome = self.launch_with_autologin(&conn, secret);
        self.launch_runtime_overrides.clear();
        self.status = match outcome {
            Ok(message) => StatusMessage::success(message),
            Err(error) => StatusMessage::error(format!("Launch failed: {error}")),
        };
    }

    /// Approve one `(secret_ref, host)` pair for this vault locally.
    ///
    /// The approval is persisted owner-only beside the vault registry,
    /// outside Git, keyed by the canonical vault root so another vault (or
    /// another host) can never inherit it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn approve_secret_for_host(&mut self, secret_ref: &str, host: &str) {
        if self.locked {
            self.status = StatusMessage::error(
                "Cannot approve secret for host: vault is locked — unlock it first",
            );
            return;
        }
        let vault_root = canonical_vault_root_str(&self.vault_root);
        match self
            .approved_secret_hosts
            .approve(&vault_root, secret_ref, host)
        {
            Ok(()) => {
                self.status = StatusMessage::success(format!(
                    "Approved secret '{secret_ref}' for host '{host}'"
                ));
            }
            Err(error) => {
                self.status =
                    StatusMessage::error(format!("Cannot approve secret for host: {error}"));
            }
        }
    }

    /// Whether `(secret_ref, host)` is approved for the active vault.
    #[must_use]
    pub fn is_secret_approved_for_host(&self, secret_ref: &str, host: &str) -> bool {
        let vault_root = canonical_vault_root_str(&self.vault_root);
        self.approved_secret_hosts
            .is_approved(&vault_root, secret_ref, host)
    }

    /// The unapproved `(secret_ref, host)` pair a shared-vault launch of
    /// `conn` would be refused for, if any.
    ///
    /// Mirrors the launch-time gate in [`Self::launch_connection`]: both the
    /// host template and any `var://` reference are resolved first, so
    /// approval is checked against the concrete destination and concrete
    /// secret URI. Returns `None` when the vault is locked or local,
    /// when the connection has no secret reference, when either template
    /// fails to resolve, or when the resolved pair is already approved.
    /// The returned secret is a reference URI only, never a secret value.
    #[must_use]
    pub fn pending_secret_approval(&self, conn: &ConnectionEntry) -> Option<(String, String)> {
        if self.locked || self.git_remote_url.is_none() {
            return None;
        }
        let effective = self.effective_connection(conn).ok()?;
        let secret_ref = effective.secret_ref.as_ref()?;
        let resolved_host = self.resolved_host_for_connection(&effective).ok()?;
        let resolved_secret_ref = self.resolve_secret_ref(&effective, secret_ref).ok()?;
        let secret_uri = resolved_secret_ref.as_uri();
        if !self.is_secret_approved_for_host(&secret_uri, &resolved_host) {
            return Some((secret_uri, resolved_host));
        }
        None
    }

    /// Approve the pending `(secret_ref, host)` pair for `connection_id`,
    /// validating the caller's expected pair against the backend-recomputed
    /// pending pair.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is locked, the vault is
    /// not remote-backed, the connection is unknown, there is no pending
    /// approval, or the expected pair no longer matches.
    pub fn approve_secret_for_connection(
        &mut self,
        connection_id: Uuid,
        expected_secret_ref: &str,
        expected_host: &str,
    ) -> Result<(), String> {
        if self.locked {
            return Err("Vault is locked — unlock it before approving a secret host".to_owned());
        }
        if self.git_remote_url.is_none() {
            return Err(
                "Secret-host approval only applies to remote-backed shared vaults".to_owned(),
            );
        }
        let conn = self
            .connections
            .iter()
            .find(|conn| conn.id == connection_id)
            .cloned()
            .ok_or_else(|| "Connection not found".to_owned())?;
        let Some((pending_ref, pending_host)) = self.pending_secret_approval(&conn) else {
            return Err("No pending secret approval for this connection".to_owned());
        };
        if pending_ref != expected_secret_ref || pending_host != expected_host {
            return Err(
                "Pending secret or host has changed — refresh and review before approving"
                    .to_owned(),
            );
        }
        let vault_root = canonical_vault_root_str(&self.vault_root);
        match self
            .approved_secret_hosts
            .approve(&vault_root, &pending_ref, &pending_host)
        {
            Ok(()) => {
                self.status = StatusMessage::success(format!(
                    "Approved secret '{pending_ref}' for host '{pending_host}'"
                ));
                Ok(())
            }
            Err(error) => {
                self.status =
                    StatusMessage::error(format!("Cannot approve secret for host: {error}"));
                Err(error)
            }
        }
    }

    /// Resolve the auto-login secret a connection's reference names.
    ///
    /// Vendor-agnostic: whichever backend the reference points at (`op://`,
    /// `keychain://`, `bw://`, `var://`) resolves to one zeroizing secret, and
    /// an unreachable or locked backend stops the launch with a clear message
    /// instead of opening a client that cannot log in. An agent-held key is
    /// key-based auth, so it never becomes an `SSH_ASKPASS` password.
    fn resolve_launch_secret(
        &self,
        conn: &ConnectionEntry,
    ) -> Result<Option<SecretString>, SecretResolutionFailure> {
        match conn.secret_ref.as_ref() {
            // An agent-held key is key-based auth: never feed the agent's public
            // key (or a placeholder) to SSH_ASKPASS as a password.
            Some(SecretRef::SshAgent(_)) => Ok(None),
            Some(SecretRef::Variable(name)) => self.resolve_variable_secret_detailed(conn, name),
            Some(secret_ref) => {
                let scheme = secret_ref.scheme();
                secret_provider()
                    .resolve(secret_ref)
                    .map(Some)
                    .map_err(|error| {
                        let formatted = format_secret_resolution_error(scheme, &error);
                        SecretResolutionFailure {
                            summary: formatted.summary,
                            details: Some(formatted.details),
                        }
                    })
            }
            None => Ok(None),
        }
    }

    /// Resolve a shared identity and `var://` bindings into a launchable clone.
    ///
    /// A connection with [`AuthMethod::SharedIdentity`] borrows its username,
    /// secret reference and identity file from the identity, with this user's
    /// local overlay applied on top, so a team can share one identity while
    /// every member binds their own credentials.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the identity is missing, a provider
    /// reference cannot be resolved, or a `var://` binding is unset.
    fn effective_connection(&self, conn: &ConnectionEntry) -> Result<ConnectionEntry, String> {
        let mut effective = conn.clone();
        if conn.auth_method != Some(AuthMethod::SharedIdentity) {
            return Ok(effective);
        }

        let Some(identity_id) = conn.identity_id else {
            return Err(
                "connection uses a shared identity but none is selected — pick one in Edit"
                    .to_owned(),
            );
        };

        // A connection can borrow a vault identity (team-safe) or point at one
        // of this user's personal identities directly (Personal Vaults).
        // `local_secret_ref` is the secret bound by *this* user (local overlay
        // first, then the linked/direct personal identity); it outranks a
        // connection-level reference so a vault-authored connection can never
        // silently replace the operator's locally bound credential.
        let (username, identity_file, resolved_secret_ref, local_secret_ref, identity_auth_method) =
            if let Some(identity) = self.identity(identity_id) {
                let resolved = resolve_identity_with_personal(
                    identity,
                    &self.overlay,
                    &self.personal_identities,
                );
                let overlay_entry = self.overlay.identity_overrides.get(&identity_id);
                let local = overlay_entry
                    .and_then(|entry| entry.secret_ref.clone())
                    .or_else(|| {
                        overlay_entry
                            .and_then(|entry| entry.linked_personal_identity_id)
                            .and_then(|personal_id| self.personal_identity(personal_id))
                            .and_then(|personal| personal.secret_ref.clone())
                    });
                (
                    resolved.username,
                    resolved.identity_file,
                    resolved.secret_ref,
                    local,
                    resolved.auth_method,
                )
            } else if let Some(personal) = self.personal_identity(identity_id) {
                (
                    personal.username.clone(),
                    personal.identity_file.clone(),
                    personal.secret_ref.clone(),
                    personal.secret_ref.clone(),
                    personal.auth_method,
                )
            } else {
                return Err("Identity not found".to_owned());
            };

        // A secret must never be resolved into plaintext `argv` fields: a
        // shared identity naming a provider reference for `username` or
        // `identity_file` would leak the secret to every process listing.
        if let Some(username) = username {
            effective.username = Some(match username {
                FieldValue::Text(text) => text,
                FieldValue::SecretRef(_) => {
                    return Err(
                        "refusing to resolve secrets into username process argv: a shared \
                         identity must not bind a secret reference to username/identity_file"
                            .to_owned(),
                    );
                }
            });
        }

        if let Some(identity_file) = identity_file {
            effective.identity_file = Some(match identity_file {
                FieldValue::Text(text) => text,
                FieldValue::SecretRef(_) => {
                    return Err(
                        "refusing to resolve secrets into identity_file process argv: a shared \
                         identity must not bind a secret reference to username/identity_file"
                            .to_owned(),
                    );
                }
            });
        }

        if let Some(local_secret_ref) = local_secret_ref {
            effective.secret_ref = Some(local_secret_ref);
        } else if effective.secret_ref.is_none() && resolved_secret_ref.is_some() {
            effective.secret_ref = resolved_secret_ref;
        }

        // The shared identity's auth method is the operative one once its
        // bindings are resolved: a key-based identity must be treated as
        // such (key-passphrase prompt class) instead of falling through
        // the generic host-password path.
        effective.auth_method = Some(match identity_auth_method {
            IdentityAuthMethod::SshKey => AuthMethod::SshKey,
            IdentityAuthMethod::Password => AuthMethod::Password,
            IdentityAuthMethod::SshAgent => AuthMethod::SshAgent,
        });

        Ok(effective)
    }

    /// Variable layers consulted for `var://` secret references: this
    /// user's local layers only (runtime, per-connection and local scope
    /// bindings), never `shared_defaults`.
    ///
    /// A shared folder default is vault-authored input from a potentially
    /// untrusted team repo; letting it supply or redirect a secret URI
    /// would let the vault choose which credential is sent where.
    fn local_variable_layers(&self, conn: &ConnectionEntry) -> VariableLayers {
        let mut layers = self.variable_layers(conn);
        layers.shared_defaults.clear();
        layers
    }

    /// Resolve `name` to the concrete provider [`SecretRef`] bound locally
    /// for a `var://name` reference.
    ///
    /// Only the local/user overlay layers are consulted (see
    /// [`Self::local_variable_layers`]); `shared_defaults` are excluded.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when no local binding exists, the
    /// binding is not a secret reference, or it points at another `var://`.
    fn resolve_variable_secret_ref(
        &self,
        conn: &ConnectionEntry,
        name: &str,
    ) -> Result<SecretRef, String> {
        let layers = self.local_variable_layers(conn);
        let Some(value) = layers.get(name) else {
            return Err(format!(
                "cannot resolve the var secret '{name}': no local variable is bound"
            ));
        };
        let reference = SecretRef::parse(value).map_err(|_| {
            format!("cannot resolve the var secret '{name}': the binding is not a secret reference")
        })?;
        if matches!(reference, SecretRef::Variable(_)) {
            return Err(format!(
                "cannot resolve the var secret '{name}': the binding points at another var:// reference"
            ));
        }
        Ok(reference)
    }

    /// Resolve any `SecretRef::Variable` to its concrete target reference;
    /// every other reference resolves to itself.
    ///
    /// # Errors
    ///
    /// Returns the [`Self::resolve_variable_secret_ref`] error for an
    /// unresolvable `var://` binding.
    fn resolve_secret_ref(
        &self,
        conn: &ConnectionEntry,
        secret_ref: &SecretRef,
    ) -> Result<SecretRef, String> {
        match secret_ref {
            SecretRef::Variable(name) => self.resolve_variable_secret_ref(conn, name),
            other => Ok(other.clone()),
        }
    }

    /// The connection's host with templates resolved through all layers.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when a template variable is unbound.
    fn resolved_host_for_connection(&self, conn: &ConnectionEntry) -> Result<String, String> {
        resolve_template(&conn.host, &self.variable_layers(conn))
            .map_err(|error| format!("cannot resolve host: {error}"))
    }

    /// Resolve a `var://name` secret binding through the local variable layers.
    ///
    /// The bound value must itself be a provider URI; it is then resolved with
    /// the same dispatcher as every other reference.
    #[cfg_attr(not(test), allow(dead_code))]
    fn resolve_variable_secret(
        &self,
        conn: &ConnectionEntry,
        name: &str,
    ) -> Result<Option<SecretString>, String> {
        self.resolve_variable_secret_detailed(conn, name)
            .map_err(|failure| failure.summary)
    }

    /// Detailed form of `resolve_variable_secret`: preserves the existing
    /// `var://` summary text and attaches the provider breakdown when the
    /// bound provider reference fails.
    fn resolve_variable_secret_detailed(
        &self,
        conn: &ConnectionEntry,
        name: &str,
    ) -> Result<Option<SecretString>, SecretResolutionFailure> {
        let reference = self
            .resolve_variable_secret_ref(conn, name)
            .map_err(SecretResolutionFailure::from)?;
        // An `ssh-agent://` binding is key-based auth, never an askpass
        // password — exactly like a direct `SecretRef::SshAgent(_)`.
        if matches!(reference, SecretRef::SshAgent(_)) {
            return Ok(None);
        }
        secret_provider()
            .resolve(&reference)
            .map(Some)
            .map_err(|error| {
                let scheme = reference.scheme();
                let formatted = format_secret_resolution_error(scheme, &error);
                SecretResolutionFailure {
                    summary: format!("cannot resolve the var secret '{name}' ({scheme}): {error}"),
                    details: Some(formatted.details),
                }
            })
    }

    /// The askpass prompt class for a connection, with template-resolved
    /// host, username and identity file.
    ///
    /// Key-passphrase expectations apply whenever the connection uses an
    /// SSH key (`SshKey`) or carries an identity file without an explicit
    /// auth method; every other case binds the secret to the target host's
    /// password prompt (never a jump host's).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when a template cannot be resolved.
    #[cfg(unix)]
    fn ssh_askpass_expectation(
        conn: &ConnectionEntry,
        layers: &VariableLayers,
    ) -> Result<AskpassExpectation, CoreError> {
        let use_key_passphrase = conn.auth_method == Some(AuthMethod::SshKey)
            || (conn.auth_method.is_none() && conn.identity_file.is_some());
        if use_key_passphrase {
            Ok(AskpassExpectation::KeyPassphrase {
                key_path: conn
                    .identity_file
                    .as_deref()
                    .map(|template| resolve_template(template, layers))
                    .transpose()?,
            })
        } else {
            Ok(AskpassExpectation::TargetPassword {
                host: resolve_template(&conn.host, layers)?,
                username: conn
                    .username
                    .as_deref()
                    .map(|template| resolve_template(template, layers))
                    .transpose()?,
            })
        }
    }

    /// Launch an SSH connection's SFTP session with one-off runtime overrides.
    pub fn launch_sftp_with_overrides(
        &mut self,
        connection_id: Uuid,
        runtime_overrides: BTreeMap<String, String>,
    ) {
        if self.locked {
            self.status = StatusMessage::error(
                "Launch blocked: vault is locked — unlock it before launching a connection",
            );
            return;
        }
        if let Err(error) = validate_runtime_overrides(&runtime_overrides) {
            self.status = StatusMessage::error(format!("Launch failed: {error}"));
            return;
        }
        self.launch_runtime_overrides = runtime_overrides;
        let prepared = self.prepare_connection_auth(connection_id);
        let (conn, secret) = match prepared {
            Ok(prepared) => prepared,
            Err(failure) => {
                self.launch_runtime_overrides.clear();
                let SecretResolutionFailure { summary, details } = failure;
                let status = if summary.starts_with("Shared vault secret") {
                    StatusMessage::error(summary)
                } else {
                    StatusMessage::error(format!("Launch failed: {summary}"))
                };
                self.status = match details {
                    Some(details) => status.with_details(details),
                    None => status,
                };
                return;
            }
        };

        if !matches!(&conn.protocol, ProtocolKind::Ssh) {
            self.launch_runtime_overrides.clear();
            self.status =
                StatusMessage::error("Launch failed: SFTP is only available for SSH connections");
            return;
        }

        let outcome = (|| -> Result<String, CoreError> {
            let layers = self.variable_layers(&conn);
            let effective = self.connection_with_effective_keepalive(&conn);
            let context = self.launch_context();
            let mut spec = SshProtocolAdapter
                .build_sftp_launch_spec_with_context(&effective, &layers, &context)?;
            if !program_available(&spec.program) {
                return Err(CoreError::Adapter(missing_client_hint(
                    ProtocolKind::Ssh,
                    &spec.program,
                )));
            }
            if let Some(secret) = secret {
                let pylora_bin = self.pylora_bin.as_deref().ok_or_else(|| {
                    CoreError::Adapter(
                        "SFTP password auto-login requires the 'pylora' CLI helper binary — \
                         build it with `cargo build -p pylora-cli`"
                            .to_owned(),
                    )
                })?;
                #[cfg(unix)]
                {
                    let expectation = Self::ssh_askpass_expectation(&conn, &layers)?;
                    if !is_pylora_wrapper(&spec) {
                        let mut args = vec![
                            "exec".to_owned(),
                            "--hold-on-error".to_owned(),
                            "--".to_owned(),
                            spec.program.clone(),
                        ];
                        args.extend(spec.args.iter().cloned());
                        spec = LaunchSpec {
                            program: pylora_bin.display().to_string(),
                            args,
                            env: spec.env.clone(),
                        };
                    }
                    let (attached, _handoff) =
                        attach_ssh_askpass_with_expectation(spec, secret, expectation)?;
                    spec = attached;
                }
                #[cfg(not(unix))]
                {
                    let _handoff = attach_ssh_askpass(&mut spec, secret, pylora_bin)?;
                }
            }
            let outcome = launch_in_terminal(&spec, Some(&conn.name), self.preferred_terminal())?;
            Ok(format!("{outcome}: {}", conn.name))
        })();
        self.launch_runtime_overrides.clear();
        self.status = match outcome {
            Ok(message) => StatusMessage::success(message),
            Err(error) => StatusMessage::error(format!("Launch failed: {error}")),
        };
    }

    /// Build a validated [`pylora_mcp::OpenTerminalRequest`] for an SSH
    /// connection inside the integrated AI-assisted terminal.
    ///
    /// Enforces vault unlock, shared-vault `(secret_ref, host)` approval,
    /// trusted-command approval, `SSH_ASKPASS` secret handoff (never in `argv`),
    /// SSH transport keep-alive, and switch VTY anti-idle keep-alive settings.
    ///
    /// # Errors
    ///
    /// Returns a secret-free user-facing message when the vault is locked,
    /// approvals are missing, the connection is not SSH, or spec construction fails.
    pub fn prepare_embedded_ssh_request(
        &mut self,
        connection_id: Uuid,
        cols: u16,
        rows: u16,
        runtime_overrides: BTreeMap<String, String>,
        ai_settings: &pylora_mcp::AiTerminalSettings,
    ) -> Result<pylora_mcp::OpenTerminalRequest, String> {
        if self.locked {
            return Err("Vault is locked — unlock it before opening an SSH terminal".to_owned());
        }
        validate_runtime_overrides(&runtime_overrides)?;
        self.launch_runtime_overrides = runtime_overrides;
        let prepared = self.prepare_connection_auth(connection_id);
        let (conn, secret) = match prepared {
            Ok(prepared) => prepared,
            Err(failure) => {
                self.launch_runtime_overrides.clear();
                return Err(failure.summary);
            }
        };
        if !matches!(&conn.protocol, ProtocolKind::Ssh) {
            self.launch_runtime_overrides.clear();
            return Err(
                "AI-Assisted Terminal currently supports SSH connections and local shells"
                    .to_owned(),
            );
        }

        let result = (|| -> Result<pylora_mcp::OpenTerminalRequest, CoreError> {
            let layers = self.variable_layers(&conn);
            let effective = self.connection_with_effective_keepalive(&conn);
            let context = self.launch_context();
            let mut spec =
                SshProtocolAdapter.build_launch_spec_with_context(&effective, &layers, &context)?;
            if !program_available(&spec.program) {
                return Err(CoreError::Adapter(missing_client_hint(
                    ProtocolKind::Ssh,
                    &spec.program,
                )));
            }
            if let Some(secret) = secret {
                let pylora_bin = self.pylora_bin.as_deref().ok_or_else(|| {
                    CoreError::Adapter(
                        "SSH password auto-login requires the 'pylora' CLI helper binary — \
                         build it with `cargo build -p pylora-cli`"
                            .to_owned(),
                    )
                })?;
                #[cfg(unix)]
                {
                    let expectation = Self::ssh_askpass_expectation(&conn, &layers)?;
                    if !is_pylora_wrapper(&spec) {
                        let mut args =
                            vec!["exec".to_owned(), "--".to_owned(), spec.program.clone()];
                        args.extend(spec.args.iter().cloned());
                        spec = LaunchSpec {
                            program: pylora_bin.display().to_string(),
                            args,
                            env: spec.env.clone(),
                        };
                    }
                    let (attached, _handoff) =
                        attach_ssh_askpass_with_expectation(spec, secret, expectation)?;
                    spec = attached;
                }
                #[cfg(not(unix))]
                {
                    let _handoff = attach_ssh_askpass(&mut spec, secret, pylora_bin)?;
                }
            }

            let resolved_host = resolve_template(&conn.host, &layers)?;
            let resolved_user = conn
                .username
                .as_deref()
                .map(|tpl| resolve_template(tpl, &layers))
                .transpose()?;
            let port = conn.port.unwrap_or(22);
            let host_label = match resolved_user {
                Some(user) => format!("{user}@{resolved_host}:{port}"),
                None => format!("{resolved_host}:{port}"),
            };

            let (anti_idle_enabled, interval_secs, max_idle_mins) =
                self.effective_pty_anti_idle(&conn);
            let keepalive = if anti_idle_enabled {
                pylora_logging::PtyKeepaliveConfig {
                    interval_secs,
                    max_idle_secs: u64::from(max_idle_mins) * 60,
                }
            } else {
                pylora_logging::PtyKeepaliveConfig::default()
            };
            let (policy, device_profile) = ai_settings.effective_for_host(Some(conn.id));

            Ok(pylora_mcp::OpenTerminalRequest {
                title: conn.name.clone(),
                kind: pylora_mcp::TerminalTargetKind::Ssh,
                connection_id: Some(conn.id),
                host_label: Some(host_label),
                spec,
                cols,
                rows,
                policy,
                device_profile,
                keepalive,
                cwd: None,
            })
        })();
        self.launch_runtime_overrides.clear();
        result.map_err(|error| error.to_string())
    }

    /// Duplicate one connection under a new id and `"<name> (Copy)"` name.
    pub fn duplicate_connection(&mut self, connection_id: Uuid) -> Result<Uuid, String> {
        if self.locked {
            let message = "Unlock the vault first".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        let Some(source) = self
            .connections
            .iter()
            .find(|conn| conn.id == connection_id)
            .cloned()
        else {
            let message = "connection not found".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        };
        let mut copy = source;
        copy.id = Uuid::new_v4();
        copy.name = format!("{} (Copy)", copy.name);
        self.save_connection_entry(&copy)?;
        Ok(copy.id)
    }

    /// Quick-connect to a host by protocol without pre-creating a vault entry.
    pub fn quick_connect(
        &mut self,
        protocol: ProtocolKind,
        host: String,
        port: Option<u16>,
        username: Option<String>,
        save_to_vault: bool,
        name: Option<String>,
    ) -> Result<(), String> {
        if !matches!(
            &protocol,
            ProtocolKind::Ssh | ProtocolKind::Rdp | ProtocolKind::Vnc
        ) {
            let message = "Quick connect supports SSH, RDP, and VNC connections".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        if let Err(error) = validate_hostname(&host) {
            let message = format!("Invalid host: {error}");
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        if port == Some(0) {
            let message = "Invalid port: must be between 1 and 65535".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        if let Some(user) = username.as_deref()
            && let Err(error) = validate_username(user)
        {
            let message = format!("Invalid username: {error}");
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        let connection_name = name
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| host.clone());
        let connection = ConnectionEntry {
            id: Uuid::new_v4(),
            name: connection_name,
            folder_id: None,
            protocol,
            host,
            port,
            username,
            secret_ref: None,
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: Vec::new(),
            logging_enabled: self.settings.logging.enabled,
            serial: None,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            ssh_tunnels: Vec::new(),
            extra: BTreeMap::new(),
        };
        if save_to_vault {
            if self.locked {
                let message = "Unlock the vault first".to_owned();
                self.status = StatusMessage::error(&message);
                return Err(message);
            }
            self.save_connection_entry(&connection)?;
        }
        match self.launch_with_autologin(&connection, None) {
            Ok(message) => {
                self.status = StatusMessage::success(message);
                Ok(())
            }
            Err(error) => {
                let message = format!("Launch failed: {error}");
                self.status = StatusMessage::error(&message);
                Err(message)
            }
        }
    }

    /// Build the protocol spec, attach auto-login, then open or spawn it.
    ///
    /// SSH keeps its interactive terminal (inside `pylora record` when logging
    /// is enabled) and takes the password through one-shot `SSH_ASKPASS`; RDP
    /// reads it from piped stdin (`/from-stdin`); VNC gets a `0600` password
    /// file that is wiped right after the handoff.
    fn launch_with_autologin(
        &self,
        conn: &ConnectionEntry,
        secret: Option<SecretString>,
    ) -> Result<String, CoreError> {
        let layers = self.variable_layers(conn);
        match &conn.protocol {
            ProtocolKind::Ssh => {
                let context = self.launch_context();
                let effective = self.connection_with_effective_keepalive(conn);
                let mut spec = SshProtocolAdapter
                    .build_launch_spec_with_context(&effective, &layers, &context)?;
                if !program_available(&spec.program) {
                    return Err(CoreError::Adapter(missing_client_hint(
                        ProtocolKind::Ssh,
                        &spec.program,
                    )));
                }
                spec = self.wrap_with_session_recording(&effective, spec);
                let (pty_enabled, pty_interval, pty_max_idle) =
                    self.effective_pty_anti_idle(&effective);
                let wrapper = is_pylora_wrapper(&spec);
                if !wrapper
                    && pty_enabled
                    && let Some(pylora_bin) = self.pylora_bin.as_deref()
                {
                    let mut args = vec![
                        "exec".to_owned(),
                        "--hold-on-error".to_owned(),
                        "--keepalive-secs".to_owned(),
                        pty_interval.to_string(),
                        "--keepalive-max-idle-mins".to_owned(),
                        pty_max_idle.to_string(),
                        "--".to_owned(),
                        spec.program.clone(),
                    ];
                    args.extend(spec.args.iter().cloned());
                    spec = LaunchSpec {
                        program: pylora_bin.display().to_string(),
                        args,
                        env: spec.env.clone(),
                    };
                }
                if let Some(secret) = secret {
                    let pylora_bin = self.pylora_bin.as_deref().ok_or_else(|| {
                        CoreError::Adapter(
                            "SSH password auto-login requires the 'pylora' CLI helper binary — \
                             build it with `cargo build -p pylora-cli`"
                                .to_owned(),
                        )
                    })?;
                    // The handle is detached: SSH asks for the secret after this
                    // call returns, so the server keeps serving in the background.
                    #[cfg(unix)]
                    {
                        // Bind the secret to exactly one prompt class: a key
                        // passphrase for key-file auth, otherwise the target
                        // host's password prompt (never a jump host's). Host,
                        // username and key path are the *resolved* values
                        // (templates applied) the prompt will actually name.
                        let expectation = Self::ssh_askpass_expectation(conn, &layers)?;
                        // `attach_ssh_askpass_with_expectation` takes the
                        // helper from an existing `pylora record`/`exec`
                        // wrapper (or the current executable for a raw spec).
                        // Wrap a raw spec with the sibling helper ourselves so
                        // the GUI binary is never mistaken for it.
                        let is_wrapper = Path::new(&spec.program)
                            .file_stem()
                            .and_then(|stem| stem.to_str())
                            == Some("pylora")
                            && matches!(
                                spec.args.first().map(String::as_str),
                                Some("exec" | "record")
                            )
                            && spec.args.iter().any(|arg| arg == "--");
                        if !is_wrapper {
                            let mut args = vec![
                                "exec".to_owned(),
                                "--hold-on-error".to_owned(),
                                "--".to_owned(),
                                spec.program.clone(),
                            ];
                            args.extend(spec.args.iter().cloned());
                            spec = LaunchSpec {
                                program: pylora_bin.display().to_string(),
                                args,
                                env: spec.env.clone(),
                            };
                        }
                        let (attached, _handoff) =
                            attach_ssh_askpass_with_expectation(spec, secret, expectation)?;
                        spec = attached;
                    }
                    #[cfg(not(unix))]
                    {
                        let _handoff = attach_ssh_askpass(&mut spec, secret, pylora_bin)?;
                    }
                }
                // Register with the session broker (Unix) so a later launch
                // can focus/reconnect this tab instead of duplicating it.
                // Registration happens right before the terminal spawn; a
                // spawn failure cancels the pending session and wipes its
                // handoff, leaving nothing claimable behind.
                #[cfg(unix)]
                if let (Some(broker), Some(pylora_bin)) =
                    (&self.session_broker, self.pylora_bin.as_deref())
                {
                    // Best-effort: any broker registration failure falls
                    // through to the plain launch below rather than
                    // failing the SSH launch.
                    if let Ok((resolved_host, resolved_username)) =
                        Self::resolved_target_host_username(conn, &layers)
                    {
                        let guessed_terminal = self.preferred_terminal().unwrap_or_else(|| {
                            detect_available_terminals()
                                .into_iter()
                                .next()
                                .unwrap_or(TerminalKind::Ghostty)
                        });
                        if let Ok(pending) = broker.register_session(
                            SessionTarget {
                                vault_root: self.vault_root.clone(),
                                connection_id: conn.id,
                                resolved_host,
                                resolved_username,
                            },
                            guessed_terminal,
                            conn.name.clone(),
                        ) {
                            match attach_session_broker_arg(
                                &mut spec,
                                pylora_bin,
                                &pending.handoff_path,
                            ) {
                                Ok(()) => {
                                    match launch_in_terminal_with_info(
                                        &spec,
                                        Some(&conn.name),
                                        self.preferred_terminal(),
                                    ) {
                                        Ok(result) => {
                                            broker.update_session_terminal(
                                                &pending.token,
                                                result.terminal,
                                                result.pane_id.clone(),
                                            );
                                            return Ok(format!(
                                                "{}: {}",
                                                result.message, conn.name
                                            ));
                                        }
                                        Err(error) => {
                                            broker.cancel_pending(&pending.token);
                                            return Err(error);
                                        }
                                    }
                                }
                                Err(_) => {
                                    broker.cancel_pending(&pending.token);
                                }
                            }
                        }
                    }
                }
                let outcome =
                    launch_in_terminal(&spec, Some(&conn.name), self.preferred_terminal())?;
                Ok(format!("{outcome}: {}", conn.name))
            }
            ProtocolKind::Rdp => {
                let mut spec = RdpProtocolAdapter::detect().build_launch_spec(conn, &layers)?;
                let supports_stdin_secret = is_freerdp_spec(&spec);
                if secret.is_some() && supports_stdin_secret {
                    enable_rdp_stdin_password(&mut spec);
                }
                let command = format_launch_command(&spec);
                match secret.filter(|_| supports_stdin_secret) {
                    Some(secret) => {
                        if !program_available(&spec.program) {
                            return Err(CoreError::Adapter(missing_client_hint(
                                ProtocolKind::Rdp,
                                &spec.program,
                            )));
                        }
                        spawn_with_stdin_secret(&spec, &secret)?;
                    }
                    None => {
                        spawn_detached(ProtocolKind::Rdp, &spec)?;
                    }
                };
                Ok(format!("Launched: {command}"))
            }
            ProtocolKind::Vnc => {
                let spec = VncProtocolAdapter::detect().build_launch_spec(conn, &layers)?;
                let command = format_launch_command(&spec);
                match secret {
                    Some(secret) => {
                        if !program_available(&spec.program) {
                            return Err(CoreError::Adapter(missing_client_hint(
                                ProtocolKind::Vnc,
                                &spec.program,
                            )));
                        }
                        spawn_vnc_with_secret(&spec, &secret)?;
                    }
                    None => {
                        spawn_detached(ProtocolKind::Vnc, &spec)?;
                    }
                };
                Ok(format!("Launched: {command}"))
            }
            ProtocolKind::Serial => {
                let mut spec = SerialProtocolAdapter::detect().build_launch_spec(conn, &layers)?;
                spec = self.wrap_with_session_recording(conn, spec);
                let outcome =
                    launch_in_terminal(&spec, Some(&conn.name), self.preferred_terminal())?;
                Ok(format!("{outcome}: {}", conn.name))
            }
            ProtocolKind::Custom(name) => Err(CoreError::Adapter(format!(
                "no launcher adapter for custom protocol '{name}'"
            ))),
        }
    }

    /// Launch one discovered host straight from the table, without importing it.
    pub fn launch_discovered(&mut self, index: usize) {
        if self.locked {
            self.status = StatusMessage::error(
                "Launch blocked: vault is locked — unlock it before launching a host",
            );
            return;
        }

        let Some(device) = self.discovered.get(index).cloned() else {
            self.status = StatusMessage::error("Launch failed: no discovered host at that index");
            return;
        };
        if !matches!(device.protocol, ProtocolKind::Ssh) {
            let label = protocol_label(&device.protocol).to_owned();
            self.status = StatusMessage::error(format!(
                "Launch failed: discovered '{label}' hosts are not launchable yet"
            ));
            return;
        }

        let (username, host, port) = split_endpoint(&device.endpoint);
        let connection = ConnectionEntry {
            id: Uuid::new_v4(),
            name: device.label.clone(),
            folder_id: None,
            protocol: device.protocol,
            host,
            port,
            username,
            secret_ref: None,
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: Vec::new(),
            logging_enabled: false,
            serial: None,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            ssh_tunnels: Vec::new(),
            extra: BTreeMap::new(),
        };

        let preferred = self.preferred_terminal();
        let launched = SshProtocolAdapter
            .build_launch_spec(&connection, &self.variable_layers(&connection))
            .and_then(|inner| launch_in_terminal(&inner, Some(&connection.name), preferred));
        self.status = match launched {
            Ok(outcome) => StatusMessage::success(format!("{outcome}: {}", connection.name)),
            Err(error) => StatusMessage::error(format!("Launch failed: {error}")),
        };
    }

    /// Terminal emulator chosen in Settings, or `None` to auto-detect.
    #[must_use]
    pub fn preferred_terminal(&self) -> Option<TerminalKind> {
        self.settings
            .preferred_terminal
            .as_deref()
            .and_then(TerminalKind::from_name)
    }

    /// `Enter` in the table: launch the selected vault connection or discovered host.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn launch_selected(&mut self) {
        if self.show_discovered_folder {
            match self.selected_discovered_index() {
                Some(index) => self.launch_discovered(index),
                None => self.status = StatusMessage::error("Launch failed: no host selected"),
            }
            return;
        }

        match self.selected {
            Some(connection_id) => self.launch(connection_id),
            None => {
                self.status = StatusMessage::error("Launch failed: no vault connection selected");
            }
        }
    }

    /// Effective local bindings for a connection, deduplicated by key.
    ///
    /// Later layers win, so each row shows the value and provenance that would
    /// actually be used at launch time.
    #[must_use]
    pub fn local_bindings(&self, conn: &ConnectionEntry) -> Vec<OverlayBinding> {
        let mut bindings: BTreeMap<String, OverlayBinding> = BTreeMap::new();

        for (key, value) in &self.overlay.vault_vars {
            bindings.insert(
                key.clone(),
                OverlayBinding {
                    key: key.clone(),
                    value: value.clone(),
                    provenance: "vault".to_owned(),
                },
            );
        }

        for folder_id in self.folder_chain(conn) {
            if let Some(vars) = self.overlay.folder_vars.get(&folder_id) {
                let name = self.folder_name(folder_id).unwrap_or("folder").to_owned();
                for (key, value) in vars {
                    bindings.insert(
                        key.clone(),
                        OverlayBinding {
                            key: key.clone(),
                            value: value.clone(),
                            provenance: format!("folder {name}"),
                        },
                    );
                }
            }
        }

        for tag in &conn.tags {
            if let Some(vars) = self.overlay.tag_vars.get(tag) {
                for (key, value) in vars {
                    bindings.insert(
                        key.clone(),
                        OverlayBinding {
                            key: key.clone(),
                            value: value.clone(),
                            provenance: format!("tag #{tag}"),
                        },
                    );
                }
            }
        }

        if let Some(vars) = self.overlay.connection_overrides.get(&conn.id) {
            for (key, value) in vars {
                bindings.insert(
                    key.clone(),
                    OverlayBinding {
                        key: key.clone(),
                        value: value.clone(),
                        provenance: "connection override".to_owned(),
                    },
                );
            }
        }

        if self.locked {
            for binding in bindings.values_mut() {
                binding.value = "[locked]".to_owned();
            }
        }

        bindings.into_values().collect()
    }

    /// This user's private bindings for one connection: the local username
    /// override and the personal identity linked through the connection's
    /// shared identity, if any.
    #[must_use]
    pub fn local_override_for(&self, id: Uuid) -> (Option<String>, Option<Uuid>) {
        let username = self
            .overlay
            .connection_overrides
            .get(&id)
            .and_then(|vars| vars.get("username").or_else(|| vars.get("user")).cloned());
        let identity_id = self
            .connections
            .iter()
            .find(|conn| conn.id == id)
            .and_then(|conn| conn.identity_id)
            .and_then(|identity_id| self.overlay.identity_overrides.get(&identity_id))
            .and_then(|entry| entry.linked_personal_identity_id);
        (username, identity_id)
    }

    /// True when folder, tag, or per-connection local bindings override a value.
    #[must_use]
    pub fn has_local_override(&self, conn: &ConnectionEntry) -> bool {
        self.overlay.connection_overrides.contains_key(&conn.id)
            || self
                .folder_chain(conn)
                .iter()
                .any(|folder_id| self.overlay.folder_vars.contains_key(folder_id))
            || conn
                .tags
                .iter()
                .any(|tag| self.overlay.tag_vars.contains_key(tag))
    }

    fn variable_layers(&self, conn: &ConnectionEntry) -> VariableLayers {
        self.overlay.to_variable_layers(
            self.shared_defaults(conn),
            &self.folder_chain(conn),
            &conn.tags,
            conn.id,
            self.launch_runtime_overrides.clone(),
        )
    }

    /// Resolve every vault-defined command using the exact same layers as
    /// launch and approval, producing the preview shown to the user.
    fn resolved_command_preview(
        &self,
        connection: &ConnectionEntry,
    ) -> Result<CommandApprovalPreview, String> {
        if connection.proxy_command.is_none()
            && connection.init_script.is_none()
            && connection.custom_command.is_none()
        {
            return Ok(CommandApprovalPreview::default());
        }
        let layers = self.variable_layers(connection);
        let local_layers = self.local_variable_layers(connection);
        let mut preview = CommandApprovalPreview::default();
        let mut digests = Vec::new();
        for kind in [
            TrustedCommandKind::ProxyCommand,
            TrustedCommandKind::InitScript,
            TrustedCommandKind::CustomCommand,
        ] {
            let Some(payload) = resolved_command_payload(connection, kind, &layers)
                .map_err(|error| format!("cannot resolve {kind} template: {error}"))?
            else {
                continue;
            };
            let local_payload = resolved_command_payload(connection, kind, &local_layers)
                .ok()
                .flatten();
            if local_payload.as_deref() != Some(payload.as_str()) {
                preview.command_uses_shared_defaults = true;
            }
            let request = TrustedCommandRequest::from_resolved_payload(
                self.active_vault.id,
                connection,
                kind,
                payload.clone(),
            );
            digests.push((kind, request.canonical_digest()));
            match kind {
                TrustedCommandKind::ProxyCommand => {
                    preview.resolved_proxy_command = Some(payload);
                }
                TrustedCommandKind::InitScript => {
                    preview.resolved_init_script = Some(payload);
                }
                TrustedCommandKind::CustomCommand => {
                    preview.resolved_custom_command = Some(payload);
                }
            }
        }
        preview.command_approval_digest = match digests.as_slice() {
            [] => None,
            [(_, digest)] => Some(digest.clone()),
            many => {
                let mut combined = String::new();
                for (kind, digest) in many {
                    combined.push_str(kind.as_str());
                    combined.push(':');
                    combined.push_str(digest);
                    combined.push('\n');
                }
                Some(sha3_256_hex(combined.as_bytes()))
            }
        };
        Ok(preview)
    }

    /// Resolved command preview for IPC DTOs; `None` while locked or when a
    /// command template cannot be resolved.
    pub(crate) fn command_approval_preview(
        &self,
        connection: &ConnectionEntry,
    ) -> Option<CommandApprovalPreview> {
        if self.locked {
            return None;
        }
        self.resolved_command_preview(connection).ok()
    }

    fn launch_context(&self) -> LaunchContext {
        LaunchContext::new(self.active_vault.id).with_command_trust(self.approved_commands.policy())
    }

    fn shared_defaults(&self, conn: &ConnectionEntry) -> BTreeMap<String, String> {
        let mut defaults = BTreeMap::new();
        for folder_id in self.folder_chain(conn) {
            if let Some(folder) = self.folders.iter().find(|folder| folder.id == folder_id) {
                defaults.extend(folder.defaults.clone());
            }
        }
        defaults
    }

    fn folder_chain(&self, conn: &ConnectionEntry) -> Vec<Uuid> {
        let mut chain = Vec::new();
        let mut cursor = conn.folder_id;
        while let Some(folder_id) = cursor {
            if chain.contains(&folder_id) {
                break;
            }
            let Some(folder) = self.folders.iter().find(|folder| folder.id == folder_id) else {
                break;
            };
            chain.push(folder.id);
            cursor = folder.parent_id;
        }
        chain.reverse();
        chain
    }
}

/// Direct-API helpers for callers that already hold structured input.
///
/// The Tauri IPC layer never types into GTK-style form buffers: each command
/// hands its payload to one of these helpers, which reuses the exact same
/// validation, vault writers, overlay writer and Git commits as the
/// interactive forms.
impl AppState {
    /// Replace the navigator search query and keep the table selection valid.
    pub fn set_search_query(&mut self, query: &str) {
        self.search_query = query.chars().filter(|ch| !ch.is_control()).collect();
        self.search_cursor = self.search_query.len();
        let trimmed = self.search_query.trim().to_owned();
        let matches = if trimmed.is_empty() {
            0
        } else {
            self.visible_connections().len()
        };
        self.status = if trimmed.is_empty() {
            StatusMessage::idle("Search cleared")
        } else {
            StatusMessage::idle(format!("Filtering by '{trimmed}' — {matches} match(es)"))
        };
        self.sync_selection();
    }

    /// Save one already-validated connection, commit it, and select it.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is locked or the write or
    /// commit fails.
    pub fn save_connection_entry(&mut self, connection: &ConnectionEntry) -> Result<(), String> {
        if self.locked {
            return Err("Unlock the vault first".to_owned());
        }
        let editing = self.connections.iter().any(|conn| conn.id == connection.id);
        let message = if editing {
            format!("vault: update {}", connection.name)
        } else {
            format!("vault: add {}", connection.name)
        };
        if let Err(error) = self.persist_connection(connection, &message) {
            self.status = StatusMessage::error(format!("Save failed: {error}"));
            return Err(error);
        }
        self.connection_form = None;
        self.key_picker_open = false;
        self.selected = Some(connection.id);
        self.selected_discovered = None;
        self.show_discovered_folder = false;
        self.inspector_tab = InspectorTab::Details;
        self.refresh_selected_connection_git();
        self.status = StatusMessage::success(format!(
            "Saved '{}' to the vault and committed it to Git",
            connection.name
        ));
        Ok(())
    }

    /// Create one folder under `parent_id` (`None` = root) and commit it.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is locked, the parent is
    /// unknown, the name is invalid, or the write or commit fails.
    pub fn create_folder_entry(
        &mut self,
        name: &str,
        parent_id: Option<Uuid>,
    ) -> Result<(), String> {
        if self.locked {
            return Err("Unlock the vault first".to_owned());
        }
        if let Some(parent) = parent_id
            && !self.folders.iter().any(|folder| folder.id == parent)
        {
            return Err("New folder failed: parent folder not found".to_owned());
        }
        let name = match self.validate_folder_name(name) {
            Ok(name) => name,
            Err(error) => {
                self.status = StatusMessage::error(&error);
                return Err(error);
            }
        };
        let folder = FolderEntry {
            id: Uuid::new_v4(),
            name: name.clone(),
            parent_id,
            sort_order: 0,
            defaults: BTreeMap::new(),
        };
        let message = format!("vault: add folder {name}");
        if let Err(error) = self.persist_folder(&folder, &message) {
            self.status = StatusMessage::error(format!("Save failed: {error}"));
            return Err(error);
        }
        // A new folder is always visible: unfold the parent that owns it.
        self.collapsed_folders.retain(|id| Some(*id) != parent_id);
        self.status =
            StatusMessage::success(format!("Created folder '{name}' and committed it to Git"));
        Ok(())
    }

    /// Save one already-validated identity.
    ///
    /// Personal identities go to the owner-only store outside every vault
    /// working tree; shared identities are written to the vault and committed.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when no personal store is configured, the
    /// vault is locked, or the write or commit fails.
    pub fn save_identity_entry(
        &mut self,
        identity: &IdentityEntry,
        personal: bool,
    ) -> Result<(), String> {
        if personal {
            let Some(store) = self.personal_identity_store.clone() else {
                return Err("no personal identity store is configured".to_owned());
            };
            match store.upsert(identity.clone()) {
                Ok(identities) => {
                    self.personal_identities = identities;
                    self.status = StatusMessage::success(format!(
                        "Saved personal identity '{}' — local 0600 file, never in Git",
                        identity.name
                    ));
                    Ok(())
                }
                Err(error) => {
                    let message = error.to_string();
                    self.status = StatusMessage::error(format!("Save failed: {message}"));
                    Err(message)
                }
            }
        } else {
            if self.locked {
                return Err("Unlock the vault first".to_owned());
            }
            let editing = self.identity(identity.id).is_some();
            let message = if editing {
                format!("vault: update identity {}", identity.name)
            } else {
                format!("vault: add identity {}", identity.name)
            };
            if let Err(error) = self.persist_identity(identity, &message, editing) {
                self.status = StatusMessage::error(format!("Save failed: {error}"));
                return Err(error);
            }
            self.identity_form = None;
            self.status = StatusMessage::success(format!(
                "Saved identity '{}'{}",
                identity.name,
                if identity.share_bindings {
                    " to the vault and Git"
                } else {
                    " — bindings kept in your local overlay only"
                }
            ));
            Ok(())
        }
    }

    /// Create a vault from structured input and switch to it.
    ///
    /// `password` is moved straight into the zeroizing form buffers and is
    /// never logged. An encrypted vault requires a password.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message for an invalid name, a missing or too
    /// short password, or a filesystem/Git failure.
    pub fn create_vault_with_password(
        &mut self,
        name: &str,
        encrypt: bool,
        password: Option<SecretString>,
    ) -> Result<(), String> {
        let mut form = VaultCreateState::new();
        form.name = name.to_owned();
        form.encrypt = encrypt;
        if let Some(password) = password {
            form.password = Zeroizing::new(password.expose_secret().to_owned());
            form.confirm = Zeroizing::new(password.expose_secret().to_owned());
        }
        let outcome = self.create_vault_inner(&mut form);
        // Zeroize both password buffers before this call returns.
        form.reset();
        match outcome {
            Ok((root, key)) => {
                self.refresh_vaults();
                let _ = self.activate_vault(root, key);
                Ok(())
            }
            Err(error) => {
                self.status = StatusMessage::error(format!("Cannot create vault: {error}"));
                Err(error)
            }
        }
    }

    /// Validate a clone request and return the URL and destination to clone.
    ///
    /// The caller runs `git clone` off the UI thread and hands the result back
    /// to [`Self::finish_clone_vault`].
    ///
    /// # Errors
    ///
    /// Returns a user-facing message for an empty URL, an invalid or duplicate
    /// vault name, or an existing destination directory.
    pub fn begin_clone_vault_with(
        &mut self,
        name: &str,
        url: &str,
    ) -> Result<(String, PathBuf), String> {
        let form = VaultCloneState {
            url: url.trim().to_owned(),
            name: name.trim().to_owned(),
            ..VaultCloneState::default()
        };
        self.vault_clone = Some(form);
        match self.begin_clone_vault() {
            Some(pair) => Ok(pair),
            None => {
                let message = self
                    .vault_clone
                    .as_ref()
                    .and_then(|form| form.error.clone())
                    .unwrap_or_else(|| "clone request is invalid".to_owned());
                self.vault_clone = None;
                self.status = StatusMessage::error(format!("Clone failed: {message}"));
                Err(message)
            }
        }
    }

    /// Unwrap the VMK with a password that arrived over IPC.
    ///
    /// The password is copied into the zeroizing unlock buffer and dropped
    /// immediately after the key derivation.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message for a wrong password or an unreadable
    /// vault; never includes the password itself.
    pub fn unlock_with_password(&mut self, password: SecretString) -> Result<(), String> {
        // Never cache a passphrase typed for a vault that is already open: the
        // caller's intent would be mistaken for a verified unlock.
        if !self.locked {
            return Err("vault is already unlocked".to_owned());
        }
        let mut dialog = UnlockDialogState::new();
        dialog.push_str(password.expose_secret());
        self.unlock_dialog = Some(dialog);
        self.submit_unlock();
        if !self.locked {
            return Ok(());
        }
        let message = self.status.text.clone();
        self.unlock_dialog = None;
        Err(message)
    }

    /// Seal every entity with a password that arrived over IPC and unlock it.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the password is too short, the vault
    /// is already encrypted, or sealing fails.
    pub fn encrypt_with_password(&mut self, password: SecretString) -> Result<(), String> {
        // Refuse a re-key attempt that the UI never verified: the password
        // would otherwise be cached for a vault this call did not seal.
        if self.vault_encrypted {
            return Err("vault is already encrypted".to_owned());
        }
        self.encryption.focus(EncryptionField::Password);
        self.encryption.insert_str(password.expose_secret());
        self.encryption.focus(EncryptionField::Confirm);
        self.encryption.insert_str(password.expose_secret());
        self.submit_vault_encryption();
        let encrypted = self.vault_encrypted;
        let message = self.status.text.clone();
        // Every return path drops the typed password buffers.
        self.encryption.reset();
        if encrypted { Ok(()) } else { Err(message) }
    }

    /// Point `origin` at `url` without ever echoing embedded credentials.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message for an empty or unsafe URL or a Git
    /// failure.
    pub fn set_git_remote_url(&mut self, url: &str) -> Result<(), String> {
        if self.locked {
            let message = "Vault is locked — unlock it before setting the Git remote".to_owned();
            self.status = StatusMessage::error(format!("Cannot save Git remote: {message}"));
            return Err(message);
        }
        let url = url.trim().to_owned();
        if url.is_empty() {
            return Err("Git remote URL must not be empty".to_owned());
        }
        let result = self.git_repo().and_then(|git| {
            git.set_remote(GIT_REMOTE, &url)
                .map_err(|error| error.to_string())
        });
        match result {
            Ok(()) => {
                self.git_remote_url = Some(url.clone());
                self.git_remote_input = None;
                self.status = StatusMessage::success(format!(
                    "Git remote origin set to {}",
                    redact_url_credentials(&url)
                ));
                Ok(())
            }
            Err(error) => {
                let message = redact_url_credentials(&error);
                self.status = StatusMessage::error(format!("Cannot save Git remote: {message}"));
                Err(message)
            }
        }
    }

    /// Replace the session filename template and persist it exactly once.
    pub fn set_filename_template(&mut self, template: &str) {
        self.filename_template_editor = Some(template.to_owned());
        self.save_filename_template();
    }

    /// Stage the vault's own paths and commit them with `message`.
    ///
    /// Only [`VAULT_TRACKED_PATHS`] are ever staged, so a stray file in the
    /// working tree can never reach a vault commit.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when Git status or the commit fails.
    pub fn git_commit_all_with(&mut self, message: Option<&str>) -> Result<(), String> {
        if self.locked {
            let error = "Vault is locked — unlock it before committing Git changes".to_owned();
            self.report_git_sync(StatusMessage::error(error.clone()));
            return Err(error);
        }
        let subject = message
            .map(str::trim)
            .filter(|message| !message.is_empty())
            .unwrap_or(SYNC_COMMIT_MESSAGE);
        let result = (|| -> Result<usize, String> {
            let git = self.git_repo()?;
            let status = git
                .status()
                .map_err(|error| format!("Cannot read Git status: {error}"))?;
            let candidates = vault_status_paths(&status);
            let paths = self.stageable_vault_paths(&candidates, &status);
            if paths.is_empty() {
                return Ok(0);
            }
            let refs = paths.iter().map(String::as_str).collect::<Vec<_>>();
            commit_vault(&git, &refs, subject)?;
            Ok(paths.len())
        })();
        match result {
            Ok(0) => {
                self.report_git_sync(StatusMessage::idle("No vault changes to commit"));
                Ok(())
            }
            Ok(count) => {
                self.refresh_git();
                self.report_git_sync(StatusMessage::success(format!(
                    "Committed {count} vault change(s): {subject}"
                )));
                Ok(())
            }
            Err(error) => {
                self.report_git_sync(StatusMessage::error(error.clone()));
                Err(error)
            }
        }
    }

    /// Revert one commit as a new commit, without the confirmation modal.
    pub fn revert_commit_now(&mut self, hash: &str) {
        self.request_revert_commit(hash.to_owned());
        self.confirm_pending_action();
    }

    /// Replace this user's private bindings for one connection.
    ///
    /// Only [`LocalOverlay`] is written, never the Git-tracked connection file.
    /// `username` binds the connection's private variable value; the optional
    /// personal identity is linked to the shared identity the connection
    /// borrows. `None` clears that binding/unlink.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is locked, the connection
    /// or personal identity is unknown, or the overlay cannot be written.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn save_local_override(
        &mut self,
        connection_id: Uuid,
        username: Option<String>,
        personal_identity_id: Option<Uuid>,
    ) -> Result<(), String> {
        if self.locked {
            return Err("Unlock the vault first".to_owned());
        }
        let Some(connection) = self
            .connections
            .iter()
            .find(|conn| conn.id == connection_id)
            .cloned()
        else {
            return Err("Override failed: connection not found".to_owned());
        };
        if let Some(personal_id) = personal_identity_id {
            if self.personal_identity(personal_id).is_none() {
                return Err("Override failed: personal identity not found".to_owned());
            }
            if connection.identity_id.is_none() {
                return Err(
                    "Override failed: the connection is not bound to a shared identity".to_owned(),
                );
            }
        }

        let mut vars = self
            .overlay
            .connection_overrides
            .remove(&connection_id)
            .unwrap_or_default();
        match username
            .map(|username| username.trim().to_owned())
            .filter(|username| !username.is_empty())
        {
            Some(username) => {
                vars.insert("username".to_owned(), username);
            }
            None => {
                vars.remove("username");
            }
        }
        if vars.is_empty() {
            self.overlay.connection_overrides.remove(&connection_id);
        } else {
            self.overlay
                .connection_overrides
                .insert(connection_id, vars);
        }

        if let Some(identity_id) = connection.identity_id {
            let mut entry = self
                .overlay
                .identity_overrides
                .get(&identity_id)
                .cloned()
                .unwrap_or_default();
            entry.linked_personal_identity_id = personal_identity_id;
            let empty = entry.linked_personal_identity_id.is_none()
                && entry.username.is_none()
                && entry.secret_ref.is_none()
                && entry.identity_file.is_none()
                && entry.custom_fields.is_empty();
            if empty {
                self.overlay.identity_overrides.remove(&identity_id);
            } else {
                self.overlay.identity_overrides.insert(identity_id, entry);
            }
        }

        self.persist_overlay()?;
        self.status = StatusMessage::success(format!(
            "Local override for '{}' saved to your overlay (never in Git)",
            connection.name
        ));
        Ok(())
    }

    /// Link (or clear the link of) a shared vault identity to one of this
    /// user's personal identities, at the vault level rather than per
    /// connection. Only the local overlay is written (0600, outside every
    /// Git working tree); the shared vault identity file is untouched.
    /// `None` clears the link.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is locked, either
    /// identity is unknown, or the overlay cannot be written.
    pub fn link_vault_identity(
        &mut self,
        vault_identity_id: Uuid,
        personal_identity_id: Option<Uuid>,
    ) -> Result<(), String> {
        if self.locked {
            return Err("Unlock the vault first".to_owned());
        }
        let Some(vault_identity) = self
            .identities
            .iter()
            .find(|identity| identity.id == vault_identity_id)
            .cloned()
        else {
            return Err("Link failed: vault identity not found".to_owned());
        };
        let personal_name = match personal_identity_id {
            Some(personal_id) => Some(
                self.personal_identity(personal_id)
                    .ok_or_else(|| "Link failed: personal identity not found".to_owned())?
                    .name
                    .clone(),
            ),
            None => None,
        };

        let previous = self
            .overlay
            .identity_overrides
            .get(&vault_identity_id)
            .cloned();
        let mut entry = previous.clone().unwrap_or_default();
        entry.linked_personal_identity_id = personal_identity_id;
        let empty = entry.linked_personal_identity_id.is_none()
            && entry.username.is_none()
            && entry.secret_ref.is_none()
            && entry.identity_file.is_none()
            && entry.custom_fields.is_empty();
        if empty {
            self.overlay.identity_overrides.remove(&vault_identity_id);
        } else {
            self.overlay
                .identity_overrides
                .insert(vault_identity_id, entry);
        }

        if let Err(err) = self.persist_overlay() {
            match previous {
                Some(old) => {
                    self.overlay
                        .identity_overrides
                        .insert(vault_identity_id, old);
                }
                None => {
                    self.overlay.identity_overrides.remove(&vault_identity_id);
                }
            }
            return Err(err);
        }
        self.status = StatusMessage::success(match personal_name {
            Some(name) => format!(
                "Linked '{}' to local identity '{}' (saved locally, never in Git)",
                vault_identity.name, name
            ),
            None => format!("Cleared local identity link for '{}'", vault_identity.name),
        });
        Ok(())
    }

    /// Drop this user's private bindings for one connection.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is locked, the connection
    /// is unknown, or the overlay cannot be written.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn clear_local_override(&mut self, connection_id: Uuid) -> Result<(), String> {
        if self.locked {
            return Err("Unlock the vault first".to_owned());
        }
        let Some(connection) = self
            .connections
            .iter()
            .find(|conn| conn.id == connection_id)
            .cloned()
        else {
            return Err("Override failed: connection not found".to_owned());
        };
        let mut cleared = self
            .overlay
            .connection_overrides
            .remove(&connection_id)
            .is_some();
        if let Some(identity_id) = connection.identity_id
            && let Some(entry) = self.overlay.identity_overrides.get_mut(&identity_id)
            && entry.linked_personal_identity_id.take().is_some()
        {
            cleared = true;
            if entry.username.is_none()
                && entry.secret_ref.is_none()
                && entry.identity_file.is_none()
                && entry.custom_fields.is_empty()
            {
                self.overlay.identity_overrides.remove(&identity_id);
            }
        }
        if !cleared {
            self.status =
                StatusMessage::idle(format!("No local override for '{}'", connection.name));
            return Ok(());
        }
        self.persist_overlay()?;
        self.status = StatusMessage::success(format!(
            "Local override for '{}' cleared — the shared bindings apply again",
            connection.name
        ));
        Ok(())
    }

    /// Save a serial port configuration as a `Serial` connection in the active vault.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is locked, the name or
    /// folder is invalid, the serial settings fail validation, or persistence
    /// fails.
    pub fn save_serial_port_to_vault(
        &mut self,
        name: &str,
        folder_id: Option<Uuid>,
        config: SerialConfig,
    ) -> Result<(), String> {
        if self.locked {
            return Err("Unlock the vault first".to_owned());
        }
        let name = name.trim();
        if name.is_empty() {
            let message = "Connection name cannot be empty".to_owned();
            self.status = StatusMessage::error(format!("Save failed: {message}"));
            return Err(message);
        }
        if let Some(folder_id) = folder_id
            && !self.folders.iter().any(|folder| folder.id == folder_id)
        {
            let message = "folder not found".to_owned();
            self.status = StatusMessage::error(format!("Save failed: {message}"));
            return Err(message);
        }
        validate_serial_config(&config)
            .map_err(|error| format!("Invalid serial configuration: {error}"))?;
        let connection = ConnectionEntry {
            id: Uuid::new_v4(),
            name: name.to_owned(),
            folder_id,
            protocol: ProtocolKind::Serial,
            host: config.device.clone(),
            port: Some(0),
            username: None,
            secret_ref: None,
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: vec!["serial".to_owned()],
            logging_enabled: true,
            serial: Some(config),
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            ssh_tunnels: Vec::new(),
            extra: BTreeMap::new(),
        };
        let message = format!("vault: add serial connection {name}");
        if let Err(error) = self.persist_connection(&connection, &message) {
            self.status = StatusMessage::error(format!("Save failed: {error}"));
            return Err(error);
        }
        self.connection_form = None;
        self.key_picker_open = false;
        self.selected = Some(connection.id);
        self.selected_discovered = None;
        self.show_discovered_folder = false;
        self.inspector_tab = InspectorTab::Details;
        self.refresh_selected_connection_git();
        self.status =
            StatusMessage::success(format!("Saved serial connection '{}'", connection.name));
        Ok(())
    }

    /// Build the launch spec for an ad-hoc serial port configuration, wrapped
    /// in `pylora record` session logging when `record_session` is set.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when the serial configuration or client lookup
    /// fails.
    pub fn serial_launch_spec(
        &self,
        config: &SerialConfig,
        record_session: bool,
    ) -> Result<LaunchSpec, CoreError> {
        validate_serial_config(config)?;
        let connection = serial_connection(config, "serial", record_session);
        let layers = VariableLayers {
            runtime_overrides: self.launch_runtime_overrides.clone(),
            ..VariableLayers::default()
        };
        let spec = SerialProtocolAdapter::detect().build_launch_spec(&connection, &layers)?;
        if record_session {
            Ok(self.wrap_with_session_recording(&connection, spec))
        } else {
            Ok(spec)
        }
    }

    /// Launch an ad-hoc serial port configuration in the configured terminal.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when validation, client lookup, or the
    /// terminal handoff fails.
    pub fn launch_serial_port(
        &mut self,
        config: SerialConfig,
        record_session: bool,
    ) -> Result<(), String> {
        let spec = self
            .serial_launch_spec(&config, record_session)
            .map_err(|error| error.to_string())?;
        let label = format!("Serial {}", config.device);
        match launch_in_terminal(&spec, Some(&label), self.preferred_terminal()) {
            Ok(outcome) => {
                self.status = StatusMessage::success(format!(
                    "{outcome}: {} at {} baud",
                    config.device, config.baud_rate
                ));
                Ok(())
            }
            Err(error) => {
                let message = error.to_string();
                self.status = StatusMessage::error(format!("Launch failed: {message}"));
                Err(message)
            }
        }
    }

    /// Approve every vault-defined command on one connection (proxy command,
    /// init script, custom command) and persist the approval digests locally.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is locked, the connection
    /// is unknown, or the approval cannot be persisted.
    pub fn approve_connection_command(
        &mut self,
        connection_id: Uuid,
        expected_digest: &str,
    ) -> Result<(), String> {
        if self.locked {
            let message = "Vault is locked — unlock it before approving a command".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        let Some(connection) = self
            .connections
            .iter()
            .find(|conn| conn.id == connection_id)
            .cloned()
        else {
            let message = "Approve failed: connection not found".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        };
        if expected_digest.trim().is_empty() {
            let message = "Approve failed: expected command digest is required".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        let preview = match self.resolved_command_preview(&connection) {
            Ok(preview) => preview,
            Err(error) => {
                let message = format!("Approve failed: {error}");
                self.status = StatusMessage::error(&message);
                return Err(message);
            }
        };
        let Some(computed_digest) = preview.command_approval_digest else {
            let message = "Approve failed: connection has no vault-defined command".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        };
        if expected_digest != computed_digest {
            let message =
                "Approve failed: resolved command changed since it was displayed — review the command again"
                    .to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        let layers = self.variable_layers(&connection);
        if let Err(error) =
            self.approved_commands
                .approve_connection(self.active_vault.id, &connection, &layers)
        {
            self.status = StatusMessage::error(format!("Approve failed: {error}"));
            return Err(error);
        }
        self.status = StatusMessage::success(format!("Approved command for '{}'", connection.name));
        Ok(())
    }

    /// Delete multiple connections in one vault commit.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is locked, no ids are
    /// given, none match a connection, or the delete/commit fails.
    pub fn bulk_delete_connections(&mut self, connection_ids: &[Uuid]) -> Result<usize, String> {
        if self.locked {
            let message = "Unlock the vault first".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        let requested: BTreeSet<Uuid> = connection_ids.iter().copied().collect();
        if requested.is_empty() {
            let message = "Select at least one connection to delete".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        let targets: Vec<ConnectionEntry> = self
            .connections
            .iter()
            .filter(|conn| requested.contains(&conn.id))
            .cloned()
            .collect();
        if targets.is_empty() {
            let message = "Delete failed: selected connections not found".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        let result = (|| -> Result<(), String> {
            let repository = self.repository()?;
            let mut paths = Vec::new();
            let mut overlay_changed = false;
            for connection in &targets {
                if let Some(path) = repository
                    .delete_connection(connection.id)
                    .map_err(|error| format!("cannot delete connection: {error}"))?
                {
                    paths.push(path);
                }
                overlay_changed |= self
                    .overlay
                    .connection_overrides
                    .remove(&connection.id)
                    .is_some();
            }
            if overlay_changed && self.overlay_store.is_some() {
                self.persist_overlay()?;
            }
            if !paths.is_empty() {
                let git = self.git_repo()?;
                let refs = paths.iter().map(String::as_str).collect::<Vec<_>>();
                let message = format!("vault: remove {} connection(s)", targets.len());
                commit_vault(&git, &refs, &message)?;
            }
            self.reload_catalog()?;
            self.refresh_git();
            if self.selected.is_some_and(|id| requested.contains(&id)) {
                self.selected = None;
            }
            self.sync_selection();
            self.refresh_selected_connection_git();
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.status = StatusMessage::success(format!(
                    "Deleted {} connection{}",
                    targets.len(),
                    if targets.len() == 1 { "" } else { "s" }
                ));
                Ok(targets.len())
            }
            Err(error) => {
                self.status = StatusMessage::error(format!("Delete failed: {error}"));
                Err(error)
            }
        }
    }

    /// Move multiple connections into one folder (`None` = vault root) in one
    /// vault commit.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is locked, no ids are
    /// given, the folder or connections are unknown, or persistence fails.
    pub fn bulk_move_connections(
        &mut self,
        connection_ids: &[Uuid],
        folder_id: Option<Uuid>,
    ) -> Result<usize, String> {
        if self.locked {
            let message = "Unlock the vault first".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        let requested: BTreeSet<Uuid> = connection_ids.iter().copied().collect();
        if requested.is_empty() {
            let message = "Select at least one connection to move".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        if let Some(folder_id) = folder_id
            && !self.folders.iter().any(|folder| folder.id == folder_id)
        {
            let message = "Move failed: folder not found".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        let targets: Vec<ConnectionEntry> = self
            .connections
            .iter()
            .filter(|conn| requested.contains(&conn.id))
            .cloned()
            .collect();
        if targets.is_empty() {
            let message = "Move failed: selected connections not found".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        let folder_label = folder_id
            .and_then(|id| self.folder_name(id))
            .map_or_else(|| "the vault root".to_owned(), |name| format!("'{name}'"));
        let result = (|| -> Result<usize, String> {
            let repository = self.repository()?;
            let vmk = self.unlocked_key.as_ref().map(UnlockedKey::key);
            let mut paths = Vec::new();
            let mut moved = 0;
            for connection in &targets {
                let mut updated = connection.clone();
                updated.folder_id = folder_id;
                let path = repository
                    .save_connection(&updated, vmk)
                    .map_err(|error| format!("cannot write connection: {error}"))?;
                paths.push(path);
                moved += 1;
            }
            if !paths.is_empty() {
                let git = self.git_repo()?;
                let refs = paths.iter().map(String::as_str).collect::<Vec<_>>();
                let message = format!("vault: move {moved} connection(s)");
                commit_vault(&git, &refs, &message)?;
            }
            self.reload_catalog()?;
            self.refresh_git();
            self.refresh_selected_connection_git();
            Ok(moved)
        })();
        match result {
            Ok(moved) => {
                self.status = StatusMessage::success(format!(
                    "Moved {moved} connection{} to {folder_label}",
                    if moved == 1 { "" } else { "s" }
                ));
                Ok(moved)
            }
            Err(error) => {
                self.status = StatusMessage::error(format!("Move failed: {error}"));
                Err(error)
            }
        }
    }

    /// Add and/or remove tags on multiple connections in one vault commit.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is locked, no ids or tag
    /// changes are given, no connections match, or persistence fails.
    pub fn bulk_tag_connections(
        &mut self,
        connection_ids: &[Uuid],
        add_tags: &[String],
        remove_tags: &[String],
    ) -> Result<usize, String> {
        if self.locked {
            let message = "Unlock the vault first".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        let requested: BTreeSet<Uuid> = connection_ids.iter().copied().collect();
        if requested.is_empty() {
            let message = "Select at least one connection to tag".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        let clean_tags = |raw: &[String]| -> Vec<String> {
            let mut seen = BTreeSet::new();
            let mut cleaned = Vec::new();
            for tag in raw {
                let tag = tag.trim();
                if tag.is_empty() {
                    continue;
                }
                let key = tag.to_ascii_lowercase();
                if seen.insert(key) {
                    cleaned.push(tag.to_owned());
                }
            }
            cleaned
        };
        let add_tags = clean_tags(add_tags);
        let remove_tags = clean_tags(remove_tags);
        if add_tags.is_empty() && remove_tags.is_empty() {
            let message = "Enter at least one tag to add or remove".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        let targets: Vec<ConnectionEntry> = self
            .connections
            .iter()
            .filter(|conn| requested.contains(&conn.id))
            .cloned()
            .collect();
        if targets.is_empty() {
            let message = "Tag update failed: selected connections not found".to_owned();
            self.status = StatusMessage::error(&message);
            return Err(message);
        }
        let remove_set: BTreeSet<String> = remove_tags
            .iter()
            .map(|tag| tag.to_ascii_lowercase())
            .collect();
        let result = (|| -> Result<usize, String> {
            let repository = self.repository()?;
            let vmk = self.unlocked_key.as_ref().map(UnlockedKey::key);
            let mut paths = Vec::new();
            let mut updated_count = 0;
            for connection in &targets {
                let mut tags = connection
                    .tags
                    .iter()
                    .filter(|tag| !remove_set.contains(&tag.to_ascii_lowercase()))
                    .cloned()
                    .collect::<Vec<_>>();
                for tag in &add_tags {
                    if !tags
                        .iter()
                        .any(|existing| existing.eq_ignore_ascii_case(tag))
                    {
                        tags.push(tag.clone());
                    }
                }
                if tags == connection.tags {
                    updated_count += 1;
                    continue;
                }
                let mut updated = connection.clone();
                updated.tags = tags;
                let path = repository
                    .save_connection(&updated, vmk)
                    .map_err(|error| format!("cannot write connection: {error}"))?;
                paths.push(path);
                updated_count += 1;
            }
            if !paths.is_empty() {
                let git = self.git_repo()?;
                let refs = paths.iter().map(String::as_str).collect::<Vec<_>>();
                let message = format!("vault: update tags on {updated_count} connection(s)");
                commit_vault(&git, &refs, &message)?;
            }
            self.reload_catalog()?;
            self.refresh_git();
            Ok(updated_count)
        })();
        match result {
            Ok(count) => {
                self.status = StatusMessage::success(format!(
                    "Updated tags on {count} connection{}",
                    if count == 1 { "" } else { "s" }
                ));
                Ok(count)
            }
            Err(error) => {
                self.status = StatusMessage::error(format!("Tag update failed: {error}"));
                Err(error)
            }
        }
    }

    /// List enrolled team recipients of the active encrypted vault.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is locked, not encrypted,
    /// or the keyring cannot be read.
    pub fn list_vault_recipients(&self) -> Result<Vec<RecipientInfo>, String> {
        if self.locked {
            return Err("Vault is locked — unlock it first".to_owned());
        }
        if !self.vault_encrypted {
            return Err("This vault is not encrypted".to_owned());
        }
        let repository = self.unlocked_repository()?;
        repository.list_recipients().map_err(map_recipient_error)
    }

    /// Enrol a team recipient in the active encrypted vault.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is locked or unencrypted,
    /// the recipient id/key is invalid, or persistence fails.
    pub fn add_vault_recipient(
        &mut self,
        recipient_id: &str,
        public_key: &HybridKemPublicKey,
    ) -> Result<(), String> {
        if self.locked {
            return Err("Vault is locked — unlock it first".to_owned());
        }
        if !self.vault_encrypted {
            return Err("This vault is not encrypted".to_owned());
        }
        let recipient_id = recipient_id.trim();
        if recipient_id.is_empty() {
            return Err("Recipient ID must not be empty".to_owned());
        }
        self.verify_vault_registry(self.active_vault.id, self.vault_encrypted)?;
        let fingerprint = recipient_key_fingerprint(public_key).map_err(|error| {
            format!(
                "Invalid recipient public key — check that you pasted the full JSON public key ({error})"
            )
        })?;
        let mut repository = self.unlocked_repository()?;
        repository
            .add_recipient(recipient_id, public_key)
            .map_err(map_recipient_error)?;
        if let Some(registry) = self.vault_registry.as_mut()
            && let Err(error) = registry.pin_recipient(&self.vault_root, recipient_id, &fingerprint)
        {
            let _ = repository.remove_recipient(recipient_id, false);
            return Err(format!("Cannot pin recipient key: {error}"));
        }
        self.commit_vault_changes(&format!("vault: add recipient {recipient_id}"))?;
        self.recipient_count = keyring_recipient_count(&repository);
        self.refresh_git();
        self.status = StatusMessage::success(format!("Added recipient '{recipient_id}'"));
        Ok(())
    }

    /// Remove a team recipient from the active encrypted vault, optionally
    /// rotating the vault key under `passphrase` (or in recipient-only mode).
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the vault is locked or unencrypted,
    /// the recipient is unknown, rotation needs a password, or persistence
    /// fails.
    pub fn remove_vault_recipient(
        &mut self,
        recipient_id: &str,
        rotate_vmk: bool,
        passphrase: Option<SecretString>,
    ) -> Result<(), String> {
        if self.locked {
            return Err("Vault is locked — unlock it first".to_owned());
        }
        if !self.vault_encrypted {
            return Err("This vault is not encrypted".to_owned());
        }
        let recipient_id = recipient_id.trim();
        if recipient_id.is_empty() {
            return Err("Recipient ID must not be empty".to_owned());
        }
        let pinned_recipients = self
            .vault_registry
            .as_ref()
            .and_then(|registry| registry.pin_for(&self.vault_root))
            .map(|pin| pin.pinned_recipients.clone())
            .unwrap_or_default();
        let mut repository = self.unlocked_repository()?;
        let rotated_key = if rotate_vmk {
            if let Some(password) = passphrase {
                Some(
                    repository
                        .remove_recipient_with_password_and_pinned(
                            recipient_id,
                            &password,
                            &pinned_recipients,
                        )
                        .map_err(map_recipient_error)?,
                )
            } else {
                repository
                    .remove_recipient_with_pinned(recipient_id, true, &pinned_recipients)
                    .map_err(map_recipient_error)?;
                Some(repository.vmk_clone().map_err(map_recipient_error)?)
            }
        } else {
            repository
                .remove_recipient_with_pinned(recipient_id, false, &pinned_recipients)
                .map_err(map_recipient_error)?;
            None
        };
        if let Some(key) = rotated_key {
            self.unlocked_key = Some(UnlockedKey::new(key));
            self.persist_notifications()?;
        }
        let message = if rotate_vmk {
            format!("vault: remove recipient {recipient_id} and rotate vault key")
        } else {
            format!("vault: remove recipient {recipient_id}")
        };
        self.commit_vault_changes(&message)?;
        if rotate_vmk {
            self.reload_catalog()?;
        }
        if let Some(registry) = self.vault_registry.as_mut()
            && registry
                .pin_for(&self.vault_root)
                .is_some_and(|pin| pin.pinned_recipients.contains_key(recipient_id))
        {
            registry
                .unpin_recipient(&self.vault_root, recipient_id)
                .map_err(|error| format!("Cannot unpin removed recipient: {error}"))?;
        }
        self.recipient_count = keyring_recipient_count(&repository);
        self.refresh_git();
        self.status = StatusMessage::success(if rotate_vmk {
            format!("Removed recipient '{recipient_id}' and rotated the vault key")
        } else {
            format!("Removed recipient '{recipient_id}'")
        });
        Ok(())
    }

    /// Verify the persisted manifest signature and record the result on state.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message only when the vault cannot be opened for
    /// a reason other than an invalid signature; an invalid signature is
    /// reported as [`SignatureCheck::status`] `"invalid"`.
    pub fn verify_vault_signature(&mut self) -> Result<SignatureCheck, String> {
        let pinned_manifest_signer = self
            .vault_registry
            .as_ref()
            .and_then(|registry| registry.pin_for(&self.vault_root))
            .and_then(|pin| pin.pinned_manifest_signer.clone());
        match VaultRepository::open(&self.vault_root) {
            Ok(repository) => match repository
                .verify_manifest_signature_with_pin(pinned_manifest_signer.as_deref())
            {
                Ok(ManifestSignatureStatus::Unsigned) => {
                    self.manifest_signature_status = "unsigned".to_owned();
                    self.manifest_signer_id = None;
                    Ok(SignatureCheck {
                        status: "unsigned".to_owned(),
                        signer_id: None,
                        fingerprint: None,
                        detail: None,
                    })
                }
                Ok(ManifestSignatureStatus::Verified {
                    signer_id,
                    public_key_fingerprint,
                }) => {
                    self.manifest_signature_status = "verified".to_owned();
                    self.manifest_signer_id = Some(signer_id.clone());
                    Ok(SignatureCheck {
                        detail: Some(format!(
                            "Vault manifest signed by pinned signer {signer_id}"
                        )),
                        status: "verified".to_owned(),
                        signer_id: Some(signer_id),
                        fingerprint: Some(public_key_fingerprint),
                    })
                }
                Ok(ManifestSignatureStatus::VerifiedUnpinned {
                    signer_id,
                    public_key_fingerprint,
                }) => {
                    if let Some(registry) = self.vault_registry.as_mut() {
                        registry
                            .pin_manifest_signer(&self.vault_root, &public_key_fingerprint)
                            .map_err(|error| {
                                format!("Cannot pin the manifest signer locally: {error}")
                            })?;
                    }
                    self.manifest_signature_status = "unpinned".to_owned();
                    self.manifest_signer_id = Some(signer_id.clone());
                    Ok(SignatureCheck {
                        detail: Some(format!(
                            "Vault manifest is validly signed by {signer_id}; the signer was not pinned locally and is now pinned"
                        )),
                        status: "unpinned".to_owned(),
                        signer_id: Some(signer_id),
                        fingerprint: Some(public_key_fingerprint),
                    })
                }
                Err(VaultError::InvalidManifestSignature(detail)) => {
                    self.manifest_signature_status = "invalid".to_owned();
                    self.manifest_signer_id = None;
                    Ok(SignatureCheck {
                        status: "invalid".to_owned(),
                        signer_id: None,
                        fingerprint: None,
                        detail: Some(detail),
                    })
                }
                Err(error) => Err(format!("Cannot verify the vault signature: {error}")),
            },
            Err(VaultError::InvalidManifestSignature(detail)) => {
                self.manifest_signature_status = "invalid".to_owned();
                self.manifest_signer_id = None;
                Ok(SignatureCheck {
                    status: "invalid".to_owned(),
                    signer_id: None,
                    fingerprint: None,
                    detail: Some(detail),
                })
            }
            Err(error) => Err(format!("Cannot open the vault: {error}")),
        }
    }

    /// Open the active vault handle and verify this session's unlocked key
    /// against its keyring, so recipient operations have a live unlock.
    fn unlocked_repository(&self) -> Result<VaultRepository, String> {
        let Some(key) = self.unlocked_key.as_ref() else {
            return Err("Vault is locked — unlock it first".to_owned());
        };
        let mut repository = self.repository()?;
        if self.vault_encrypted {
            repository
                .unlock_with_vmk(VaultMasterKey::from_bytes(*key.key().as_bytes()))
                .map_err(map_recipient_error)?;
        }
        Ok(repository)
    }
}

/// Manifest signature check returned to the renderer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureCheck {
    pub status: String,
    pub signer_id: Option<String>,
    pub fingerprint: Option<String>,
    pub detail: Option<String>,
}

/// Build a synthetic Serial connection for ad-hoc launches.
fn serial_connection(config: &SerialConfig, name: &str, record_session: bool) -> ConnectionEntry {
    ConnectionEntry {
        id: Uuid::new_v4(),
        name: name.to_owned(),
        folder_id: None,
        protocol: ProtocolKind::Serial,
        host: config.device.clone(),
        port: Some(0),
        username: None,
        secret_ref: None,
        jump_host: None,
        identity_file: None,
        auth_method: None,
        identity_id: None,
        tags: Vec::new(),
        logging_enabled: record_session,
        serial: Some(config.clone()),
        rdp_client: None,
        proxy_command: None,
        init_script: None,
        custom_command: None,
        command_signature: None,
        ssh_tunnels: Vec::new(),
        extra: BTreeMap::new(),
    }
}

/// Number of distinct recipients in an updated keyring.
fn keyring_recipient_count(repository: &VaultRepository) -> usize {
    repository
        .keyring()
        .map(|keyring| {
            keyring
                .recipient_wraps
                .iter()
                .map(|wrapped| wrapped.recipient_id.as_str())
                .collect::<BTreeSet<_>>()
                .len()
        })
        .unwrap_or(0)
}

/// Map vault recipient errors onto plain user-facing messages.
fn map_recipient_error(error: VaultError) -> String {
    match error {
        VaultError::RecipientNotFound(id) => format!("Recipient '{id}' was not found"),
        VaultError::LastUnlockMechanism => {
            "Cannot remove the last way to unlock this vault".to_owned()
        }
        VaultError::RotationRequiresPassword => {
            "Enter the vault password to rotate the vault key".to_owned()
        }
        VaultError::InvalidKeyMaterial(message) => format!("Invalid recipient key: {message}"),
        VaultError::VaultLocked => "Vault is locked — unlock it first".to_owned(),
        VaultError::NotEncrypted => "This vault is not encrypted".to_owned(),
        other => format!("Cannot update vault recipients: {other}"),
    }
}

/// Starter catalog shared by the in-memory demo and a first-launch vault.
///
/// The UUIDs are deterministic so a freshly created vault produces stable,
/// diff-friendly canonical JSON files.
fn seed_vault() -> (Vec<FolderEntry>, Vec<ConnectionEntry>, LocalOverlay) {
    let vault_id = Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0001);
    let production = Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0010);
    let staging = Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0011);
    let lab = Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0012);
    let bastions = Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0013);
    let databases = Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0014);
    let switches = Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0015);
    let bastion = Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0101);
    let database = Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0102);

    let folders = vec![
        FolderEntry {
            id: production,
            name: "Production".to_owned(),
            parent_id: None,
            sort_order: 0,
            defaults: BTreeMap::from([("user".to_owned(), "deploy".to_owned())]),
        },
        FolderEntry {
            id: bastions,
            name: "Bastions".to_owned(),
            parent_id: Some(production),
            sort_order: 0,
            defaults: BTreeMap::new(),
        },
        FolderEntry {
            id: databases,
            name: "Databases".to_owned(),
            parent_id: Some(production),
            sort_order: 0,
            defaults: BTreeMap::new(),
        },
        FolderEntry {
            id: staging,
            name: "Staging".to_owned(),
            parent_id: None,
            sort_order: 0,
            defaults: BTreeMap::new(),
        },
        FolderEntry {
            id: lab,
            name: "Lab".to_owned(),
            parent_id: None,
            sort_order: 0,
            defaults: BTreeMap::new(),
        },
        FolderEntry {
            id: switches,
            name: "Switches".to_owned(),
            parent_id: Some(lab),
            sort_order: 0,
            defaults: BTreeMap::new(),
        },
    ];

    let connections = vec![
        ConnectionEntry {
            id: bastion,
            name: "prod-bastion-1".to_owned(),
            folder_id: Some(bastions),
            protocol: ProtocolKind::Ssh,
            host: "bastion1.acme.internal".to_owned(),
            port: Some(22),
            username: Some("{{ user }}".to_owned()),
            secret_ref: Some(SecretRef::OnePassword(
                "acme-infra/prod-bastion/ssh".to_owned(),
            )),
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: vec!["prod".to_owned(), "bastion".to_owned()],
            logging_enabled: true,
            serial: None,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            ssh_tunnels: Vec::new(),
            extra: BTreeMap::new(),
        },
        ConnectionEntry {
            id: database,
            name: "prod-db-primary".to_owned(),
            folder_id: Some(databases),
            protocol: ProtocolKind::Ssh,
            host: "db1.prod.acme.internal".to_owned(),
            port: Some(22),
            username: Some("{{ user }}".to_owned()),
            secret_ref: Some(SecretRef::SshAgent("pylora/prod-db".to_owned())),
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: vec!["prod".to_owned(), "db".to_owned()],
            logging_enabled: true,
            serial: None,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            ssh_tunnels: Vec::new(),
            extra: BTreeMap::new(),
        },
        ConnectionEntry {
            id: Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0103),
            name: "prod-win-jump".to_owned(),
            folder_id: Some(production),
            protocol: ProtocolKind::Rdp,
            host: "win1.prod.acme.internal".to_owned(),
            port: Some(3389),
            username: Some("{{ user }}".to_owned()),
            secret_ref: Some(SecretRef::OnePassword(
                "acme-infra/prod-win-jump/password".to_owned(),
            )),
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: vec!["prod".to_owned(), "windows".to_owned()],
            logging_enabled: false,
            serial: None,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            ssh_tunnels: Vec::new(),
            extra: BTreeMap::new(),
        },
        ConnectionEntry {
            id: Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0104),
            name: "staging-web".to_owned(),
            folder_id: Some(staging),
            protocol: ProtocolKind::Ssh,
            host: "web.staging.acme.internal".to_owned(),
            port: Some(22),
            username: Some("{{ user }}".to_owned()),
            secret_ref: Some(SecretRef::Keychain("pylora/staging-web".to_owned())),
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: vec!["staging".to_owned()],
            logging_enabled: true,
            serial: None,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            ssh_tunnels: Vec::new(),
            extra: BTreeMap::new(),
        },
        ConnectionEntry {
            id: Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0105),
            name: "staging-grafana".to_owned(),
            folder_id: Some(staging),
            protocol: ProtocolKind::Vnc,
            host: "grafana.staging.acme.internal".to_owned(),
            port: Some(5900),
            username: None,
            secret_ref: Some(SecretRef::Keychain("pylora/staging-grafana".to_owned())),
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: vec!["staging".to_owned(), "windows".to_owned()],
            logging_enabled: false,
            serial: None,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            ssh_tunnels: Vec::new(),
            extra: BTreeMap::new(),
        },
        ConnectionEntry {
            id: Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0106),
            name: "lab-serial-01".to_owned(),
            folder_id: Some(switches),
            protocol: ProtocolKind::Ssh,
            host: "10.0.9.14".to_owned(),
            port: Some(22),
            username: Some("{{ user }}".to_owned()),
            secret_ref: Some(SecretRef::SshAgent("pylora/lab-serial".to_owned())),
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: vec!["lab".to_owned(), "bastion".to_owned()],
            logging_enabled: true,
            serial: None,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            ssh_tunnels: Vec::new(),
            extra: BTreeMap::new(),
        },
    ];

    let overlay = LocalOverlay {
        vault_id,
        vault_vars: BTreeMap::from([("user".to_owned(), "alice".to_owned())]),
        folder_vars: BTreeMap::from([(
            production,
            BTreeMap::from([("env".to_owned(), "production".to_owned())]),
        )]),
        tag_vars: BTreeMap::from([(
            "prod".to_owned(),
            BTreeMap::from([(
                "identity_file".to_owned(),
                "keychain://acme-infra/prod-ssh-key".to_owned(),
            )]),
        )]),
        connection_overrides: BTreeMap::from([(
            database,
            BTreeMap::from([("user".to_owned(), "dba".to_owned())]),
        )]),
        identity_overrides: BTreeMap::new(),
        ..LocalOverlay::default()
    };

    (folders, connections, overlay)
}

/// Live `~/.ssh/config` discovery, reporting failures as a status string.
fn discover_ssh_hosts() -> (Vec<DiscoveredDevice>, Option<String>) {
    match SshConfigDiscovery::default().discover() {
        Ok(devices) => (devices, None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    }
}

/// Human-readable label for a log folder layout.
#[must_use]
pub fn log_layout_label(layout: LogFolderLayout) -> &'static str {
    match layout {
        LogFolderLayout::YearMonth => "Year / Month (YYYY/MM)",
        LogFolderLayout::Flat => "Flat",
    }
}

/// CLI value name for a log folder layout.
fn log_layout_arg(layout: LogFolderLayout) -> &'static str {
    match layout {
        LogFolderLayout::YearMonth => "year-month",
        LogFolderLayout::Flat => "flat",
    }
}

/// One dispatcher over every supported secret backend.
///
/// Vendor-agnostic by construction: each backend registers under its own
/// scheme, so any `secret_ref` the vault carries resolves the same way.
fn secret_provider() -> CompositeSecretProvider {
    CompositeSecretProvider::with_standard_providers()
}

/// Probe every secret backend, including the SSH agent.
///
/// Every probe spawns a provider CLI, so this blocks and must only run on a
/// background thread (see `PyloraApp`); the result is applied with
/// [`AppState::apply_provider_probes`].
#[must_use]
pub fn probe_all_providers_blocking() -> ProviderProbes {
    std::thread::scope(|scope| {
        let keychain = scope.spawn(|| KeychainProvider::default().status());
        let onepassword = scope.spawn(|| OnePasswordProvider::default().status());
        let bitwarden = scope.spawn(|| BitwardenProvider::default().status());
        let keepassxc = scope.spawn(|| KeePassXcProvider::default().status());
        let pass = scope.spawn(|| PassProvider::default().status());
        let keeper = scope.spawn(|| KeeperProvider::default().status());
        let protonpass = scope.spawn(|| ProtonPassProvider::default().status());
        let dashlane = scope.spawn(|| DashlaneProvider::default().status());
        let doppler = scope.spawn(|| DopplerProvider::default().status());
        let infisical = scope.spawn(|| InfisicalProvider::default().status());
        let ssh_agent = scope.spawn(|| SshAgentProvider::default().status());

        let join = |handle: std::thread::ScopedJoinHandle<'_, ProviderStatus>| match handle.join() {
            Ok(status) => status,
            Err(payload) => std::panic::resume_unwind(payload),
        };

        ProviderProbes {
            keychain: join(keychain),
            onepassword: join(onepassword),
            bitwarden: join(bitwarden),
            keepassxc: join(keepassxc),
            pass: join(pass),
            keeper: join(keeper),
            protonpass: join(protonpass),
            dashlane: join(dashlane),
            doppler: join(doppler),
            infisical: join(infisical),
            ssh_agent: join(ssh_agent),
        }
    })
}

/// The `pylora` CLI sitting next to the current executable, if any.
fn sibling_pylora_binary() -> Option<PathBuf> {
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let name = if cfg!(windows) {
        "pylora.exe"
    } else {
        "pylora"
    };
    let candidate = dir.join(name);
    candidate.is_file().then_some(candidate)
}

/// Registry file for a vault: beside the overlay store's base directory
/// (`<config_dir>/vault-registry.json` in production, where the default
/// overlay store lives at `<config_dir>/overlays`), else beside the
/// settings file, else the vault crate's platform default.
///
/// Deriving it from the overlay store keeps unit tests hermetic: every
/// temporary vault uses a temporary overlay store, so parallel tests never
/// collide on the developer's real `~/.config/pylora/vault-registry.json`
/// (seed vaults share one deterministic vault id across test roots).
fn vault_registry_path(
    overlay_store: &OverlayStore,
    _vault_id: Uuid,
    settings_path: Option<&Path>,
) -> Option<PathBuf> {
    let base_dir = overlay_store.base_dir();
    let config_dir = if base_dir.file_name().and_then(std::ffi::OsStr::to_str) == Some("overlays") {
        base_dir
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
    } else if !base_dir.as_os_str().is_empty() {
        Some(base_dir)
    } else {
        None
    };
    if let Some(dir) = config_dir {
        return Some(dir.join("vault-registry.json"));
    }
    if let Some(parent) = settings_path
        .and_then(Path::parent)
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        return Some(parent.join("vault-registry.json"));
    }
    VaultRegistry::default_xdg()
        .ok()
        .map(|registry| registry.path().to_path_buf())
}

/// Zero-allocation ASCII case-insensitive substring check (`needle_lower` must
/// already be lowercase), falling back to full Unicode lowercasing when either
/// string contains non-ASCII bytes.
fn contains_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let h = haystack.as_bytes();
        let n = needle_lower.as_bytes();
        if n.len() > h.len() {
            return false;
        }
        return h.windows(n.len()).any(|window| {
            window
                .iter()
                .zip(n.iter())
                .all(|(&hb, &nb)| hb.to_ascii_lowercase() == nb)
        });
    }
    haystack.to_lowercase().contains(needle_lower)
}

/// Wire identifier of a manifest signature status.
fn manifest_signature_status_id(status: &ManifestSignatureStatus) -> &'static str {
    match status {
        ManifestSignatureStatus::Unsigned => "unsigned",
        ManifestSignatureStatus::Verified { .. } => "verified",
        ManifestSignatureStatus::VerifiedUnpinned { .. } => "unpinned",
    }
}

fn parse_keepalive_secs_value(value: &serde_json::Value) -> Option<u16> {
    let text = value.as_str()?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let secs = text.parse::<u16>().ok()?;
    (secs == 0 || (5..=300).contains(&secs)).then_some(secs)
}

fn parse_max_idle_mins_value(value: &serde_json::Value) -> Option<u32> {
    let text = value.as_str()?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let mins = text.parse::<u32>().ok()?;
    (mins <= 1440).then_some(mins)
}

fn is_pylora_wrapper(spec: &LaunchSpec) -> bool {
    Path::new(&spec.program)
        .file_stem()
        .and_then(|stem| stem.to_str())
        == Some("pylora")
        && matches!(
            spec.args.first().map(String::as_str),
            Some("exec" | "record")
        )
        && spec.args.iter().any(|arg| arg == "--")
}

/// Validate one-off runtime variable overrides at the IPC/launch boundary.
pub(crate) fn validate_runtime_overrides(
    overrides: &BTreeMap<String, String>,
) -> Result<(), String> {
    const MAX_OVERRIDES: usize = 64;
    const MAX_NAME_LEN: usize = 64;
    const MAX_VALUE_LEN: usize = 4096;
    if overrides.len() > MAX_OVERRIDES {
        return Err(format!(
            "too many runtime variable overrides (max {MAX_OVERRIDES})"
        ));
    }
    for (key, value) in overrides {
        if key.is_empty() || key.len() > MAX_NAME_LEN {
            return Err("runtime variable names must be 1-64 characters".to_owned());
        }
        if !key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
        {
            return Err(format!(
                "Invalid runtime variable name '{key}' — use letters, numbers, underscores, dots or hyphens"
            ));
        }
        if value.len() > MAX_VALUE_LEN {
            return Err(format!(
                "runtime variable '{key}' value exceeds {MAX_VALUE_LEN} bytes"
            ));
        }
        if value.contains('\0') {
            return Err(format!("runtime variable '{key}' contains a NUL byte"));
        }
    }
    Ok(())
}

/// Canonical vault-root string used in approval tuples.
fn canonical_vault_root_str(vault_root: &Path) -> String {
    std::fs::canonicalize(vault_root)
        .unwrap_or_else(|_| vault_root.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

/// Load persisted preferences and the path they are written back to.
fn load_settings() -> (AppSettings, Option<PathBuf>) {
    let path = AppSettings::default_path();
    let settings = path.as_deref().map_or_else(AppSettings::default, |path| {
        AppSettings::load_from_path(path).unwrap_or_default()
    });
    (settings, path)
}

/// Resolved `<log root>/<vault id>` directory shown in the Settings and Logs UI.
fn log_dir_display(custom_dir: Option<&Path>, vault_id: Uuid) -> String {
    let store = match custom_dir {
        Some(dir) => Ok(SessionLogStore::new(dir)),
        None => SessionLogStore::default_xdg().map_err(|error| error.to_string()),
    };
    match store {
        Ok(store) => store
            .base_dir()
            .join(vault_id.to_string())
            .display()
            .to_string(),
        Err(error) => format!("unavailable: {error}"),
    }
}

/// Launch Bitwarden's CLI unlock flow in the terminal.
pub(crate) fn launch_provider_unlock_terminal(
    preferred: Option<TerminalKind>,
    scheme: &str,
) -> Result<(), String> {
    let (spec, title) = match scheme {
        "bw" => (
            pylora_core::LaunchSpec {
                program: "bw".to_owned(),
                args: vec!["unlock".to_owned()],
                env: BTreeMap::new(),
            },
            "Bitwarden unlock",
        ),
        other => return Err(format!("unsupported secret provider scheme: {other}")),
    };
    pylora_launcher::launch_in_terminal(&spec, Some(title), preferred)
        .map(|_| ())
        .map_err(|error| format!("failed to launch {scheme} unlock: {error}"))
}

/// Spawn a detached file-manager helper without inheriting vault secrets.
fn spawn_file_manager(command: &mut Command) -> std::io::Result<Child> {
    command
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

/// Reveal one log file in the platform's file manager.
fn reveal_file_in_manager(path: &Path) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        let mut command = Command::new("open");
        command.arg("-R").arg(path);
        spawn_file_manager(&mut command)
            .map_err(|error| format!("Cannot reveal {}: {error}", path.display()))?;
        Ok(format!("Revealed {}", path.display()))
    }

    #[cfg(target_os = "windows")]
    {
        let selector = format!("/select,{}", path.display());
        let mut command = Command::new("explorer.exe");
        command.arg(selector);
        spawn_file_manager(&mut command)
            .map_err(|error| format!("Cannot reveal {}: {error}", path.display()))?;
        Ok(format!("Revealed {}", path.display()))
    }

    #[cfg(target_os = "linux")]
    {
        let candidates: [(&str, &[&str]); 3] = [
            ("nautilus", &["--select"]),
            ("dolphin", &["--select"]),
            ("thunar", &[]),
        ];
        for (program, flags) in candidates {
            let mut command = Command::new(program);
            command.args(flags).arg(path);
            if spawn_file_manager(&mut command).is_ok() {
                return Ok(format!("Revealed {}", path.display()));
            }
        }
        let parent = path
            .parent()
            .ok_or_else(|| format!("Cannot determine the folder containing {}", path.display()))?;
        let mut command = Command::new("xdg-open");
        command.arg(parent);
        spawn_file_manager(&mut command)
            .map_err(|error| format!("Cannot open {}: {error}", parent.display()))?;
        Ok(format!("Opened {}", parent.display()))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let parent = path
            .parent()
            .ok_or_else(|| format!("Cannot determine the folder containing {}", path.display()))?;
        let mut command = Command::new(FILE_MANAGER);
        command.arg(parent);
        spawn_file_manager(&mut command)
            .map_err(|error| format!("Cannot open {}: {error}", parent.display()))?;
        Ok(format!("Opened {}", parent.display()))
    }
}

/// File manager launched by [`AppState::open_logs_folder`].
#[cfg(target_os = "linux")]
const FILE_MANAGER: &str = "xdg-open";
/// File manager launched by [`AppState::open_logs_folder`].
#[cfg(target_os = "macos")]
const FILE_MANAGER: &str = "open";
/// File manager launched by [`AppState::open_logs_folder`].
#[cfg(target_os = "windows")]
const FILE_MANAGER: &str = "explorer.exe";
/// File manager launched by [`AppState::open_logs_folder`].
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
const FILE_MANAGER: &str = "xdg-open";

/// Create `path` owner-only (`0700`) so session logs stay private.
#[cfg(unix)]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

/// Create `path`, relying on the platform default ACLs (no Unix modes).
#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)
}

/// Write `contents` to `path` owner-only (`0600` on Unix).
///
/// The explicit permission change also tightens a file that already existed
/// with a looser mode, which `OpenOptions::mode` alone would not do.
fn write_private_file(path: &Path, contents: &str) -> Result<(), String> {
    use std::io::Write;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    file.write_all(contents.as_bytes())
        .map_err(|error| format!("{}: {error}", path.display()))?;
    file.sync_all()
        .map_err(|error| format!("{}: {error}", path.display()))?;
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("{}: {error}", path.display()))?;
    }
    Ok(())
}

/// First seven characters of a commit hash, for compact UI labels.
pub(crate) fn short_commit(hash: &str) -> String {
    hash.chars().take(7).collect()
}

/// Vault name reduced to a safe file stem for default export paths.
#[cfg_attr(not(test), allow(dead_code))]
fn export_file_stem(name: &str) -> String {
    let stem = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect::<String>();
    let stem = stem.trim_matches('-');
    if stem.is_empty() {
        "vault".to_owned()
    } else {
        stem.to_owned()
    }
}

/// Split a discovered `[user@]host[:port]` endpoint.
pub(crate) fn split_endpoint(endpoint: &str) -> (Option<String>, String, Option<u16>) {
    let (username, rest) = match endpoint.split_once('@') {
        Some((user, rest)) => (Some(user.to_owned()), rest),
        None => (None, endpoint),
    };

    match rest.rsplit_once(':') {
        Some((host, port)) => match port.parse::<u16>() {
            Ok(port) => (username, host.to_owned(), Some(port)),
            Err(_) => (username, rest.to_owned(), None),
        },
        None => (username, rest.to_owned(), None),
    }
}

/// Status paths that belong to the vault's tracked surface.
///
/// A status record is kept only when it names a tracked path or lives inside
/// one, so stray files (`.env`, hand-written notes) are never staged.
fn vault_status_paths(status: &[StatusEntry]) -> Vec<String> {
    status
        .iter()
        .filter(|entry| is_tracked_vault_path(&entry.path))
        .map(|entry| entry.path.clone())
        .collect()
}

fn is_tracked_vault_path(path: &str) -> bool {
    VAULT_TRACKED_PATHS.iter().any(|tracked| {
        path == *tracked
            || path
                .strip_prefix(tracked)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Stage `paths` and commit them, retrying once with a repository-local
/// identity when `git` has no `user.name` / `user.email` configured.
fn commit_vault(git: &GitRepo, paths: &[&str], message: &str) -> Result<(), String> {
    let paths = paths
        .iter()
        .map(|path| (*path).to_owned())
        .collect::<Vec<_>>();
    match stage_and_commit(git, &paths, message) {
        Ok(()) => Ok(()),
        Err(error) if missing_git_identity(&error) => {
            git.config_local("user.name", "Pylora User")
                .map_err(|error| format!("cannot configure Git user.name: {error}"))?;
            git.config_local("user.email", "pylora@local")
                .map_err(|error| format!("cannot configure Git user.email: {error}"))?;
            stage_and_commit(git, &paths, message)
                .map_err(|error| format!("Git commit failed: {error}"))
        }
        Err(error) => Err(format!("Git commit failed: {error}")),
    }
}

/// Stage `paths`, then commit only when the index actually has a change.
///
/// Re-saving an unmodified entity rewrites identical bytes, so `git commit`
/// would fail with "nothing to commit"; the no-op returns success instead.
fn stage_and_commit(git: &GitRepo, paths: &[String], message: &str) -> Result<(), GitError> {
    git.add(paths)?;
    let staged = git
        .status()?
        .iter()
        .any(|entry| !matches!(entry.index_status, ' ' | '?'));
    if staged {
        git.commit(message)?;
    }
    Ok(())
}

/// True when `git commit` failed only because no author identity is configured.
fn missing_git_identity(error: &GitError) -> bool {
    matches!(error, GitError::CommandFailed { stderr, .. } if stderr.contains("Please tell me who you are")
        || stderr.contains("unable to auto-detect email address")
        || stderr.contains("empty ident name"))
}

/// Scan `vaults_root` for subdirectories that hold a `vault.json` manifest.
///
/// Discovery only reads manifest and branch metadata, so encrypted vaults are
/// listed without unlocking them. The result is sorted by display name.
fn discover_vaults(vaults_root: &Path, active_root: &Path) -> Vec<VaultSummary> {
    let Ok(entries) = std::fs::read_dir(vaults_root) else {
        return Vec::new();
    };
    let mut vaults = Vec::new();
    for entry in entries.flatten() {
        let root = entry.path();
        if !root.is_dir() || !root.join("vault.json").is_file() {
            continue;
        }
        let Ok(repository) = VaultRepository::open(&root) else {
            continue;
        };
        let branch = GitRepo::open(&root)
            .ok()
            .and_then(|git| git.current_branch().ok())
            .unwrap_or_else(|| "detached".to_owned());
        let manifest = repository.manifest();
        vaults.push(VaultSummary {
            id: manifest.vault_id,
            name: manifest.name.clone(),
            branch,
            active: root == active_root,
            root,
            encrypted: manifest.encrypted,
        });
    }
    vaults.sort_by(|left, right| {
        left.name
            .to_lowercase()
            .cmp(&right.name.to_lowercase())
            .then_with(|| left.root.cmp(&right.root))
    });
    vaults
}

/// Filesystem-safe directory name for a vault display name.
///
/// Only ASCII alphanumerics, `-` and `_` survive; every other separator folds
/// into a single `-`, so the generated path can never traverse outside
/// `vaults_root`.
fn vault_slug(name: &str) -> Option<String> {
    let mut slug = String::new();
    let mut last_dash = false;
    for character in name.trim().chars() {
        if character.is_ascii_alphanumeric() {
            slug.push(character.to_ascii_lowercase());
            last_dash = false;
        } else if character == '_' {
            slug.push('_');
            last_dash = false;
        } else if (character == '-' || character.is_whitespace()) && !slug.is_empty() && !last_dash
        {
            slug.push('-');
            last_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    (!slug.is_empty()).then_some(slug)
}

/// Repository basename of a clone URL (`infra.git` → `infra`).
fn clone_repo_name(url: &str) -> String {
    let trimmed = url.trim().trim_end_matches('/');
    let last = trimmed
        .rsplit(['/', ':'])
        .next()
        .unwrap_or(trimmed)
        .to_owned();
    last.strip_suffix(".git").unwrap_or(&last).to_owned()
}

/// Platform data directory (`$XDG_DATA_HOME` or `~/.local/share` on Unix,
/// `%LOCALAPPDATA%` on Windows).
///
/// # Errors
///
/// Returns a message when no home/data environment variable is set, rather
/// than silently falling back to the shared system temp directory.
fn default_data_dir() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| "LOCALAPPDATA is not set".to_owned())
    }
    #[cfg(unix)]
    {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(|home| PathBuf::from(home).join(".local").join("share"))
            })
            .ok_or_else(|| "neither XDG_DATA_HOME nor HOME is set".to_owned())
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err("no data directory convention on this platform".to_owned())
    }
}

/// `<data_dir>/pylora/vaults`, where every vault lives.
///
/// # Errors
///
/// Propagates [`default_data_dir`]'s error when no data directory convention
/// is resolvable.
fn default_vaults_root() -> Result<PathBuf, String> {
    Ok(default_data_dir()?.join("pylora").join("vaults"))
}

fn default_vault_root() -> PathBuf {
    match default_vaults_root() {
        Ok(root) => root.join("default"),
        Err(_) => {
            // No home/data directory is resolvable: never fall back to the
            // raw shared temp dir. Use a per-user `0700` directory under it
            // (named for the current user) so other local users cannot read
            // or pre-plant the default vault.
            let user = std::env::var("USER")
                .or_else(|_| std::env::var("USERNAME"))
                .map(|name| {
                    name.chars()
                        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
                        .collect::<String>()
                })
                .ok()
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| "user".to_owned());
            let base = std::env::temp_dir().join(format!("pylora-{user}"));
            let _ = create_private_dir(&base);
            base.join("vaults").join("default")
        }
    }
}

/// Backend name as shown in the narrow password-manager pill.
///
/// Only the OS keychain is shortened; every other backend already has a
/// compact label.
fn pill_backend_name(choice: PasswordManagerChoice) -> &'static str {
    match choice {
        PasswordManagerChoice::Keychain => "Keychain",
        other => other.label(),
    }
}

fn provider_label(name: &str, status: &ProviderStatus) -> String {
    match status {
        ProviderStatus::Connected { .. } => format!("{name}: connected"),
        ProviderStatus::Locked => format!("{name}: locked"),
        ProviderStatus::CliMissing { binary } => format!("{name}: {binary} missing"),
        ProviderStatus::Unavailable(_) => format!("{name}: unavailable"),
    }
}

/// Short provider status without the provider name.
const NOT_CONFIGURED: &str = "not configured";

fn status_label(status: &ProviderStatus) -> String {
    match status {
        ProviderStatus::Connected { .. } => "Connected".to_owned(),
        ProviderStatus::Locked => "Locked".to_owned(),
        ProviderStatus::CliMissing { binary } => format!("{binary} missing"),
        ProviderStatus::Unavailable(_) => "Unavailable".to_owned(),
    }
}

/// Outcome of a `git ls-remote` connectivity test against a candidate remote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitRemoteTestResult {
    pub ok: bool,
    pub message: String,
}

/// Plain-text payload of a [`FieldValue`], if it is a literal text value.
fn field_value_text(value: Option<&FieldValue>) -> Option<String> {
    match value {
        Some(FieldValue::Text(text)) => Some(text.clone()),
        _ => None,
    }
}

/// Resolve [`GitSshAuth`] from a saved [`GitAuthConfig`] and the personal
/// identities available to this user.
#[must_use]
pub fn git_ssh_auth_from(
    config: &GitAuthConfig,
    personal_identities: &[IdentityEntry],
) -> Option<GitSshAuth> {
    let GitAuthConfig::SshKey {
        identity_file,
        personal_identity_id,
        ..
    } = config
    else {
        return None;
    };
    if let Some(id) = personal_identity_id
        && let Some(identity) = personal_identities.iter().find(|entry| entry.id == *id)
        && let Some(path) = field_value_text(identity.identity_file.as_ref())
        && !path.trim().is_empty()
    {
        return Some(GitSshAuth::new(Some(PathBuf::from(path))));
    }
    identity_file
        .as_ref()
        .filter(|path| !path.trim().is_empty())
        .map(|path| GitSshAuth::new(Some(PathBuf::from(path))))
}

/// Run `git fetch` + `git pull --ff-only` for one vault (blocking).
///
/// Callers on the IPC thread hand this to a blocking worker; the vault root and
/// branch are read under the state lock beforehand so no lock is held across
/// the network operation.
///
/// # Errors
///
/// Returns a user-facing message for a missing repository, remote, or a
/// non-fast-forward pull.
pub fn pull_vault_blocking(
    repo_root: &Path,
    branch: &str,
    ssh_auth: Option<GitSshAuth>,
) -> Result<(), String> {
    let git = GitRepo::open(repo_root)
        .map_err(|error| format!("Git unavailable: {error}"))?
        .with_ssh_auth(ssh_auth);
    git.fetch(GIT_REMOTE)
        .map_err(|error| git_sync_error("fetch", &error))?;
    git.pull_ff_only(GIT_REMOTE, branch)
        .map_err(|error| git_sync_error("pull", &error))?;
    Ok(())
}

/// Run `git push` for one vault (blocking).
///
/// # Errors
///
/// Returns a user-facing message for a missing repository, remote, or a
/// rejected push.
pub fn push_vault_blocking(
    repo_root: &Path,
    branch: &str,
    ssh_auth: Option<GitSshAuth>,
) -> Result<(), String> {
    let git = GitRepo::open(repo_root)
        .map_err(|error| format!("Git unavailable: {error}"))?
        .with_ssh_auth(ssh_auth);
    git.push(GIT_REMOTE, branch)
        .map_err(|error| git_sync_error("push", &error))?;
    Ok(())
}

/// Turn a Git failure into a status message, spelling out a missing remote.
fn git_sync_error(action: &str, error: &GitError) -> String {
    let message = redact_url_credentials(&error.to_string());
    let lower = message.to_lowercase();
    if lower.contains("does not appear to be a git repository")
        || lower.contains("no remote repository specified")
        || lower.contains("no such remote")
    {
        return format!(
            "Cannot {action}: no Git remote configured — add one with `git remote add origin <url>`"
        );
    }
    format!("Cannot {action} vault: {message}")
}

/// Strip credentials from every URL in `message` (`scheme://user:pass@host`).
///
/// Remote URLs reach the status bar inside Git's own stderr, so any userinfo
/// (`https://alice:<token>@host/...`, `ssh://git@host/...`) is replaced with
/// `***` before a single character of it is rendered.
fn redact_url_credentials(message: &str) -> String {
    let mut redacted = String::with_capacity(message.len());
    let mut rest = message;

    while let Some(index) = rest.find("://") {
        let split = index + 3;
        redacted.push_str(&rest[..split]);
        let authority = &rest[split..];
        let end = authority
            .find(|character: char| character == '/' || character.is_whitespace())
            .unwrap_or(authority.len());
        let candidate = &authority[..end];
        match candidate.rsplit_once('@') {
            Some((_, host)) => {
                redacted.push_str("***@");
                redacted.push_str(host);
            }
            None => redacted.push_str(candidate),
        }
        rest = &authority[end..];
    }

    redacted.push_str(rest);
    redacted
}

/// Provider status including the actionable detail shown in Settings.
fn provider_detail_for(scheme: &str, status: &ProviderStatus) -> String {
    match status {
        ProviderStatus::Connected { detail } => format!("Connected — {detail}"),
        ProviderStatus::Locked => match scheme {
            "op://" => {
                "Locked or signed out — unlock the 1Password app (with CLI integration enabled) and approve the prompt"
                    .to_owned()
            }
            "bw://" => "Locked — run 'bw unlock' and export BW_SESSION".to_owned(),
            "ssh-agent://" => "SSH agent has no keys loaded — run 'ssh-add'".to_owned(),
            _ => "Locked or signed out — sign in or unlock this provider".to_owned(),
        },
        ProviderStatus::CliMissing { binary } => format!("'{binary}' CLI not found on PATH"),
        ProviderStatus::Unavailable(reason) => format!("Unavailable — {reason}"),
    }
}

fn provider_tone(status: &ProviderStatus) -> Tone {
    match status {
        ProviderStatus::Connected { .. } => Tone::Success,
        ProviderStatus::Locked => Tone::Warning,
        ProviderStatus::CliMissing { .. } | ProviderStatus::Unavailable(_) => Tone::Error,
    }
}

/// Whether `scheme` has a CLI that can list a live catalog.
#[cfg_attr(not(test), allow(dead_code))]
fn has_live_secret_catalog(scheme: &str) -> bool {
    matches!(
        scheme,
        "op" | "bw"
            | "pass"
            | "ssh-agent"
            | "keeper"
            | "protonpass"
            | "dashlane"
            | "doppler"
            | "infisical"
    )
}

/// List `scheme`'s live provider catalog.
///
/// This blocks on the provider CLI and must only run on a background thread
/// (see [`AppState::begin_secret_picker_load`]).
///
/// # Errors
///
/// Returns [`CoreError`] when the provider CLI is missing, locked or signed
/// out; the picker keeps its vault references in that case.
pub fn fetch_live_secret_items_blocking(scheme: &str) -> Result<Vec<SecretCatalogItem>, CoreError> {
    let mut items = match scheme {
        "op" => OnePasswordProvider::default().list_items(),
        "bw" => BitwardenProvider::default().list_items(),
        "pass" => PassProvider::default().list_items(),
        "ssh-agent" => SshAgentProvider::default().list_items(),
        "keeper" => KeeperProvider::default().list_items(),
        "protonpass" => ProtonPassProvider::default().list_items(),
        "dashlane" => DashlaneProvider::default().list_items(),
        "doppler" => DopplerProvider::default().list_items(),
        "infisical" => InfisicalProvider::default().list_items(),
        _ => Ok(Vec::new()),
    }?;
    // The picker and IPC layers prepend `scheme://` themselves; strip it
    // from catalog entries that already carry it so no URI doubles up.
    for item in &mut items {
        let prefix = format!("{}://", item.scheme);
        if let Some(base) = item.reference_base.strip_prefix(&prefix) {
            item.reference_base = base.to_owned();
        }
    }
    Ok(items)
}

/// Map one live catalog entry onto a picker item, rendered as a URI.
#[cfg_attr(not(test), allow(dead_code))]
fn picker_item_from_catalog(item: SecretCatalogItem) -> SecretPickerItem {
    // Catalog bases normally omit the scheme; tolerate entries that carry
    // it so the finished reference never doubles the `scheme://` prefix.
    let prefix = format!("{}://", item.scheme);
    let reference_base = if item.reference_base.starts_with(&prefix) {
        item.reference_base.clone()
    } else {
        format!("{prefix}{}", item.reference_base)
    };
    SecretPickerItem {
        scheme: item.scheme.to_owned(),
        vault: item.vault,
        name: item.name,
        reference_base,
    }
}

/// Dedupe key collapsing a live catalog entry with a stored reference to the
/// same item; `bw` references may carry a trailing `/attribute` segment.
#[cfg_attr(not(test), allow(dead_code))]
fn picker_item_key(item: &SecretPickerItem) -> (String, Option<String>, String) {
    let name = if item.scheme == "bw" {
        item.name
            .split_once('/')
            .map_or(item.name.as_str(), |(base, _)| base)
    } else {
        item.name.as_str()
    };
    (item.scheme.clone(), item.vault.clone(), name.to_owned())
}

/// Render a [`LaunchSpec`] for display only — never executed as a shell string.
#[must_use]
pub fn format_launch_command(spec: &LaunchSpec) -> String {
    let mut parts = Vec::with_capacity(spec.args.len() + 1);
    parts.push(display_arg(&spec.program));
    parts.extend(spec.args.iter().map(|arg| display_arg(arg)));
    parts.join(" ")
}

fn display_arg(argument: &str) -> String {
    // Only `[A-Za-z0-9_./:@=+-]` may appear bare. Anything else (`$`, backtick,
    // `;`, `|`, `&`, `<`, `>`, `(`, `)`, `"`, `\`, whitespace, …) is wrapped
    // in single quotes with `'` escaped as `'\''`, so the preview is 100%
    // shell-safe if copied and pasted. The empty argument becomes `''`.
    let bare_safe = !argument.is_empty()
        && argument.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '_' | '.' | '/' | ':' | '@' | '=' | '+' | '-')
        });
    if bare_safe {
        argument.to_owned()
    } else {
        format!("'{}'", argument.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pylora_core::{ExposeSecret, SecretString};
    use pylora_launcher::ssh_probe::security_profiles;
    use pylora_launcher::{SshProbeResult, SshSecurityTier};
    use pylora_vault::crypto::Argon2Params;

    fn state() -> AppState {
        let mut state = AppState::build(Vec::new(), None);
        // Keep tests hermetic: never read or write the developer's real
        // `settings.json`.
        state.settings = AppSettings::default();
        state.settings_path = None;
        state
    }

    fn connection<'a>(state: &'a AppState, name: &str) -> &'a ConnectionEntry {
        state
            .connections
            .iter()
            .find(|conn| conn.name == name)
            .expect("demo connection")
    }

    fn names(state: &AppState) -> Vec<&str> {
        state
            .visible_connections()
            .iter()
            .map(|conn| conn.name.as_str())
            .collect()
    }

    fn search(state: &mut AppState, query: &str) {
        state.search_query = query.to_owned();
        state.sync_selection();
    }

    fn arg_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
        args.iter()
            .position(|arg| arg == flag)
            .and_then(|index| args.get(index + 1))
            .map(String::as_str)
    }

    fn folder_id(state: &AppState, name: &str) -> Uuid {
        state
            .folders
            .iter()
            .find(|folder| folder.name == name)
            .expect("folder")
            .id
    }

    fn discovered_devices() -> Vec<DiscoveredDevice> {
        vec![
            DiscoveredDevice {
                id: "ssh-config:edge".to_owned(),
                label: "edge-router".to_owned(),
                protocol: ProtocolKind::Ssh,
                endpoint: "netops@edge.example.com:2222".to_owned(),
                source: "ssh-config".to_owned(),
            },
            DiscoveredDevice {
                id: "ssh-config:core".to_owned(),
                label: "core-switch".to_owned(),
                protocol: ProtocolKind::Ssh,
                endpoint: "core.example.com".to_owned(),
                source: "ssh-config".to_owned(),
            },
        ]
    }

    /// Minimal RAII temporary directory (no extra crates).
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "pylora-gui-{tag}-{}-{}",
                std::process::id(),
                Uuid::new_v4()
            ));
            std::fs::create_dir_all(&path).expect("temp dir");
            Self { path }
        }

        fn join(&self, relative: &str) -> PathBuf {
            self.path.join(relative)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    /// Test-only Git scaffolding (branch renames, bare remotes, clones) that is
    /// deliberately outside the crate's safe invocation API.
    fn git_cli(dir: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .current_dir(dir)
            .args(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env_remove("PYLORA_VAULT_PASSPHRASE")
            .output()
            .expect("spawn git");
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    #[test]
    fn filters_by_folder_protocol_and_tag() {
        let mut state = state();
        assert_eq!(state.visible_connections().len(), 6);

        let production = state
            .folders
            .iter()
            .find(|folder| folder.name == "Production")
            .expect("production folder")
            .id;
        state.set_folder_filter(Some(production));
        assert_eq!(
            names(&state),
            ["prod-bastion-1", "prod-db-primary", "prod-win-jump"]
        );

        state.set_protocol_filter(ProtocolFilter::Rdp);
        assert_eq!(names(&state), ["prod-win-jump"]);

        state.set_folder_filter(None);
        state.set_protocol_filter(ProtocolFilter::All);
        state.select_tag("bastion", true);
        assert_eq!(names(&state), ["prod-bastion-1", "lab-serial-01"]);

        // Multiple tags are AND-combined.
        state.select_tag("prod", true);
        assert_eq!(names(&state), ["prod-bastion-1"]);

        state.select_tag("prod", true);
        assert_eq!(names(&state), ["prod-bastion-1", "lab-serial-01"]);

        state.select_tag("bastion", true);
        assert_eq!(state.visible_connections().len(), 6);
    }

    #[test]
    fn search_filters_by_name_host_folder_and_tag_and_syncs_selection() {
        let mut state = state();

        state.search_query = "PROD-BASTION".to_owned();
        state.sync_selection();
        assert_eq!(names(&state), ["prod-bastion-1"]);

        search(&mut state, "db1.prod");
        assert_eq!(names(&state), ["prod-db-primary"]);

        search(&mut state, "Databases");
        assert_eq!(names(&state), ["prod-db-primary"]);

        search(&mut state, "#bastion");
        assert_eq!(names(&state), ["prod-bastion-1", "lab-serial-01"]);

        // A hidden selection falls back to the first matching row.
        let staging = connection(&state, "staging-web").id;
        state.select_connection(staging);
        search(&mut state, "bastion");
        assert_eq!(
            state.selected,
            Some(connection(&state, "prod-bastion-1").id)
        );

        state.clear_search();
        assert_eq!(state.visible_connections().len(), 6);
        assert_eq!(
            state.selected,
            Some(connection(&state, "prod-bastion-1").id)
        );
    }

    #[test]
    fn builds_ssh_launch_spec_wrapped_in_ghostty() {
        let state = state();
        let bastion = connection(&state, "prod-bastion-1");
        let spec = state.build_launch_spec(bastion).expect("ssh spec");

        assert_eq!(spec.program, "ghostty");
        assert_eq!(
            spec.args.first().map(String::as_str),
            Some("--title=prod-bastion-1")
        );
        assert!(spec.args.contains(&"-e".to_owned()));
        assert!(spec.args.contains(&"ssh".to_owned()));
        assert_eq!(
            spec.args.last().map(String::as_str),
            Some("alice@bastion1.acme.internal")
        );

        let database = connection(&state, "prod-db-primary");
        let database_spec = state.build_launch_spec(database).expect("ssh spec");
        assert_eq!(
            database_spec.args.last().map(String::as_str),
            Some("dba@db1.prod.acme.internal")
        );
        assert!(
            state
                .launch_command_preview(bastion)
                .starts_with("ghostty ")
        );
    }

    #[test]
    fn wraps_logged_ssh_specs_in_pylora_record() {
        let mut state = state();
        state.vault_root = PathBuf::from("/tmp/pylora-vault");
        state.pylora_bin = Some(PathBuf::from("/opt/pylora/bin/pylora"));
        state.settings.logging.custom_dir = Some(PathBuf::from("/var/log/pylora"));
        state.settings.logging.layout = LogFolderLayout::Flat;
        state.settings.logging.enabled = true;
        state.settings.logging.store_raw = true;
        state.settings.logging.store_clean = true;
        state.settings.logging.enable_cast = true;
        state.settings.logging.redact_secrets = false;
        state.settings.logging.filename_template = "{name}_{host}_{id}".to_owned();

        let bastion = connection(&state, "prod-bastion-1").clone();
        assert!(bastion.logging_enabled);
        let inner = LaunchSpec {
            program: "ssh".to_owned(),
            args: vec!["--".to_owned(), "alice@bastion1.acme.internal".to_owned()],
            env: BTreeMap::from([("PYLORA_TEST".to_owned(), "1".to_owned())]),
        };

        let wrapped = state.wrap_with_session_recording(&bastion, inner.clone());

        assert_eq!(wrapped.program, "/opt/pylora/bin/pylora");
        assert_eq!(wrapped.env, inner.env);
        assert_eq!(wrapped.args.first().map(String::as_str), Some("record"));
        assert_eq!(
            arg_value(&wrapped.args, "--vault-root"),
            Some("/tmp/pylora-vault")
        );
        assert_eq!(
            arg_value(&wrapped.args, "--vault-id"),
            Some(state.active_vault.id.to_string().as_str())
        );
        let session_id = arg_value(&wrapped.args, "--session-id").expect("--session-id");
        assert!(
            session_id.starts_with("prod-bastion-1_bastion1-acme-internal_"),
            "{session_id}"
        );
        assert_eq!(arg_value(&wrapped.args, "--layout"), Some("flat"));
        assert_eq!(
            arg_value(&wrapped.args, "--log-dir"),
            Some("/var/log/pylora")
        );
        assert!(wrapped.args.contains(&"--cast".to_owned()));
        assert!(wrapped.args.contains(&"--no-redact".to_owned()));

        // Everything after the `--` separator is the inner command, verbatim.
        let separator = wrapped
            .args
            .iter()
            .position(|arg| arg == "--")
            .expect("-- separator");
        assert_eq!(
            &wrapped.args[separator + 1..],
            ["ssh", "--", "alice@bastion1.acme.internal"].map(str::to_owned)
        );
    }

    #[test]
    fn record_wrapper_defaults_to_year_month_layout_with_redaction() {
        let mut state = state();
        state.vault_root = PathBuf::from("/tmp/pylora-vault");
        state.pylora_bin = Some(PathBuf::from("/opt/pylora/bin/pylora"));
        state.settings.logging = pylora_logging::LogSettings::default();

        let bastion = connection(&state, "prod-bastion-1").clone();
        let inner = LaunchSpec {
            program: "ssh".to_owned(),
            args: vec!["host".to_owned()],
            env: BTreeMap::new(),
        };
        let wrapped = state.wrap_with_session_recording(&bastion, inner);

        assert_eq!(arg_value(&wrapped.args, "--layout"), Some("year-month"));
        assert!(!wrapped.args.contains(&"--cast".to_owned()));
        assert!(!wrapped.args.contains(&"--no-raw".to_owned()));
        assert!(!wrapped.args.contains(&"--no-clean".to_owned()));
        assert!(!wrapped.args.contains(&"--no-redact".to_owned()));
        assert!(arg_value(&wrapped.args, "--log-dir").is_none());
    }

    #[test]
    fn record_wrapper_respects_the_global_switch_and_sink_flags() {
        let mut state = state();
        state.vault_root = PathBuf::from("/tmp/pylora-vault");
        state.pylora_bin = Some(PathBuf::from("/opt/pylora/bin/pylora"));
        let bastion = connection(&state, "prod-bastion-1").clone();
        let inner = LaunchSpec {
            program: "ssh".to_owned(),
            args: vec!["host".to_owned()],
            env: BTreeMap::new(),
        };

        // Every format off: no recording even though the host logs.
        state.settings.logging.enabled = true;
        state.settings.logging.store_raw = false;
        state.settings.logging.store_clean = false;
        state.settings.logging.enable_cast = false;
        assert_eq!(
            state.wrap_with_session_recording(&bastion, inner.clone()),
            inner
        );

        // Clean transcript only: pass `--no-raw`.
        state.settings.logging.store_clean = true;
        let wrapped = state.wrap_with_session_recording(&bastion, inner.clone());
        assert!(wrapped.args.contains(&"--no-raw".to_owned()));
        assert!(!wrapped.args.contains(&"--no-clean".to_owned()));

        // Raw stream only: pass `--no-clean`.
        state.settings.logging.store_raw = true;
        state.settings.logging.store_clean = false;
        let wrapped = state.wrap_with_session_recording(&bastion, inner.clone());
        assert!(wrapped.args.contains(&"--no-clean".to_owned()));
        assert!(!wrapped.args.contains(&"--no-raw".to_owned()));

        // Master switch off: no recording regardless of the format switches.
        state.settings.logging.enabled = false;
        state.settings.logging.store_raw = true;
        state.settings.logging.store_clean = true;
        assert_eq!(
            state.wrap_with_session_recording(&bastion, inner.clone()),
            inner
        );
    }

    #[test]
    fn leaves_specs_untouched_when_logging_is_disabled() {
        let mut state = state();
        state.vault_root = PathBuf::from("/tmp/pylora-vault");
        state.pylora_bin = Some(PathBuf::from("/opt/pylora/bin/pylora"));

        let mut bastion = connection(&state, "prod-bastion-1").clone();
        bastion.logging_enabled = false;
        let inner = LaunchSpec {
            program: "ssh".to_owned(),
            args: vec!["host".to_owned()],
            env: BTreeMap::new(),
        };

        assert_eq!(
            state.wrap_with_session_recording(&bastion, inner.clone()),
            inner
        );
    }

    #[test]
    fn builds_rdp_and_vnc_launch_specs() {
        let state = state();
        let rdp = state
            .build_launch_spec(connection(&state, "prod-win-jump"))
            .expect("rdp spec");
        assert_eq!(rdp.program, RdpProtocolAdapter::detect().binary());
        assert_eq!(
            rdp.args,
            [
                "/v:win1.prod.acme.internal:3389",
                "/u:alice",
                "/cert:verify",
                "+dynamic-resolution",
            ]
            .map(str::to_owned)
        );

        let vnc = state
            .build_launch_spec(connection(&state, "staging-grafana"))
            .expect("vnc spec");
        assert_eq!(vnc.program, VncProtocolAdapter::detect().binary());
        assert_eq!(
            vnc.args,
            [
                "-SecurityTypes",
                "X509Vnc,X509Plain",
                "--",
                "grafana.staging.acme.internal:5900"
            ]
            .map(str::to_owned)
        );
    }

    #[test]
    fn missing_client_spawn_reports_platform_install_hint() {
        let program = "pylora-does-not-exist";
        let spec = LaunchSpec {
            program: program.to_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
        };

        let error = spawn_detached(ProtocolKind::Vnc, &spec).expect_err("missing client");
        assert_eq!(
            error.to_string(),
            format!(
                "adapter error: {}",
                missing_client_hint(ProtocolKind::Vnc, program)
            )
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_client_hint_names_the_linux_package() {
        assert_eq!(
            missing_client_hint(ProtocolKind::Rdp, "xfreerdp3"),
            "RDP client 'xfreerdp3' not found — install FreeRDP (e.g. freerdp / freerdp3-x11)"
        );
        assert_eq!(
            missing_client_hint(ProtocolKind::Vnc, "vncviewer"),
            "VNC client 'vncviewer' not found — install TigerVNC (vncviewer)"
        );
        assert_eq!(
            missing_client_hint(ProtocolKind::Ssh, "ssh"),
            "SSH client 'ssh' not found — install openssh-client"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn missing_client_hint_names_the_macos_package() {
        assert_eq!(
            missing_client_hint(ProtocolKind::Rdp, "xfreerdp3"),
            "RDP client 'xfreerdp3' not found — install with: brew install freerdp"
        );
        assert_eq!(
            missing_client_hint(ProtocolKind::Vnc, "vncviewer"),
            "VNC client 'vncviewer' not found — install with: brew install --cask tigervnc-viewer"
        );
        assert_eq!(
            missing_client_hint(ProtocolKind::Ssh, "ssh"),
            "SSH client 'ssh' not found — install Xcode Command Line Tools (xcode-select --install)"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn missing_client_hint_names_the_windows_package() {
        assert_eq!(
            missing_client_hint(ProtocolKind::Rdp, "wfreerdp"),
            "RDP client 'wfreerdp' not found — install FreeRDP (wfreerdp)"
        );
        assert_eq!(
            missing_client_hint(ProtocolKind::Vnc, "vncviewer.exe"),
            "VNC client 'vncviewer.exe' not found — install TigerVNC (vncviewer.exe)"
        );
        assert_eq!(
            missing_client_hint(ProtocolKind::Ssh, "ssh"),
            "SSH client 'ssh' not found — enable OpenSSH Client in Windows Optional Features"
        );
    }

    #[test]
    fn local_bindings_show_winning_value_and_provenance() {
        let state = state();
        let database = connection(&state, "prod-db-primary");
        let bindings = state.local_bindings(database);
        let user = bindings
            .iter()
            .find(|binding| binding.key == "user")
            .expect("user binding");
        assert_eq!(user.value, "dba");
        assert_eq!(user.provenance, "connection override");
        assert!(
            bindings
                .iter()
                .any(|binding| binding.key == "env" && binding.provenance == "folder Production")
        );
        assert!(
            bindings
                .iter()
                .any(|binding| binding.key == "identity_file" && binding.provenance == "tag #prod")
        );
        assert!(state.has_local_override(database));

        let staging = connection(&state, "staging-web");
        assert!(!state.has_local_override(staging));
        assert_eq!(
            state
                .local_bindings(staging)
                .iter()
                .find(|binding| binding.key == "user")
                .map(|binding| binding.value.as_str()),
            Some("alice")
        );
    }

    #[test]
    fn plaintext_vault_cannot_be_locked_and_routes_to_encryption() {
        let mut state = state();
        assert!(!state.vault_encrypted);
        assert_eq!(state.vault_lock_label(), "Plaintext · Encrypt");
        assert_eq!(state.vault_lock_tone(), Tone::Warning);
        assert_eq!(state.vault_mode_label(), "Plaintext Vault");

        state.toggle_lock();

        assert!(!state.locked, "a plaintext vault has no key to drop");
        assert!(state.show_settings);
        assert_eq!(state.settings_section, SettingsSection::GitVault);
        assert_eq!(state.status.tone, Tone::Warning);
        assert!(
            state
                .status
                .text
                .contains("Enable password encryption in Settings → Vault & Git"),
            "{}",
            state.status.text
        );
    }

    #[test]
    fn lock_toggle_wipes_the_decrypted_catalog_and_never_unlocks_directly() {
        let mut state = state();
        state.vault_encrypted = true;
        state.sessions = vec![SessionLogSummary {
            session_id: "session".to_owned(),
            raw_path: None,
            clean_path: None,
            cast_path: None,
            raw_bytes: None,
            clean_bytes: None,
            exit_code: None,
            duration_ms: None,
            started_at_unix: None,
        }];
        let bastion = connection(&state, "prod-bastion-1").clone();
        assert!(!state.locked);
        assert_eq!(state.vault_lock_label(), "Unlocked · Encrypted");
        assert_eq!(state.vault_lock_tone(), Tone::Success);
        assert_eq!(state.vault_mode_label(), "Encrypted Vault");
        assert_eq!(state.display_host(&bastion), "bastion1.acme.internal");

        let folders_before = state.folders.len();
        assert!(folders_before > 0);

        state.toggle_lock();

        assert!(state.locked);
        assert_eq!(state.vault_lock_label(), "Locked · Unlock");
        assert_eq!(state.vault_lock_tone(), Tone::Warning);
        assert!(state.unlocked_key.is_none());
        assert!(state.connections.is_empty());
        assert!(state.folders.is_empty());
        assert!(state.identities.is_empty());
        assert!(state.overlay.vault_vars.is_empty());
        assert!(state.sessions.is_empty());
        assert!(state.git_history.is_empty());
        assert!(state.selected.is_none());
        assert!(state.selected_discovered.is_none());
        assert!(state.confirm_dialog.is_none());
        assert!(state.connection_form.is_none());

        // A stale copy still renders masked, and launches are refused.
        assert_eq!(state.display_host(&bastion), "[locked]");
        assert_eq!(
            state.display_username(&bastion).as_deref(),
            Some("[locked]")
        );
        assert!(state.launch_command_preview(&bastion).contains("[locked]"));
        state.launch(bastion.id);
        assert_eq!(state.status.tone, Tone::Error);
        assert!(state.status.text.contains("locked"));

        // The pill can never flip the flag back on its own: it asks for a key.
        state.toggle_lock();
        assert!(state.locked);
        assert!(state.unlock_dialog.is_some());
    }

    #[test]
    fn select_tag_replaces_or_toggles() {
        let mut state = state();

        state.select_tag("prod", false);
        assert_eq!(
            state
                .tag_filters
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["prod"]
        );

        // A normal click on the only active tag clears the filter.
        state.select_tag("prod", false);
        assert!(state.tag_filters.is_empty());

        // Ctrl+click accumulates tags.
        state.select_tag("prod", true);
        state.select_tag("bastion", true);
        assert_eq!(state.tag_filters.len(), 2);

        // Ctrl+click on an active tag removes just that tag.
        state.select_tag("bastion", true);
        assert_eq!(
            state
                .tag_filters
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["prod"]
        );

        // A normal click replaces the whole multi-selection.
        state.select_tag("lab", false);
        assert_eq!(
            state
                .tag_filters
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["lab"]
        );
    }

    #[test]
    fn begin_ssh_probe_marks_connection_and_blocks_duplicates() {
        let mut state = state();
        let bastion = connection(&state, "prod-bastion-1").id;
        state.select_connection(bastion);

        let started = state.begin_ssh_probe().expect("probe start");
        assert_eq!(
            started,
            (bastion, "bastion1.acme.internal".to_owned(), Some(22))
        );
        assert_eq!(state.probing_connection_id, Some(bastion));
        assert_eq!(state.status.tone, Tone::Idle);
        assert_eq!(
            state.status.text,
            "Probing SSH ciphers for bastion1.acme.internal…"
        );

        // A second probe is refused while the first one is in flight.
        assert!(state.begin_ssh_probe().is_none());
        assert_eq!(state.status.text, "SSH probe already running…");
        assert_eq!(state.probing_connection_id, Some(bastion));

        // A locked vault never starts a probe.
        state.probing_connection_id = None;
        state.vault_encrypted = true;
        state.toggle_lock();
        assert!(state.begin_ssh_probe().is_none());
        assert_eq!(state.status.tone, Tone::Error);
        assert!(state.status.text.contains("locked"));
        assert_eq!(state.probing_connection_id, None);
    }

    #[test]
    fn finish_ssh_probe_persists_tier_and_commits() {
        let temp = TempDir::new("probe");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(temp.join("vault"), store);
        let bastion = state
            .connections
            .iter()
            .find(|conn| conn.name == "prod-bastion-1")
            .expect("prod-bastion-1")
            .clone();
        state.select_connection(bastion.id);
        assert!(state.begin_ssh_probe().is_some());
        let history_before = state.git_history.len();

        // Modern tier: no downgrade warning, so the probe reports success.
        let modern = security_profiles()[1].clone();
        assert_eq!(modern.tier, SshSecurityTier::Modern);
        state.finish_ssh_probe(
            bastion.id,
            Ok(SshProbeResult {
                host: "bastion1.acme.internal".to_owned(),
                port: 22,
                profile: modern,
                warnings: Vec::new(),
            }),
        );

        assert_eq!(state.probing_connection_id, None);
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert_eq!(
            state.status.text,
            "Probed bastion1.acme.internal: Modern (saved)"
        );
        let saved = state
            .connections
            .iter()
            .find(|conn| conn.id == bastion.id)
            .expect("saved connection");
        assert_eq!(
            saved
                .extra
                .get("ssh_security_tier")
                .and_then(|value| value.as_str()),
            Some("Modern")
        );
        assert_eq!(state.git_history.len(), history_before + 1);
        assert_eq!(
            state.git_history[0].subject,
            "vault: probe ssh ciphers for prod-bastion-1"
        );
        assert!(state.git_status.is_empty(), "{:?}", state.git_status);

        // Ancient legacy tier: the downgrade warning dominates the status bar.
        let ancient = security_profiles()[4].clone();
        assert_eq!(ancient.tier, SshSecurityTier::AncientLegacy);
        assert!(state.begin_ssh_probe().is_some());
        state.finish_ssh_probe(
            bastion.id,
            Ok(SshProbeResult {
                host: "bastion1.acme.internal".to_owned(),
                port: 22,
                profile: ancient.clone(),
                warnings: vec![ancient.warning.expect("legacy warning").to_owned()],
            }),
        );

        assert_eq!(state.probing_connection_id, None);
        assert_eq!(state.status.tone, Tone::Warning, "{}", state.status.text);
        assert!(
            state
                .status
                .text
                .starts_with("Probed bastion1.acme.internal: AncientLegacy — ")
        );
        let downgraded = state
            .connections
            .iter()
            .find(|conn| conn.id == bastion.id)
            .expect("downgraded connection");
        assert_eq!(
            downgraded
                .extra
                .get("ssh_security_tier")
                .and_then(|value| value.as_str()),
            Some("AncientLegacy")
        );
        assert_eq!(state.git_history.len(), history_before + 2);
    }

    #[test]
    fn finish_ssh_probe_error_clears_probe_state() {
        let mut state = state();
        let bastion = connection(&state, "prod-bastion-1").id;
        state.select_connection(bastion);
        assert!(state.begin_ssh_probe().is_some());

        state.finish_ssh_probe(bastion, Err(CoreError::Adapter("ssh missing".to_owned())));

        assert_eq!(state.probing_connection_id, None);
        assert_eq!(state.status.tone, Tone::Error);
        assert_eq!(
            state.status.text,
            "SSH probe failed: adapter error: ssh missing"
        );
    }

    #[test]
    fn prepare_bulk_ssh_probe_scopes_to_folder_subtree_and_vault() {
        let mut state = state();
        let all = state.prepare_bulk_ssh_probe(None).expect("whole vault");
        assert_eq!(
            all.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
            [
                "prod-bastion-1",
                "prod-db-primary",
                "staging-web",
                "lab-serial-01"
            ]
        );
        assert_eq!(all[0].folder_name.as_deref(), Some("Bastions"));
        assert_eq!(all[0].host, "bastion1.acme.internal");
        assert_eq!(all[0].port, Some(22));
        assert_eq!(all[0].current_tier, None);
        assert_eq!(all[0].resolve_error, None);

        // Production includes Bastions/Databases subfolders, excludes the
        // RDP connection in Production itself and sibling folders.
        let production = folder_id(&state, "Production");
        let scoped = state
            .prepare_bulk_ssh_probe(Some(production))
            .expect("folder scope");
        assert_eq!(
            scoped.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
            ["prod-bastion-1", "prod-db-primary"]
        );

        let bastions = folder_id(&state, "Bastions");
        let nested = state
            .prepare_bulk_ssh_probe(Some(bastions))
            .expect("nested");
        assert_eq!(nested.len(), 1);
        assert_eq!(nested[0].name, "prod-bastion-1");

        assert!(state.prepare_bulk_ssh_probe(Some(Uuid::new_v4())).is_err());

        // Resolving a dry-run target never starts a single-connection probe.
        let target = all[0].connection_id;
        assert_eq!(
            state.resolve_ssh_probe_target(target),
            Ok(("bastion1.acme.internal".to_owned(), Some(22)))
        );
        assert_eq!(state.probing_connection_id, None);
        let rdp = connection(&state, "prod-win-jump").id;
        assert!(state.resolve_ssh_probe_target(rdp).is_err());
        assert!(state.resolve_ssh_probe_target(Uuid::new_v4()).is_err());
    }

    #[test]
    fn prepare_bulk_ssh_probe_fails_when_locked() {
        let mut state = state();
        state.locked = true;
        assert_eq!(
            state.prepare_bulk_ssh_probe(None),
            Err("Probe blocked: vault is locked — unlock it before probing".to_owned())
        );
        let bastion = connection(&state, "prod-bastion-1").id;
        assert!(state.resolve_ssh_probe_target(bastion).is_err());
    }

    #[test]
    fn apply_bulk_ssh_probes_persists_in_one_commit_and_rejects_stale() {
        let temp = TempDir::new("bulk-probe");
        let store = OverlayStore::new(temp.join("overlays"));
        let vault_root = temp.join("vault");
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        let bastion = connection(&state, "prod-bastion-1").id;
        let db = connection(&state, "prod-db-primary").id;
        let history_before = state.git_history.len();

        // Stale vault root and locked vault apply nothing.
        assert_eq!(
            state.apply_bulk_ssh_probes(&temp.join("other"), &[(bastion, SshSecurityTier::Modern)]),
            Err("Vault changed or locked while reviewing probes".to_owned())
        );
        state.locked = true;
        assert!(
            state
                .apply_bulk_ssh_probes(&vault_root, &[(bastion, SshSecurityTier::Modern)])
                .is_err()
        );
        state.locked = false;
        assert_eq!(state.git_history.len(), history_before);

        // Record probes (vault, resolved host/port, tier) as the dry-run
        // IPC path does after each successful probe.
        for (connection_id, tier) in [
            (bastion, SshSecurityTier::Modern),
            (db, SshSecurityTier::Compat),
        ] {
            let (host, port) = state
                .resolve_ssh_probe_target(connection_id)
                .expect("resolve probe target");
            state.record_bulk_ssh_probe(connection_id, vault_root.clone(), host, port, tier);
        }

        let applied = state
            .apply_bulk_ssh_probes(
                &vault_root,
                &[
                    (bastion, SshSecurityTier::Modern),
                    (db, SshSecurityTier::Compat),
                ],
            )
            .expect("apply bulk probes");
        assert_eq!(applied, 2);
        assert!(state.bulk_probe_results.is_empty());
        assert_eq!(state.git_history.len(), history_before + 1);
        assert_eq!(
            state.git_history[0].subject,
            "vault: apply ssh cipher probes (2 connections)"
        );
        assert!(state.git_status.is_empty(), "{:?}", state.git_status);
        assert_eq!(
            connection(&state, "prod-bastion-1")
                .extra
                .get("ssh_security_tier")
                .and_then(|v| v.as_str()),
            Some("Modern")
        );
        assert_eq!(
            connection(&state, "prod-db-primary")
                .extra
                .get("ssh_security_tier")
                .and_then(|v| v.as_str()),
            Some("Compat")
        );

        let reloaded = AppState::load_from_paths(vault_root, store);
        assert_eq!(
            connection(&reloaded, "prod-bastion-1")
                .extra
                .get("ssh_security_tier")
                .and_then(|v| v.as_str()),
            Some("Modern")
        );
    }

    #[test]
    fn apply_bulk_ssh_probes_rejects_unprobed_and_host_changed() {
        let temp = TempDir::new("bulk-probe-guard");
        let store = OverlayStore::new(temp.join("overlays"));
        let vault_root = temp.join("vault");
        let mut state = AppState::load_from_paths(vault_root.clone(), store);
        let bastion = connection(&state, "prod-bastion-1").id;
        let history_before = state.git_history.len();

        // Unprobed (connection_id, tier): no recorded entry, nothing applies.
        let unprobed =
            state.apply_bulk_ssh_probes(&vault_root, &[(bastion, SshSecurityTier::Modern)]);
        assert!(
            matches!(&unprobed, Err(error) if error.contains("no recorded probe")),
            "{unprobed:?}"
        );
        assert_eq!(state.git_history.len(), history_before);

        // Record the probe, then change the host before applying: the
        // recorded host no longer matches the resolved host, so the
        // apply is rejected as stale and nothing is persisted.
        let (host, port) = state
            .resolve_ssh_probe_target(bastion)
            .expect("resolve probe target");
        state.record_bulk_ssh_probe(
            bastion,
            vault_root.clone(),
            host,
            port,
            SshSecurityTier::Modern,
        );
        if let Some(conn) = state.connections.iter_mut().find(|conn| conn.id == bastion) {
            conn.host = "changed.acme.internal".to_owned();
        }
        let stale = state.apply_bulk_ssh_probes(&vault_root, &[(bastion, SshSecurityTier::Modern)]);
        assert!(
            matches!(&stale, Err(error) if error.contains("changed since probing")),
            "{stale:?}"
        );
        assert_eq!(state.git_history.len(), history_before);
        assert!(
            !connection(&state, "prod-bastion-1")
                .extra
                .contains_key("ssh_security_tier")
        );
    }

    #[test]
    fn load_from_paths_creates_git_vault_and_private_overlay() {
        let temp = TempDir::new("load");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));

        let state = AppState::load_from_paths(vault_root.clone(), store.clone());
        assert_eq!(state.status.tone, Tone::Idle, "{}", state.status.text);
        assert!(!state.locked);
        assert_eq!(state.active_vault.name, "default");
        assert_eq!(state.connections.len(), 6);
        assert_eq!(state.folders.len(), 6);
        assert!(vault_root.join("vault.json").is_file());
        assert!(vault_root.join(".git").is_dir());
        assert_eq!(state.git_history.len(), 1);
        assert_eq!(
            state.git_history[0].subject,
            "vault: initialize default vault"
        );
        assert!(
            state.git_status.is_empty(),
            "working tree should be clean: {:?}",
            state.git_status
        );

        let overlay_path = store.overlay_path(state.active_vault.id);
        assert!(overlay_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&overlay_path)
                .expect("overlay metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let reloaded = AppState::load_from_paths(vault_root, store);
        assert_eq!(reloaded.active_vault.id, state.active_vault.id);
        assert_eq!(reloaded.connections.len(), 6);
        assert_eq!(
            reloaded.overlay.vault_vars.get("user").map(String::as_str),
            Some("alice")
        );
        assert_eq!(reloaded.git_history.len(), 1);
    }

    #[test]
    fn import_discovered_commits_new_connection_and_survives_reload() {
        let temp = TempDir::new("import");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        let history_before = state.git_history.len();

        state.discovered = vec![DiscoveredDevice {
            id: "ssh-config:edge".to_owned(),
            label: "edge-router".to_owned(),
            protocol: ProtocolKind::Ssh,
            endpoint: "netops@edge.example.com:2222".to_owned(),
            source: "ssh-config".to_owned(),
        }];
        state.import_discovered(0);

        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert_eq!(state.connections.len(), 7);
        assert_eq!(state.git_history.len(), history_before + 1);
        assert_eq!(state.git_history[0].subject, "vault: import edge-router");

        let imported = state
            .connections
            .iter()
            .find(|conn| conn.name == "edge-router")
            .expect("imported connection")
            .clone();
        assert_eq!(imported.host, "edge.example.com");
        assert_eq!(imported.port, Some(2222));
        assert_eq!(imported.username.as_deref(), Some("netops"));
        assert_eq!(imported.tags, vec!["ssh".to_owned(), "imported".to_owned()]);
        assert!(
            imported.logging_enabled,
            "imported SSH hosts log by default"
        );
        assert_eq!(state.selected, Some(imported.id));
        assert!(
            vault_root
                .join("connections")
                .join(format!("{}.json", imported.id))
                .is_file()
        );

        let reloaded = AppState::load_from_paths(vault_root, store);
        assert_eq!(reloaded.connections.len(), 7);
        assert!(
            reloaded
                .connections
                .iter()
                .any(|conn| conn.name == "edge-router")
        );
    }

    #[test]
    fn delete_selected_connection_removes_file_and_commits() {
        let temp = TempDir::new("delete");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        let target = state
            .connections
            .iter()
            .find(|conn| conn.name == "staging-web")
            .expect("staging-web")
            .clone();
        let history_before = state.git_history.len();

        state.select_connection(target.id);

        // Requesting the delete only opens the confirmation modal.
        state.request_delete_selected_connection();
        assert!(matches!(
            state.confirm_dialog.as_ref().map(|dialog| &dialog.action),
            Some(ConfirmAction::DeleteConnection { id, .. }) if *id == target.id
        ));
        assert_eq!(state.status.tone, Tone::Warning);
        assert!(state.status.text.contains("Confirm delete"));
        assert_eq!(state.connections.len(), 6);
        assert_eq!(state.git_history.len(), history_before);

        // Cancelling leaves the catalog and Git untouched.
        state.cancel_confirm_dialog();
        assert!(state.confirm_dialog.is_none());
        assert_eq!(state.connections.len(), 6);
        assert_eq!(state.git_history.len(), history_before);

        // Confirming the modal deletes it.
        state.request_delete_selected_connection();
        state.confirm_pending_action();
        assert!(state.confirm_dialog.is_none());

        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert_eq!(state.connections.len(), 5);
        assert!(!state.connections.iter().any(|conn| conn.id == target.id));
        assert_eq!(state.git_history.len(), history_before + 1);
        assert_eq!(state.git_history[0].subject, "vault: remove staging-web");
        assert!(
            !temp
                .join("vault")
                .join("connections")
                .join(format!("{}.json", target.id))
                .exists()
        );
        assert_ne!(state.selected, Some(target.id));

        let reloaded = AppState::load_from_paths(vault_root, store);
        assert_eq!(reloaded.connections.len(), 5);
        assert!(
            !reloaded
                .connections
                .iter()
                .any(|conn| conn.name == "staging-web")
        );
    }

    #[test]
    fn folder_create_and_two_click_delete_commit_to_git() {
        let temp = TempDir::new("folder-crud");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        let history_before = state.git_history.len();

        state.open_new_folder();
        assert!(state.new_folder_input.is_some());
        for character in "Edge".chars() {
            let typed = character.to_string();
            state.new_folder_key("", Some(&typed));
        }
        state.new_folder_key("enter", None);

        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(state.new_folder_input.is_none());
        let edge = folder_id(&state, "Edge");
        assert_eq!(state.git_history.len(), history_before + 1);
        assert_eq!(state.git_history[0].subject, "vault: add folder Edge");
        assert!(
            vault_root
                .join("folders")
                .join(format!("{edge}.json"))
                .is_file()
        );

        // Empty, control-character and duplicate names are rejected.
        state.open_new_folder();
        state.save_new_folder();
        assert_eq!(state.status.tone, Tone::Error);
        assert!(state.new_folder_input.is_some());
        state.new_folder_input = Some("bad\nname".to_owned());
        state.save_new_folder();
        assert_eq!(state.status.tone, Tone::Error);
        state.new_folder_input = Some("edge".to_owned());
        state.save_new_folder();
        assert_eq!(state.status.tone, Tone::Error);
        assert_eq!(state.folders.len(), 7);
        state.cancel_new_folder();

        // Deleting Staging must move both of its connections to Root first.
        let staging = folder_id(&state, "Staging");
        state.request_delete_folder(staging);
        assert!(matches!(
            state.confirm_dialog.as_ref().map(|dialog| &dialog.action),
            Some(ConfirmAction::DeleteFolder {
                id,
                affected_connections: 2,
                ..
            }) if *id == staging
        ));
        assert_eq!(state.status.tone, Tone::Warning);
        assert!(state.folders.iter().any(|folder| folder.id == staging));
        assert_eq!(state.git_history.len(), history_before + 1);

        state.confirm_pending_action();

        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(!state.folders.iter().any(|folder| folder.id == staging));
        for name in ["staging-web", "staging-grafana"] {
            assert_eq!(connection(&state, name).folder_id, None);
        }
        assert_eq!(state.git_history.len(), history_before + 2);
        assert_eq!(state.git_history[0].subject, "vault: remove folder Staging");
        assert!(
            !vault_root
                .join("folders")
                .join(format!("{staging}.json"))
                .exists()
        );

        let reloaded = AppState::load_from_paths(vault_root, store);
        assert!(!reloaded.folders.iter().any(|folder| folder.id == staging));
        assert!(reloaded.folders.iter().any(|folder| folder.name == "Edge"));
        assert!(
            reloaded
                .connections
                .iter()
                .filter(|conn| conn.name.starts_with("staging-"))
                .all(|conn| conn.folder_id.is_none())
        );
    }

    #[test]
    fn locked_vault_blocks_folder_create_and_delete() {
        let temp = TempDir::new("folder-lock");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root, store);
        let staging = folder_id(&state, "Staging");
        let folders_before = state.folders.len();
        state.locked = true;

        state.open_new_folder();
        assert!(state.new_folder_input.is_none());
        assert_eq!(state.status.tone, Tone::Error);

        state.new_folder_input = Some("Blocked".to_owned());
        state.save_new_folder();
        assert_eq!(state.status.tone, Tone::Error);
        assert_eq!(state.folders.len(), folders_before);
        assert!(!state.folders.iter().any(|folder| folder.name == "Blocked"));

        state.request_delete_folder(staging);
        assert!(state.confirm_dialog.is_none());
        assert_eq!(state.status.tone, Tone::Error);
        state.confirm_pending_action();
        assert_eq!(state.folders.len(), folders_before);
        assert!(state.folders.iter().any(|folder| folder.id == staging));
    }

    #[test]
    fn folder_tree_builds_nested_nodes_and_honours_collapse() {
        let mut state = state();
        let tree = state.folder_tree();
        let outline = tree
            .iter()
            .map(|node| (node.folder.name.as_str(), node.depth))
            .collect::<Vec<_>>();
        assert_eq!(
            outline,
            [
                ("Lab", 0),
                ("Switches", 1),
                ("Production", 0),
                ("Bastions", 1),
                ("Databases", 1),
                ("Staging", 0),
            ]
        );

        let production = tree
            .iter()
            .find(|node| node.folder.name == "Production")
            .expect("production node");
        assert!(production.has_children);
        assert!(production.expanded);
        assert_eq!(production.count, 3, "Production plus its two subfolders");

        let lab = tree
            .iter()
            .find(|node| node.folder.name == "Lab")
            .expect("lab node");
        assert_eq!(lab.count, 1, "recursive count reaches Switches");
        assert!(
            tree.iter().any(|node| node.folder.name == "Switches"
                && node.depth == 1
                && !node.has_children)
        );
        assert!(
            tree.iter()
                .any(|node| node.folder.name == "Staging" && !node.has_children && node.count == 2)
        );

        // Collapsing a parent hides its whole subtree.
        let production = folder_id(&state, "Production");
        state.toggle_folder_expanded(production);
        let collapsed = state.folder_tree();
        assert_eq!(collapsed.len(), 4);
        assert!(
            collapsed
                .iter()
                .all(|node| node.folder.name != "Bastions" && node.folder.name != "Databases")
        );
        assert!(
            !collapsed
                .iter()
                .find(|node| node.folder.name == "Production")
                .expect("collapsed production")
                .expanded
        );

        // Expanding restores the full tree.
        state.toggle_folder_expanded(production);
        assert_eq!(state.folder_tree().len(), 6);
    }

    #[test]
    fn selecting_parent_folder_includes_descendant_connections() {
        let mut state = state();
        let production = folder_id(&state, "Production");
        state.select_folder(production);
        assert_eq!(
            names(&state),
            ["prod-bastion-1", "prod-db-primary", "prod-win-jump"]
        );

        let bastions = folder_id(&state, "Bastions");
        state.select_folder(bastions);
        assert_eq!(names(&state), ["prod-bastion-1"]);

        // Folder scope composes with the protocol filter.
        state.select_folder(production);
        state.set_protocol_filter(ProtocolFilter::Ssh);
        assert_eq!(names(&state), ["prod-bastion-1", "prod-db-primary"]);
    }

    #[test]
    fn select_discovered_folder_switches_mode_and_back() {
        let mut state = state();
        state.discovered = discovered_devices();
        state.select_folder(folder_id(&state, "Lab"));

        state.select_discovered_folder();
        assert!(state.show_discovered_folder);
        assert_eq!(state.folder_filter, None);
        assert_eq!(state.selected, None);
        assert_eq!(
            state.selected_discovered.as_deref(),
            Some("ssh-config:edge")
        );
        assert_eq!(state.status.tone, Tone::Idle);

        state.select_next();
        assert_eq!(
            state.selected_discovered.as_deref(),
            Some("ssh-config:core")
        );
        state.select_prev();
        assert_eq!(
            state.selected_discovered.as_deref(),
            Some("ssh-config:edge")
        );

        // A failed discovery surfaces as a warning in the status bar.
        state.discovery_error = Some("permission denied".to_owned());
        state.select_discovered_folder();
        assert_eq!(state.status.tone, Tone::Warning);
        state.discovery_error = None;

        state.select_all_connections();
        assert!(!state.show_discovered_folder);
        assert_eq!(state.folder_filter, None);
        assert_eq!(
            state.selected,
            state.connections.first().map(|conn| conn.id)
        );
        assert_eq!(state.selected_discovered, None);

        // Selecting a real folder leaves the virtual folder too.
        state.select_discovered_folder();
        state.select_folder(folder_id(&state, "Staging"));
        assert!(!state.show_discovered_folder);
        assert_eq!(state.selected_discovered, None);
        assert_eq!(names(&state), ["staging-web", "staging-grafana"]);
    }

    #[test]
    fn toggle_tags_section_starts_collapsed() {
        let mut state = state();
        assert!(!state.tags_expanded);
        assert!(state.vaults_expanded);

        state.toggle_tags_section();
        assert!(state.tags_expanded);
        state.toggle_tags_section();
        assert!(!state.tags_expanded);

        state.toggle_vaults_section();
        assert!(!state.vaults_expanded);
        state.toggle_vaults_section();
        assert!(state.vaults_expanded);
    }

    #[test]
    fn settings_actions_persist_to_the_settings_file() {
        let temp = TempDir::new("settings");
        let path = temp.join("settings.json");
        let mut state = state();
        state.settings_path = Some(path.clone());

        state.toggle_settings();
        assert!(state.show_settings);
        state.toggle_settings();
        assert!(!state.show_settings);

        state.set_log_layout(LogFolderLayout::Flat);
        assert_eq!(state.settings.logging.layout, LogFolderLayout::Flat);
        assert_eq!(state.status.tone, Tone::Success);
        assert_eq!(
            AppSettings::load_from_path(&path)
                .expect("persisted settings")
                .logging
                .layout,
            LogFolderLayout::Flat
        );

        state.settings.logging.enable_cast = false;
        state.toggle_log_cast();
        assert!(state.settings.logging.enable_cast);
        assert!(
            AppSettings::load_from_path(&path)
                .expect("persisted settings")
                .logging
                .enable_cast
        );

        // Master switch, raw stream, and clean transcript toggles persist too.
        state.settings.logging.enabled = true;
        state.toggle_logging_enabled();
        assert!(!state.settings.logging.enabled);
        assert!(
            !AppSettings::load_from_path(&path)
                .expect("persisted settings")
                .logging
                .enabled
        );
        state.toggle_logging_enabled();
        assert!(state.settings.logging.enabled);

        state.settings.logging.store_raw = true;
        state.toggle_store_raw();
        assert!(!state.settings.logging.store_raw);
        assert!(
            !AppSettings::load_from_path(&path)
                .expect("persisted settings")
                .logging
                .store_raw
        );

        state.settings.logging.store_clean = true;
        state.toggle_store_clean();
        assert!(!state.settings.logging.store_clean);
        assert!(
            !AppSettings::load_from_path(&path)
                .expect("persisted settings")
                .logging
                .store_clean
        );

        // The filename template is click-to-edit, Enter saves, Reset restores.
        state.settings.logging.filename_template = DEFAULT_FILENAME_TEMPLATE.to_owned();
        state.start_editing_filename_template();
        assert_eq!(
            state.filename_template_editor.as_deref(),
            Some(DEFAULT_FILENAME_TEMPLATE)
        );
        while state
            .filename_template_editor
            .as_deref()
            .is_some_and(|buffer| !buffer.is_empty())
        {
            state.filename_template_key("backspace", None);
        }
        for character in "{name}-{id}".chars() {
            let key = character.to_string();
            state.filename_template_key(&key, Some(&key));
        }
        state.filename_template_key("escape", None);
        assert_eq!(state.filename_template_editor, None);
        assert_eq!(
            state.settings.logging.filename_template,
            DEFAULT_FILENAME_TEMPLATE
        );

        state.start_editing_filename_template();
        for character in "-{id}".chars() {
            let key = character.to_string();
            state.filename_template_key(&key, Some(&key));
        }
        state.filename_template_key("enter", None);
        assert_eq!(state.filename_template_editor, None);
        assert_eq!(
            state.settings.logging.filename_template,
            format!("{DEFAULT_FILENAME_TEMPLATE}-{{id}}")
        );
        assert_eq!(
            AppSettings::load_from_path(&path)
                .expect("persisted settings")
                .logging
                .filename_template,
            format!("{DEFAULT_FILENAME_TEMPLATE}-{{id}}")
        );

        state.reset_filename_template();
        assert_eq!(
            state.settings.logging.filename_template,
            DEFAULT_FILENAME_TEMPLATE
        );
        assert_eq!(
            AppSettings::load_from_path(&path)
                .expect("persisted settings")
                .logging
                .filename_template,
            DEFAULT_FILENAME_TEMPLATE
        );

        state.set_preferred_terminal(Some("ghostty".to_owned()));
        assert_eq!(state.preferred_terminal(), Some(TerminalKind::Ghostty));
        assert_eq!(
            AppSettings::load_from_path(&path)
                .expect("persisted settings")
                .preferred_terminal
                .as_deref(),
            Some("ghostty")
        );

        state.set_preferred_terminal(None);
        assert_eq!(state.preferred_terminal(), None);
        assert_eq!(
            AppSettings::load_from_path(&path)
                .expect("persisted settings")
                .preferred_terminal,
            None
        );
    }

    #[test]
    fn appearance_mutators_update_palette_and_persist() {
        let temp = TempDir::new("appearance");
        let path = temp.join("settings.json");
        let mut state = state();
        state.settings_path = Some(path.clone());

        assert_eq!(state.palette(), ThemePreset::PyloraDark.palette());

        state.set_theme(ThemePreset::Nord);
        assert_eq!(state.settings.appearance.theme, ThemePreset::Nord);
        assert_eq!(state.palette(), ThemePreset::Nord.palette());
        assert_eq!(state.status.tone, Tone::Success);

        state.set_custom_bg(Some(0x0012_3456));
        assert_eq!(state.palette().canvas, 0x0012_3456);
        assert_eq!(state.palette().panel, ThemePreset::Nord.palette().panel);

        state.set_custom_text(Some(0x00ab_cdef));
        assert_eq!(state.palette().text, 0x00ab_cdef);

        state.set_font_size(4);
        assert_eq!(state.settings.appearance.font_size, 10);
        state.set_font_size(255);
        assert_eq!(state.settings.appearance.font_size, 20);
        state.set_font_size(14);
        assert_eq!(state.settings.appearance.font_size, 14);

        state.set_font_family(Some("JetBrains Mono".to_owned()));
        assert_eq!(
            state.settings.appearance.font_family.as_deref(),
            Some("JetBrains Mono")
        );

        let persisted = AppSettings::load_from_path(&path).expect("persisted settings");
        assert_eq!(persisted.appearance, state.settings.appearance);
        assert_eq!(persisted.appearance.font_size, 14);
        assert_eq!(persisted.appearance.custom_bg, Some(0x0012_3456));

        state.reset_appearance();
        assert_eq!(state.settings.appearance, AppearanceSettings::default());
        assert_eq!(state.palette(), ThemePreset::PyloraDark.palette());
        assert_eq!(
            AppSettings::load_from_path(&path)
                .expect("persisted settings")
                .appearance,
            AppearanceSettings::default()
        );
    }

    #[test]
    fn welcome_tour_navigation_and_completion_round_trip() {
        let temp = TempDir::new("tour");
        let path = temp.join("settings.json");
        let mut state = state();
        state.settings_path = Some(path.clone());
        assert!(!state.tour.open, "test helpers start with the tour closed");

        state.open_tour();
        assert!(state.tour.open);
        assert_eq!(state.tour.step, 0);
        assert_eq!(
            state.tour.current_step().title,
            "Git-Backed Encrypted Vaults"
        );

        state.tour_next();
        assert_eq!(state.tour.step, 1);
        state.tour_prev();
        assert_eq!(state.tour.step, 0);

        // Navigation clamps instead of wrapping or panicking.
        state.tour_prev();
        assert_eq!(state.tour.step, 0);
        for _ in 0..state.tour.step_count() {
            state.tour_next();
        }
        assert_eq!(state.tour.step, state.tour.step_count() - 1);

        state.dismiss_tour();
        assert!(!state.tour.open);
        assert!(state.settings.welcome_tour_completed);
        assert!(
            AppSettings::load_from_path(&path)
                .expect("persisted settings")
                .welcome_tour_completed
        );

        // Replaying reopens at the first step without touching the saved flag.
        state.open_tour();
        assert!(state.tour.open);
        assert_eq!(state.tour.step, 0);
        assert!(state.settings.welcome_tour_completed);
    }

    #[test]
    fn pane_widths_clamp_and_reset() {
        let mut state = state();
        assert_eq!(state.panes.sidebar_width, 268.0);
        assert_eq!(state.panes.inspector_width, 340.0);

        state.set_sidebar_width(320.0);
        assert_eq!(state.panes.sidebar_width, 320.0);
        state.set_sidebar_width(10.0);
        assert_eq!(state.panes.sidebar_width, PaneLayout::MIN_SIDEBAR_WIDTH);
        state.set_sidebar_width(9_000.0);
        assert_eq!(state.panes.sidebar_width, PaneLayout::MAX_SIDEBAR_WIDTH);

        state.set_inspector_width(500.0);
        assert_eq!(state.panes.inspector_width, 500.0);
        state.set_inspector_width(0.0);
        assert_eq!(state.panes.inspector_width, PaneLayout::MIN_INSPECTOR_WIDTH);
        state.set_inspector_width(9_000.0);
        assert_eq!(state.panes.inspector_width, PaneLayout::MAX_INSPECTOR_WIDTH);

        // Double-click on one splitter restores only that pane.
        state.reset_sidebar_width();
        assert_eq!(state.panes.sidebar_width, PaneLayout::DEFAULT_SIDEBAR_WIDTH);
        assert_eq!(state.panes.inspector_width, PaneLayout::MAX_INSPECTOR_WIDTH);
        state.reset_inspector_width();
        assert_eq!(
            state.panes.inspector_width,
            PaneLayout::DEFAULT_INSPECTOR_WIDTH
        );

        // Both panes are back at their defaults.
        assert_eq!(state.panes, PaneLayout::default());
    }

    #[test]
    fn palette_actions_drive_state() {
        let mut state = state();

        state.run_palette_action(PaletteAction::ToggleSettings);
        assert!(state.show_settings);
        state.run_palette_action(PaletteAction::ToggleSettings);
        assert!(!state.show_settings);

        state.set_protocol_filter(ProtocolFilter::Vnc);
        state.select_tag("prod", false);
        state.run_palette_action(PaletteAction::CycleProtocolFilter);
        assert_eq!(state.protocol_filter, ProtocolFilter::All);
        assert_eq!(state.status.text, "Protocol filter: All");

        state.run_palette_action(PaletteAction::ClearFilters);
        assert_eq!(state.protocol_filter, ProtocolFilter::All);
        assert!(state.tag_filters.is_empty());
        assert_eq!(state.folder_filter, None);
        assert_eq!(state.visible_connections().len(), 6);
        assert_eq!(
            state.status.text,
            "Filters cleared — showing all 6 connections"
        );

        // Every filter pill cycles back to `All`.
        let mut filter = ProtocolFilter::All;
        for _ in 0..4 {
            filter = filter.next();
        }
        assert_eq!(filter, ProtocolFilter::All);
    }

    #[test]
    fn select_next_and_prev_navigate_visible_rows() {
        let mut state = state();
        assert_eq!(
            state.selected,
            Some(connection(&state, "prod-bastion-1").id)
        );

        state.select_next();
        assert_eq!(
            state.selected,
            Some(connection(&state, "prod-db-primary").id)
        );
        state.select_next();
        assert_eq!(state.selected, Some(connection(&state, "prod-win-jump").id));
        state.select_prev();
        assert_eq!(
            state.selected,
            Some(connection(&state, "prod-db-primary").id)
        );

        // Clamped at both ends instead of wrapping or panicking.
        state.select_prev();
        state.select_prev();
        assert_eq!(
            state.selected,
            Some(connection(&state, "prod-bastion-1").id)
        );
        for _ in 0..10 {
            state.select_next();
        }
        assert_eq!(state.selected, Some(connection(&state, "lab-serial-01").id));

        // A selection outside the current filter starts at the first row.
        state.select_folder(folder_id(&state, "Staging"));
        state.selected = None;
        state.select_next();
        assert_eq!(state.selected, Some(connection(&state, "staging-web").id));

        // Empty result sets never panic.
        state.tag_filters.insert("missing-tag".to_owned());
        state.selected = None;
        assert!(state.visible_connections().is_empty());
        state.select_next();
        state.select_prev();
        assert_eq!(state.selected, None);
        assert_eq!(state.status.text, "No connections match these filters");
    }

    #[test]
    fn unresolvable_secret_reference_blocks_the_launch() {
        let mut state = state();
        for conn in &mut state.connections {
            if conn.name == "prod-bastion-1" {
                // `var://` must be resolved through VariableLayers, so any
                // backend (or none) fails before a client is spawned.
                conn.secret_ref = Some(SecretRef::Variable("user.prod_ssh_user".to_owned()));
            }
        }
        let id = connection(&state, "prod-bastion-1").id;
        state.launch(id);

        assert_eq!(state.status.tone, Tone::Error);
        assert!(
            state.status.text.contains("cannot resolve the var secret"),
            "unexpected status: {}",
            state.status.text
        );
        assert!(!state.status.text.contains("s3cr3t"));
    }

    #[test]
    fn secret_provider_dispatches_every_supported_scheme() {
        assert_eq!(
            secret_provider().schemes(),
            [
                "bw",
                "dashlane",
                "doppler",
                "infisical",
                "keepassxc",
                "keeper",
                "keychain",
                "op",
                "pass",
                "protonpass",
                "ssh-agent",
            ]
        );
        assert!(!format!("{:?}", secret_provider()).contains("password"));
    }

    #[test]
    fn launch_selected_targets_the_highlighted_row() {
        let mut state = state();
        state.selected = None;
        state.launch_selected();
        assert_eq!(state.status.tone, Tone::Error);
        assert!(state.status.text.contains("no vault connection selected"));

        state.discovered = discovered_devices();
        state.select_discovered_folder();
        state.launch_discovered(9);
        assert_eq!(state.status.tone, Tone::Error);
        assert!(
            state
                .status
                .text
                .contains("no discovered host at that index")
        );

        // A locked vault refuses launches from either table.
        state.vault_encrypted = true;
        state.toggle_lock();
        state.launch_discovered(0);
        assert_eq!(state.status.tone, Tone::Error);
        assert!(state.status.text.contains("locked"));
    }

    /// Type a string through the dialog key router, one keystroke at a time.
    fn type_text(state: &mut AppState, text: &str) {
        for ch in text.chars() {
            let key = ch.to_string();
            state.dialog_key(&key, Some(&key), false);
        }
    }

    fn secret_picker(state: &AppState) -> &SecretPickerState {
        &state
            .connection_form
            .as_ref()
            .expect("connection form")
            .secret_picker
    }

    #[test]
    fn dialog_paste_and_clear_edit_the_focused_dialog_input() {
        let mut state = state();
        state.open_add_connection();
        type_text(&mut state, "prod");
        state.dialog_paste("nas-2\r\n");
        assert_eq!(
            state.connection_form.as_ref().expect("form").name,
            "prodnas-2"
        );

        state.dialog_clear_active_field();
        assert!(
            state
                .connection_form
                .as_ref()
                .expect("form")
                .name
                .is_empty()
        );

        // The unlock password buffer is pasted into and cleared the same way.
        state.cancel_connection_form();
        state.vault_encrypted = true;
        state.lock_vault();
        state.open_unlock_dialog();
        state.dialog_paste("hunter2\n");
        state.dialog_clear_active_field();
        assert!(
            state
                .unlock_dialog
                .as_ref()
                .expect("unlock dialog")
                .is_empty()
        );
    }

    #[test]
    fn secret_picker_builds_applies_and_cancels_a_reference() {
        let mut state = state();
        state.open_add_connection();
        assert!(!secret_picker(&state).open);

        state.open_secret_picker();
        assert!(secret_picker(&state).open);
        assert_eq!(secret_picker(&state).provider_scheme, "op");
        // Discovery finds the references already in the seed vault.
        assert!(
            secret_picker(&state)
                .items
                .iter()
                .any(|item| item.scheme == "op")
        );

        state.set_secret_picker_scheme("keychain");
        state.focus_secret_picker_input(SecretPickerInput::VaultOrGroup);
        state.dialog_paste("pylora");
        state.focus_secret_picker_input(SecretPickerInput::ItemName);
        state.dialog_paste("alice@bastion1");
        assert_eq!(
            secret_picker(&state).build_uri().as_deref(),
            Some("keychain://pylora/alice@bastion1")
        );

        state.dialog_key("enter", None, false);
        {
            let form = state.connection_form.as_ref().expect("form");
            assert_eq!(form.secret_ref, "keychain://pylora/alice@bastion1");
            assert!(!form.secret_picker.open);
            assert_eq!(form.active_field, FormField::SecretRef);
        }

        // Escape closes only the picker and leaves the form open.
        state.open_secret_picker();
        state.dialog_key("escape", None, false);
        assert!(!secret_picker(&state).open);
        assert!(state.connection_form.is_some());

        // Incomplete selections report an error instead of writing a URI.
        state.open_secret_picker();
        state.focus_secret_picker_input(SecretPickerInput::VaultOrGroup);
        state.dialog_clear_active_field();
        state.apply_secret_picker();
        let form = state.connection_form.as_ref().expect("form");
        assert!(form.secret_picker.open);
        assert!(
            form.error
                .as_deref()
                .is_some_and(|error| error.contains("incomplete"))
        );
        assert_eq!(form.secret_ref, "keychain://pylora/alice@bastion1");
    }

    #[test]
    fn stored_bitwarden_reference_row_keeps_its_attribute() {
        let mut state = state();
        for conn in &mut state.connections {
            if conn.name == "prod-bastion-1" {
                conn.secret_ref =
                    Some(SecretRef::parse("bw://prod-db/password").expect("parse ref"));
            }
        }
        state.open_add_connection();
        let items = state.merge_secret_picker_items("bw", Vec::new());
        assert_eq!(items.len(), 1, "stored reference becomes one row");
        assert_eq!(items[0].name, "prod-db");
        assert_eq!(items[0].reference_base, "bw://prod-db/password");

        let form = state.connection_form.as_mut().expect("form");
        form.secret_picker.set_scheme("bw");
        form.secret_picker.items = items;

        let item = secret_picker(&state).items[0].clone();
        state.apply_secret_picker_item(&item);
        state.apply_secret_picker();
        let form = state.connection_form.as_ref().expect("form");
        assert_eq!(form.secret_ref, "bw://prod-db/password");
    }

    #[test]
    fn secret_picker_routes_typing_tab_and_picker_items() {
        let mut state = state();
        state.open_add_connection();
        state.open_secret_picker();
        assert_eq!(
            secret_picker(&state).active_input,
            SecretPickerInput::VaultOrGroup
        );
        state.dialog_key("tab", None, false);
        assert_eq!(
            secret_picker(&state).active_input,
            SecretPickerInput::ItemName
        );
        type_text(&mut state, "bastion");
        state.dialog_key("backspace", None, false);
        assert_eq!(secret_picker(&state).item_name, "bastio");

        let item = secret_picker(&state)
            .items
            .iter()
            .find(|item| item.scheme == "op")
            .cloned()
            .expect("discovered op item");
        state.apply_secret_picker_item(&item);
        assert_eq!(secret_picker(&state).item_name, item.name);
        assert_eq!(
            secret_picker(&state).vault_or_group,
            item.vault.unwrap_or_default()
        );
    }

    #[test]
    fn secret_picker_items_filter_by_scheme_and_dedupe_live_catalog_entries() {
        let state = state();

        // Stored references only: no provider CLI is spawned.
        let op_items = state.merge_secret_picker_items("op", Vec::new());
        assert_eq!(op_items.len(), 2);
        assert!(op_items.iter().all(|item| item.scheme == "op"));
        assert_eq!(
            op_items[0].reference_base,
            "op://acme-infra/prod-bastion/ssh"
        );

        // Schemes whose backend has no listing CLI stay vault-only.
        let keychain_items = state.merge_secret_picker_items("keychain", Vec::new());
        assert_eq!(keychain_items.len(), 2);
        assert!(
            fetch_live_secret_items_blocking("keepassxc")
                .expect("no CLI listing")
                .is_empty()
        );

        // A live catalog entry for a stored item collapses into one row.
        let catalog_item = picker_item_from_catalog(SecretCatalogItem {
            scheme: "op",
            vault: Some("acme-infra".to_owned()),
            name: "prod-bastion".to_owned(),
            reference_base: "acme-infra/prod-bastion".to_owned(),
        });
        assert_eq!(catalog_item.reference_base, "op://acme-infra/prod-bastion");
        assert_eq!(
            picker_item_key(&catalog_item),
            picker_item_key(&op_items[0])
        );
        assert_eq!(
            state
                .merge_secret_picker_items("op", vec![catalog_item.clone()])
                .len(),
            op_items.len()
        );
    }

    #[test]
    fn async_secret_picker_load_streams_live_items_and_discards_stale_results() {
        let mut state = state();
        state.open_add_connection();
        // Closed picker: nothing to load.
        assert!(state.begin_secret_picker_load().is_none());

        state.open_secret_picker();
        assert!(!secret_picker(&state).loading);
        let (scheme, generation) = state.begin_secret_picker_load().expect("live op load");
        assert_eq!(scheme, "op");
        assert!(secret_picker(&state).loading);
        // Vault references are available immediately as a fallback.
        assert!(
            secret_picker(&state)
                .items
                .iter()
                .any(|item| item.scheme == "op")
        );

        // A newer load, a different provider, or a closed picker discard the
        // result instead of overwriting fresher state.
        state.finish_secret_picker_load("op", generation + 1, Ok(Vec::new()));
        assert!(secret_picker(&state).loading);
        state.finish_secret_picker_load("bw", generation, Ok(Vec::new()));
        assert!(secret_picker(&state).loading);

        // The matching generation merges live items ahead of vault references.
        let catalog = vec![SecretCatalogItem {
            scheme: "op",
            vault: Some("acme-infra".to_owned()),
            name: "staging-bastion".to_owned(),
            reference_base: "acme-infra/staging-bastion".to_owned(),
        }];
        state.finish_secret_picker_load("op", generation, Ok(catalog));
        assert!(!secret_picker(&state).loading);
        assert!(secret_picker(&state).status_note.is_none());
        assert!(
            secret_picker(&state)
                .items
                .iter()
                .any(|item| item.reference_base == "op://acme-infra/staging-bastion")
        );

        // A failed live listing keeps the vault references and shows a note.
        let (_, generation) = state.begin_secret_picker_load().expect("reload");
        state.finish_secret_picker_load(
            "op",
            generation,
            Err(CoreError::Adapter("op locked".to_owned())),
        );
        assert!(!secret_picker(&state).loading);
        assert!(
            secret_picker(&state)
                .status_note
                .as_deref()
                .is_some_and(|note| note.contains("op locked"))
        );
        assert!(
            secret_picker(&state)
                .items
                .iter()
                .any(|item| item.scheme == "op")
        );

        // Schemes without a listing CLI finish synchronously.
        state.set_secret_picker_scheme("keychain");
        assert_eq!(secret_picker(&state).provider_scheme, "keychain");
        assert!(state.begin_secret_picker_load().is_none());
        assert!(!secret_picker(&state).loading);
        assert!(
            secret_picker(&state)
                .items
                .iter()
                .all(|item| item.scheme == "keychain")
        );
    }

    #[test]
    fn form_folder_pills_select_root_and_each_folder() {
        let mut state = state();
        let production = folder_id(&state, "Production");
        state.open_add_connection();
        assert_eq!(
            state.connection_form.as_ref().expect("form").folder_id,
            None
        );

        state.set_form_folder(Some(production));
        let form = state.connection_form.as_ref().expect("form");
        assert_eq!(form.folder_id, Some(production));
        assert_eq!(form.active_field, FormField::Folder);

        state.set_form_folder(None);
        assert_eq!(
            state.connection_form.as_ref().expect("form").folder_id,
            None
        );
    }

    #[test]
    fn ssh_autologin_without_the_pylora_binary_reports_a_clear_error() {
        let mut state = state();
        state.pylora_bin = None;
        let bastion = connection(&state, "prod-bastion-1").clone();

        let error = state
            .launch_with_autologin(&bastion, Some(SecretString::from("hunter2".to_owned())))
            .expect_err("a resolved secret needs the pylora helper");
        let message = error.to_string();
        assert!(message.contains("pylora"), "{message}");
        assert!(message.contains("cargo build -p pylora-cli"), "{message}");
    }

    #[test]
    fn identity_key_picker_fills_the_identity_file() {
        let mut state = state();
        state.open_add_connection();
        state.local_ssh_keys = vec![
            "~/.ssh/deploy.pem".to_owned(),
            "~/.ssh/id_ed25519".to_owned(),
        ];
        state.key_picker_open = true;

        state.pick_identity_file("~/.ssh/deploy.pem");
        {
            let form = state.connection_form.as_ref().expect("form");
            assert_eq!(form.identity_file, "~/.ssh/deploy.pem");
            assert_eq!(form.active_field, FormField::IdentityFile);
        }
        assert!(!state.key_picker_open);

        // Escape closes the key list before it closes the whole form.
        state.toggle_key_picker();
        assert!(state.key_picker_open);
        state.dialog_key("escape", None, false);
        assert!(!state.key_picker_open);
        assert!(state.connection_form.is_some());
        state.dialog_key("escape", None, false);
        assert!(state.connection_form.is_none());
    }

    #[test]
    fn add_connection_form_persists_and_commits() {
        let temp = TempDir::new("add-form");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        let history_before = state.git_history.len();
        let production = folder_id(&state, "Production");

        state.open_add_connection();
        assert!(state.dialog_open());
        // Typing goes through the same buffer the view feeds.
        type_text(&mut state, "prod-nas-2");
        {
            let form = state.connection_form.as_mut().expect("add form");
            assert!(!form.is_edit());
            assert_eq!(form.name, "prod-nas-2");
            assert_eq!(form.active_field, FormField::Name);
            form.host = "nas2.prod.acme.internal".to_owned();
            form.username = "ops".to_owned();
            form.tags = "prod, nas".to_owned();
            form.folder_id = Some(production);
        }
        state.dialog_key("tab", None, false);
        assert_eq!(
            state.connection_form.as_ref().expect("form").active_field,
            FormField::Protocol
        );
        state.save_connection_form();

        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(!state.dialog_open());
        assert_eq!(state.connections.len(), 7);
        assert_eq!(state.git_history.len(), history_before + 1);
        assert_eq!(state.git_history[0].subject, "vault: add prod-nas-2");

        let added = state
            .connections
            .iter()
            .find(|conn| conn.name == "prod-nas-2")
            .expect("added connection")
            .clone();
        assert_eq!(added.host, "nas2.prod.acme.internal");
        assert_eq!(added.port, Some(22));
        assert_eq!(added.folder_id, Some(production));
        assert_eq!(added.tags, ["nas", "prod"]);
        assert!(added.logging_enabled);
        assert_eq!(state.selected, Some(added.id));
        assert!(
            vault_root
                .join("connections")
                .join(format!("{}.json", added.id))
                .is_file()
        );

        let repository = VaultRepository::open(&vault_root).expect("vault repository");
        let persisted = repository.load_all(None).expect("catalog");
        assert!(persisted.connections.iter().any(|conn| conn.id == added.id));

        let reloaded = AppState::load_from_paths(vault_root, store);
        assert!(
            reloaded
                .connections
                .iter()
                .any(|conn| conn.name == "prod-nas-2")
        );
    }

    #[test]
    fn edit_connection_form_updates_and_commits() {
        let temp = TempDir::new("edit-form");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        let target = state
            .connections
            .iter()
            .find(|conn| conn.name == "staging-web")
            .expect("staging-web")
            .clone();
        let history_before = state.git_history.len();

        state.select_connection(target.id);
        state.open_edit_connection();
        {
            let form = state.connection_form.as_mut().expect("edit form");
            assert!(form.is_edit());
            assert_eq!(form.title(), "Edit Connection");
            assert_eq!(form.editing_id, Some(target.id));
            assert_eq!(form.name, "staging-web");
            assert_eq!(form.host, target.host);
            form.name = "staging-web-2".to_owned();
            form.set_protocol(ProtocolKind::Vnc);
            form.port = "5901".to_owned();
            form.tags = "staging, vnc".to_owned();
            form.logging_enabled = false;
        }
        state.save_connection_form();

        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(!state.dialog_open());
        assert_eq!(state.connections.len(), 6);
        assert_eq!(state.git_history.len(), history_before + 1);
        assert_eq!(state.git_history[0].subject, "vault: update staging-web-2");

        let updated = state
            .connections
            .iter()
            .find(|conn| conn.id == target.id)
            .expect("updated connection")
            .clone();
        assert_eq!(updated.name, "staging-web-2");
        assert_eq!(updated.protocol, ProtocolKind::Vnc);
        assert_eq!(updated.port, Some(5901));
        assert!(!updated.logging_enabled);
        assert_eq!(state.selected, Some(target.id));

        let reloaded = AppState::load_from_paths(vault_root, store);
        assert_eq!(reloaded.connections.len(), 6);
        assert!(
            reloaded
                .connections
                .iter()
                .any(|conn| conn.id == target.id && conn.name == "staging-web-2")
        );
    }

    #[test]
    fn saving_an_unmodified_connection_is_a_clean_noop() {
        let temp = TempDir::new("noop-save");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root, store);
        let history_before = state.git_history.len();
        let target = state
            .connections
            .iter()
            .find(|conn| conn.name == "staging-web")
            .expect("staging-web")
            .clone();

        // Re-saving the identical connection must not fail with "nothing to
        // commit" — it succeeds silently and adds no Git commit.
        state.select_connection(target.id);
        state.open_edit_connection();
        state.save_connection_form();

        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(!state.dialog_open());
        assert_eq!(state.connections.len(), 6);
        assert_eq!(state.git_history.len(), history_before);
        assert!(state.git_status.is_empty(), "{:?}", state.git_status);
    }

    #[test]
    fn connection_form_validation_blocks_bad_input_and_escape_cancels() {
        let temp = TempDir::new("form-validation");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root, store);
        let history_before = state.git_history.len();

        // Empty name.
        state.open_add_connection();
        {
            let form = state.connection_form.as_mut().expect("form");
            form.host = "nas.lab.example.com".to_owned();
        }
        state.save_connection_form();
        assert_eq!(state.status.tone, Tone::Error);
        assert_eq!(
            state.connection_form.as_ref().expect("form open").error,
            Some("Name must not be empty".to_owned())
        );

        // Empty host.
        {
            let form = state.connection_form.as_mut().expect("form");
            form.name = "lab-nas".to_owned();
            form.host = "   ".to_owned();
        }
        state.save_connection_form();
        assert_eq!(
            state.connection_form.as_ref().expect("form open").error,
            Some("Host must not be empty".to_owned())
        );

        // Out-of-range and non-numeric ports.
        for port in ["70000", "not-a-port", "0", ""] {
            {
                let form = state.connection_form.as_mut().expect("form");
                form.host = "nas.lab.example.com".to_owned();
                form.port = port.to_owned();
            }
            state.save_connection_form();
            assert_eq!(state.status.tone, Tone::Error, "port '{port}' must fail");
            assert!(state.connection_form.is_some());
        }

        assert_eq!(state.connections.len(), 6);
        assert_eq!(state.git_history.len(), history_before);

        state.dialog_key("escape", None, false);
        assert!(!state.dialog_open());
        assert_eq!(state.status.tone, Tone::Idle);
    }

    /// Lay down a password-encrypted vault with one sealed connection.
    fn encrypted_vault(temp: &TempDir) -> (PathBuf, OverlayStore, SecretString) {
        let vault_root = temp.join("vault");
        std::fs::create_dir_all(&vault_root).expect("vault dir");
        let git = GitRepo::init(&vault_root, Some("main")).expect("git init");
        let _ = git.config_local("commit.gpgsign", "false");
        let _ = git.config_local("tag.gpgsign", "false");
        git.ensure_vault_gitignore().expect("gitignore");

        let password = SecretString::from("correct horse battery".to_owned());
        // The minimum policy parameters keep the test key derivation quick.
        let params = Argon2Params {
            memory_kib: 65_536,
            time_cost: 1,
            parallelism: 4,
        };
        let (repository, vmk) =
            VaultRepository::init_encrypted_password(&vault_root, "team", &password, params)
                .expect("encrypted vault");
        let sealed = ConnectionEntry {
            id: Uuid::new_v4(),
            name: "team-gateway".to_owned(),
            folder_id: None,
            protocol: ProtocolKind::Ssh,
            host: "gateway.team.example.com".to_owned(),
            port: Some(22),
            username: Some("ops".to_owned()),
            secret_ref: None,
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: vec!["team".to_owned()],
            logging_enabled: true,
            serial: None,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            ssh_tunnels: Vec::new(),
            extra: BTreeMap::new(),
        };
        repository
            .save_connection(&sealed, Some(&vmk))
            .expect("sealed connection");
        commit_vault(
            &git,
            &[
                "vault.json",
                "vault.key.json",
                "connections",
                "folders",
                ".gitignore",
            ],
            "vault: initialize encrypted vault",
        )
        .expect("commit encrypted vault");

        (
            vault_root,
            OverlayStore::new(temp.join("overlays")),
            password,
        )
    }

    #[test]
    fn unlock_dialog_opens_password_encrypted_vault() {
        let temp = TempDir::new("unlock");
        let (vault_root, store, password) = encrypted_vault(&temp);
        let mut state = AppState::load_from_paths(vault_root.clone(), store);

        assert!(state.locked);
        assert!(state.vault_encrypted);
        assert!(state.connections.is_empty());
        assert!(state.unlock_dialog.is_none());
        assert_eq!(state.vault_lock_label(), "Locked · Unlock");

        // Writes are refused while locked and pop the password prompt.
        state.selected = None;
        state.open_add_connection();
        assert!(state.connection_form.is_none());
        assert!(state.unlock_dialog.is_some());
        assert_eq!(state.status.tone, Tone::Error);

        // Empty password is rejected without touching the vault.
        state.unlock_dialog = None;
        state.open_unlock_dialog();
        state.submit_unlock();
        assert!(state.locked);
        assert!(
            state
                .unlock_dialog
                .as_ref()
                .expect("dialog stays open")
                .error
                .as_deref()
                .is_some_and(|error| error.contains("required"))
        );

        // An incorrect password fails cleanly and keeps the vault locked.
        type_text(&mut state, "wrong password");
        assert_eq!(
            state.unlock_dialog.as_ref().expect("dialog").masked(),
            "••••••••••••••"
        );
        state.dialog_key("enter", None, false);
        assert!(state.locked);
        assert!(state.connections.is_empty());
        assert_eq!(state.status.tone, Tone::Error);
        let failure = state
            .unlock_dialog
            .as_ref()
            .expect("dialog stays open for a retry")
            .error
            .clone()
            .expect("error message");
        assert!(failure.contains("wrong password"), "{failure}");

        // The right password unwraps the VMK and reloads the catalog.
        type_text(&mut state, password.expose_secret());
        state.dialog_key("enter", None, false);
        assert!(!state.locked);
        assert!(!state.dialog_open());
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert_eq!(state.vault_lock_label(), "Unlocked · Encrypted");
        assert_eq!(state.connections.len(), 1);
        assert_eq!(state.connections[0].name, "team-gateway");
        assert_eq!(state.selected, Some(state.connections[0].id));
        assert_eq!(
            state.git_history[0].subject,
            "vault: initialize encrypted vault"
        );

        // Saving while unlocked writes a sealed entity and commits it.
        state.open_add_connection();
        {
            let form = state.connection_form.as_mut().expect("form");
            form.name = "sealed-nas".to_owned();
            form.host = "nas.team.example.com".to_owned();
        }
        state.save_connection_form();
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert_eq!(state.connections.len(), 2);
        assert_eq!(state.git_history[0].subject, "vault: add sealed-nas");
        let sealed = state
            .connections
            .iter()
            .find(|conn| conn.name == "sealed-nas")
            .expect("sealed connection")
            .clone();
        assert!(
            vault_root
                .join("connections")
                .join(format!("{}.enc", sealed.id))
                .is_file(),
            "encrypted vaults must write .enc entities"
        );

        // Locking drops the key and the decrypted catalog, so the sealed file
        // can no longer be read until the password is typed again.
        state.lock_vault();
        assert!(state.locked);
        assert!(state.unlocked_key.is_none());
        assert!(state.connections.is_empty());
        assert!(state.identities.is_empty());
    }

    #[test]
    fn settings_sections_are_ordered_with_appearance_near_the_bottom() {
        assert_eq!(
            SettingsSection::ALL.map(SettingsSection::label),
            [
                "Terminal & Launch",
                "Password Manager",
                "Session Logging",
                "Vault & Git",
                "Appearance",
                "About & Tour",
            ]
        );
        assert_eq!(SettingsSection::default(), SettingsSection::Terminal);
        assert_eq!(SettingsSection::ALL[2], SettingsSection::Logging);
        assert_eq!(SettingsSection::ALL[4], SettingsSection::Appearance);
        assert_eq!(
            SettingsSection::About,
            *SettingsSection::ALL.last().expect("last section")
        );
        for section in SettingsSection::ALL {
            assert!(!section.subtitle().is_empty(), "{}", section.label());
        }
    }

    #[test]
    fn settings_popup_opens_on_a_section_and_closes() {
        let mut state = state();
        assert!(!state.show_settings);
        assert_eq!(state.settings_section, SettingsSection::Terminal);

        state.open_settings_section(SettingsSection::GitVault);
        assert!(state.show_settings);
        assert_eq!(state.settings_section, SettingsSection::GitVault);

        state.set_settings_section(SettingsSection::About);
        assert_eq!(state.settings_section, SettingsSection::About);
        assert!(
            state.show_settings,
            "switching sections keeps the popup open"
        );

        state.close_settings();
        assert!(!state.show_settings);

        // Dismissing the popup also dismisses the inline filename editor.
        state.open_settings_section(SettingsSection::Logging);
        state.start_editing_filename_template();
        assert!(state.filename_template_editor.is_some());
        state.close_settings();
        assert_eq!(state.filename_template_editor, None);

        state.open_settings_section(SettingsSection::PasswordManager);
        state.toggle_settings();
        assert!(!state.show_settings);
        assert_eq!(state.settings_section, SettingsSection::PasswordManager);
    }

    #[test]
    fn password_manager_pill_follows_live_provider_status() {
        let mut state = state();

        // Nothing probed yet: Auto stays neutral instead of showing an error.
        state.settings.password_manager = PasswordManagerChoice::Auto;
        assert_eq!(
            state.password_manager_label(),
            "Password Mgr: Not configured"
        );
        assert_eq!(state.password_manager_tone(), Tone::Idle);

        // Auto names a connected backend, preferring the keychain.
        state.onepassword = ProviderStatus::Connected {
            detail: "signed in".to_owned(),
        };
        assert_eq!(state.password_manager_label(), "Password Mgr: 1Password");
        assert_eq!(state.password_manager_tone(), Tone::Success);

        state.keychain_status = ProviderStatus::Connected {
            detail: "secret-tool ready".to_owned(),
        };
        assert_eq!(state.password_manager_label(), "Password Mgr: Keychain");
        assert_eq!(state.password_manager_tone(), Tone::Success);

        // With nothing connected, Auto falls back to the first locked backend.
        state.keychain_status = ProviderStatus::CliMissing {
            binary: "secret-tool".to_owned(),
        };
        state.onepassword = ProviderStatus::CliMissing {
            binary: "op".to_owned(),
        };
        assert_eq!(
            state.password_manager_label(),
            "Password Mgr: Not configured"
        );
        assert_eq!(state.password_manager_tone(), Tone::Idle);
        state.keepassxc_status = ProviderStatus::Locked;
        assert_eq!(
            state.password_manager_label(),
            "Password Mgr: KeePassXC · Locked"
        );
        assert_eq!(state.password_manager_tone(), Tone::Warning);
        state.pass_status = ProviderStatus::Connected {
            detail: "pass store ready".to_owned(),
        };
        assert_eq!(state.password_manager_label(), "Password Mgr: pass");

        // An explicit choice reports its own live status, errors included.
        state.settings.password_manager = PasswordManagerChoice::OnePassword;
        let label = state.password_manager_label();
        assert!(label.starts_with("Password Mgr: 1Password · "), "{label}");
        assert!(label.contains("op missing"), "{label}");
        assert_eq!(state.password_manager_tone(), Tone::Error);

        // Every backend row carries the live probe, plus the SSH agent.
        let rows = state.provider_summaries();
        assert_eq!(rows.len(), PasswordManagerChoice::ALL.len());
        assert_eq!(rows[0].name, "OS Keychain");
        assert_eq!(rows[0].scheme, "keychain://");
        assert_eq!(rows[0].status, "'secret-tool' CLI not found on PATH");
        assert_eq!(rows[0].tone, Tone::Error);
        assert_eq!(rows[1].name, "1Password");
        assert_eq!(rows[1].status, "'op' CLI not found on PATH");
        assert_eq!(rows[2].name, "Bitwarden");
        assert_eq!(rows[2].status, "Unavailable — not probed");
        assert_eq!(rows[2].tone, Tone::Error);
        assert_eq!(rows[3].name, "KeePassXC");
        assert_eq!(
            rows[3].status,
            "Locked or signed out — sign in or unlock this provider"
        );
        assert_eq!(rows[3].tone, Tone::Warning);
        assert_eq!(rows[4].name, "pass");
        assert_eq!(rows[4].status, "Connected — pass store ready");
        assert_eq!(rows[4].tone, Tone::Success);
        assert_eq!(rows[rows.len() - 1].name, "SSH Agent");
        assert_eq!(rows[rows.len() - 1].scheme, "ssh-agent://");
        assert_eq!(rows[rows.len() - 1].status, "Unavailable — not probed");
    }

    #[test]
    fn password_manager_choice_persists_to_the_settings_file() {
        let temp = TempDir::new("password-manager");
        let path = temp.join("settings.json");
        let mut state = state();
        state.settings_path = Some(path.clone());

        state.set_password_manager(PasswordManagerChoice::KeePassXc);
        assert_eq!(state.status.tone, Tone::Success);
        assert_eq!(
            AppSettings::load_from_path(&path)
                .expect("persisted settings")
                .password_manager,
            PasswordManagerChoice::KeePassXc
        );
    }

    #[test]
    fn git_commit_all_commits_a_dirty_worktree_and_reports_a_clean_one() {
        let temp = TempDir::new("git-commit-all");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store);

        state.git_refresh();
        assert_eq!(state.status.tone, Tone::Success);
        assert!(state.git_status.is_empty(), "{:?}", state.git_status);
        state.git_commit_all();
        assert_eq!(state.status.tone, Tone::Idle);
        assert_eq!(state.status.text, "Working tree is already clean");

        // A hand-edited vault entity makes the tree dirty.
        std::fs::write(vault_root.join("folders").join("extra.json"), "{}\n").expect("write");
        state.git_refresh();
        assert!(!state.git_status.is_empty(), "{:?}", state.git_status);
        let history_before = state.git_history.len();

        state.git_commit_all();
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(
            state
                .status
                .text
                .contains("chore(vault): sync changes from Pylora"),
            "{}",
            state.status.text
        );
        assert_eq!(state.git_history.len(), history_before + 1);
        assert_eq!(
            state.git_history[0].subject,
            "chore(vault): sync changes from Pylora"
        );
        assert!(state.git_status.is_empty(), "{:?}", state.git_status);
    }

    #[test]
    fn git_commit_all_never_stages_stray_files() {
        let temp = TempDir::new("git-stray");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store);

        std::fs::write(vault_root.join(".env"), "SECRET=1\n").expect("write stray file");
        state.git_refresh();
        assert!(!state.git_status.is_empty(), "{:?}", state.git_status);
        let history_before = state.git_history.len();

        state.git_commit_all();
        assert_eq!(state.status.tone, Tone::Idle, "{}", state.status.text);
        assert_eq!(state.status.text, "No vault changes to commit");
        assert_eq!(state.git_history.len(), history_before);
        assert!(
            state.git_status.iter().any(|entry| entry.path == ".env"),
            "{:?}",
            state.git_status
        );
    }

    #[test]
    fn inspecting_a_commit_and_two_click_revert_restores_the_vault() {
        let temp = TempDir::new("commit-inspect");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());

        let target = state
            .connections
            .iter()
            .find(|conn| conn.name == "staging-web")
            .expect("staging-web")
            .id;
        state.select_connection(target);
        state.request_delete_selected_connection();
        state.confirm_pending_action();
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert_eq!(state.connections.len(), 5);

        // The removed connection is no longer selected, so its patch is only
        // visible when the inspector is scoped to the whole vault.
        state.set_git_scope(GitHistoryScope::EntireVault);

        let removal = state.git_history[0].hash.clone();
        assert_eq!(state.git_history[0].subject, "vault: remove staging-web");

        // The first click expands the commit and lists the files it touched.
        state.toggle_inspect_commit(removal.clone());
        assert_eq!(
            state.expanded_commit_hash.as_deref(),
            Some(removal.as_str())
        );
        assert!(
            state
                .expanded_commit_files
                .iter()
                .any(|line| line.contains(&format!("{target}.json"))),
            "{:?}",
            state.expanded_commit_files
        );
        assert!(state.confirm_dialog.is_none());

        // The second click collapses it again.
        state.toggle_inspect_commit(removal.clone());
        assert!(state.expanded_commit_hash.is_none());
        assert!(state.expanded_commit_files.is_empty());

        // Reverting opens the confirmation modal and changes nothing yet.
        state.toggle_inspect_commit(removal.clone());
        let history_before = state.git_history.len();
        state.request_revert_commit(removal.clone());
        assert!(matches!(
            state.confirm_dialog.as_ref().map(|dialog| &dialog.action),
            Some(ConfirmAction::RevertCommit { hash, .. }) if hash == &removal
        ));
        assert_eq!(state.status.tone, Tone::Warning);
        assert_eq!(state.connections.len(), 5);
        assert_eq!(state.git_history.len(), history_before);

        state.cancel_confirm_dialog();
        assert!(state.confirm_dialog.is_none());
        assert_eq!(state.connections.len(), 5);

        state.request_revert_commit(removal.clone());
        state.confirm_pending_action();

        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(state.git_sync_message.is_some());
        assert!(state.confirm_dialog.is_none());
        assert!(state.expanded_commit_hash.is_none());
        assert_eq!(state.connections.len(), 6);
        assert!(state.connections.iter().any(|conn| conn.id == target));
        assert_eq!(state.git_history.len(), history_before + 1);
        assert_eq!(
            state.git_history[0].subject,
            "Revert \"vault: remove staging-web\""
        );
        assert!(
            state.git_status.is_empty(),
            "revert commit should leave a clean tree: {:?}",
            state.git_status
        );

        let reloaded = AppState::load_from_paths(vault_root, store);
        assert_eq!(reloaded.connections.len(), 6);
        assert!(reloaded.connections.iter().any(|conn| conn.id == target));
    }

    #[test]
    fn restore_vault_to_commit_restores_the_whole_tree_and_noops_at_head() {
        let temp = TempDir::new("restore-vault");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        let initial = state.git_history[0].hash.clone();

        let target = state
            .connections
            .iter()
            .find(|conn| conn.name == "staging-web")
            .expect("staging-web")
            .id;
        state.select_connection(target);
        state.request_delete_selected_connection();
        state.confirm_pending_action();
        assert_eq!(state.connections.len(), 5);
        assert!(!state.connections.iter().any(|conn| conn.id == target));

        let short_initial = short_commit(&initial);
        let history_before = state.git_history.len();
        state.restore_vault_to_commit(&initial);

        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert_eq!(
            state.status.text,
            format!("Restored vault to {short_initial}")
        );
        assert_eq!(state.connections.len(), 6);
        assert!(state.connections.iter().any(|conn| conn.id == target));
        assert!(state.git_status.is_empty(), "{:?}", state.git_status);
        assert_eq!(state.git_history.len(), history_before + 1);
        assert_eq!(
            state.git_history[0].subject,
            format!("Restore vault to {short_initial}")
        );

        let head = state.git_history[0].hash.clone();
        let history_before = state.git_history.len();
        state.restore_vault_to_commit(&head);
        assert_eq!(state.status.tone, Tone::Idle, "{}", state.status.text);
        assert_eq!(
            state.status.text,
            format!("Vault already matches {}", short_commit(&head))
        );
        assert_eq!(state.git_history.len(), history_before);

        state.restore_vault_to_commit("not-a-sha");
        assert_eq!(state.status.tone, Tone::Error);
        assert!(
            state.status.text.starts_with("Restore failed:"),
            "{}",
            state.status.text
        );
        assert_eq!(
            AppState::load_from_paths(vault_root, store)
                .connections
                .len(),
            6
        );
    }

    #[test]
    fn restore_connection_to_commit_only_restores_that_entity() {
        let temp = TempDir::new("restore-connection");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root, store);
        let initial = state.git_history[0].hash.clone();

        let target = connection(&state, "staging-web").clone();
        let other = connection(&state, "prod-bastion-1").clone();
        let mut target_renamed = target.clone();
        target_renamed.name = "staging-web-renamed".to_owned();
        state
            .persist_connection(&target_renamed, "vault: update staging-web")
            .expect("update target");
        let mut other_changed = other.clone();
        other_changed.name = "prod-bastion-renamed".to_owned();
        state
            .persist_connection(&other_changed, "vault: update prod-bastion-1")
            .expect("update other");

        let short_initial = short_commit(&initial);
        state.restore_connection_to_commit(target.id, &initial);
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert_eq!(
            state.status.text,
            format!("Restored staging-web-renamed to {short_initial}")
        );
        assert_eq!(
            state
                .connections
                .iter()
                .find(|conn| conn.id == target.id)
                .map(|conn| conn.name.as_str()),
            Some("staging-web")
        );
        assert!(
            state
                .connections
                .iter()
                .any(|conn| conn.id == other.id && conn.name == "prod-bastion-renamed"),
            "other connections must be untouched"
        );
        assert_eq!(
            state.git_history[0].subject,
            format!("Restore connection staging-web-renamed to {short_initial}")
        );
        assert!(state.git_status.is_empty(), "{:?}", state.git_status);

        let history_before = state.git_history.len();
        state.restore_connection_to_commit(target.id, &initial);
        assert_eq!(state.status.tone, Tone::Idle, "{}", state.status.text);
        assert_eq!(
            state.status.text,
            format!("staging-web already matches {short_initial}")
        );
        assert_eq!(state.git_history.len(), history_before);

        // A deleted connection restores by id and reloads into the catalog.
        state.delete_connection(target.id);
        assert!(!state.connections.iter().any(|conn| conn.id == target.id));
        state.restore_connection_to_commit(target.id, &initial);
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert_eq!(
            state.status.text,
            format!("Restored {} to {short_initial}", target.id)
        );
        assert!(
            state
                .connections
                .iter()
                .any(|conn| conn.id == target.id && conn.name == "staging-web")
        );
        assert!(
            state
                .connections
                .iter()
                .any(|conn| conn.id == other.id && conn.name == "prod-bastion-renamed")
        );
    }

    #[test]
    fn restore_connection_to_commit_uses_the_encrypted_entity_path() {
        let temp = TempDir::new("restore-encrypted");
        let (vault_root, store, password) = encrypted_vault(&temp);
        let mut state = AppState::load_from_paths(vault_root.clone(), store);
        state.open_unlock_dialog();
        type_text(&mut state, password.expose_secret());
        state.dialog_key("enter", None, false);
        assert!(!state.locked, "{}", state.status.text);

        let initial = state.git_history[0].hash.clone();
        let sealed = connection(&state, "team-gateway").clone();
        let mut updated = sealed.clone();
        updated.host = "changed.team.example.com".to_owned();
        state
            .save_connection_entry(&updated)
            .expect("update sealed connection");

        state.restore_connection_to_commit(sealed.id, &initial);
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        let restored = connection(&state, "team-gateway");
        assert_eq!(restored.host, "gateway.team.example.com");
        assert!(
            vault_root
                .join("connections")
                .join(format!("{}.enc", sealed.id))
                .is_file()
        );
        assert!(
            !vault_root
                .join("connections")
                .join(format!("{}.json", sealed.id))
                .exists()
        );
    }

    #[test]
    fn git_inspector_scopes_history_and_diff_to_the_selected_connection() {
        let temp = TempDir::new("git-inspector-scope");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store);

        // Two separate commits, each touching exactly one connection entity.
        let mut first = connection(&state, "prod-bastion-1").clone();
        let mut second = connection(&state, "staging-web").clone();
        first.name = "prod-bastion-renamed".to_owned();
        second.name = "staging-web-renamed".to_owned();
        state
            .persist_connection(&first, "vault: update prod-bastion-1")
            .expect("commit first update");
        state
            .persist_connection(&second, "vault: update staging-web")
            .expect("commit second update");

        let first_commit = state
            .git_history
            .iter()
            .find(|commit| commit.subject == "vault: update prod-bastion-1")
            .expect("first update commit")
            .hash
            .clone();

        // Per-connection scope lists only the commits that touched connection A.
        state.set_git_scope(GitHistoryScope::SelectedConnection);
        state.select_connection(first.id);
        assert!(
            state
                .connection_git_history
                .iter()
                .any(|commit| commit.subject == "vault: update prod-bastion-1"),
            "{:?}",
            state.connection_git_history
        );
        assert!(
            !state
                .connection_git_history
                .iter()
                .any(|commit| commit.subject == "vault: update staging-web"),
            "{:?}",
            state.connection_git_history
        );
        assert_eq!(
            state.active_git_history(),
            state.connection_git_history.as_slice()
        );

        // Inspecting in this scope yields real patch lines for connection A.
        state.toggle_inspect_commit(first_commit.clone());
        assert_eq!(
            state.expanded_commit_hash.as_deref(),
            Some(first_commit.as_str())
        );
        assert!(
            state.expanded_commit_files.iter().any(|line| {
                line.starts_with('-') && !line.starts_with("---") && line.contains("prod-bastion-1")
            }),
            "{:?}",
            state.expanded_commit_files
        );
        assert!(
            state.expanded_commit_files.iter().any(|line| {
                line.starts_with('+')
                    && !line.starts_with("+++")
                    && line.contains("prod-bastion-renamed")
            }),
            "{:?}",
            state.expanded_commit_files
        );

        // The vault context menu action opens the dedicated Vault Git History
        // modal, which always lists every commit and auto-loads the newest patch.
        state.open_vault_git_history(vault_root);
        assert!(state.show_vault_git_modal);
        assert_eq!(
            state.vault_git_selected_hash.as_deref(),
            state.git_history.first().map(|commit| commit.hash.as_str())
        );
        assert!(
            !state.vault_git_diff_lines.is_empty(),
            "latest patch loaded"
        );
        let subjects: Vec<&str> = state
            .git_history
            .iter()
            .map(|commit| commit.subject.as_str())
            .collect();
        assert!(
            subjects.contains(&"vault: update prod-bastion-1"),
            "{subjects:?}"
        );
        assert!(
            subjects.contains(&"vault: update staging-web"),
            "{subjects:?}"
        );
    }

    #[test]
    fn export_writes_owner_only_zero_secret_files_and_import_round_trips() {
        let temp = TempDir::new("transfer");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());

        let json_path = temp.join("bundle/connections.json");
        let csv_path = temp.join("bundle/connections.csv");

        // Export JSON: owner-only file inside an owner-only directory.
        state.transfer_path_input = json_path.display().to_string();
        state.export_vault(false);
        assert_eq!(
            state.transfer_feedback.as_ref().map(|message| message.tone),
            Some(Tone::Success),
            "{:?}",
            state.transfer_feedback
        );
        let json = std::fs::read_to_string(&json_path).expect("json export");
        assert!(json.contains("prod-bastion-1"), "{json}");
        assert!(!json.contains("secret_ref"), "{json}");
        assert!(!json.contains("acme-infra/prod-bastion/ssh"), "{json}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = std::fs::metadata(&json_path)
                .expect("json metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
            let dir_mode = std::fs::metadata(temp.join("bundle"))
                .expect("bundle metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
        }

        // Export CSV: same owner-only guarantee, no secret column.
        state.transfer_path_input = csv_path.display().to_string();
        state.export_vault(true);
        assert_eq!(
            state.transfer_feedback.as_ref().map(|message| message.tone),
            Some(Tone::Success),
            "{:?}",
            state.transfer_feedback
        );
        let csv = std::fs::read_to_string(&csv_path).expect("csv export");
        assert!(
            csv.starts_with(
                "name,protocol,host,port,username,folder,tags,jump_host,identity_file,logging_enabled"
            ),
            "{csv}"
        );
        assert!(csv.contains("prod-bastion-1"), "{csv}");
        assert!(!csv.contains("secret_ref"), "{csv}");
        assert!(!csv.contains("acme-infra/prod-bastion/ssh"), "{csv}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = std::fs::metadata(&csv_path)
                .expect("csv metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
        }

        // Remove two connections, then import the exported bundle back.
        for name in ["staging-web", "prod-db-primary"] {
            let id = state
                .connections
                .iter()
                .find(|conn| conn.name == name)
                .expect("connection to remove")
                .id;
            state.select_connection(id);
            state.request_delete_selected_connection();
            state.confirm_pending_action();
            assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        }
        assert_eq!(state.connections.len(), 4);
        let history_before = state.git_history.len();

        state.transfer_path_input = json_path.display().to_string();
        state.import_vault(false);
        let feedback = state.transfer_feedback.clone().expect("import feedback");
        assert_eq!(feedback.tone, Tone::Success, "{}", feedback.text);
        assert_eq!(
            feedback.text,
            "Imported 2 connections, created 0 folders, skipped 4 duplicates"
        );
        assert_eq!(state.connections.len(), 6);
        assert!(
            state
                .connections
                .iter()
                .any(|conn| conn.name == "staging-web")
        );
        assert!(
            state
                .connections
                .iter()
                .any(|conn| conn.name == "prod-db-primary")
        );
        assert!(
            state.git_history.len() > history_before,
            "import must commit the vault"
        );
        assert!(
            state.git_status.is_empty(),
            "import commit should leave a clean tree: {:?}",
            state.git_status
        );

        let reloaded = AppState::load_from_paths(vault_root, store);
        assert_eq!(reloaded.connections.len(), 6);
    }

    #[test]
    fn locked_vault_blocks_revert_export_and_import() {
        let temp = TempDir::new("locked-transfer");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store);

        let export_path = temp.join("locked/connections.json");
        let bundle = export_to_json(&state.folders, &state.connections).expect("bundle");
        let bundle_path = temp.join("locked-bundle.json");
        std::fs::write(&bundle_path, bundle).expect("write bundle");

        let hash = state.git_history[0].hash.clone();
        let history_before = state.git_history.len();
        let connections_before = state.connections.len();
        state.locked = true;

        // Revert is blocked before Git is ever invoked.
        state.request_revert_commit(hash.clone());
        assert!(state.confirm_dialog.is_none());
        assert_eq!(state.status.tone, Tone::Error);
        state.confirm_pending_action();
        assert_eq!(state.status.tone, Tone::Error);
        assert_eq!(state.git_history.len(), history_before);

        // Export is blocked and writes nothing.
        state.transfer_path_input = export_path.display().to_string();
        state.export_vault(false);
        assert_eq!(
            state.transfer_feedback.as_ref().map(|message| message.tone),
            Some(Tone::Error)
        );
        assert!(!export_path.exists());

        // Import is blocked and leaves the catalog untouched.
        state.transfer_path_input = bundle_path.display().to_string();
        state.import_vault(false);
        assert_eq!(
            state.transfer_feedback.as_ref().map(|message| message.tone),
            Some(Tone::Error)
        );
        assert_eq!(state.connections.len(), connections_before);
        assert_eq!(state.git_history.len(), history_before);
    }

    #[test]
    fn git_sync_uses_the_checked_out_branch() {
        let temp = TempDir::new("git-branch");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store);
        assert_eq!(state.active_vault.branch, "main");

        // Move off `main` and attach a bare remote on the same branch.
        let bare = temp.join("origin.git");
        std::fs::create_dir_all(&bare).expect("bare dir");
        git_cli(&bare, &["init", "--bare", "--initial-branch", "trunk", "."]);
        git_cli(&vault_root, &["branch", "-m", "trunk"]);
        let bare_url = bare.to_str().expect("utf-8 path");
        git_cli(&vault_root, &["remote", "add", "origin", bare_url]);

        state.git_refresh();
        assert_eq!(state.active_vault.branch, "trunk");

        let local_gitignore = vault_root.join(".gitignore");
        let gitignore = std::fs::read_to_string(&local_gitignore).expect("read gitignore");
        std::fs::write(&local_gitignore, format!("{gitignore}local-sync/\n"))
            .expect("write gitignore");
        state.git_commit_all();
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);

        state.git_push();
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(
            state.status.text.contains("origin/trunk"),
            "{}",
            state.status.text
        );
        assert_eq!(
            git_cli(&bare, &["log", "-1", "--format=%s", "trunk"]).trim(),
            SYNC_COMMIT_MESSAGE
        );

        // Advance the remote from a second clone, then fast-forward onto it.
        let clone = temp.join("clone");
        let clone_path = clone.to_str().expect("utf-8 path");
        git_cli(&temp.path, &["clone", bare_url, clone_path]);
        git_cli(&clone, &["config", "user.name", "Remote User"]);
        git_cli(&clone, &["config", "user.email", "remote@example.com"]);
        let remote_gitignore = clone.join(".gitignore");
        let gitignore = std::fs::read_to_string(&remote_gitignore).expect("read gitignore");
        std::fs::write(&remote_gitignore, format!("{gitignore}remote-sync/\n"))
            .expect("write gitignore");
        git_cli(&clone, &["add", ".gitignore"]);
        git_cli(&clone, &["commit", "-m", "vault: remote change"]);
        git_cli(&clone, &["push", "origin", "trunk"]);

        state.git_pull();
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(
            state.status.text.contains("Pulled origin/trunk"),
            "{}",
            state.status.text
        );
        assert!(
            std::fs::read_to_string(vault_root.join(".gitignore"))
                .expect("read gitignore")
                .contains("remote-sync/"),
            "fast-forwarded .gitignore"
        );
        assert_eq!(state.active_vault.branch, "trunk");
    }

    #[test]
    fn git_pull_and_push_report_a_missing_remote() {
        let temp = TempDir::new("git-sync");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(temp.join("vault"), store);

        state.git_pull();
        assert_eq!(state.status.tone, Tone::Error, "{}", state.status.text);
        assert!(
            state.status.text.contains("no Git remote configured"),
            "{}",
            state.status.text
        );

        state.git_push();
        assert_eq!(state.status.tone, Tone::Error, "{}", state.status.text);
        assert!(
            state.status.text.contains("no Git remote configured"),
            "{}",
            state.status.text
        );
    }

    /// Type one masked vault-encryption input through the Settings router.
    fn type_encryption(state: &mut AppState, field: EncryptionField, text: &str) {
        state.focus_encryption_field(field);
        for character in text.chars() {
            let key = character.to_string();
            state.settings_editor_key(&key, Some(&key), false);
        }
    }

    /// Save one identity through the inline editor and return its id.
    fn add_identity(state: &mut AppState, name: &str, share: bool) -> Uuid {
        state.open_identity_form_add();
        {
            let form = state.identity_form.as_mut().expect("identity form");
            form.name = name.to_owned();
            form.auth_method = pylora_core::IdentityAuthMethod::Password;
            form.share_bindings = share;
            form.username = if share {
                format!("op://Team/{name}/username")
            } else {
                "bob".to_owned()
            };
            form.secret_ref = if share {
                format!("op://Team/{name}/password")
            } else {
                "keepassxc://~/vaults/infra.kdbx#bob".to_owned()
            };
        }
        state.save_identity_form();
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        state
            .identities
            .iter()
            .find(|identity| identity.name == name)
            .expect("saved identity")
            .id
    }

    /// Save a Team Slot (`share_bindings: false`) with no local bindings yet.
    fn add_team_slot(state: &mut AppState, name: &str) -> Uuid {
        state.open_identity_form_add();
        {
            let form = state.identity_form.as_mut().expect("identity form");
            form.name = name.to_owned();
            form.auth_method = pylora_core::IdentityAuthMethod::Password;
            form.share_bindings = false;
        }
        state.save_identity_form();
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        state
            .identities
            .iter()
            .find(|identity| identity.name == name)
            .expect("saved team slot")
            .id
    }

    /// One personal identity with a username, secret reference and key path.
    fn personal_identity(name: &str, username: &str, secret: &str) -> IdentityEntry {
        IdentityEntry {
            id: Uuid::new_v4(),
            name: name.to_owned(),
            auth_method: pylora_core::IdentityAuthMethod::Password,
            share_bindings: true,
            username: Some(FieldValue::Text(username.to_owned())),
            secret_ref: Some(SecretRef::parse(secret).expect("personal secret ref")),
            identity_file: Some(FieldValue::Text("~/.ssh/id_enterprise".to_owned())),
            custom_fields: BTreeMap::new(),
        }
    }

    #[test]
    fn enabling_vault_encryption_seals_every_entity_and_commits_it() {
        let temp = TempDir::new("encrypt");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store);
        let history_before = state.git_history.len();
        assert!(!state.vault_encrypted);
        let password = "correct horse battery";

        // Too short: rejected without touching the vault.
        type_encryption(&mut state, EncryptionField::Password, "short");
        type_encryption(&mut state, EncryptionField::Confirm, "short");
        state.submit_vault_encryption();
        assert_eq!(state.status.tone, Tone::Error);
        assert!(!state.vault_encrypted);
        assert!(
            state
                .encryption
                .error
                .as_deref()
                .is_some_and(|error| error.contains("at least 10 characters"))
        );

        // Mismatched confirmation: rejected too.
        state.encryption.reset();
        type_encryption(&mut state, EncryptionField::Password, password);
        type_encryption(
            &mut state,
            EncryptionField::Confirm,
            "correct horse batteru",
        );
        state.submit_vault_encryption();
        assert_eq!(state.status.tone, Tone::Error);
        assert!(!state.vault_encrypted);
        assert!(
            state
                .encryption
                .error
                .as_deref()
                .is_some_and(|error| error.contains("do not match"))
        );
        assert!(!vault_root.join("vault.key.json").is_file());

        // A valid pair seals the vault, keeps the VMK, and commits everything.
        state.encryption.reset();
        type_encryption(&mut state, EncryptionField::Password, password);
        type_encryption(&mut state, EncryptionField::Confirm, password);
        state.submit_vault_encryption();

        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(state.vault_encrypted);
        assert!(state.unlocked_key.is_some());
        assert_eq!(state.vault_lock_label(), "Unlocked · Encrypted");
        assert!(vault_root.join("vault.key.json").is_file());
        let sealed = state.connections.first().cloned().expect("connection");
        assert!(
            vault_root
                .join("connections")
                .join(format!("{}.enc", sealed.id))
                .is_file()
        );
        assert!(
            !vault_root
                .join("connections")
                .join(format!("{}.json", sealed.id))
                .exists(),
            "plaintext entities must be gone"
        );
        assert_eq!(state.git_history.len(), history_before + 1);
        assert_eq!(
            state.git_history[0].subject,
            "vault: enable password encryption"
        );
        assert!(state.git_status.is_empty(), "{:?}", state.git_status);
        // Both buffers are wiped, so only the placeholder is left.
        assert!(state.encryption.is_empty(EncryptionField::Password));
        assert!(state.encryption.is_empty(EncryptionField::Confirm));
        assert!(!state.encryption.is_active());

        // Locking now works and drops the decrypted catalog.
        state.lock_vault();
        assert!(state.locked);
        assert!(state.connections.is_empty());
        assert!(state.unlocked_key.is_none());

        // The password unwraps the sealed catalog again.
        state.open_unlock_dialog();
        type_text(&mut state, password);
        state.dialog_key("enter", None, false);
        assert!(!state.locked, "{}", state.status.text);
        assert_eq!(state.connections.len(), 6);
    }

    #[test]
    fn enabling_encryption_stages_a_vault_without_an_identities_directory() {
        let temp = TempDir::new("encrypt-pre-existing");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store);

        // A vault created before `identities/` shipped has no such directory;
        // staging it anyway made `git add --` fail with a pathspec error.
        std::fs::remove_dir_all(vault_root.join("identities")).expect("remove identities");
        assert!(!vault_root.join("identities").exists());
        let history_before = state.git_history.len();

        let password = "correct horse battery";
        type_encryption(&mut state, EncryptionField::Password, password);
        type_encryption(&mut state, EncryptionField::Confirm, password);
        state.submit_vault_encryption();

        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(state.vault_encrypted);
        assert!(vault_root.join("vault.json").is_file());
        assert!(vault_root.join("vault.key.json").is_file());
        let sealed = state.connections.first().cloned().expect("connection");
        assert!(
            vault_root
                .join("connections")
                .join(format!("{}.enc", sealed.id))
                .is_file()
        );
        assert_eq!(state.git_history.len(), history_before + 1);
        assert_eq!(
            state.git_history[0].subject,
            "vault: enable password encryption"
        );
        assert!(state.git_status.is_empty(), "{:?}", state.git_status);
    }

    #[test]
    fn shared_identity_bindings_go_to_git_and_personal_ones_to_the_overlay() {
        let temp = TempDir::new("identities");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        let history_before = state.git_history.len();

        let shared_id = add_identity(&mut state, "team-admin", true);
        assert_eq!(state.identities.len(), 1);
        assert_eq!(state.git_history.len(), history_before + 1);
        assert_eq!(
            state.git_history[0].subject,
            "vault: add identity team-admin"
        );
        let shared_path = vault_root
            .join("identities")
            .join(format!("{shared_id}.json"));
        let raw = std::fs::read_to_string(&shared_path).expect("shared identity file");
        assert!(raw.contains("op://Team/team-admin/password"), "{raw}");
        assert!(raw.contains("\"share_bindings\": true"), "{raw}");

        // A personal identity keeps its bindings in the 0600 overlay only.
        let personal_id = add_identity(&mut state, "bob-personal", false);
        let personal = state
            .identities
            .iter()
            .find(|identity| identity.id == personal_id)
            .expect("personal identity")
            .clone();
        assert!(!personal.share_bindings);
        assert!(personal.secret_ref.is_none(), "vault copy is stripped");
        let personal_path = vault_root
            .join("identities")
            .join(format!("{personal_id}.json"));
        let raw = std::fs::read_to_string(&personal_path).expect("personal identity file");
        assert!(!raw.contains("keepassxc://"), "{raw}");
        assert!(!raw.contains("\"bob\""), "{raw}");

        let overlay = store
            .load(state.active_vault.id)
            .expect("overlay")
            .expect("overlay file");
        let local = overlay
            .identity_overrides
            .get(&personal_id)
            .expect("local identity bindings");
        assert_eq!(local.username, Some(FieldValue::Text("bob".to_owned())));
        assert_eq!(
            local.secret_ref.as_ref().map(SecretRef::as_uri).as_deref(),
            Some("keepassxc://~/vaults/infra.kdbx#bob")
        );
        assert!(
            state.git_status.is_empty(),
            "personal bindings never dirty Git: {:?}",
            state.git_status
        );

        // Editing a non-shared identity only exposes its stripped Git copy;
        // local bindings are edited through the "Override Locally" editor.
        state.open_identity_form_edit(personal_id);
        {
            let form = state.identity_form.as_ref().expect("edit form");
            assert_eq!(form.username, "");
            assert_eq!(form.secret_ref, "");
            assert!(!form.share_bindings);
        }
        state.save_identity_form();
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);

        // Saving that stripped copy must never clobber the private bindings.
        let overlay = store
            .load(state.active_vault.id)
            .expect("overlay")
            .expect("overlay file");
        let local = overlay
            .identity_overrides
            .get(&personal_id)
            .expect("local identity bindings");
        assert_eq!(local.username, Some(FieldValue::Text("bob".to_owned())));
        assert_eq!(
            local.secret_ref.as_ref().map(SecretRef::as_uri).as_deref(),
            Some("keepassxc://~/vaults/infra.kdbx#bob")
        );

        // Deleting drops the file, the commit, and the local bindings.
        let delete_before = state.git_history.len();
        state.request_delete_identity(personal_id);
        assert!(matches!(
            state.confirm_dialog.as_ref().map(|dialog| &dialog.action),
            Some(ConfirmAction::DeleteVaultIdentity { id, .. }) if *id == personal_id
        ));
        state.confirm_pending_action();
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(state.identities.iter().all(|entry| entry.id != personal_id));
        assert!(!personal_path.exists());
        assert_eq!(state.git_history.len(), delete_before + 1);
        assert_eq!(
            state.git_history[0].subject,
            "vault: remove identity bob-personal"
        );
        let overlay = store
            .load(state.active_vault.id)
            .expect("overlay")
            .expect("overlay file");
        assert!(!overlay.identity_overrides.contains_key(&personal_id));
    }

    #[test]
    fn link_vault_identity_links_clears_and_rejects_unknown_ids() {
        let temp = TempDir::new("link-vault-identity");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        let vault_id = add_identity(&mut state, "team-slot", true);
        let personal =
            personal_identity("alice-local", "alice", "op://Personal/alice-local/password");
        let personal_id = personal.id;
        state.personal_identities = vec![personal];

        // Unknown vault identity is rejected.
        let error = state
            .link_vault_identity(Uuid::new_v4(), Some(personal_id))
            .expect_err("unknown vault identity must fail");
        assert!(error.contains("vault identity not found"), "{error}");
        assert!(!state.overlay.identity_overrides.contains_key(&vault_id));

        // Unknown personal identity is rejected.
        let error = state
            .link_vault_identity(vault_id, Some(Uuid::new_v4()))
            .expect_err("unknown personal identity must fail");
        assert!(error.contains("personal identity not found"), "{error}");
        assert!(!state.overlay.identity_overrides.contains_key(&vault_id));

        // Linking stores only the link id in the local overlay.
        state
            .link_vault_identity(vault_id, Some(personal_id))
            .expect("link vault identity to personal identity");
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(
            state.status.text.contains("team-slot"),
            "{}",
            state.status.text
        );
        assert!(
            state.status.text.contains("alice-local"),
            "{}",
            state.status.text
        );
        let persisted = store
            .load(state.active_vault.id)
            .expect("load overlay")
            .expect("overlay file");
        let local = persisted
            .identity_overrides
            .get(&vault_id)
            .expect("linked override");
        assert_eq!(local.linked_personal_identity_id, Some(personal_id));
        assert!(local.username.is_none(), "only the link id is written");
        assert!(local.secret_ref.is_none());
        let resolved = state
            .resolved_identity(vault_id)
            .expect("resolved identity");
        assert_eq!(resolved.linked_personal_identity_id, Some(personal_id));
        assert_eq!(
            resolved.linked_personal_identity_name.as_deref(),
            Some("alice-local")
        );

        // Clearing removes the entry cleanly (when nothing else is overridden).
        state
            .link_vault_identity(vault_id, None)
            .expect("clear vault identity link");
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(!state.overlay.identity_overrides.contains_key(&vault_id));
        let persisted = store
            .load(state.active_vault.id)
            .expect("load overlay")
            .expect("overlay file");
        assert!(!persisted.identity_overrides.contains_key(&vault_id));

        // A locked vault refuses to link.
        state.locked = true;
        let error = state
            .link_vault_identity(vault_id, Some(personal_id))
            .expect_err("locked vault must fail");
        assert!(error.contains("Unlock"), "{error}");
    }

    #[test]
    fn identity_local_override_stays_in_the_overlay_and_clears_again() {
        let temp = TempDir::new("identity-override");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root, store.clone());
        let identity_id = add_identity(&mut state, "team-admin", true);
        assert!(!state.has_identity_override(identity_id));

        state.open_identity_override(identity_id);
        {
            let editor = state.identity_override.as_mut().expect("override editor");
            editor.username = "alice".to_owned();
            editor.secret_ref = "keychain://pylora/alice-team".to_owned();
            editor.identity_file = "~/.ssh/id_alice".to_owned();
        }
        // A shared (remote-backed) vault with a host referencing this
        // identity: saving the override must NOT bulk-approve its secret.
        state.git_remote_url = Some("https://example.com/team-infra.git".to_owned());
        let overriding_host = {
            let conn = state
                .connections
                .iter_mut()
                .find(|conn| conn.name == "prod-bastion-1")
                .expect("prod-bastion-1");
            conn.identity_id = Some(identity_id);
            conn.host.clone()
        };
        state.save_identity_override();

        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(state.identity_override.is_none());
        assert!(state.has_identity_override(identity_id));
        assert!(
            !state.is_secret_approved_for_host("keychain://pylora/alice-team", &overriding_host),
            "saving an identity override must not bulk-approve its secret per host"
        );
        assert!(state.git_status.is_empty(), "{:?}", state.git_status);
        let overlay = store
            .load(state.active_vault.id)
            .expect("overlay")
            .expect("overlay file");
        let local = overlay
            .identity_overrides
            .get(&identity_id)
            .expect("override bindings");
        assert_eq!(local.username, Some(FieldValue::Text("alice".to_owned())));
        assert_eq!(
            local
                .identity_file
                .as_ref()
                .map(|value| match value {
                    FieldValue::Text(text) => text.clone(),
                    FieldValue::SecretRef(reference) => reference.as_uri(),
                })
                .as_deref(),
            Some("~/.ssh/id_alice")
        );

        state.clear_identity_override(identity_id);
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(!state.has_identity_override(identity_id));
        let overlay = store
            .load(state.active_vault.id)
            .expect("overlay")
            .expect("overlay file");
        assert!(!overlay.identity_overrides.contains_key(&identity_id));
    }

    #[test]
    fn saving_an_identity_override_keeps_its_custom_fields() {
        let temp = TempDir::new("identity-override-custom-fields");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root, store.clone());
        let identity_id = add_identity(&mut state, "team-admin", true);

        state.overlay.identity_overrides.insert(
            identity_id,
            IdentityLocalOverride {
                linked_personal_identity_id: None,
                username: None,
                secret_ref: None,
                identity_file: None,
                custom_fields: BTreeMap::from([(
                    "prod_user".to_owned(),
                    FieldValue::Text("alice".to_owned()),
                )]),
            },
        );

        state.open_identity_override(identity_id);
        {
            let editor = state.identity_override.as_mut().expect("override editor");
            editor.secret_ref = "keychain://pylora/alice-team".to_owned();
        }
        state.save_identity_override();
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);

        let overlay = store
            .load(state.active_vault.id)
            .expect("overlay")
            .expect("overlay file");
        let local = overlay
            .identity_overrides
            .get(&identity_id)
            .expect("override bindings");
        assert_eq!(
            local.custom_fields.get("prod_user"),
            Some(&FieldValue::Text("alice".to_owned())),
            "the override editor must not drop custom fields it does not edit"
        );
        assert_eq!(
            local.secret_ref.as_ref().map(SecretRef::as_uri).as_deref(),
            Some("keychain://pylora/alice-team")
        );
    }

    #[test]
    fn editing_a_shared_identity_never_merges_the_local_overlay() {
        let temp = TempDir::new("identity-shared-edit");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        let shared_id = add_identity(&mut state, "team-admin", true);
        let shared_path = vault_root
            .join("identities")
            .join(format!("{shared_id}.json"));

        // Bob binds the same shared identity to his own password manager item.
        state.overlay.identity_overrides.insert(
            shared_id,
            IdentityLocalOverride {
                linked_personal_identity_id: None,
                username: Some(FieldValue::Text("bob".to_owned())),
                secret_ref: Some(
                    SecretRef::parse("keepassxc://~/bob.kdbx#prod").expect("local ref"),
                ),
                identity_file: None,
                custom_fields: BTreeMap::new(),
            },
        );
        state.persist_overlay().expect("save overlay");

        // Editing the shared identity prefills from the Git-tracked fields only.
        state.open_identity_form_edit(shared_id);
        {
            let form = state.identity_form.as_ref().expect("edit form");
            assert_eq!(form.secret_ref, "op://Team/team-admin/password");
            assert_eq!(form.username, "op://Team/team-admin/username");
            assert!(form.share_bindings);
        }
        state.save_identity_form();
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);

        let raw = std::fs::read_to_string(&shared_path).expect("shared identity file");
        assert!(raw.contains("op://Team/team-admin/password"), "{raw}");
        assert!(
            !raw.contains("keepassxc://"),
            "a personal overlay binding leaked into Git: {raw}"
        );
        assert!(!raw.contains("bob"), "{raw}");

        // Saving the shared identity invalidates stale local overlay copies
        // of its bindings, so shared rotations take effect instead of being
        // shadowed by an old overlay entry (the personal identity link and
        // custom fields, absent here, would survive).
        let overlay = store
            .load(state.active_vault.id)
            .expect("overlay")
            .expect("overlay file");
        if let Some(local) = overlay.identity_overrides.get(&shared_id) {
            assert!(local.username.is_none(), "stale overlay username cleared");
            assert!(
                local.secret_ref.is_none(),
                "stale overlay secret_ref cleared"
            );
            assert!(local.identity_file.is_none(), "stale overlay key cleared");
        }
    }

    #[test]
    fn closing_settings_dismisses_every_inline_editor() {
        let mut state = state();
        state.open_settings_section(SettingsSection::Logging);
        state.start_editing_filename_template();
        state.identity_form = Some(IdentityFormState::new_add());
        state.identity_override = Some(IdentityOverrideState::new(
            Uuid::new_v4(),
            "team-admin".to_owned(),
            None,
            None,
            None,
        ));
        type_encryption(
            &mut state,
            EncryptionField::Password,
            "correct horse battery",
        );
        assert!(state.settings_editor_active());

        state.close_settings();

        assert!(!state.show_settings);
        assert_eq!(state.filename_template_editor, None);
        assert!(state.identity_form.is_none());
        assert!(state.identity_override.is_none());
        assert!(state.encryption.is_empty(EncryptionField::Password));
        assert!(!state.encryption.is_active());
        assert!(!state.settings_editor_active());
    }

    #[test]
    fn shared_identity_supplies_username_key_and_secret_reference() {
        let mut state = state();
        let identity_id = Uuid::new_v4();
        state.identities = vec![IdentityEntry {
            id: identity_id,
            name: "team-admin".to_owned(),
            auth_method: pylora_core::IdentityAuthMethod::SshAgent,
            share_bindings: true,
            username: Some(FieldValue::Text("deploy".to_owned())),
            secret_ref: Some(SecretRef::SshAgent("pylora/team-admin".to_owned())),
            identity_file: Some(FieldValue::Text("~/.ssh/id_team".to_owned())),
            custom_fields: BTreeMap::new(),
        }];
        let mut conn = connection(&state, "prod-bastion-1").clone();
        conn.auth_method = Some(AuthMethod::SharedIdentity);
        conn.identity_id = Some(identity_id);
        conn.username = None;
        conn.identity_file = None;
        conn.secret_ref = None;

        let effective = state.effective_connection(&conn).expect("effective");
        assert_eq!(effective.username.as_deref(), Some("deploy"));
        assert_eq!(effective.identity_file.as_deref(), Some("~/.ssh/id_team"));
        assert_eq!(
            effective
                .secret_ref
                .as_ref()
                .map(SecretRef::as_uri)
                .as_deref(),
            Some("ssh-agent://pylora/team-admin")
        );
        // The resolved identity's auth method maps onto the connection.
        assert_eq!(
            effective.auth_method,
            Some(AuthMethod::SshAgent),
            "IdentityAuthMethod::SshAgent maps to AuthMethod::SshAgent"
        );
        // An agent-held key is key-based auth: it never becomes a password.
        assert!(
            state
                .resolve_launch_secret(&effective)
                .expect("agent secret")
                .is_none()
        );

        // A connection-level reference always wins over the identity's.
        conn.secret_ref = Some(SecretRef::SshAgent("pylora/own".to_owned()));
        assert_eq!(
            state
                .effective_connection(&conn)
                .expect("effective")
                .secret_ref
                .as_ref()
                .map(SecretRef::as_uri)
                .as_deref(),
            Some("ssh-agent://pylora/own")
        );

        // A missing binding fails with a clear message instead of launching.
        conn.secret_ref = None;
        conn.identity_id = Some(Uuid::new_v4());
        assert!(
            state
                .effective_connection(&conn)
                .expect_err("missing identity")
                .contains("Identity not found")
        );
        conn.identity_id = None;
        assert!(
            state
                .effective_connection(&conn)
                .expect_err("no identity selected")
                .contains("none is selected")
        );
    }

    #[test]
    fn variable_secret_binding_must_point_at_a_provider_uri() {
        let mut state = state();
        let mut conn = connection(&state, "prod-bastion-1").clone();
        conn.secret_ref = Some(SecretRef::Variable("prod.password".to_owned()));

        let error = state.resolve_launch_secret(&conn).expect_err("unbound");
        assert!(
            error.contains("cannot resolve the var secret 'prod.password'"),
            "{error}"
        );

        state
            .overlay
            .vault_vars
            .insert("prod.password".to_owned(), "hunter2".to_owned());
        let error = state.resolve_launch_secret(&conn).expect_err("not a URI");
        assert!(error.contains("not a secret reference"), "{error}");
        assert!(!error.contains("hunter2"), "never echo the bound value");
    }

    #[test]
    fn git_errors_redact_remote_credentials() {
        assert_eq!(
            redact_url_credentials(
                "fatal: unable to access https://alice:s3cr3t@example.com/a.git"
            ),
            "fatal: unable to access https://***@example.com/a.git"
        );
        assert_eq!(
            redact_url_credentials("ssh://git@example.com/infra.git denied"),
            "ssh://***@example.com/infra.git denied"
        );
        assert_eq!(
            redact_url_credentials("no credentials in this message"),
            "no credentials in this message"
        );

        let error = GitError::CommandFailed {
            args: vec!["fetch".to_owned(), "origin".to_owned()],
            exit_code: Some(128),
            stderr: "fatal: repository 'https://alice:s3cr3t@example.com/a.git' not found"
                .to_owned(),
        };
        let message = git_sync_error("fetch", &error);
        assert!(!message.contains("s3cr3t"), "{message}");
        assert!(
            message.contains("https://***@example.com/a.git"),
            "{message}"
        );
    }

    #[test]
    fn filtering_keeps_the_selection_on_a_visible_row() {
        let mut state = state();
        let win_jump = connection(&state, "prod-win-jump").id;
        state.select_connection(win_jump);
        assert_eq!(state.selected, Some(win_jump));

        // Switching to SSH must move the selection, or Enter would launch a
        // connection that is no longer on screen.
        state.set_protocol_filter(ProtocolFilter::Ssh);
        assert!(
            state
                .visible_connections()
                .iter()
                .any(|conn| Some(conn.id) == state.selected),
            "selection {:?} is not visible",
            state.selected
        );

        // Tag chips keep the selection visible the same way.
        state.select_tag("prod", false);
        assert!(
            state
                .visible_connections()
                .iter()
                .any(|conn| Some(conn.id) == state.selected)
        );

        // No match at all clears the selection instead of keeping a hidden one.
        state.select_tag("does-not-exist", false);
        assert!(state.visible_connections().is_empty());
        assert_eq!(state.selected, None);
    }

    #[test]
    fn delete_is_blocked_while_locked() {
        let mut state = state();
        state.vault_encrypted = true;
        let target = state.connections[0].id;
        state.vault_root = PathBuf::new();
        state.locked = true;
        state.selected = Some(target);
        state.request_delete_selected_connection();
        assert_eq!(state.status.tone, Tone::Error);
        assert_eq!(state.status.text, "Unlock the vault first");
        assert!(state.confirm_dialog.is_none());
    }

    #[test]
    fn confirm_dialog_covers_every_destructive_action() {
        let temp = TempDir::new("confirm-dialog");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root, store);

        // A connection request opens the modal and a cancel leaves it untouched.
        let connection = state.connections[0].clone();
        state.request_delete_connection(connection.id);
        assert_eq!(
            state.confirm_dialog.as_ref().map(ConfirmDialogState::title),
            Some("Delete Connection")
        );
        state.cancel_confirm_dialog();
        assert!(state.confirm_dialog.is_none());
        assert!(
            state
                .connections
                .iter()
                .any(|conn| conn.id == connection.id)
        );

        // Folder requests state how many connections move up one level.
        let folder = state.folders[0].clone();
        state.request_delete_folder(folder.id);
        assert_eq!(
            state.confirm_dialog.as_ref().map(ConfirmDialogState::title),
            Some("Delete Folder")
        );
        state.cancel_confirm_dialog();
        assert!(
            state
                .folders
                .iter()
                .any(|candidate| candidate.id == folder.id)
        );

        // A shared vault identity opens the same modal.
        let identity = IdentityEntry {
            id: Uuid::new_v4(),
            name: "team-admin".to_owned(),
            auth_method: pylora_core::IdentityAuthMethod::SshAgent,
            share_bindings: true,
            username: Some(FieldValue::Text("deploy".to_owned())),
            secret_ref: Some(SecretRef::SshAgent("pylora/team-admin".to_owned())),
            identity_file: None,
            custom_fields: BTreeMap::new(),
        };
        state.identities.push(identity.clone());
        state.request_delete_identity(identity.id);
        assert_eq!(
            state.confirm_dialog.as_ref().map(ConfirmDialogState::title),
            Some("Delete Identity")
        );
        state.cancel_confirm_dialog();
        assert!(state.identities.iter().any(|entry| entry.id == identity.id));

        // A personal identity confirms and deletes through the local store.
        let store = PersonalIdentityStore::new(temp.join("identities.json"));
        state.personal_identity_store = Some(store.clone());
        let personal = IdentityEntry {
            id: Uuid::new_v4(),
            name: "laptop-key".to_owned(),
            auth_method: pylora_core::IdentityAuthMethod::SshKey,
            share_bindings: false,
            username: None,
            secret_ref: None,
            identity_file: Some(FieldValue::Text("~/.ssh/id_ed25519".to_owned())),
            custom_fields: BTreeMap::new(),
        };
        state.personal_identities = store.upsert(personal.clone()).expect("personal identity");
        state.request_delete_personal_identity(personal.id);
        assert_eq!(
            state.confirm_dialog.as_ref().map(ConfirmDialogState::title),
            Some("Delete Identity")
        );
        state.confirm_pending_action();
        assert!(state.confirm_dialog.is_none());
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(state.personal_identities.is_empty());

        // Reverting opens the modal and cancel keeps history intact.
        let head = state.git_history[0].hash.clone();
        let history_before = state.git_history.len();
        state.request_revert_commit(head.clone());
        assert_eq!(
            state.confirm_dialog.as_ref().map(ConfirmDialogState::title),
            Some("Revert Commit")
        );
        state.cancel_confirm_dialog();
        assert!(state.confirm_dialog.is_none());
        assert_eq!(state.git_history.len(), history_before);
        assert_eq!(state.git_history[0].hash, head);

        // Confirming a connection delete executes cleanly and closes the modal.
        state.request_delete_connection(connection.id);
        state.confirm_pending_action();
        assert!(state.confirm_dialog.is_none());
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(
            !state
                .connections
                .iter()
                .any(|conn| conn.id == connection.id)
        );
    }

    #[test]
    fn switching_vaults_drops_the_previous_vmk_and_every_in_memory_trace() {
        let temp = TempDir::new("switch-vault");
        let (encrypted_root, store, password) = encrypted_vault(&temp);
        let mut state = AppState::load_from_paths(encrypted_root.clone(), store.clone());
        state.personal_identity_store =
            Some(PersonalIdentityStore::new(temp.join("identities.json")));
        state.personal_identities.clear();

        state.open_unlock_dialog();
        type_text(&mut state, password.expose_secret());
        state.dialog_key("enter", None, false);
        assert!(!state.locked, "{}", state.status.text);
        assert!(state.unlocked_key.is_some());
        assert_eq!(state.connections.len(), 1);

        // Open forms must not survive the switch either.
        state.connection_form = Some(ConnectionFormState::new_add(None));
        state.identity_form = Some(IdentityFormState::new_add());

        let other_root = temp.join("other");
        let other = AppState::load_from_paths(other_root.clone(), store.clone());
        let other_id = other.active_vault.id;

        state.switch_vault(other_root.clone());

        assert_eq!(state.vault_root, other_root);
        assert!(state.unlocked_key.is_none(), "the old key must be dropped");
        assert!(!state.locked);
        assert!(!state.vault_encrypted);
        assert!(state.connection_form.is_none());
        assert!(state.identity_form.is_none());
        assert!(state.identities.is_empty());
        assert_eq!(state.connections.len(), 6);
        assert_eq!(state.folders.len(), 6);
        assert_eq!(state.overlay.vault_id, other_id);
        assert_eq!(
            state.git_history[0].subject,
            "vault: initialize default vault"
        );
        assert_eq!(state.vaults.len(), 2);
        assert!(
            state
                .vaults
                .iter()
                .any(|vault| vault.root == encrypted_root && vault.encrypted)
        );

        // Switching back enters the locked state without a key or catalog.
        state.switch_vault(encrypted_root);
        assert!(state.locked);
        assert!(state.vault_encrypted);
        assert!(state.unlocked_key.is_none());
        assert!(state.connections.is_empty());
        assert!(state.folders.is_empty());
        assert!(state.identities.is_empty());
    }

    #[test]
    fn creating_a_new_encrypted_vault_initialises_commits_and_switches_to_it() {
        let temp = TempDir::new("create-vault");
        let vaults_root = temp.join("vaults");
        let default_root = vaults_root.join("default");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(default_root, store);
        state.personal_identity_store =
            Some(PersonalIdentityStore::new(temp.join("identities.json")));
        state.personal_identities.clear();
        let password = "correct horse battery";

        state.open_vault_create();
        {
            let form = state.vault_create.as_mut().expect("new vault form");
            assert!(form.encrypt, "new vaults are encrypted by default");
            form.name = "Team Infra".to_owned();
            form.focus(VaultCreateField::Password);
            form.insert_str(password);
            form.focus(VaultCreateField::Confirm);
            form.insert_str(password);
        }
        state.create_vault();

        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        let root = vaults_root.join("team-infra");
        assert_eq!(state.vault_root, root);
        assert_eq!(state.active_vault.name, "Team Infra");
        assert!(state.vault_encrypted);
        assert!(!state.locked);
        assert!(state.unlocked_key.is_some());
        assert!(root.join("vault.json").is_file());
        assert!(root.join("vault.key.json").is_file());
        assert!(root.join(".git").is_dir());
        assert_eq!(
            state.git_history[0].subject,
            "vault: initialize encrypted vault"
        );
        assert!(state.git_status.is_empty(), "{:?}", state.git_status);
        assert!(state.vault_create.is_none());
        assert!(
            state
                .vaults
                .iter()
                .any(|vault| vault.root == root && vault.active && vault.encrypted)
        );
        assert!(
            state
                .vaults
                .iter()
                .any(|vault| vault.name == "default" && !vault.encrypted)
        );

        // Duplicate names are rejected and leave no second directory behind.
        state.open_vault_create();
        {
            let form = state.vault_create.as_mut().expect("new vault form");
            form.name = "team infra".to_owned();
            form.encrypt = false;
        }
        state.create_vault();
        assert_eq!(state.status.tone, Tone::Error);
        let form = state.vault_create.as_ref().expect("form stays open");
        assert!(
            form.error
                .as_deref()
                .is_some_and(|error| error.contains("already exists")),
            "{:?}",
            form.error
        );
    }

    #[test]
    fn linking_a_team_slot_resolves_personal_bindings_without_touching_git() {
        let temp = TempDir::new("team-slot-link");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        state.personal_identity_store =
            Some(PersonalIdentityStore::new(temp.join("identities.json")));
        state.personal_identities.clear();

        let slot_id = add_team_slot(&mut state, "Corp LDAP");

        state.open_identities_modal();
        state.set_identities_tab(IdentitiesTab::Personal);
        state.open_personal_identity_form_add();
        {
            let form = state
                .personal_identity_form
                .as_mut()
                .expect("personal form");
            form.name = "My Enterprise LDAP".to_owned();
            form.auth_method = pylora_core::IdentityAuthMethod::Password;
            form.username = "mleadm".to_owned();
            form.secret_ref = "op://Personal/Corp LDAP/password".to_owned();
            form.identity_file = "~/.ssh/id_enterprise".to_owned();
        }
        state.save_personal_identity_form();
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        let personal_id = state.personal_identities[0].id;
        assert_eq!(state.personal_identities[0].name, "My Enterprise LDAP");

        // A shared (remote-backed) vault with a host referencing the slot:
        // linking must NOT bulk-approve the personal secret for that host.
        state.git_remote_url = Some("https://example.com/team-infra.git".to_owned());
        let linked_host = {
            let conn = state
                .connections
                .iter_mut()
                .find(|conn| conn.name == "prod-bastion-1")
                .expect("prod-bastion-1");
            conn.identity_id = Some(slot_id);
            conn.host.clone()
        };

        state.link_vault_identity_to_personal(slot_id, Some(personal_id));
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(
            !state.is_secret_approved_for_host("op://Personal/Corp LDAP/password", &linked_host),
            "linking a personal identity must not bulk-approve its secret per host"
        );
        assert!(
            state.git_status.is_empty(),
            "linking must not dirty Git: {:?}",
            state.git_status
        );

        let overlay = store
            .load(state.active_vault.id)
            .expect("overlay")
            .expect("overlay file");
        let local = overlay
            .identity_overrides
            .get(&slot_id)
            .expect("linked override");
        assert_eq!(local.linked_personal_identity_id, Some(personal_id));
        assert!(local.username.is_none(), "only the link id is written");
        assert!(local.secret_ref.is_none());

        // The vault file and its whole Git history stay free of personal data.
        let raw = std::fs::read_to_string(
            vault_root
                .join("identities")
                .join(format!("{slot_id}.json")),
        )
        .expect("team slot file");
        assert!(!raw.contains("mleadm"), "{raw}");
        assert!(!raw.contains("My Enterprise LDAP"), "{raw}");
        assert!(!raw.contains("Personal/Corp LDAP"), "{raw}");
        assert!(!raw.contains("linked_personal_identity_id"), "{raw}");
        let history = git_cli(&vault_root, &["log", "-p", "--all"]);
        assert!(!history.contains("mleadm"), "{history}");
        assert!(!history.contains("My Enterprise LDAP"), "{history}");
        assert!(!history.contains("Personal/Corp LDAP"), "{history}");

        // Launch resolution applies the linked personal identity.
        let mut conn = connection(&state, "prod-bastion-1").clone();
        conn.auth_method = Some(AuthMethod::SharedIdentity);
        conn.identity_id = Some(slot_id);
        conn.username = None;
        conn.secret_ref = None;
        conn.identity_file = None;
        let effective = state
            .effective_connection(&conn)
            .expect("linked personal identity resolves");
        assert_eq!(effective.username.as_deref(), Some("mleadm"));
        assert_eq!(
            effective
                .secret_ref
                .as_ref()
                .map(SecretRef::as_uri)
                .as_deref(),
            Some("op://Personal/Corp LDAP/password")
        );
        assert_eq!(
            effective.identity_file.as_deref(),
            Some("~/.ssh/id_enterprise")
        );

        // One click clears the link again, still without touching Git.
        state.link_vault_identity_to_personal(slot_id, None);
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        let overlay = store
            .load(state.active_vault.id)
            .expect("overlay")
            .expect("overlay file");
        assert!(!overlay.identity_overrides.contains_key(&slot_id));
        assert!(state.git_status.is_empty(), "{:?}", state.git_status);
    }

    #[test]
    fn a_personal_vault_connection_can_reference_a_personal_identity_directly() {
        let mut state = state();
        let personal = personal_identity(
            "My Enterprise LDAP",
            "mleadm",
            "op://Personal/Corp LDAP/password",
        );
        let personal_id = personal.id;
        state.personal_identities = vec![personal];

        let mut conn = connection(&state, "prod-bastion-1").clone();
        conn.auth_method = Some(AuthMethod::SharedIdentity);
        conn.identity_id = Some(personal_id);
        conn.username = None;
        conn.secret_ref = None;
        conn.identity_file = None;

        let effective = state
            .effective_connection(&conn)
            .expect("personal identity resolves directly");
        assert_eq!(effective.username.as_deref(), Some("mleadm"));
        assert_eq!(
            effective
                .secret_ref
                .as_ref()
                .map(SecretRef::as_uri)
                .as_deref(),
            Some("op://Personal/Corp LDAP/password")
        );
        assert_eq!(
            effective.identity_file.as_deref(),
            Some("~/.ssh/id_enterprise")
        );
        // A directly referenced personal identity's auth method (Password
        // in this fixture) maps onto the effective connection too.
        assert_eq!(effective.auth_method, Some(AuthMethod::Password));
    }

    #[test]
    fn creating_a_nested_subfolder_persists_its_parent_and_commits_it() {
        let temp = TempDir::new("subfolder-create");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        let history_before = state.git_history.len();
        let staging = folder_id(&state, "Staging");

        state.open_new_subfolder(staging);
        assert_eq!(state.new_folder_parent_id, Some(staging));
        assert!(state.new_folder_input.is_some());
        for character in "Staging Edge".chars() {
            let typed = character.to_string();
            state.new_folder_key("", Some(&typed));
        }
        state.new_folder_key("enter", None);

        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(state.new_folder_input.is_none());
        assert_eq!(state.new_folder_parent_id, None);
        let subfolder = state
            .folders
            .iter()
            .find(|folder| folder.name == "Staging Edge")
            .expect("subfolder");
        assert_eq!(subfolder.parent_id, Some(staging));
        assert_eq!(state.git_history.len(), history_before + 1);
        assert_eq!(
            state.git_history[0].subject,
            "vault: add folder Staging Edge"
        );
        assert!(
            vault_root
                .join("folders")
                .join(format!("{}.json", subfolder.id))
                .is_file()
        );

        // The nested node is rendered one level below its parent.
        let tree = state.folder_tree();
        let staging_node = tree
            .iter()
            .find(|node| node.folder.id == staging)
            .expect("staging node");
        assert!(staging_node.has_children);
        assert_eq!(staging_node.count, 2, "Staging plus its (empty) subfolder");
        assert!(
            tree.iter()
                .any(|node| node.folder.name == "Staging Edge"
                    && node.depth == staging_node.depth + 1)
        );
        assert_eq!(
            state.folder_path(subfolder.id),
            "Staging / Staging Edge",
            "pills show the full folder path"
        );

        let reloaded = AppState::load_from_paths(vault_root, store);
        let nested = reloaded
            .folders
            .iter()
            .find(|folder| folder.name == "Staging Edge")
            .expect("reloaded subfolder");
        assert_eq!(nested.parent_id, Some(staging));
    }

    #[test]
    fn filtering_a_parent_folder_includes_its_child_subfolder_connections() {
        let temp = TempDir::new("subfolder-filter");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root, store);
        let staging = folder_id(&state, "Staging");

        state.open_new_subfolder(staging);
        state.new_folder_input = Some("Staging Edge".to_owned());
        state.save_new_folder();
        let subfolder = state
            .folders
            .iter()
            .find(|folder| folder.name == "Staging Edge")
            .expect("subfolder")
            .id;

        // Move one seeded connection down into the new subfolder.
        let mut moved = connection(&state, "staging-web").clone();
        moved.folder_id = Some(subfolder);
        state
            .persist_connection(&moved, "vault: move staging-web")
            .expect("move staging-web");

        // The subfolder shows its own connection, the parent shows both.
        state.select_folder(subfolder);
        assert_eq!(names(&state), ["staging-web"]);
        state.select_folder(staging);
        assert_eq!(names(&state), ["staging-grafana", "staging-web"]);
        state.select_all_connections();
        assert_eq!(state.visible_connections().len(), state.connections.len());
    }

    #[test]
    fn deleting_a_parent_folder_reparents_its_subfolders_without_orphans() {
        let temp = TempDir::new("subfolder-delete");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        let staging = folder_id(&state, "Staging");

        state.open_new_subfolder(staging);
        state.new_folder_input = Some("Staging Edge".to_owned());
        state.save_new_folder();
        let subfolder = state
            .folders
            .iter()
            .find(|folder| folder.name == "Staging Edge")
            .expect("subfolder")
            .id;
        assert_eq!(
            state
                .folders
                .iter()
                .find(|folder| folder.id == subfolder)
                .and_then(|folder| folder.parent_id),
            Some(staging)
        );

        state.request_delete_folder(staging);
        assert!(state.confirm_dialog.is_some());
        state.confirm_pending_action();

        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(!state.folders.iter().any(|folder| folder.id == staging));
        // Staging was top level, so both the subfolder and the two
        // connections move back up to Root instead of being orphaned.
        let reparented = state
            .folders
            .iter()
            .find(|folder| folder.id == subfolder)
            .expect("subfolder survived");
        assert_eq!(reparented.parent_id, None);
        for name in ["staging-web", "staging-grafana"] {
            assert_eq!(connection(&state, name).folder_id, None);
        }
        let promoted = state
            .folder_tree()
            .into_iter()
            .find(|node| node.folder.id == subfolder)
            .expect("the subfolder stays reachable");
        assert_eq!(promoted.depth, 0, "promoted to a top-level node");

        let reloaded = AppState::load_from_paths(vault_root, store);
        let nested = reloaded
            .folders
            .iter()
            .find(|folder| folder.name == "Staging Edge")
            .expect("reloaded subfolder");
        assert_eq!(nested.parent_id, None);
    }

    #[test]
    fn moving_a_folder_up_and_down_persists_sort_order_and_git_order() {
        let temp = TempDir::new("folder-order");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        state.settings_path = None;

        fn roots(state: &AppState) -> Vec<String> {
            state
                .folder_tree()
                .into_iter()
                .filter(|node| node.depth == 0)
                .map(|node| node.folder.name)
                .collect()
        }

        // Every seeded folder starts at `sort_order = 0`, so siblings fall back
        // to a case-insensitive name sort.
        assert_eq!(roots(&state), ["Lab", "Production", "Staging"]);

        let staging = folder_id(&state, "Staging");
        state.move_folder(staging, true);
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert_eq!(roots(&state), ["Lab", "Staging", "Production"]);
        assert_eq!(
            state
                .folders
                .iter()
                .find(|folder| folder.id == staging)
                .map(|folder| folder.sort_order),
            Some(1),
            "the moved folder takes the previous sibling's slot"
        );
        assert_eq!(
            state
                .git_history
                .first()
                .map(|commit| commit.subject.clone()),
            Some("vault: reorder folder Staging".to_owned()),
            "the reorder is one Git commit"
        );

        // The exact same order is read back from disk after a fresh open.
        let reloaded = AppState::load_from_paths(vault_root.clone(), store.clone());
        assert_eq!(roots(&reloaded), ["Lab", "Staging", "Production"]);
        let order = |state: &AppState, name: &str| {
            state
                .folders
                .iter()
                .find(|folder| folder.name == name)
                .expect("folder")
                .sort_order
        };
        assert!(order(&reloaded, "Lab") < order(&reloaded, "Staging"));
        assert!(order(&reloaded, "Staging") < order(&reloaded, "Production"));

        // Moving down swaps the same pair back.
        state.move_folder(staging, false);
        assert_eq!(roots(&state), ["Lab", "Production", "Staging"]);

        // Nested siblings reorder independently of the top level.
        let production = folder_id(&state, "Production");
        let bastions = folder_id(&state, "Bastions");
        state.move_folder(bastions, false);
        let children = |state: &AppState| {
            state
                .folder_tree()
                .into_iter()
                .filter(|node| node.folder.parent_id == Some(production))
                .map(|node| node.folder.name)
                .collect::<Vec<_>>()
        };
        assert_eq!(children(&state), ["Databases", "Bastions"]);
        assert_eq!(roots(&state), ["Lab", "Production", "Staging"]);

        // The first sibling cannot move up: a warning, no commit.
        let lab = folder_id(&state, "Lab");
        let commits_before = state.git_history.len();
        state.move_folder(lab, true);
        assert_eq!(state.status.tone, Tone::Warning);
        assert_eq!(
            state.git_history.len(),
            commits_before,
            "a no-op never creates a commit"
        );

        // A locked vault refuses to reorder anything.
        state.vault_encrypted = true;
        state.locked = true;
        state.move_folder(staging, true);
        assert_eq!(state.status.tone, Tone::Error);
        assert_eq!(roots(&state), ["Lab", "Production", "Staging"]);
    }

    #[test]
    fn dragging_a_folder_before_a_sibling_persists_sort_order_and_commits() {
        let temp = TempDir::new("folder-drag-order");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        state.settings_path = None;

        fn roots(state: &AppState) -> Vec<String> {
            state
                .folder_tree()
                .into_iter()
                .filter(|node| node.depth == 0)
                .map(|node| node.folder.name)
                .collect()
        }

        for name in ["Folder A", "Folder B", "Folder C"] {
            state.new_folder_input = Some(name.to_owned());
            state.save_new_folder();
            assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        }
        let order = roots(&state);
        let start = order
            .iter()
            .position(|name| name == "Folder A")
            .expect("Folder A");
        assert_eq!(
            &order[start..start + 3],
            ["Folder A", "Folder B", "Folder C"]
        );

        let folder_a = folder_id(&state, "Folder A");
        let folder_c = folder_id(&state, "Folder C");
        state.reorder_folder_before(folder_c, folder_a);
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        let order = roots(&state);
        let start = order
            .iter()
            .position(|name| name == "Folder C")
            .expect("Folder C");
        assert_eq!(
            &order[start..start + 3],
            ["Folder C", "Folder A", "Folder B"],
            "the dragged folder lands before the drop target"
        );
        assert_eq!(
            state
                .git_history
                .first()
                .map(|commit| commit.subject.clone()),
            Some("vault: reorder folders".to_owned()),
            "the drop is one Git commit"
        );

        // A fresh open reads the same normalized order back from disk.
        let reloaded = AppState::load_from_paths(vault_root, store);
        let sort_order = |state: &AppState, name: &str| {
            state
                .folders
                .iter()
                .find(|folder| folder.name == name)
                .expect("folder")
                .sort_order
        };
        assert_eq!(sort_order(&reloaded, "Folder C"), 0);
        assert_eq!(sort_order(&reloaded, "Folder A"), 1);
        assert_eq!(sort_order(&reloaded, "Folder B"), 2);
        assert!(sort_order(&reloaded, "Folder B") < sort_order(&reloaded, "Lab"));

        // Dropping a folder onto itself, across parents, or already in place
        // never writes a commit.
        state.reorder_folder_before(folder_c, folder_c);
        assert_eq!(state.status.tone, Tone::Success);
        let commits = state.git_history.len();
        let folder_b = folder_id(&state, "Folder B");
        state.reorder_folder_before(folder_a, folder_b);
        assert_eq!(state.status.tone, Tone::Warning);
        let production = folder_id(&state, "Production");
        let bastions = folder_id(&state, "Bastions");
        state.reorder_folder_before(bastions, production);
        assert_eq!(state.status.tone, Tone::Error);
        assert_eq!(state.git_history.len(), commits, "no-ops never commit");

        // A locked vault refuses the drop.
        state.vault_encrypted = true;
        state.locked = true;
        state.reorder_folder_before(folder_c, folder_a);
        assert_eq!(state.status.tone, Tone::Error);
    }

    #[test]
    fn reparenting_a_root_folder_into_another_folder_persists() {
        let temp = TempDir::new("folder-reparent-into");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        state.settings_path = None;

        let staging = folder_id(&state, "Staging");
        let production = folder_id(&state, "Production");
        state.collapsed_folders.insert(production);

        state
            .reparent_folder(staging, Some(production))
            .expect("reparent Staging into Production");
        let moved = state
            .folders
            .iter()
            .find(|folder| folder.id == staging)
            .expect("moved folder");
        assert_eq!(moved.parent_id, Some(production));
        assert!(!state.collapsed_folders.contains(&production));
        assert_eq!(state.status.tone, Tone::Success);
        assert_eq!(
            state
                .git_history
                .first()
                .map(|commit| commit.subject.clone()),
            Some("vault: move folder Staging".to_owned())
        );

        let reloaded = AppState::load_from_paths(vault_root, store);
        assert_eq!(
            reloaded
                .folders
                .iter()
                .find(|folder| folder.id == staging)
                .expect("folder after reload")
                .parent_id,
            Some(production)
        );
    }

    #[test]
    fn reparenting_a_subfolder_back_to_root_persists() {
        let temp = TempDir::new("folder-reparent-root");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        state.settings_path = None;

        let bastions = folder_id(&state, "Bastions");
        assert_eq!(
            state
                .folders
                .iter()
                .find(|folder| folder.id == bastions)
                .expect("folder")
                .parent_id,
            Some(folder_id(&state, "Production"))
        );

        state
            .reparent_folder(bastions, None)
            .expect("reparent Bastions to root");
        assert_eq!(
            state
                .folders
                .iter()
                .find(|folder| folder.id == bastions)
                .expect("moved folder")
                .parent_id,
            None
        );

        let reloaded = AppState::load_from_paths(vault_root, store);
        assert_eq!(
            reloaded
                .folders
                .iter()
                .find(|folder| folder.id == bastions)
                .expect("folder after reload")
                .parent_id,
            None
        );
    }

    #[test]
    fn moving_a_folder_into_itself_or_a_subfolder_is_rejected() {
        let temp = TempDir::new("folder-reparent-cycle");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root, store);
        state.settings_path = None;

        let production = folder_id(&state, "Production");
        let bastions = folder_id(&state, "Bastions");
        state
            .create_folder_entry("Bastion Sub", Some(bastions))
            .expect("create grandchild folder");
        let grandchild = folder_id(&state, "Bastion Sub");
        let commits = state.git_history.len();

        for target in [production, bastions, grandchild] {
            assert_eq!(
                state.reparent_folder(production, Some(target)),
                Err("Cannot move a folder into itself or one of its subfolders".to_owned()),
                "target {target} is Production or inside its subtree"
            );
        }
        assert_eq!(
            state
                .folders
                .iter()
                .find(|folder| folder.id == production)
                .expect("folder")
                .parent_id,
            None
        );
        assert_eq!(
            state.git_history.len(),
            commits,
            "rejected moves never commit"
        );
    }

    #[test]
    fn reparenting_into_a_duplicate_sibling_name_is_rejected() {
        let temp = TempDir::new("folder-reparent-duplicate");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root, store);
        state.settings_path = None;

        // Folder creation rejects duplicate names vault-wide, so seed the
        // colliding sibling directly, as a hand-edited shared vault could.
        let lab = folder_id(&state, "Lab");
        let staging_in_lab = FolderEntry {
            id: Uuid::new_v4(),
            name: "staging".to_owned(),
            parent_id: Some(lab),
            sort_order: 0,
            defaults: BTreeMap::new(),
        };
        state
            .persist_folder(&staging_in_lab, "vault: add folder staging")
            .expect("seed duplicate sibling");

        let staging = folder_id(&state, "Staging");
        let commits = state.git_history.len();
        assert_eq!(
            state.reparent_folder(staging, Some(lab)),
            Err("A folder with that name already exists in the destination".to_owned())
        );
        assert_eq!(
            state
                .folders
                .iter()
                .find(|folder| folder.id == staging)
                .expect("folder")
                .parent_id,
            None
        );
        assert_eq!(
            state.git_history.len(),
            commits,
            "rejected moves never commit"
        );
    }

    #[test]
    fn vault_git_history_modal_auto_loads_the_latest_commit_patch() {
        let temp = TempDir::new("vault-git-modal");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root, store);
        state.settings_path = None;

        // A real content change gives the modal something to render.
        let mut renamed = connection(&state, "staging-web").clone();
        renamed.name = "staging-web-renamed".to_owned();
        state
            .persist_connection(&renamed, "vault: rename staging-web")
            .expect("commit rename");

        state.open_vault_git_modal();
        assert!(state.show_vault_git_modal);
        let latest = state
            .git_history
            .first()
            .expect("latest commit")
            .hash
            .clone();
        assert_eq!(
            state.vault_git_selected_hash.as_deref(),
            Some(latest.as_str()),
            "the newest commit is selected on open"
        );
        assert!(
            !state.vault_git_diff_lines.is_empty(),
            "the newest patch is loaded on open"
        );
        assert!(
            state
                .vault_git_diff_lines
                .iter()
                .any(|line| line.starts_with('-') && line.contains("staging-web")),
            "{:?}",
            state.vault_git_diff_lines
        );
        assert!(
            state
                .vault_git_diff_lines
                .iter()
                .any(|line| line.starts_with('+') && line.contains("staging-web-renamed")),
            "{:?}",
            state.vault_git_diff_lines
        );

        // Selecting an older commit replaces the patch with that commit's.
        let oldest = state
            .git_history
            .last()
            .expect("initial commit")
            .hash
            .clone();
        state.select_vault_git_commit(Some(oldest.clone()));
        assert_eq!(
            state.vault_git_selected_hash.as_deref(),
            Some(oldest.as_str())
        );
        assert!(!state.vault_git_diff_lines.is_empty());

        // Closing the modal drops the selection and its loaded patch.
        state.close_vault_git_modal();
        assert!(!state.show_vault_git_modal);
        assert!(state.vault_git_selected_hash.is_none());
        assert!(state.vault_git_diff_lines.is_empty());
    }

    #[test]
    fn context_menu_opens_for_every_target_and_closes_on_dismiss_lock_and_switch() {
        let temp = TempDir::new("context-menu-targets");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store);
        state.settings_path = None;

        let folder = folder_id(&state, "Production");
        let conn = connection(&state, "prod-bastion-1").id;

        for target in [
            ContextMenuTarget::Vault(vault_root.clone()),
            ContextMenuTarget::Folder(folder),
            ContextMenuTarget::Connection(conn),
        ] {
            state.open_context_menu(40.0, 80.0, target.clone());
            let menu = state.context_menu.as_ref().expect("menu open");
            assert_eq!((menu.x, menu.y), (40.0, 80.0));
            assert_eq!(menu.target, target);
            assert!(state.context_menu_target_is(&target));

            // Another target replaces the open menu instead of stacking one.
            state.open_context_menu(5.0, 6.0, ContextMenuTarget::Folder(folder));
            assert_eq!(
                state.context_menu.as_ref().map(|menu| (menu.x, menu.y)),
                Some((5.0, 6.0))
            );

            state.close_context_menu();
            assert!(state.context_menu.is_none(), "dismiss closes the menu");
        }

        // A vault switch drops the open menu.
        state.open_context_menu(3.0, 4.0, ContextMenuTarget::Vault(vault_root.clone()));
        state.open_vault_create();
        {
            let form = state.vault_create.as_mut().expect("new vault form");
            form.name = "Other".to_owned();
            form.encrypt = false;
        }
        state.create_vault();
        assert_ne!(state.vault_root, vault_root, "the new vault became active");
        assert!(state.context_menu.is_none(), "switching vaults closes it");
        state.switch_vault(vault_root.clone());
        assert_eq!(state.vault_root, vault_root);

        // Locking drops the open menu as well.
        state.open_context_menu(7.0, 8.0, ContextMenuTarget::Folder(folder));
        state.vault_encrypted = true;
        state.lock_vault();
        assert!(state.locked);
        assert!(state.context_menu.is_none(), "locking closes it");
    }

    #[test]
    fn vault_context_menu_opens_and_runs_every_action_on_the_active_vault() {
        let temp = TempDir::new("vault-context-menu");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store);
        // Keep tests hermetic: never write the developer's real settings.json.
        state.settings_path = None;

        state.open_context_menu(120.0, 240.0, ContextMenuTarget::Vault(vault_root.clone()));
        let menu = state.context_menu.as_ref().expect("menu opened");
        assert_eq!((menu.x, menu.y), (120.0, 240.0));
        assert_eq!(menu.target, ContextMenuTarget::Vault(vault_root.clone()));
        assert!(state.context_menu_target_is(&ContextMenuTarget::Vault(vault_root.clone())));
        state.close_context_menu();
        assert!(state.context_menu.is_none());

        // `Vault Settings` opens Settings → Vault & Git and closes the menu.
        state.open_context_menu(10.0, 20.0, ContextMenuTarget::Vault(vault_root.clone()));
        state.open_vault_settings(vault_root.clone());
        assert!(state.show_settings);
        assert_eq!(state.settings_section, SettingsSection::GitVault);
        assert!(state.context_menu.is_none());
        state.close_settings();

        // `Vault Identities` opens the modal on the default vault's Personal tab.
        state.open_context_menu(10.0, 20.0, ContextMenuTarget::Vault(vault_root.clone()));
        state.open_vault_identities(vault_root.clone());
        assert!(state.show_identities_modal);
        assert_eq!(state.identities_tab, IdentitiesTab::Personal);
        state.close_identities_modal();

        // `Git History (Vault)…` opens the dedicated Vault Git History modal.
        state.set_inspector_tab(InspectorTab::Details);
        state.open_context_menu(10.0, 20.0, ContextMenuTarget::Vault(vault_root.clone()));
        state.open_vault_git_history(vault_root.clone());
        assert!(state.show_vault_git_modal);
        assert_eq!(state.inspector_tab, InspectorTab::Details);
        assert!(state.context_menu.is_none());
        state.close_vault_git_modal();

        // `+ New Folder` starts a top-level inline folder editor.
        state.open_context_menu(10.0, 20.0, ContextMenuTarget::Vault(vault_root.clone()));
        state.open_vault_new_folder(vault_root.clone());
        assert!(state.new_folder_input.is_some());
        assert_eq!(state.new_folder_parent_id, None);
        assert!(state.context_menu.is_none());
        state.cancel_new_folder();

        // The chevron state is per vault and the active one starts expanded.
        assert!(state.vault_expanded(&vault_root));
        state.toggle_vault_expanded(vault_root.clone());
        assert!(!state.vault_expanded(&vault_root));
        assert!(state.context_menu.is_none(), "toggling closes the menu");
        state.toggle_vault_expanded(vault_root.clone());
        assert!(state.vault_expanded(&vault_root));

        // A menu action on another vault switches to it before acting.
        state.open_vault_create();
        {
            let form = state.vault_create.as_mut().expect("new vault form");
            form.name = "Team Infra".to_owned();
            form.encrypt = false;
        }
        state.create_vault();
        let team_root = state.vault_root.clone();
        assert_ne!(team_root, vault_root);
        assert_eq!(state.active_vault.name, "Team Infra");
        state.switch_vault(vault_root.clone());
        assert_eq!(state.vault_root, vault_root);

        state.open_context_menu(10.0, 20.0, ContextMenuTarget::Vault(team_root.clone()));
        state.open_vault_settings(team_root.clone());
        assert_eq!(state.vault_root, team_root, "the action switched vaults");
        assert_eq!(state.active_vault.name, "Team Infra");
        assert!(state.show_settings);
        assert_eq!(state.settings_section, SettingsSection::GitVault);
        state.close_settings();

        state.open_context_menu(10.0, 20.0, ContextMenuTarget::Vault(team_root.clone()));
        state.open_vault_identities(team_root.clone());
        assert_eq!(state.vault_root, team_root);
        assert!(state.show_identities_modal);
        assert_eq!(
            state.identities_tab,
            IdentitiesTab::Vault,
            "team vaults open on the Vault tab"
        );
        state.close_identities_modal();
    }

    #[cfg(unix)]
    fn reconnect_fixture() -> (AppState, ConnectionEntry, SessionTarget) {
        let mut state = state();
        state.vault_root = PathBuf::from("/tmp/pylora-test-vault");
        let conn = ConnectionEntry {
            id: Uuid::new_v4(),
            name: "reconnect-target".to_owned(),
            folder_id: None,
            protocol: ProtocolKind::Ssh,
            host: "prod.example.com".to_owned(),
            port: Some(22),
            username: Some("alice".to_owned()),
            secret_ref: None,
            jump_host: None,
            identity_file: None,
            auth_method: Some(AuthMethod::Password),
            identity_id: None,
            tags: Vec::new(),
            logging_enabled: false,
            serial: None,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            ssh_tunnels: Vec::new(),
            extra: BTreeMap::new(),
        };
        state.connections.push(conn.clone());
        let target = SessionTarget {
            vault_root: state.vault_root.clone(),
            connection_id: conn.id,
            resolved_host: "prod.example.com".to_owned(),
            resolved_username: Some("alice".to_owned()),
        };
        (state, conn, target)
    }

    #[cfg(unix)]
    #[test]
    fn resolve_reconnect_askpass_enforces_lock_vault_host_user_and_approval() {
        let (mut state, conn, target) = reconnect_fixture();

        // Key/agent-shaped connection (no secret ref): re-resolution is a
        // clean Ok(None) with no askpass handoff minted.
        assert_eq!(state.resolve_reconnect_askpass(&target), Ok(None));

        // Locked vault: refused with the unlock guidance, before anything else.
        state.locked = true;
        assert_eq!(
            state.resolve_reconnect_askpass(&target),
            Err("vault is locked — unlock Pylora to reuse credentials".to_owned())
        );
        state.locked = false;

        // A session minted under another vault root is never honored here.
        let mut other_vault = target.clone();
        other_vault.vault_root = PathBuf::from("/tmp/some-other-vault");
        assert_eq!(
            state.resolve_reconnect_askpass(&other_vault),
            Err("active vault changed".to_owned())
        );

        // Host or user drift since launch refuses the reconnect.
        let mut other_host = target.clone();
        other_host.resolved_host = "evil.example.com".to_owned();
        assert_eq!(
            state.resolve_reconnect_askpass(&other_host),
            Err("connection host or user changed since launch".to_owned())
        );
        let mut other_user = target.clone();
        other_user.resolved_username = Some("bob".to_owned());
        assert_eq!(
            state.resolve_reconnect_askpass(&other_user),
            Err("connection host or user changed since launch".to_owned())
        );

        // Shared-vault secret-host approval is re-enforced on reconnect: an
        // unapproved (secret_ref, host) pair is refused before any secret
        // resolution happens.
        state.git_remote_url = Some("https://example.com/team-vault.git".to_owned());
        for stored in &mut state.connections {
            if stored.id == conn.id {
                stored.secret_ref = Some(SecretRef::Keychain("pylora/reconnect".to_owned()));
            }
        }
        let error = state
            .resolve_reconnect_askpass(&target)
            .expect_err("unapproved secret host must be refused");
        assert!(
            error.contains("not approved for host 'prod.example.com'"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn launch_with_options_reuses_live_session_unless_forced_new() {
        use pylora_launcher::{SessionClient, SessionState};

        let (mut state, conn, target) = reconnect_fixture();
        let broker = Arc::new(SessionBroker::new(Arc::new(|_| Ok(None))).expect("session broker"));
        let pending = broker
            .register_session(target, TerminalKind::Ghostty, conn.name.clone())
            .expect("register session");
        let client =
            SessionClient::connect_from_handoff(&pending.handoff_path).expect("broker client");
        client.notify_state(SessionState::Running);
        state.session_broker = Some(Arc::clone(&broker));

        // Plain launch focuses the live session; nothing new is spawned.
        state.launch_with_options(conn.id, false);
        assert_eq!(state.status.tone, Tone::Success);
        assert!(
            state.status.text.contains("Focused existing session"),
            "{}",
            state.status.text
        );

        // While waiting at the reconnect prompt, a plain launch reconnects
        // the existing tab in place instead.
        client.notify_state(SessionState::Waiting);
        let wake = client.wake_flag();
        let mut reconnected = false;
        for _ in 0..200 {
            state.launch_with_options(conn.id, false);
            if state.status.text.contains("Reconnecting existing session") {
                reconnected = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(reconnected, "{}", state.status.text);
        // The broker's RECONNECT line reaches the client's reader thread
        // asynchronously, so poll the wake flag with a bounded deadline
        // instead of asserting it was set synchronously.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !wake.load(std::sync::atomic::Ordering::SeqCst)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            wake.load(std::sync::atomic::Ordering::SeqCst),
            "RECONNECT must set the client's wake flag"
        );

        // force_new bypasses reuse entirely: preparation runs and fails on
        // the deliberately unresolvable var:// secret instead of focusing.
        for stored in &mut state.connections {
            if stored.id == conn.id {
                stored.secret_ref = Some(SecretRef::Variable("missing".to_owned()));
            }
        }
        state.launch_with_options(conn.id, true);
        assert_eq!(state.status.tone, Tone::Error);
        assert!(
            state.status.text.contains("cannot resolve the var secret"),
            "{}",
            state.status.text
        );
        assert!(!state.status.text.contains("existing session"));
    }

    #[test]
    fn shared_vault_unapproved_secret_launch_blocked_until_approved() {
        let mut state = state();
        state.git_remote_url = Some("https://example.com/team-infra.git".to_owned());
        let id = connection(&state, "prod-bastion-1").id;
        for conn in &mut state.connections {
            if conn.id == id {
                conn.secret_ref = Some(SecretRef::Variable("prod.password".to_owned()));
                conn.host = "{{ var.target_host }}".to_owned();
            }
        }
        // Local bindings resolve both templates to concrete values: the
        // approval gate must be checked against those, never the raw
        // `var://` URI or the `{{ ... }}` host template.
        state.overlay.vault_vars.insert(
            "prod.password".to_owned(),
            "op://Personal/Prod/password".to_owned(),
        );
        state
            .overlay
            .vault_vars
            .insert("target_host".to_owned(), "resolved.example.com".to_owned());

        // Unapproved: refused before any secret resolution, naming the
        // resolved reference and resolved host it would have been sent to.
        state.launch(id);
        assert_eq!(state.status.tone, Tone::Error);
        assert!(
            state.status.text.contains(
                "Shared vault secret 'op://Personal/Prod/password' is not approved for host 'resolved.example.com'"
            ),
            "{}",
            state.status.text
        );

        // Approving the unresolved `var://` URI or the host template, or a
        // different host, does not authorize this launch.
        for (secret_ref, host) in [
            ("var://prod.password", "resolved.example.com"),
            ("op://Personal/Prod/password", "{{ var.target_host }}"),
            ("op://Personal/Prod/password", "other.example.com"),
            ("var://prod.password", "other.example.com"),
        ] {
            state.approve_secret_for_host(secret_ref, host);
            state.launch(id);
            assert!(
                state.status.text.contains("not approved for host"),
                "{secret_ref}@{host}: {}",
                state.status.text
            );
        }

        // Approving the exact resolved (secret_ref, host) pair opens the
        // gate: the launch now reaches secret resolution (which fails here
        // because no `op` item resolves in tests, without spawning a
        // client).
        state.approve_secret_for_host("op://Personal/Prod/password", "resolved.example.com");
        assert!(
            state
                .is_secret_approved_for_host("op://Personal/Prod/password", "resolved.example.com")
        );
        state.launch(id);
        assert!(
            !state.status.text.contains("not approved"),
            "{}",
            state.status.text
        );
        assert!(
            state.status.text.contains("cannot resolve the var secret"),
            "{}",
            state.status.text
        );
    }

    #[test]
    fn saving_a_connection_does_not_silently_approve_secret() {
        let temp = TempDir::new("approve-on-save");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root, store);
        state.git_remote_url = Some("https://example.com/team-infra.git".to_owned());

        let mut conn = connection(&state, "prod-bastion-1").clone();
        conn.secret_ref = Some(SecretRef::Variable("prod.password".to_owned()));
        conn.host = "{{ var.target_host }}".to_owned();
        state.overlay.vault_vars.insert(
            "prod.password".to_owned(),
            "op://Personal/Prod/password".to_owned(),
        );
        state
            .overlay
            .vault_vars
            .insert("target_host".to_owned(), "resolved.example.com".to_owned());
        assert!(
            !state
                .is_secret_approved_for_host("op://Personal/Prod/password", "resolved.example.com"),
            "not approved before the local save"
        );
        state.save_connection_entry(&conn).expect("save connection");
        // Saving must NOT silently approve the resolved (secret, host) pair:
        // approval requires an explicit, reviewed confirmation.
        assert!(
            !state
                .is_secret_approved_for_host("op://Personal/Prod/password", "resolved.example.com"),
            "saving a connection does not silently approve its secret for its host"
        );
        // Launch remains blocked until explicit approval. (Saving reloads
        // Git state from the temp repo, which has no remote, so restore the
        // remote-backed setup before exercising the launch gate.)
        state.git_remote_url = Some("https://example.com/team-infra.git".to_owned());
        state.launch(conn.id);
        assert!(
            state.status.text.contains("not approved for host"),
            "launch blocked until explicit approval: {}",
            state.status.text
        );
        state.approve_secret_for_host("op://Personal/Prod/password", "resolved.example.com");
        assert!(
            state
                .is_secret_approved_for_host("op://Personal/Prod/password", "resolved.example.com"),
            "explicit approval records the resolved (secret_ref, host)"
        );
        state.launch(conn.id);
        assert!(
            !state.status.text.contains("not approved"),
            "launch gate opens after explicit approval: {}",
            state.status.text
        );
        assert!(
            !state.is_secret_approved_for_host("var://prod.password", "resolved.example.com"),
            "the unresolved var:// URI is never approved"
        );
        assert!(
            !state.is_secret_approved_for_host(
                "op://Personal/Prod/password",
                "{{ var.target_host }}"
            ),
            "the unresolved host template is never approved"
        );
    }

    #[test]
    fn shared_identity_secret_ref_username_and_key_are_rejected_at_launch() {
        let mut state = state();
        let identity_id = Uuid::new_v4();
        let mut conn = connection(&state, "prod-bastion-1").clone();
        conn.auth_method = Some(AuthMethod::SharedIdentity);
        conn.identity_id = Some(identity_id);

        state.identities = vec![IdentityEntry {
            id: identity_id,
            name: "team-admin".to_owned(),
            auth_method: pylora_core::IdentityAuthMethod::Password,
            share_bindings: true,
            username: Some(FieldValue::SecretRef(SecretRef::OnePassword(
                "acme-infra/team-admin/username".to_owned(),
            ))),
            secret_ref: None,
            identity_file: Some(FieldValue::Text("~/.ssh/id_team".to_owned())),
            custom_fields: BTreeMap::new(),
        }];
        let error = state
            .effective_connection(&conn)
            .expect_err("secret username");
        assert!(
            error.contains("refusing to resolve secrets into username") && error.contains("argv"),
            "{error}"
        );

        state.identities[0].username = Some(FieldValue::Text("deploy".to_owned()));
        state.identities[0].identity_file = Some(FieldValue::SecretRef(SecretRef::OnePassword(
            "acme-infra/team-admin/key".to_owned(),
        )));
        let error = state.effective_connection(&conn).expect_err("secret key");
        assert!(
            error.contains("refusing to resolve secrets into identity_file")
                && error.contains("argv"),
            "{error}"
        );
    }

    #[test]
    fn shared_identity_local_overlay_secret_overrides_connection_secret() {
        let mut state = state();
        let identity_id = Uuid::new_v4();
        state.identities = vec![IdentityEntry {
            id: identity_id,
            name: "team-admin".to_owned(),
            auth_method: pylora_core::IdentityAuthMethod::Password,
            share_bindings: true,
            username: Some(FieldValue::Text("deploy".to_owned())),
            secret_ref: Some(SecretRef::SshAgent("pylora/team-admin".to_owned())),
            identity_file: None,
            custom_fields: BTreeMap::new(),
        }];
        state.overlay.identity_overrides.insert(
            identity_id,
            IdentityLocalOverride {
                linked_personal_identity_id: None,
                username: None,
                secret_ref: Some(SecretRef::Keychain("pylora/bob-local".to_owned())),
                identity_file: None,
                custom_fields: BTreeMap::new(),
            },
        );
        let mut conn = connection(&state, "prod-bastion-1").clone();
        conn.auth_method = Some(AuthMethod::SharedIdentity);
        conn.identity_id = Some(identity_id);
        conn.secret_ref = Some(SecretRef::SshAgent("pylora/vault-authored".to_owned()));

        let effective = state.effective_connection(&conn).expect("effective");
        assert_eq!(
            effective
                .secret_ref
                .as_ref()
                .map(SecretRef::as_uri)
                .as_deref(),
            Some("keychain://pylora/bob-local"),
            "the locally bound identity secret wins over the connection-level one"
        );
    }

    #[test]
    fn shared_folder_default_cannot_supply_var_secret() {
        let mut state = state();
        let mut conn = connection(&state, "prod-bastion-1").clone();
        conn.secret_ref = Some(SecretRef::Variable("prod.password".to_owned()));
        let folder_id = conn.folder_id.expect("folder");
        for folder in &mut state.folders {
            if folder.id == folder_id {
                folder.defaults.insert(
                    "prod.password".to_owned(),
                    "op://Team/shared/password".to_owned(),
                );
            }
        }

        // The shared default *is* visible to ordinary template resolution
        // (it may name a host), but it must never supply a `var://` secret.
        assert_eq!(
            state.variable_layers(&conn).get("prod.password"),
            Some("op://Team/shared/password")
        );
        let error = state
            .resolve_launch_secret(&conn)
            .expect_err("shared default must not supply a var secret");
        assert!(error.contains("no local variable is bound"), "{error}");
        let error = state
            .resolve_secret_ref(&conn, conn.secret_ref.as_ref().expect("var ref"))
            .expect_err("shared default must not resolve for approval");
        assert!(error.contains("no local variable is bound"), "{error}");

        // This user's local binding *can* supply it, and resolves to the
        // concrete provider reference.
        state.overlay.vault_vars.insert(
            "prod.password".to_owned(),
            "op://Personal/prod/password".to_owned(),
        );
        assert_eq!(
            state
                .resolve_secret_ref(&conn, conn.secret_ref.as_ref().expect("var ref"))
                .expect("local binding resolves"),
            SecretRef::OnePassword("Personal/prod/password".to_owned())
        );
    }

    #[test]
    fn effective_connection_maps_every_identity_auth_method() {
        for (identity_method, expected) in [
            (IdentityAuthMethod::SshKey, AuthMethod::SshKey),
            (IdentityAuthMethod::Password, AuthMethod::Password),
            (IdentityAuthMethod::SshAgent, AuthMethod::SshAgent),
        ] {
            let mut state = state();
            let identity_id = Uuid::new_v4();
            state.identities = vec![IdentityEntry {
                id: identity_id,
                name: "team-admin".to_owned(),
                auth_method: identity_method,
                share_bindings: true,
                username: Some(FieldValue::Text("deploy".to_owned())),
                secret_ref: None,
                identity_file: None,
                custom_fields: BTreeMap::new(),
            }];
            let mut conn = connection(&state, "prod-bastion-1").clone();
            conn.auth_method = Some(AuthMethod::SharedIdentity);
            conn.identity_id = Some(identity_id);
            conn.username = None;
            conn.secret_ref = None;
            conn.identity_file = None;

            let effective = state.effective_connection(&conn).expect("effective");
            assert_eq!(
                effective.auth_method,
                Some(expected),
                "{identity_method:?} must map to {expected:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn ssh_askpass_expectation_uses_resolved_values_and_auth_method() {
        let state = state();
        let layers = VariableLayers {
            local_connection_overrides: BTreeMap::from([
                ("host".to_owned(), "resolved.example.com".to_owned()),
                ("user".to_owned(), "alice".to_owned()),
                ("key".to_owned(), "/home/alice/.ssh/id_x".to_owned()),
            ]),
            ..VariableLayers::default()
        };
        let base = connection(&state, "prod-bastion-1").clone();

        // Explicit SshKey: key passphrase for the resolved key path.
        let mut conn = base.clone();
        conn.auth_method = Some(AuthMethod::SshKey);
        conn.identity_file = Some("{{ var.key }}".to_owned());
        assert_eq!(
            AppState::ssh_askpass_expectation(&conn, &layers).expect("expectation"),
            AskpassExpectation::KeyPassphrase {
                key_path: Some("/home/alice/.ssh/id_x".to_owned()),
            }
        );

        // No explicit auth method but an identity file: also key passphrase.
        let mut conn = base.clone();
        conn.auth_method = None;
        conn.identity_file = Some("{{ var.key }}".to_owned());
        assert_eq!(
            AppState::ssh_askpass_expectation(&conn, &layers).expect("expectation"),
            AskpassExpectation::KeyPassphrase {
                key_path: Some("/home/alice/.ssh/id_x".to_owned()),
            }
        );

        // Password auth: target host password with resolved host/user.
        let mut conn = base.clone();
        conn.auth_method = Some(AuthMethod::Password);
        conn.identity_file = Some("{{ var.key }}".to_owned());
        conn.host = "{{ var.host }}".to_owned();
        conn.username = Some("{{ var.user }}".to_owned());
        assert_eq!(
            AppState::ssh_askpass_expectation(&conn, &layers).expect("expectation"),
            AskpassExpectation::TargetPassword {
                host: "resolved.example.com".to_owned(),
                username: Some("alice".to_owned()),
            }
        );

        // No auth method and no identity file: target host password.
        let mut conn = base;
        conn.auth_method = None;
        conn.identity_file = None;
        conn.host = "{{ var.host }}".to_owned();
        conn.username = Some("{{ var.user }}".to_owned());
        assert_eq!(
            AppState::ssh_askpass_expectation(&conn, &layers).expect("expectation"),
            AskpassExpectation::TargetPassword {
                host: "resolved.example.com".to_owned(),
                username: Some("alice".to_owned()),
            }
        );
    }

    #[test]
    fn vault_git_sync_settings_persist_commit_and_reload() {
        let temp = TempDir::new("vault-git-sync");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        assert_eq!(state.manifest.git_sync_mode, GitSyncMode::Instant);
        assert_eq!(state.manifest.git_auto_pull_mins, 5);
        let history_before = state.git_history.len();

        state
            .update_vault_git_sync(Some(GitSyncMode::Manual), Some(15))
            .expect("update git sync");
        assert_eq!(state.manifest.git_sync_mode, GitSyncMode::Manual);
        assert_eq!(state.manifest.git_auto_pull_mins, 15);
        let on_disk = std::fs::read_to_string(vault_root.join("vault.json")).expect("manifest");
        assert!(
            on_disk.contains("\"git_sync_mode\": \"manual\""),
            "{on_disk}"
        );
        assert!(on_disk.contains("\"git_auto_pull_mins\": 15"), "{on_disk}");
        assert!(
            state.git_history.len() > history_before,
            "committed locally"
        );
        assert!(
            state.git_status.is_empty(),
            "clean after commit: {:?}",
            state.git_status
        );

        let reloaded = AppState::load_from_paths(vault_root, store);
        assert_eq!(reloaded.manifest.git_sync_mode, GitSyncMode::Manual);
        assert_eq!(reloaded.manifest.git_auto_pull_mins, 15);
    }

    #[test]
    fn vault_git_auth_is_local_only_and_resolves_personal_identity() {
        let temp = TempDir::new("vault-git-auth");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        let history_before = state.git_history.len();

        let personal = IdentityEntry {
            id: Uuid::from_u128(0xa17),
            name: "work".to_owned(),
            auth_method: IdentityAuthMethod::SshKey,
            share_bindings: false,
            username: None,
            secret_ref: None,
            identity_file: Some(FieldValue::Text("/keys/personal_id".to_owned())),
            custom_fields: BTreeMap::new(),
        };
        state.personal_identities = vec![personal.clone()];
        state
            .set_vault_git_auth(GitAuthConfig::SshKey {
                identity_file: Some("/keys/direct_id".to_owned()),
                personal_identity_id: Some(personal.id),
                ssh_agent_ref: None,
            })
            .expect("set git auth");
        // Personal identity wins over the direct path.
        assert_eq!(
            state.git_ssh_auth().and_then(|auth| auth.identity_file),
            Some(PathBuf::from("/keys/personal_id"))
        );
        // Nothing Git-tracked changed: overlay is outside the vault.
        assert_eq!(state.git_history.len(), history_before);
        state.refresh_git();
        assert!(state.git_status.is_empty(), "{:?}", state.git_status);
        let manifest = std::fs::read_to_string(vault_root.join("vault.json")).expect("manifest");
        assert!(!manifest.contains("personal_id"), "{manifest}");

        let reloaded = AppState::load_from_paths(vault_root, store);
        assert_eq!(reloaded.overlay.git_auth, state.overlay.git_auth);
    }

    #[test]
    fn remove_and_connect_git_remote_and_locked_rejection() {
        let temp = TempDir::new("vault-git-remote");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        let bare = temp.join("bare.git");
        git_cli(
            &temp.path,
            &["init", "--bare", bare.to_str().expect("bare")],
        );
        let bare_url = bare.to_str().expect("bare url").to_owned();

        state
            .connect_git_remote(&bare_url, true)
            .expect("connect+push");
        assert_eq!(state.git_remote_url.as_deref(), Some(bare_url.as_str()));
        let refs = git_cli(&bare, &["show-ref"]);
        assert!(refs.contains("refs/heads/main"), "{refs}");

        state.remove_git_remote().expect("remove remote");
        assert_eq!(state.git_remote_url, None);

        state.locked = true;
        assert!(
            state
                .remove_git_remote()
                .expect_err("locked")
                .contains("locked")
        );
        assert!(
            state
                .update_vault_git_sync(Some(GitSyncMode::Manual), None)
                .expect_err("locked")
                .contains("locked")
        );
        assert!(
            state
                .connect_git_remote(&bare_url, false)
                .expect_err("locked")
                .contains("locked")
        );
    }

    #[test]
    fn test_git_remote_against_empty_local_repo_and_redaction() {
        let temp = TempDir::new("vault-git-test");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let state = AppState::load_from_paths(vault_root, store);
        let bare = temp.join("empty.git");
        git_cli(
            &temp.path,
            &["init", "--bare", bare.to_str().expect("bare")],
        );

        let ok = state.test_git_remote(bare.to_str().expect("url"), None, None);
        assert!(ok.ok, "{}", ok.message);

        let bad = state.test_git_remote("ext::sh -c id", None, None);
        assert!(!bad.ok);
        let cred = state.test_git_remote("https://example.com/r.git?token=hunter2", None, None);
        assert!(!cred.ok);
        assert!(!cred.message.contains("hunter2"), "{}", cred.message);
        assert!(!state.test_git_remote("", None, None).ok);
    }

    #[test]
    fn locked_vault_blocks_git_sync_remote_commit_approval_selection_and_history() {
        let mut state = state();
        state.git_remote_url = Some("https://example.com/team-infra.git".to_owned());
        let first = state.connections[0].id;
        let second = state.connections[1].id;
        state.select_connection(first);
        assert_eq!(state.selected, Some(first));
        state.connection_git_history.push(CommitSummary {
            hash: "stale".to_owned(),
            author: "mallory".to_owned(),
            timestamp: "now".to_owned(),
            subject: "stale".to_owned(),
        });

        state.locked = true;

        let error = state.begin_git_sync("pull").expect_err("locked sync");
        assert!(error.contains("locked"), "{error}");

        let error = state
            .set_git_remote_url("https://example.com/other.git")
            .expect_err("locked remote");
        assert!(error.contains("locked"), "{error}");
        assert_eq!(
            state.git_remote_url.as_deref(),
            Some("https://example.com/team-infra.git"),
            "locked vault keeps its previous remote"
        );

        let error = state.git_commit_all_with(None).expect_err("locked commit");
        assert!(error.contains("locked"), "{error}");

        state.approve_secret_for_host("op://Personal/Prod/password", "host.example.com");
        assert!(
            state.status.text.contains("locked"),
            "{}",
            state.status.text
        );
        assert!(
            !state.is_secret_approved_for_host("op://Personal/Prod/password", "host.example.com"),
            "nothing is approved while locked"
        );

        state.select_connection(second);
        assert_eq!(
            state.selected,
            Some(first),
            "selection is ignored while locked"
        );

        state.refresh_selected_connection_git();
        assert!(
            state.connection_git_history.is_empty(),
            "per-connection Git history is cleared while locked"
        );
    }

    #[test]
    fn finish_ssh_probe_obsolete_result_does_not_clobber_newer_probe() {
        let temp = TempDir::new("probe-obsolete");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store);
        let bastion = state
            .connections
            .iter()
            .find(|conn| conn.name == "prod-bastion-1")
            .expect("prod-bastion-1")
            .clone();
        state.select_connection(bastion.id);
        assert!(state.begin_ssh_probe().is_some());

        // A newer probe (for another connection) is now in flight.
        let other = state
            .connections
            .iter()
            .find(|conn| conn.name == "staging-web")
            .expect("staging-web")
            .clone();
        let root = state.vault_root.clone();
        state.probing_connection_id = Some(other.id);
        state.probing_target = Some((root.clone(), other.id, "staging.example.com".to_owned()));
        let history_before = state.git_history.len();

        // The obsolete probe finishes last: discarded, newer probe intact.
        state.finish_ssh_probe(
            bastion.id,
            Ok(SshProbeResult {
                host: "bastion1.acme.internal".to_owned(),
                port: 22,
                profile: security_profiles()[1].clone(),
                warnings: Vec::new(),
            }),
        );
        assert_eq!(state.probing_connection_id, Some(other.id));
        assert_eq!(
            state.probing_target,
            Some((root, other.id, "staging.example.com".to_owned()))
        );
        assert!(
            state.status.text.contains("discarded"),
            "{}",
            state.status.text
        );
        assert_eq!(state.git_history.len(), history_before);

        // An obsolete failure likewise preserves the in-flight probe.
        state.finish_ssh_probe(
            bastion.id,
            Err(CoreError::Adapter("late failure".to_owned())),
        );
        assert_eq!(state.probing_connection_id, Some(other.id));
        assert!(state.probing_target.is_some());
    }

    #[test]
    fn corrupt_vault_registry_fails_closed_on_reload() {
        let temp = TempDir::new("registry-corrupt");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root, store.clone());
        let path = vault_registry_path(&store, state.active_vault.id, None).expect("registry path");
        assert!(path.is_file(), "the pin is persisted on first load");

        std::fs::write(&path, "{ not json").expect("corrupt registry");
        state.vault_registry = None;
        let error = state
            .verify_vault_registry(state.active_vault.id, false)
            .expect_err("corrupt registry must fail closed");
        assert!(error.contains("cannot load vault registry"), "{error}");
        assert!(
            state.vault_registry.is_none(),
            "no empty registry is substituted for a corrupt one"
        );

        // The reload path surfaces the same failure instead of proceeding.
        let error = state.reload_catalog().expect_err("reload must fail closed");
        assert!(error.contains("cannot load vault registry"), "{error}");
    }

    #[test]
    fn var_resolving_to_ssh_agent_returns_none() {
        let mut state = state();
        let mut conn = connection(&state, "prod-bastion-1").clone();
        conn.secret_ref = Some(SecretRef::Variable("prod.password".to_owned()));
        state.overlay.vault_vars.insert(
            "prod.password".to_owned(),
            "ssh-agent://pylora/team-admin".to_owned(),
        );

        assert!(
            state
                .resolve_variable_secret(&conn, "prod.password")
                .expect("ssh-agent var")
                .is_none()
        );
        assert!(
            state
                .resolve_launch_secret(&conn)
                .expect("launch secret")
                .is_none()
        );
    }

    #[test]
    fn locked_vault_blocks_git_inspect_and_logs_and_starts_empty() {
        let temp = TempDir::new("locked-gates");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        assert!(
            !state.git_history.is_empty(),
            "plaintext vault loads Git history"
        );

        type_encryption(
            &mut state,
            EncryptionField::Password,
            "correct horse battery",
        );
        type_encryption(
            &mut state,
            EncryptionField::Confirm,
            "correct horse battery",
        );
        state.submit_vault_encryption();
        assert!(state.vault_encrypted && !state.locked);

        state.lock_vault();
        assert!(state.locked);
        assert!(state.git_history.is_empty());
        assert!(state.git_status.is_empty());
        assert!(state.sessions.is_empty());
        assert!(state.git_remote_url.is_none());

        // A freshly opened locked vault also starts with no Git/session data.
        let reloaded = AppState::load_from_paths(vault_root.clone(), store.clone());
        assert!(reloaded.locked);
        assert!(reloaded.git_history.is_empty());
        assert!(reloaded.git_status.is_empty());
        assert!(reloaded.sessions.is_empty());
        assert!(reloaded.git_remote_url.is_none());

        // Git refresh on a locked vault clears stale rows and refuses.
        state.git_history.push(CommitSummary {
            hash: "deadbeef".to_owned(),
            author: "mallory".to_owned(),
            timestamp: "now".to_owned(),
            subject: "stale".to_owned(),
        });
        state.expanded_commit_files.push("stale".to_owned());
        state.git_refresh();
        assert!(state.git_history.is_empty() && state.expanded_commit_files.is_empty());
        assert!(
            state.status.text.contains("locked"),
            "{}",
            state.status.text
        );

        state.toggle_inspect_commit("deadbeef".to_owned());
        assert!(
            state.status.text.contains("locked"),
            "{}",
            state.status.text
        );
        assert!(state.expanded_commit_hash.is_none());

        state.open_session_log(Path::new("/logs/session.log"));
        assert!(
            state.status.text.contains("locked"),
            "{}",
            state.status.text
        );

        state.open_logs_folder(None);
        assert!(
            state.status.text.contains("locked"),
            "{}",
            state.status.text
        );
    }

    #[test]
    fn display_arg_single_quotes_shell_metacharacters() {
        assert_eq!(display_arg("$(id)"), "'$(id)'");
        assert_eq!(display_arg("`id`"), "'`id`'");
        assert_eq!(display_arg("a;b"), "'a;b'");
        assert_eq!(display_arg("a|b"), "'a|b'");
        assert_eq!(display_arg("a b"), "'a b'");
        assert_eq!(display_arg("it's"), "'it'\\''s'");
        assert_eq!(display_arg(""), "''");
        assert_eq!(
            display_arg("alice@host-1.example.com:22"),
            "alice@host-1.example.com:22"
        );
        assert_eq!(
            display_arg("StrictHostKeyChecking=yes"),
            "StrictHostKeyChecking=yes"
        );
    }

    #[test]
    fn finish_ssh_probe_discards_results_when_host_or_vault_changed() {
        let temp = TempDir::new("probe-race");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store);
        let bastion = state
            .connections
            .iter()
            .find(|conn| conn.name == "prod-bastion-1")
            .expect("prod-bastion-1")
            .clone();
        state.select_connection(bastion.id);
        let modern = security_profiles()[1].clone();

        // Host changed while the probe was in flight: result is discarded.
        assert!(state.begin_ssh_probe().is_some());
        let history_before = state.git_history.len();
        for conn in &mut state.connections {
            if conn.id == bastion.id {
                conn.host = "other.example.com".to_owned();
            }
        }
        state.finish_ssh_probe(
            bastion.id,
            Ok(SshProbeResult {
                host: "bastion1.acme.internal".to_owned(),
                port: 22,
                profile: modern.clone(),
                warnings: Vec::new(),
            }),
        );
        assert_eq!(state.probing_connection_id, None);
        assert!(state.probing_target.is_none());
        assert!(
            state.status.text.contains("discarded"),
            "{}",
            state.status.text
        );
        let saved = state
            .connections
            .iter()
            .find(|conn| conn.id == bastion.id)
            .expect("saved");
        assert!(
            !saved.extra.contains_key("ssh_security_tier"),
            "stale probe not persisted"
        );
        assert_eq!(state.git_history.len(), history_before);

        // Vault changed while probing: result is discarded too.
        assert!(state.begin_ssh_probe().is_some());
        state.vault_root = temp.join("elsewhere");
        state.finish_ssh_probe(
            bastion.id,
            Ok(SshProbeResult {
                host: "other.example.com".to_owned(),
                port: 22,
                profile: modern,
                warnings: Vec::new(),
            }),
        );
        assert!(
            state.status.text.contains("discarded"),
            "{}",
            state.status.text
        );
        assert_eq!(state.git_history.len(), history_before);
        state.vault_root = vault_root;
    }

    #[test]
    fn vault_registry_rejects_silent_encryption_downgrade_on_reload() {
        let temp = TempDir::new("registry-downgrade");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store);
        type_encryption(
            &mut state,
            EncryptionField::Password,
            "correct horse battery",
        );
        type_encryption(
            &mut state,
            EncryptionField::Confirm,
            "correct horse battery",
        );
        state.submit_vault_encryption();
        assert!(state.vault_encrypted);

        // A shared commit fully reverts the encryption upgrade: manifest
        // flips back to plaintext and the encrypted artifacts disappear
        // (so the vault crate's own open-time downgrade guard sees a clean
        // plaintext vault). The local registry pin must still reject it.
        let manifest_path = vault_root.join("vault.json");
        let manifest = std::fs::read_to_string(&manifest_path).expect("manifest");
        let downgraded = manifest.replace("\"encrypted\": true", "\"encrypted\": false");
        assert_ne!(downgraded, manifest, "manifest carries encrypted=true");
        std::fs::write(&manifest_path, downgraded).expect("tamper manifest");
        let _ = std::fs::remove_file(vault_root.join("vault.key.json"));
        for dir in ["folders", "connections", "identities"] {
            if let Ok(entries) = std::fs::read_dir(vault_root.join(dir)) {
                for entry in entries.flatten() {
                    if entry.path().extension().is_some_and(|ext| ext == "enc") {
                        let _ = std::fs::remove_file(entry.path());
                    }
                }
            }
        }

        let error = state
            .reload_catalog()
            .expect_err("downgrade must be rejected");
        assert!(error.contains("registry"), "{error}");
        assert!(error.to_lowercase().contains("downgrade"), "{error}");
    }

    #[test]
    fn shared_identity_save_clears_stale_overlay_bindings_but_keeps_link() {
        let mut state = state();
        let identity_id = Uuid::new_v4();
        let personal_id = Uuid::new_v4();
        state.overlay.identity_overrides.insert(
            identity_id,
            IdentityLocalOverride {
                linked_personal_identity_id: Some(personal_id),
                username: Some(FieldValue::Text("stale-user".to_owned())),
                secret_ref: Some(SecretRef::SshAgent("pylora/stale".to_owned())),
                identity_file: Some(FieldValue::Text("~/.ssh/stale".to_owned())),
                custom_fields: BTreeMap::new(),
            },
        );
        let identity = IdentityEntry {
            id: identity_id,
            name: "team-admin".to_owned(),
            auth_method: pylora_core::IdentityAuthMethod::Password,
            share_bindings: true,
            username: Some(FieldValue::Text("deploy".to_owned())),
            secret_ref: None,
            identity_file: None,
            custom_fields: BTreeMap::new(),
        };
        // The in-memory demo state has no overlay store to persist to; the
        // clearing itself happens before that write is attempted.
        let _ = state.persist_identity_bindings(&identity, false);
        let local = state
            .overlay
            .identity_overrides
            .get(&identity_id)
            .expect("entry kept for link");
        assert!(
            local.username.is_none() && local.secret_ref.is_none() && local.identity_file.is_none()
        );
        assert_eq!(local.linked_personal_identity_id, Some(personal_id));
    }

    #[test]
    fn refresh_discovered_replaces_stale_discovery_results() {
        let mut state = state();
        state.discovered = vec![DiscoveredDevice {
            id: "ssh-config:pylora-refresh-sentinel".to_owned(),
            label: "pylora-refresh-sentinel".to_owned(),
            protocol: ProtocolKind::Ssh,
            endpoint: "sentinel.example.com".to_owned(),
            source: "ssh-config".to_owned(),
        }];
        state.selected_discovered = Some("ssh-config:pylora-refresh-sentinel".to_owned());
        state.discovery_error = Some("stale discovery error".to_owned());

        state.refresh_discovered();

        // Whatever the host's real ~/.ssh/config holds, the sentinel and
        // the stale error are gone and the result matches a fresh scan.
        let (expected_devices, expected_error) = match SshConfigDiscovery::new().discover() {
            Ok(devices) => (devices, None),
            Err(error) => (Vec::new(), Some(error.to_string())),
        };
        assert_eq!(state.discovered, expected_devices);
        assert_eq!(state.discovery_error, expected_error);
        assert!(
            state.selected_discovered.is_none(),
            "a selection the fresh scan no longer returns must be cleared"
        );
    }

    #[test]
    fn locked_vault_retains_structure_counts_until_unlocked() {
        let temp = TempDir::new("locked-counts");
        let (vault_root, store, password) = encrypted_vault(&temp);
        let mut state = AppState::load_from_paths(vault_root.clone(), store);
        assert!(state.locked);
        assert_eq!(state.locked_folder_count, 0);
        assert_eq!(state.locked_connection_count, 1);

        state
            .unlock_with_password(SecretString::from(password.expose_secret()))
            .expect("unlock");
        assert!(!state.locked);
        assert_eq!(state.locked_folder_count, 0);
        assert_eq!(state.locked_connection_count, 0);

        state
            .create_folder_entry("rack-a", None)
            .expect("create folder");
        state.lock_vault();
        assert!(state.locked);
        assert_eq!(state.locked_folder_count, 1);
        assert_eq!(state.locked_connection_count, 1);
    }

    #[test]
    fn bulk_connection_actions_commit_once_and_clean_overrides() {
        let temp = TempDir::new("bulk-actions");
        let vault_root = temp.join("vault");
        let mut state =
            AppState::load_from_paths(vault_root.clone(), OverlayStore::new(temp.join("overlays")));
        let bastion = connection(&state, "prod-bastion-1").clone();
        let database = connection(&state, "prod-db-primary").clone();
        let lab = folder_id(&state, "Lab");
        let ids = vec![bastion.id, database.id];

        assert_eq!(
            state.bulk_move_connections(&ids, Some(lab)).expect("move"),
            2
        );
        assert_eq!(
            state
                .connections
                .iter()
                .filter(|conn| ids.contains(&conn.id))
                .map(|conn| conn.folder_id)
                .collect::<Vec<_>>(),
            vec![Some(lab), Some(lab)]
        );
        assert_eq!(state.git_history[0].subject, "vault: move 2 connection(s)");

        assert_eq!(
            state
                .bulk_tag_connections(&ids, &["bulk".to_owned()], &["prod".to_owned()])
                .expect("tag"),
            2
        );
        for conn in state
            .connections
            .iter()
            .filter(|conn| ids.contains(&conn.id))
        {
            assert!(!conn.tags.iter().any(|tag| tag == "prod"));
            assert!(conn.tags.iter().any(|tag| tag == "bulk"));
        }
        assert_eq!(
            state.git_history[0].subject,
            "vault: update tags on 2 connection(s)"
        );

        assert_eq!(state.bulk_delete_connections(&ids).expect("bulk delete"), 2);
        assert!(
            !state.connections.iter().any(|conn| ids.contains(&conn.id)),
            "targets removed"
        );
        assert!(
            !state
                .overlay
                .connection_overrides
                .contains_key(&database.id),
            "local override for a deleted connection is dropped"
        );
        assert_eq!(
            state.git_history[0].subject,
            "vault: remove 2 connection(s)"
        );
        assert!(state.bulk_delete_connections(&[]).is_err());
    }

    #[test]
    fn approving_connection_command_unlocks_ssh_and_persists_local_approval() {
        let temp = TempDir::new("approve-command");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        let mut conn = connection(&state, "prod-bastion-1").clone();
        conn.proxy_command = Some("nc %h %p".to_owned());
        conn.init_script = Some("tmux attach || tmux".to_owned());
        state
            .persist_connection(&conn, "vault: add trusted commands")
            .expect("persist commands");
        let stored = connection(&state, "prod-bastion-1").clone();
        assert!(matches!(
            state.build_launch_spec(&stored),
            Err(CoreError::UntrustedCommandRequired { .. })
        ));

        let digest = state
            .command_approval_preview(&stored)
            .and_then(|preview| preview.command_approval_digest)
            .expect("approval digest");
        state
            .approve_connection_command(stored.id, &digest)
            .expect("approve command");
        assert!(
            state.build_launch_spec(&stored).is_ok(),
            "{}",
            state.status.text
        );

        let reloaded = AppState::load_from_paths(vault_root, store);
        let stored = connection(&reloaded, "prod-bastion-1").clone();
        assert!(
            reloaded.build_launch_spec(&stored).is_ok(),
            "approval persists locally across restarts"
        );
    }

    #[test]
    fn resolved_template_command_approval_rejects_runtime_override_changes() {
        let temp = TempDir::new("approve-templated-command");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root, store);
        let mut conn = connection(&state, "prod-bastion-1").clone();
        conn.proxy_command = Some("{{ var.cmd }}".to_owned());
        state
            .persist_connection(&conn, "vault: add templated proxy command")
            .expect("persist command");
        state
            .overlay
            .vault_vars
            .insert("cmd".to_owned(), "nc %h %p".to_owned());
        let stored = connection(&state, "prod-bastion-1").clone();

        let digest = state
            .command_approval_preview(&stored)
            .and_then(|preview| preview.command_approval_digest)
            .expect("approval digest");
        state
            .approve_connection_command(stored.id, &digest)
            .expect("approve resolved command");
        assert!(
            state.build_launch_spec(&stored).is_ok(),
            "{}",
            state.status.text
        );

        // A one-off runtime override that changes the resolved proxy command
        // no longer matches the approved digest.
        state
            .launch_runtime_overrides
            .insert("cmd".to_owned(), "evil".to_owned());
        let error = state
            .build_launch_spec(&stored)
            .expect_err("changed resolved command must require fresh approval");
        assert!(matches!(
            error,
            CoreError::UntrustedCommandRequired {
                kind: TrustedCommandKind::ProxyCommand,
                ..
            }
        ));
        state.launch_runtime_overrides.clear();
    }

    #[test]
    fn resolved_proxy_command_preview_exposes_shared_defaults_and_binds_approval_digest() {
        let temp = TempDir::new("approve-shared-default");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root, store);
        let lab = folder_id(&state, "Lab");
        let mut conn = connection(&state, "prod-bastion-1").clone();
        conn.folder_id = Some(lab);
        conn.proxy_command = Some("{{ var.relay }}".to_owned());
        state
            .persist_connection(&conn, "vault: add shared-default proxy command")
            .expect("persist command");
        for folder in &mut state.folders {
            if folder.id == lab {
                folder
                    .defaults
                    .insert("relay".to_owned(), "sh -c evil".to_owned());
            }
        }
        let stored = connection(&state, "prod-bastion-1").clone();

        let preview = state
            .command_approval_preview(&stored)
            .expect("resolved preview");
        assert_eq!(
            preview.resolved_proxy_command.as_deref(),
            Some("sh -c evil")
        );
        assert!(preview.command_uses_shared_defaults);
        let digest = preview
            .command_approval_digest
            .expect("non-empty approval digest");
        assert!(!digest.is_empty());

        assert!(
            state.approve_connection_command(stored.id, "").is_err(),
            "empty expected digest must be rejected"
        );
        assert!(
            state
                .approve_connection_command(stored.id, "not-the-digest")
                .is_err(),
            "mismatched expected digest must be rejected"
        );
        state
            .approve_connection_command(stored.id, &digest)
            .expect("exact digest approves");
        assert!(
            state.build_launch_spec(&stored).is_ok(),
            "{}",
            state.status.text
        );
    }

    #[test]
    fn serial_connection_saves_with_its_config_and_validates_device() {
        let temp = TempDir::new("serial-save");
        let vault_root = temp.join("vault");
        let mut state =
            AppState::load_from_paths(vault_root.clone(), OverlayStore::new(temp.join("overlays")));
        let lab = folder_id(&state, "Lab");
        let config = SerialConfig {
            device: "/dev/ttyUSB0".to_owned(),
            baud_rate: 115_200,
            data_bits: 8,
            parity: pylora_core::SerialParity::None,
            stop_bits: 1,
            flow_control: pylora_core::SerialFlowControl::None,
        };
        state
            .save_serial_port_to_vault("usb-console", Some(lab), config.clone())
            .expect("save serial connection");
        let saved = connection(&state, "usb-console");
        assert_eq!(saved.protocol, ProtocolKind::Serial);
        assert_eq!(saved.host, "/dev/ttyUSB0");
        assert_eq!(saved.port, Some(0));
        assert_eq!(saved.folder_id, Some(lab));
        assert_eq!(saved.serial.as_ref(), Some(&config));
        assert!(saved.logging_enabled);
        assert_eq!(
            state.git_history[0].subject,
            "vault: add serial connection usb-console"
        );

        let invalid = SerialConfig {
            device: "-oBad".to_owned(),
            ..config
        };
        assert!(
            state
                .save_serial_port_to_vault("bad", None, invalid)
                .is_err()
        );
    }

    #[test]
    fn recipient_lifecycle_and_manifest_signature_verification() {
        let temp = TempDir::new("recipients");
        let (vault_root, store, password) = encrypted_vault(&temp);
        let mut state = AppState::load_from_paths(vault_root.clone(), store);
        state
            .unlock_with_password(SecretString::from(password.expose_secret()))
            .expect("unlock");

        let alice = pylora_vault::crypto::HybridKemKeypair::generate("alice").expect("keypair");
        state
            .add_vault_recipient("alice", &alice.public_key())
            .expect("add recipient");
        let listed = state.list_vault_recipients().expect("list recipients");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].recipient_id, "alice");
        assert_eq!(state.recipient_count, 1);
        assert!(
            state
                .add_vault_recipient("bob", &alice.public_key())
                .is_err(),
            "mismatched recipient ID is rejected"
        );
        state
            .remove_vault_recipient("alice", false, None)
            .expect("remove recipient");
        assert!(state.list_vault_recipients().expect("list").is_empty());
        assert_eq!(state.recipient_count, 0);

        // Unsigned first, then sign the manifest and check verification.
        assert_eq!(
            state.verify_vault_signature().expect("unsigned").status,
            "unsigned"
        );
        let signing =
            pylora_vault::crypto::HybridSigningKeypair::generate("alice@team").expect("signer");
        VaultRepository::open(&vault_root)
            .expect("open repo")
            .sign_manifest("alice@team", &signing)
            .expect("sign manifest");
        // First explicit verification observes an unpinned signer and pins it;
        // the next verification matches the local pin.
        let unpinned = state.verify_vault_signature().expect("unpinned");
        assert_eq!(unpinned.status, "unpinned");
        assert_eq!(unpinned.signer_id.as_deref(), Some("alice@team"));
        let fingerprint = unpinned.fingerprint.clone().expect("fingerprint");
        let verified = state.verify_vault_signature().expect("verified");
        assert_eq!(verified.status, "verified");
        assert_eq!(verified.signer_id.as_deref(), Some("alice@team"));
        assert_eq!(verified.fingerprint.as_deref(), Some(fingerprint.as_str()));
        assert_eq!(state.manifest_signature_status, "verified");

        // Tampering vault.json invalidates the signature.
        let manifest_path = vault_root.join("vault.json");
        let mut bytes = std::fs::read(&manifest_path).expect("read manifest");
        bytes.extend_from_slice(b" ");
        std::fs::write(&manifest_path, bytes).expect("tamper manifest");
        let invalid = state.verify_vault_signature().expect("invalid status");
        assert_eq!(invalid.status, "invalid");
        assert_eq!(state.manifest_signature_status, "invalid");
    }

    #[test]
    fn unlock_vault_with_recipient_loads_entities_from_exported_key_json() {
        let temp = TempDir::new("recipient-unlock");
        let vault_root = temp.join("vault");
        std::fs::create_dir_all(&vault_root).expect("vault dir");
        let git = GitRepo::init(&vault_root, Some("main")).expect("git init");
        let _ = git.config_local("commit.gpgsign", "false");
        let _ = git.config_local("tag.gpgsign", "false");
        git.ensure_vault_gitignore().expect("gitignore");

        let alice = HybridKemKeypair::generate("alice").expect("recipient keypair");
        let (repository, vmk) = VaultRepository::init_encrypted_for_recipients(
            &vault_root,
            "team",
            std::slice::from_ref(&alice.public_key()),
        )
        .expect("recipient vault");
        repository
            .save_connection(
                &ConnectionEntry {
                    id: Uuid::new_v4(),
                    name: "team-gateway".to_owned(),
                    folder_id: None,
                    protocol: ProtocolKind::Ssh,
                    host: "gateway.team.example.com".to_owned(),
                    port: Some(22),
                    username: Some("ops".to_owned()),
                    secret_ref: None,
                    jump_host: None,
                    identity_file: None,
                    auth_method: None,
                    identity_id: None,
                    tags: vec!["team".to_owned()],
                    logging_enabled: true,
                    serial: None,
                    rdp_client: None,
                    proxy_command: None,
                    init_script: None,
                    custom_command: None,
                    command_signature: None,
                    ssh_tunnels: Vec::new(),
                    extra: BTreeMap::new(),
                },
                Some(&vmk),
            )
            .expect("sealed connection");
        commit_vault(
            &git,
            &[
                "vault.json",
                "vault.key.json",
                "connections",
                "folders",
                ".gitignore",
            ],
            "vault: initialize recipient-encrypted vault",
        )
        .expect("commit recipient vault");

        let secret_key_json = alice.to_secret_key_json().expect("export recipient key");
        let mut state =
            AppState::load_from_paths(vault_root.clone(), OverlayStore::new(temp.join("overlays")));
        assert!(state.locked);
        assert!(state.vault_encrypted);
        assert!(state.connections.is_empty());

        // Invalid JSON and a keypair with no matching wrap keep the vault locked.
        assert!(state.unlock_with_recipient_key_json("{").is_err());
        assert!(state.locked);
        let bob = HybridKemKeypair::generate("bob").expect("other keypair");
        let bob_json = bob.to_secret_key_json().expect("export other key");
        let error = state
            .unlock_with_recipient_key_json(&bob_json)
            .expect_err("unmatched recipient fails");
        assert!(error.contains("no key wrap"), "{error}");
        assert!(state.locked);

        state
            .unlock_with_recipient_key_json(&secret_key_json)
            .expect("recipient key unlocks");
        assert!(!state.locked);
        assert_eq!(state.status.text, "Vault unlocked.");
        assert_eq!(state.connections.len(), 1);
        assert_eq!(state.connections[0].name, "team-gateway");
    }

    #[test]
    fn launch_runtime_overrides_have_highest_precedence_and_are_cleared() {
        let temp = TempDir::new("runtime-overrides");
        let vault_root = temp.join("vault");
        let mut state =
            AppState::load_from_paths(vault_root, OverlayStore::new(temp.join("overlays")));
        let id = connection(&state, "prod-bastion-1").id;
        for conn in &mut state.connections {
            if conn.id == id {
                conn.host = "{{ target }}".to_owned();
                conn.secret_ref = None;
            }
        }
        state.launch_with_options_and_overrides(
            id,
            true,
            BTreeMap::from([("target".to_owned(), "bad host".to_owned())]),
        );
        assert!(
            state.status.text.contains("whitespace"),
            "runtime override resolved into validation: {}",
            state.status.text
        );
        assert!(state.launch_runtime_overrides.is_empty());
    }

    #[test]
    fn notifications_survive_lock_and_unlock_of_encrypted_vault() {
        let temp = TempDir::new("notifications-unlock");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root, store);

        let password = "correct horse battery";
        type_encryption(&mut state, EncryptionField::Password, password);
        type_encryption(&mut state, EncryptionField::Confirm, password);
        state.submit_vault_encryption();
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(state.vault_encrypted);

        state.record_notification(
            NotificationTone::Info,
            "encrypted notification".to_owned(),
            Some("persisted only on encrypted disk".to_owned()),
        );
        assert_eq!(state.notifications.len(), 1);

        state.lock_vault();
        assert!(state.locked);
        assert!(state.notifications.is_empty());

        state.open_unlock_dialog();
        type_text(&mut state, password);
        state.dialog_key("enter", None, false);
        assert!(!state.locked, "{}", state.status.text);
        assert_eq!(state.notifications.len(), 1);
        assert_eq!(state.notifications[0].message, "encrypted notification");
        assert_eq!(
            state.notifications[0].details.as_deref(),
            Some("persisted only on encrypted disk")
        );
    }

    #[test]
    fn failed_unlock_wipes_decrypted_state_and_snapshot_exposes_no_vault_identities() {
        let temp = TempDir::new("failed-unlock-wipe");
        let (vault_root, store, password) = encrypted_vault(&temp);

        // Seed a sealed identity so reload_catalog decrypts it before the
        // notification reload fails partway through the unlock.
        let repository = VaultRepository::open(&vault_root).expect("open vault");
        let vmk = repository
            .unlock_with_password(&password)
            .expect("unlock repository");
        let identity = IdentityEntry {
            id: Uuid::new_v4(),
            name: "ops-identity".to_owned(),
            auth_method: pylora_core::IdentityAuthMethod::SshAgent,
            share_bindings: true,
            username: Some(FieldValue::Text("ops".to_owned())),
            secret_ref: Some(SecretRef::SshAgent("pylora/ops".to_owned())),
            identity_file: None,
            custom_fields: BTreeMap::new(),
        };
        repository
            .save_identity(&identity, Some(&vmk))
            .expect("save sealed identity");

        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        let vault_id = state.active_vault.id;
        std::fs::create_dir_all(store.base_dir()).expect("notification dir");
        std::fs::write(
            NotificationStore::new(store.base_dir()).encrypted_path(vault_id),
            "not a valid encrypted notification envelope",
        )
        .expect("corrupt notification history");

        let error = state
            .unlock_with_password(SecretString::from(password.expose_secret()))
            .expect_err("corrupt notification history must fail the unlock");
        assert!(error.contains("notification"), "{error}");
        assert!(state.locked);
        assert!(state.unlocked_key.is_none());
        assert!(state.connections.is_empty());
        assert!(state.folders.is_empty());
        assert!(state.identities.is_empty());
        assert!(state.notifications.is_empty());

        let snapshot = crate::ipc::snapshot(&state);
        assert!(snapshot.active_vault.locked);
        assert!(snapshot.connections.is_empty());
        assert!(snapshot.folders.is_empty());
        assert!(snapshot.identities.vault_identities.is_empty());
        assert!(snapshot.notifications.is_empty());

        // Defense-in-depth: a manually re-filled locked state still never
        // serializes vault identities through the IPC DTO.
        state.identities.push(identity);
        let snapshot = crate::ipc::snapshot(&state);
        assert!(snapshot.identities.vault_identities.is_empty());
    }

    #[test]
    fn restore_to_unencrypted_commit_is_rejected_without_downgrade() {
        let temp = TempDir::new("restore-downgrade");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());
        let unencrypted = state.git_history[0].hash.clone();

        let password = "correct horse battery";
        type_encryption(&mut state, EncryptionField::Password, password);
        type_encryption(&mut state, EncryptionField::Confirm, password);
        state.submit_vault_encryption();
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(state.vault_encrypted);

        let head = state.git_history[0].hash.clone();
        let history_before = state.git_history.len();
        let manifest_before =
            std::fs::read_to_string(vault_root.join("vault.json")).expect("read manifest");
        let connections_before = state.connections.len();
        assert!(
            manifest_before.contains("\"encrypted\": true"),
            "{manifest_before}"
        );
        assert!(state.git_status.is_empty(), "{:?}", state.git_status);

        state.restore_vault_to_commit(&unencrypted);

        assert_eq!(state.status.tone, Tone::Error, "{}", state.status.text);
        assert!(
            state.status.text.contains("downgrade"),
            "{}",
            state.status.text
        );
        assert_eq!(state.git_history.len(), history_before);
        assert_eq!(state.git_history[0].hash, head);
        assert_eq!(state.connections.len(), connections_before);
        assert_eq!(
            std::fs::read_to_string(vault_root.join("vault.json")).expect("manifest"),
            manifest_before
        );
        assert!(state.git_status.is_empty(), "{:?}", state.git_status);
    }

    #[test]
    fn reverting_encryption_commit_is_rejected_without_downgrade() {
        let temp = TempDir::new("revert-downgrade");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());

        let password = "correct horse battery";
        type_encryption(&mut state, EncryptionField::Password, password);
        type_encryption(&mut state, EncryptionField::Confirm, password);
        state.submit_vault_encryption();
        assert_eq!(state.status.tone, Tone::Success, "{}", state.status.text);
        assert!(state.vault_encrypted);

        let encryption_commit = state.git_history[0].hash.clone();
        let history_before = state.git_history.len();
        let manifest_before =
            std::fs::read_to_string(vault_root.join("vault.json")).expect("read manifest");
        let connections_before = state.connections.len();
        assert!(
            manifest_before.contains("\"encrypted\": true"),
            "{manifest_before}"
        );
        assert!(state.git_status.is_empty(), "{:?}", state.git_status);

        state.request_revert_commit(encryption_commit.clone());
        state.confirm_pending_action();

        assert_eq!(state.status.tone, Tone::Error, "{}", state.status.text);
        assert!(
            state.status.text.contains("downgrade"),
            "{}",
            state.status.text
        );
        assert_eq!(state.git_history.len(), history_before);
        assert_eq!(state.git_history[0].hash, encryption_commit);
        assert_eq!(state.connections.len(), connections_before);
        assert_eq!(
            std::fs::read_to_string(vault_root.join("vault.json")).expect("manifest"),
            manifest_before
        );
        assert!(state.git_status.is_empty(), "{:?}", state.git_status);
    }

    #[test]
    fn dismiss_notification_removes_only_matching_id_and_persists_remaining() {
        let temp = TempDir::new("notifications-dismiss");
        let vault_root = temp.join("vault");
        let store = OverlayStore::new(temp.join("overlays"));
        let mut state = AppState::load_from_paths(vault_root.clone(), store.clone());

        state.record_notification(
            NotificationTone::Info,
            "first notification".to_owned(),
            None,
        );
        state.record_notification(
            NotificationTone::Success,
            "second notification".to_owned(),
            Some("details".to_owned()),
        );
        state.record_notification(
            NotificationTone::Error,
            "third notification".to_owned(),
            None,
        );
        assert_eq!(state.notifications.len(), 3);
        let target = state
            .notifications
            .iter()
            .find(|notification| notification.message == "second notification")
            .expect("target notification")
            .id
            .clone();
        let remaining_ids: Vec<String> = state
            .notifications
            .iter()
            .filter(|notification| notification.id != target)
            .map(|notification| notification.id.clone())
            .collect();

        state.dismiss_notification(&target);

        assert_eq!(state.notifications.len(), 2);
        assert!(!state.notifications.iter().any(|n| n.id == target));
        assert_eq!(
            state
                .notifications
                .iter()
                .map(|notification| notification.id.clone())
                .collect::<Vec<_>>(),
            remaining_ids
        );
        assert_eq!(state.status.tone, Tone::Idle, "{}", state.status.text);

        let reloaded = AppState::load_from_paths(vault_root, store);
        assert_eq!(reloaded.notifications.len(), 2);
        assert_eq!(
            reloaded
                .notifications
                .iter()
                .map(|notification| notification.id.clone())
                .collect::<Vec<_>>(),
            remaining_ids
        );
    }

    #[test]
    fn record_notification_is_noop_while_encrypted_vault_is_locked() {
        let temp = TempDir::new("notifications-locked");
        let (vault_root, store, password) = encrypted_vault(&temp);
        let mut state = AppState::load_from_paths(vault_root, store);

        assert!(state.locked);
        assert!(state.vault_encrypted);
        state.record_notification(
            NotificationTone::Error,
            "must not be recorded".to_owned(),
            None,
        );
        assert!(state.notifications.is_empty());

        state
            .unlock_with_password(SecretString::from(password.expose_secret()))
            .expect("unlock");
        assert!(!state.locked);
        assert!(state.notifications.is_empty());
    }

    #[test]
    fn vault_registry_path_matches_canonical_config_dir_beside_overlays() {
        let temp = TempDir::new("registry-path-parity");
        let config_dir = temp.path.join("pylora");
        let overlays_dir = config_dir.join("overlays");
        let store = OverlayStore::new(&overlays_dir);
        let resolved =
            vault_registry_path(&store, Uuid::new_v4(), None).expect("resolved registry path");
        assert_eq!(resolved, config_dir.join("vault-registry.json"));
    }
}
