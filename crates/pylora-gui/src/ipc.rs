//! Tauri v2 IPC surface for the Pylora desktop shell.
//!
//! Every command is a thin adapter over [`AppState`]: the headless state keeps
//! owning filtering, variable resolution, launch specs, the vault writers, the
//! local overlay and Git, and this module only translates structured IPC input
//! into those calls and the resulting state into serializable DTOs.
//!
//! Two rules hold for the whole surface:
//!
//! * **No secret ever leaves this module.** DTOs carry secret *references*
//!   (`op://…`, `keychain://…`) and provider status labels only. Passwords that
//!   arrive over IPC are moved straight into `SecretString`/`Zeroizing`
//!   buffers, handed to the vault once, and dropped without logging.
//! * **Commands only fail on malformed payloads.** Unknown ids, filters or
//!   actions return `Err` so the caller can correct the request; vault, Git and
//!   provider failures land in `notice` so the UI always receives a fresh
//!   snapshot of the state it just changed.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pylora_core::SecretString;
use pylora_core::Uuid;
use serde::{Deserialize, Serialize};
use tauri::{Emitter, State};
use zeroize::Zeroizing;

use pylora_core::{
    AuthMethod, ConnectionEntry, CoreError, DeviceDiscovery, DiscoveredDevice, FieldValue,
    FolderEntry, IdentityAuthMethod, IdentityEntry, ProtocolKind, RdpClientKind, SecretRef,
    SerialConfig, SerialFlowControl, SerialParity, SshTunnel, TunnelKind, validate_serial_config,
    validate_ssh_tunnel,
};
use pylora_git::GitRepo;
use pylora_launcher::{DockerDiscovery, KubernetesDiscovery, PodmanDiscovery, WslDiscovery};
use pylora_logging::{
    LogFolderLayout, LogReadOptions, LogReadPage, LogSearchMatch, SessionLogSummary, utc_datetime,
};
use pylora_secrets::SecretCatalogItem;
use pylora_vault::{
    GitAuthConfig, NotificationEntry, NotificationTone, RecipientInfo, UpdateChannel,
    VaultRepository,
};

use crate::binary_watch::{BinaryWatchState, ExternalUpdateStatusDto};
use crate::dialogs::{
    ConnectionFormState, IdentityFormState, auth_method_label, identity_auth_label,
};
use crate::install_info::{
    InstallInfoDto, PackageManagerUpgradeDto, detect_install_info_cached,
    run_package_manager_upgrade as run_upgrade,
};
use crate::settings::{FONT_FAMILIES, GitSyncMode, PasswordManagerChoice};
use crate::state::{
    AppState, GitHistoryScope, GitRemoteTestResult as StateGitRemoteTestResult, ProtocolFilter,
    StatusMessage, Tone, log_layout_label, probe_all_providers_blocking, protocol_label,
    pull_vault_blocking, push_vault_blocking, short_commit, split_endpoint,
};
use crate::theme::{ThemePalette, ThemePreset};
use crate::tour::STEPS;
use crate::updater::{UpdateCheckDto, check_for_updates as run_update_check};
use crate::vault_keychain;

/// Application state shared by every Tauri command handler.
///
/// Key material, decrypted catalogs and the local overlay stay inside this
/// mutex; commands borrow it for the duration of one call and hand back plain
/// DTOs.
pub struct SharedState(pub Arc<Mutex<AppState>>);

/// Interactive AI-assisted terminal session manager shared across IPC commands.
pub struct TerminalManagerState(pub Arc<pylora_mcp::InteractiveTerminalManager>);

/// Combined AI terminal settings and local CLI provider detection status.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AiTerminalSettingsBundleDto {
    pub settings: pylora_mcp::AiTerminalSettings,
    pub providers: Vec<pylora_mcp::AiProviderStatus>,
}

/// Identifier returned when an AI assistant run starts.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AiPromptRunDto {
    pub run_id: String,
}

fn lock<'a>(
    state: &'a State<'_, SharedState>,
) -> Result<std::sync::MutexGuard<'a, AppState>, String> {
    state.0.lock().map_err(|_| {
        "Pylora encountered an unexpected internal state error — please restart the app".to_owned()
    })
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

/// One mounted vault row in the navigator.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultDto {
    pub id: String,
    pub name: String,
    pub root: String,
    pub branch: String,
    pub encrypted: bool,
    pub active: bool,
    pub expanded: bool,
    pub connection_count: usize,
    /// Folder count retained from the filenames while the vault is locked.
    pub locked_folder_count: usize,
    /// Connection count retained from the filenames while the vault is locked.
    pub locked_connection_count: usize,
    /// `unsigned`, `verified` or `invalid`.
    pub manifest_signature_status: String,
    pub manifest_signer_id: Option<String>,
    pub recipient_count: usize,
}

/// This vault's strictly-local Git SSH auth (from `LocalOverlay`, never Git).
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GitAuthSnapshot {
    /// `system-default` or `ssh-key`.
    pub mode: String,
    pub identity_file: Option<String>,
    pub personal_identity_id: Option<String>,
    pub ssh_agent_ref: Option<String>,
}

/// Header and status-bar summary of the active vault.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveVaultDto {
    pub name: String,
    pub root: String,
    pub branch: String,
    pub encrypted: bool,
    pub locked: bool,
    pub lock_label: String,
    pub lock_tone: String,
    pub mode_label: String,
    pub git_remote: String,
    /// Per-vault Git sync mode from `vault.json`: `instant` or `manual`.
    pub git_sync_mode: String,
    /// Per-vault background auto-pull interval (minutes) from `vault.json`.
    pub git_auto_pull_mins: u32,
    /// This user's Git SSH auth for the active vault (local overlay only).
    pub git_auth: GitAuthSnapshot,
    pub working_tree_summary: String,
    /// Whether this vault's passphrase is cached in the OS keychain.
    pub has_keychain_passphrase: bool,
}

/// One row of the navigator's folder tree.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderDto {
    pub id: String,
    pub name: String,
    pub parent_id: Option<String>,
    pub depth: usize,
    pub has_children: bool,
    pub expanded: bool,
    pub count: usize,
}

/// Complete folder tree for one vault, for the folder picker.
///
/// Unlike [`AppSnapshot::folders`] (the navigator tree, which omits children
/// of collapsed folders), `folders` here is the full preorder tree of every
/// folder in the vault. Encrypted inactive vaults report `locked: true` with
/// an empty tree.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultFolderTreeDto {
    pub vault_name: String,
    pub vault_root: String,
    pub branch: String,
    pub active: bool,
    pub locked: bool,
    pub encrypted: bool,
    pub folders: Vec<FolderDto>,
}

/// One connection row in the center table.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionDto {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    /// Username *template* as stored in the vault.
    pub username: Option<String>,
    /// Template resolved through the four variable layers.
    pub resolved_username: Option<String>,
    pub folder_id: Option<String>,
    pub folder_path: String,
    pub tags: Vec<String>,
    /// Auth-method identifier (`ssh-agent`, `ssh-key`, `password`, …).
    pub auth_method: Option<String>,
    pub auth_method_label: String,
    pub identity_id: Option<String>,
    pub identity_name: Option<String>,
    /// Secret *reference* (`op://…`), never a secret value.
    pub secret_ref: Option<String>,
    pub jump_host: Option<String>,
    pub identity_file: Option<String>,
    pub logging_enabled: bool,
    pub ssh_keepalive_secs: Option<u16>,
    pub pty_anti_idle: Option<String>,
    pub keepalive_max_idle_mins: Option<u32>,
    pub ssh_forward_agent: bool,
    pub has_local_override: bool,
    /// `true` when a shared (remote-backed) vault secret still needs a
    /// one-time local approval for this connection's resolved host.
    pub secret_approval_required: bool,
    /// Resolved secret *reference* URI awaiting approval, never a value.
    pub pending_secret_ref: Option<String>,
    /// Resolved host the pending secret reference would be used against.
    pub pending_secret_host: Option<String>,
    /// Local per-connection username override (`None` while locked).
    pub local_override_username: Option<String>,
    /// Local per-connection identity override UUID (`None` while locked).
    pub local_override_identity_id: Option<String>,
    pub ssh_cipher_tier: Option<String>,
    pub launch_preview: String,
    /// Configured SSH port-forwarding tunnels (host fields masked while locked).
    pub ssh_tunnels: Vec<SshTunnelDto>,
    pub serial_config: Option<SerialConfigDto>,
    pub rdp_client: Option<String>,
    pub proxy_command: Option<String>,
    pub init_script: Option<String>,
    /// Exact resolved proxy command (`None` while locked).
    #[serde(rename = "resolvedProxyCommand")]
    pub resolved_proxy_command: Option<String>,
    /// Exact resolved init script (`None` while locked).
    #[serde(rename = "resolvedInitScript")]
    pub resolved_init_script: Option<String>,
    /// Exact resolved custom argv payload (`None` while locked).
    #[serde(rename = "resolvedCustomCommand")]
    pub resolved_custom_command: Option<String>,
    /// Canonical digest `approve_connection_command` requires (`None` while locked).
    #[serde(rename = "commandApprovalDigest")]
    pub command_approval_digest: Option<String>,
    /// Whether any command template expanded from shared folder defaults.
    #[serde(rename = "commandUsesSharedDefaults")]
    pub command_uses_shared_defaults: bool,
}

/// One SSH port-forwarding tunnel rendered by the inspector and edited in the connection modal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshTunnelDto {
    /// `local`, `remote` or `dynamic`.
    pub kind: String,
    #[serde(default)]
    pub bind_address: Option<String>,
    pub bind_port: u16,
    #[serde(default)]
    pub target_host: Option<String>,
    #[serde(default)]
    pub target_port: Option<u16>,
    #[serde(default)]
    pub label: Option<String>,
}

/// Serial/UART configuration sent to and rendered by the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SerialConfigDto {
    #[serde(default)]
    pub device: String,
    #[serde(default = "default_serial_baud_rate")]
    pub baud_rate: u32,
    #[serde(default = "default_serial_data_bits")]
    pub data_bits: u8,
    #[serde(default = "default_serial_parity")]
    pub parity: String,
    #[serde(default = "default_serial_stop_bits")]
    pub stop_bits: u8,
    #[serde(default = "default_serial_flow_control")]
    pub flow_control: String,
}

fn default_serial_baud_rate() -> u32 {
    115_200
}

fn default_serial_data_bits() -> u8 {
    8
}

fn default_serial_parity() -> String {
    "none".to_owned()
}

fn default_serial_stop_bits() -> u8 {
    1
}

fn default_serial_flow_control() -> String {
    "none".to_owned()
}

/// One detected serial/UART port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SerialPortDto {
    pub device: String,
    pub label: String,
    pub is_active: bool,
    pub is_usb: bool,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub detected_baud_rate: Option<u32>,
    pub detected_data_bits: Option<u8>,
    pub detected_parity: Option<String>,
    pub detected_stop_bits: Option<u8>,
}

/// One enrolled team recipient of the active encrypted vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultRecipientDto {
    pub recipient_id: String,
    pub public_key_fingerprint: String,
    pub created_at: Option<String>,
}

/// Result of checking the persisted vault manifest signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestSignatureStatusDto {
    /// `unsigned`, `verified` or `invalid`.
    pub status: String,
    pub signer_id: Option<String>,
    pub fingerprint: Option<String>,
    pub detail: Option<String>,
}

/// One host discovered outside the vault (`~/.ssh/config`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredDto {
    pub index: usize,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub source: String,
    pub identity_file: Option<String>,
}

/// One tag chip with its catalog-wide count.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TagDto {
    pub name: String,
    pub count: usize,
    pub active: bool,
}

/// Everything the table, navigator and command bar need to know about the
/// current selection and filters.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectionDto {
    pub connection_id: Option<String>,
    pub discovered_index: Option<usize>,
    pub show_discovered_folder: bool,
    pub folder_filter: Option<String>,
    /// `all`, `ssh`, `rdp` or `vnc`.
    pub protocol_filter: String,
    pub search_query: String,
}

/// One effective local-overlay binding and the layer it won at.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BindingDto {
    pub key: String,
    pub value: String,
    pub provenance: String,
}

/// One Git commit row.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitDto {
    pub hash: String,
    pub short_hash: String,
    pub subject: String,
    pub author: String,
    pub timestamp: String,
}

/// One recorded session artifact set.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionDto {
    /// Session identifier shared by the artifacts (the connection name is
    /// embedded in it by the filename template).
    pub id: String,
    pub connection_name: String,
    pub started_at: Option<u64>,
    pub duration_ms: Option<u64>,
    pub exit_code: Option<i32>,
    pub log_path: Option<String>,
    pub raw_path: Option<String>,
    pub cast_path: Option<String>,
    pub size_bytes: u64,
}

/// One bounded page of a clean session transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogReadPageDto {
    pub lines: Vec<String>,
    pub total_lines_scanned: usize,
    pub truncated: bool,
}

/// One matching line from a clean session transcript search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogSearchMatchDto {
    pub session_id: String,
    pub connection_name: Option<String>,
    pub line_number: usize,
    pub line: String,
}

/// Right-hand inspector payload: overlay bindings, Git, sessions.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectorDto {
    pub local_bindings: Vec<BindingDto>,
    /// `selected-connection` or `entire-vault`.
    pub git_scope: String,
    pub git_commits: Vec<CommitDto>,
    pub inspected_commit_hash: Option<String>,
    pub inspected_diff: Vec<String>,
    /// Recordings of the selected connection only.
    pub sessions: Vec<SessionDto>,
    /// Every recording in the active vault, for the optional "All vault" view.
    pub all_vault_sessions: Vec<SessionDto>,
    pub log_dir: String,
    pub log_layout: String,
}

/// One identity row (personal or vault-scoped).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityDto {
    pub id: String,
    pub name: String,
    /// Auth-method identifier (`ssh-key`, `password`, `ssh-agent`).
    pub auth_method: String,
    pub auth_method_label: String,
    pub share_bindings: bool,
    pub personal: bool,
    /// Shared (Git-tracked) bindings, as stored.
    pub username: String,
    pub secret_ref: String,
    pub identity_file: String,
    /// Bindings after this user's local overlay and personal link apply.
    pub resolved_username: String,
    pub resolved_secret_ref: String,
    pub resolved_identity_file: String,
    pub has_local_override: bool,
    pub linked_personal_identity: Option<String>,
    pub linked_personal_identity_id: Option<String>,
}

/// Both identity tabs of the Identities modal.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentitiesDto {
    pub summary: String,
    pub vault_identities: Vec<IdentityDto>,
    pub personal_identities: Vec<IdentityDto>,
}

/// One secret-backend status row (labels and metadata only).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderDto {
    pub id: String,
    pub name: String,
    /// Short status word (`Connected`, `Locked`, `bw missing`, …).
    pub label: String,
    /// Secret-reference URI scheme the provider resolves.
    pub scheme: String,
    pub tone: String,
    /// Full status line, never clipped in the UI.
    pub detail: String,
}

/// One live catalog entry of a password manager.
///
/// Metadata only: the item name, its vault/group and the reference base the
/// user can complete with an attribute. Values never cross IPC.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretCatalogItemDto {
    pub scheme: String,
    pub vault_or_group: String,
    pub item_name: String,
    pub default_attribute: String,
    pub secret_ref: String,
}

/// Password-manager backends plus the SSH agent.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvidersDto {
    pub items: Vec<ProviderDto>,
    pub password_manager_label: String,
    pub password_manager_tone: String,
    pub ssh_agent_label: String,
    pub ssh_agent_tone: String,
}

/// The ten colour roles of a theme preset, as `#rrggbb`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThemePaletteDto {
    pub canvas: String,
    pub panel: String,
    pub surface: String,
    pub border: String,
    pub text: String,
    pub muted: String,
    pub accent: String,
    pub green: String,
    pub amber: String,
    pub red: String,
}

/// One bundled theme preset with its palette.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThemePresetDto {
    pub id: String,
    pub label: String,
    pub palette: ThemePaletteDto,
}

/// One selectable terminal emulator.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalDto {
    pub id: String,
    pub label: String,
}

/// One password-manager choice pill.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordManagerDto {
    pub id: String,
    pub label: String,
}

/// Persisted, non-secret desktop preferences.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsDto {
    pub theme_preset: String,
    pub active_palette: ThemePaletteDto,
    pub presets: Vec<ThemePresetDto>,
    pub font_family: Option<String>,
    pub font_size: u16,
    pub font_families: Vec<String>,
    pub custom_bg: Option<String>,
    pub custom_text: Option<String>,
    pub preferred_terminal: Option<String>,
    pub available_terminals: Vec<TerminalDto>,
    pub log_layout: String,
    pub record_cast: bool,
    pub default_logging: bool,
    pub store_raw: bool,
    pub store_clean: bool,
    pub filename_template: String,
    pub redact_secrets: bool,
    pub log_dir: String,
    pub password_manager: String,
    pub password_managers: Vec<PasswordManagerDto>,
    /// `instant` or `manual`.
    pub git_sync_mode: String,
    /// Background pull interval in minutes; `0` disables it.
    pub git_auto_pull_mins: u32,
    /// Idle minutes before the vault locks itself; `0` disables auto-lock.
    pub auto_lock_mins: u32,
    /// Default SSH keep-alive interval in seconds (`0` disables).
    pub ssh_keepalive_interval_secs: u16,
    /// Whether PTY anti-idle keep-alive is enabled by default.
    pub pty_anti_idle_enabled: bool,
    /// Default idle cap in minutes before anti-idle bytes pause (`0` = no cap).
    pub keepalive_max_idle_mins: u32,
    /// UI language code; defaults to `en`.
    pub locale: String,
    /// Version string of the running desktop shell.
    pub app_version: String,
    /// Whether startup update checks are enabled.
    pub auto_check_updates: bool,
    /// Whether failed automatic update checks record a notification.
    pub notify_update_failures: bool,
    /// Hours to wait after a release is published before prompting.
    pub update_delay_hours: u32,
    /// `stable` or `prerelease`.
    pub update_channel: String,
    /// Version the user chose to skip, if any.
    pub skipped_update_version: Option<String>,
}

/// Ambient status-bar line.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NoticeDto {
    pub message: String,
    pub tone: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

/// One local notification-history row for the active vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationDto {
    pub id: String,
    /// `info`, `success`, `warning` or `error`.
    pub tone: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
    pub timestamp_ms: u64,
    pub read: bool,
}

/// One welcome-guide step.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TourStepDto {
    pub title: String,
    pub body: String,
}

/// First-launch welcome guide state.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TourDto {
    pub open: bool,
    pub step: usize,
    pub steps: Vec<TourStepDto>,
}

/// Complete render model of the desktop shell.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSnapshot {
    pub vaults: Vec<VaultDto>,
    pub active_vault: ActiveVaultDto,
    pub folders: Vec<FolderDto>,
    pub vault_folder_trees: Vec<VaultFolderTreeDto>,
    pub connections: Vec<ConnectionDto>,
    pub total_connections: usize,
    pub discovered: Vec<DiscoveredDto>,
    pub tags: Vec<TagDto>,
    pub selection: SelectionDto,
    pub inspector: InspectorDto,
    pub identities: IdentitiesDto,
    pub providers: ProvidersDto,
    pub settings: SettingsDto,
    pub notice: NoticeDto,
    pub notifications: Vec<NotificationDto>,
    pub probing_connection_id: Option<String>,
    /// Login name of the user running the shell, for prefilled usernames.
    pub current_os_user: Option<String>,
    pub tour: TourDto,
}

// ---------------------------------------------------------------------------
// Command payloads
// ---------------------------------------------------------------------------

/// Full connection payload sent by the add/edit connection form.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveConnectionInput {
    /// Existing connection id when editing, `None` when adding.
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    /// `ssh`, `rdp` or `vnc`.
    pub protocol: String,
    pub host: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub folder_id: Option<String>,
    /// Vault the connection should be saved into; switches vaults first when
    /// it differs from the active vault root.
    #[serde(default)]
    pub vault_root: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Auth-method identifier, `None` leaves it to detection.
    #[serde(default)]
    pub auth_method: Option<String>,
    #[serde(default)]
    pub identity_id: Option<String>,
    #[serde(default)]
    pub secret_ref: Option<String>,
    #[serde(default)]
    pub jump_host: Option<String>,
    #[serde(default)]
    pub identity_file: Option<String>,
    #[serde(default)]
    pub logging_enabled: bool,
    #[serde(default)]
    pub ssh_keepalive_secs: Option<u16>,
    #[serde(default)]
    pub pty_anti_idle: Option<String>,
    #[serde(default)]
    pub keepalive_max_idle_mins: Option<u32>,
    #[serde(default)]
    pub ssh_forward_agent: bool,
    #[serde(default)]
    pub serial_config: Option<SerialConfigDto>,
    #[serde(default)]
    pub rdp_client: Option<String>,
    #[serde(default)]
    pub proxy_command: Option<String>,
    #[serde(default)]
    pub init_script: Option<String>,
    #[serde(default)]
    pub ssh_tunnels: Option<Vec<SshTunnelDto>>,
}

/// Full identity payload sent by the Identities modal.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveIdentityInput {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub auth_method: Option<String>,
    #[serde(default)]
    pub share_bindings: bool,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub secret_ref: Option<String>,
    #[serde(default)]
    pub identity_file: Option<String>,
    /// `true` writes to the owner-only personal store instead of the vault.
    #[serde(default)]
    pub personal: bool,
}

/// Partial settings update; absent fields are left untouched and an empty
/// string clears an optional value.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SettingsPatchInput {
    pub theme_preset: Option<String>,
    pub font_family: Option<String>,
    pub font_size: Option<u16>,
    pub custom_bg: Option<String>,
    pub custom_text: Option<String>,
    pub preferred_terminal: Option<String>,
    pub log_layout: Option<String>,
    pub record_cast: Option<bool>,
    pub default_logging: Option<bool>,
    pub store_raw: Option<bool>,
    pub store_clean: Option<bool>,
    pub filename_template: Option<String>,
    pub redact_secrets: Option<bool>,
    pub password_manager: Option<String>,
    pub git_sync_mode: Option<String>,
    pub git_auto_pull_mins: Option<u32>,
    pub auto_lock_mins: Option<u32>,
    pub ssh_keepalive_interval_secs: Option<u16>,
    pub pty_anti_idle_enabled: Option<bool>,
    pub keepalive_max_idle_mins: Option<u32>,
    pub locale: Option<String>,
    pub auto_check_updates: Option<bool>,
    pub notify_update_failures: Option<bool>,
    pub update_delay_hours: Option<u32>,
    pub update_channel: Option<String>,
    pub skipped_update_version: Option<String>,
}

/// One SSH connection queued by a bulk cipher probe.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkSshProbeTargetDto {
    pub connection_id: String,
    pub name: String,
    pub host: String,
    pub port: Option<u16>,
    pub folder_name: Option<String>,
    pub current_tier: Option<String>,
    pub resolve_error: Option<String>,
}

/// Bulk SSH probe plan for one vault (or one folder subtree).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkSshProbePlanDto {
    pub vault_root: String,
    pub targets: Vec<BulkSshProbeTargetDto>,
}

/// Dry-run probe result for one connection; nothing is persisted yet.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkSshProbeResultDto {
    pub connection_id: String,
    pub host: String,
    pub port: u16,
    pub tier: String,
    pub kex_algorithms: String,
    pub ciphers: String,
    pub warnings: Vec<String>,
}

/// One user-approved tier application from the bulk probe review modal.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyBulkSshProbeItemInput {
    pub connection_id: String,
    pub tier: String,
}

// ---------------------------------------------------------------------------
// Snapshot
// ---------------------------------------------------------------------------

/// Complete preorder DTO tree for `folders`, ignoring any collapsed state.
///
/// Siblings are sorted by `(sort_order, name)` at every level, `expanded` is
/// always `true` and `count` is always `0` (the picker only needs placement,
/// not connection counts). Orphaned folders and cycles are handled the same
/// way as the navigator tree: orphans become roots and visited folders are
/// emitted once.
fn full_folder_tree_dtos(folders: &[FolderEntry]) -> Vec<FolderDto> {
    let index: BTreeMap<Uuid, &FolderEntry> =
        folders.iter().map(|folder| (folder.id, folder)).collect();
    let mut children: BTreeMap<Uuid, Vec<Uuid>> = BTreeMap::new();
    let mut roots = Vec::new();
    for folder in folders {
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

    fn walk(
        id: Uuid,
        depth: usize,
        children: &BTreeMap<Uuid, Vec<Uuid>>,
        index: &BTreeMap<Uuid, &FolderEntry>,
        visited: &mut BTreeSet<Uuid>,
        nodes: &mut Vec<FolderDto>,
    ) {
        let Some(folder) = index.get(&id) else {
            return;
        };
        if !visited.insert(id) {
            return;
        }
        let child_ids = children.get(&id).map(Vec::as_slice).unwrap_or_default();
        nodes.push(FolderDto {
            id: folder.id.to_string(),
            name: folder.name.clone(),
            parent_id: folder.parent_id.map(|parent| parent.to_string()),
            depth,
            has_children: !child_ids.is_empty(),
            expanded: true,
            count: 0,
        });
        for child in child_ids {
            walk(*child, depth + 1, children, index, visited, nodes);
        }
    }

    let mut nodes = Vec::new();
    let mut visited = BTreeSet::new();
    for root in roots {
        walk(root, 0, &children, &index, &mut visited, &mut nodes);
    }
    nodes
}

/// Cheap mtime/size fingerprint of an inactive vault's metadata and entity
/// directories so cached folder trees, counts, and ML-DSA signature status
/// invalidate automatically whenever files change on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
struct InactiveVaultStamp {
    pinned_signer: Option<String>,
    manifest: Option<(u64, u128)>,
    signature: Option<(u64, u128)>,
    keyring: Option<(u64, u128)>,
    folders_entries: Vec<(String, u64, u128)>,
    connections_entries: Vec<(String, u64, u128)>,
}

#[derive(Debug, Clone)]
struct InactiveVaultCachedMeta {
    stamp: InactiveVaultStamp,
    folders: Vec<FolderDto>,
    structure_counts: (usize, usize),
    signature_status: String,
    signer_id: Option<String>,
    recipient_count: usize,
}

fn dir_entries_stamp(dir: &Path) -> Vec<(String, u64, u128)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let (len, mtime) = entry
            .metadata()
            .ok()
            .map(|meta| {
                let nanos = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                (meta.len(), nanos)
            })
            .unwrap_or((0, 0));
        out.push((name, len, mtime));
    }
    out.sort();
    out
}

fn file_size_mtime(path: &Path) -> Option<(u64, u128)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|dur| dur.as_nanos())
        .unwrap_or(0);
    Some((meta.len(), mtime))
}

fn inactive_vault_stamp(root: &Path, pinned_signer: Option<&str>) -> InactiveVaultStamp {
    InactiveVaultStamp {
        pinned_signer: pinned_signer.map(str::to_owned),
        manifest: file_size_mtime(&root.join("vault.json")),
        signature: file_size_mtime(&root.join("vault.manifest.sig")),
        keyring: file_size_mtime(&root.join("vault.key.json")),
        folders_entries: dir_entries_stamp(&root.join("folders")),
        connections_entries: dir_entries_stamp(&root.join("connections")),
    }
}

/// Load (or retrieve from mtime-stamped cache) an inactive vault's folder tree,
/// entity counts, and verified signature metadata with at most ONE
/// `VaultRepository::open` per on-disk change instead of three per snapshot.
fn inactive_vault_cached_meta(
    root: &Path,
    encrypted: bool,
    pinned: Option<&str>,
) -> InactiveVaultCachedMeta {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    const MAX_CACHED_VAULTS: usize = 64;
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, InactiveVaultCachedMeta>>> = OnceLock::new();

    let stamp = inactive_vault_stamp(root, pinned);
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(entry) = guard.get(root)
        && entry.stamp == stamp
    {
        return entry.clone();
    }

    let computed = match VaultRepository::open(root) {
        Ok(repository) => {
            let folders = if encrypted || repository.manifest().encrypted {
                Vec::new()
            } else {
                repository
                    .load_all(None)
                    .map(|catalog| full_folder_tree_dtos(&catalog.folders))
                    .unwrap_or_default()
            };
            let structure_counts = if encrypted || repository.manifest().encrypted {
                repository
                    .list_entity_ids()
                    .map_or((0, 0), |(f, c)| (f.len(), c.len()))
            } else {
                (0, 0)
            };
            let (signature_status, signer_id, recipient_count) = match repository
                .verify_manifest_signature_with_pin(pinned)
            {
                Ok(pylora_vault::ManifestSignatureStatus::Unsigned) => {
                    let recipients = repository_recipient_count(&repository);
                    ("unsigned".to_owned(), None, recipients)
                }
                Ok(pylora_vault::ManifestSignatureStatus::Verified { signer_id, .. }) => {
                    let recipients = repository_recipient_count(&repository);
                    ("verified".to_owned(), Some(signer_id), recipients)
                }
                Ok(pylora_vault::ManifestSignatureStatus::VerifiedUnpinned {
                    signer_id, ..
                }) => {
                    let recipients = repository_recipient_count(&repository);
                    ("unpinned".to_owned(), Some(signer_id), recipients)
                }
                Err(_) => ("invalid".to_owned(), None, 0),
            };
            InactiveVaultCachedMeta {
                stamp,
                folders,
                structure_counts,
                signature_status,
                signer_id,
                recipient_count,
            }
        }
        Err(pylora_vault::VaultError::InvalidManifestSignature(_)) => InactiveVaultCachedMeta {
            stamp,
            folders: Vec::new(),
            structure_counts: (0, 0),
            signature_status: "invalid".to_owned(),
            signer_id: None,
            recipient_count: 0,
        },
        Err(_) => InactiveVaultCachedMeta {
            stamp,
            folders: Vec::new(),
            structure_counts: (0, 0),
            signature_status: "unsigned".to_owned(),
            signer_id: None,
            recipient_count: 0,
        },
    };

    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= MAX_CACHED_VAULTS {
            guard.clear();
        }
        guard.insert(root.to_path_buf(), computed.clone());
    }
    computed
}

fn repository_recipient_count(repository: &VaultRepository) -> usize {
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

/// Full folder tree for every known vault, for the folder picker.
///
/// The active vault reuses the in-memory folders; inactive plaintext vaults
/// read from the mtime-stamped cache so every UI snapshot does not re-parse
/// inactive vaults from disk, and inactive encrypted vaults report locked.
fn vault_folder_trees(state: &AppState) -> Vec<VaultFolderTreeDto> {
    state
        .vaults
        .iter()
        .map(|vault| {
            let active = vault.root == state.vault_root;
            let (locked, encrypted, folders) = if active {
                (
                    state.locked,
                    state.vault_encrypted,
                    full_folder_tree_dtos(&state.folders),
                )
            } else if vault.encrypted {
                (true, true, Vec::new())
            } else {
                let pinned = state
                    .vault_registry
                    .as_ref()
                    .and_then(|registry| registry.pin_for(&vault.root))
                    .and_then(|pin| pin.pinned_manifest_signer.as_deref());
                let cached = inactive_vault_cached_meta(&vault.root, false, pinned);
                (false, false, cached.folders)
            };
            VaultFolderTreeDto {
                vault_name: vault.name.clone(),
                vault_root: vault.root.display().to_string(),
                branch: vault.branch.clone(),
                active,
                locked,
                encrypted,
                folders,
            }
        })
        .collect()
}

pub(crate) fn snapshot(state: &AppState) -> AppSnapshot {
    // Precompute folder paths and identity display names once per snapshot so
    // building N connection DTOs is O(N + F + I) instead of O(N * (F + I)).
    let folder_paths: std::collections::HashMap<Uuid, String> = state
        .folders
        .iter()
        .map(|folder| (folder.id, state.folder_path(folder.id)))
        .collect();
    let identity_names: std::collections::HashMap<Uuid, String> = state
        .identities
        .iter()
        .filter_map(|identity| {
            identity_display_name(state, identity.id).map(|name| (identity.id, name))
        })
        .collect();
    AppSnapshot {
        vaults: state
            .vaults
            .iter()
            .map(|vault| {
                let row_active = vault.root == state.vault_root;
                let (
                    manifest_signature_status,
                    manifest_signer_id,
                    recipient_count,
                    inactive_folders,
                    inactive_connections,
                ) = if row_active {
                    (
                        state.manifest_signature_status.clone(),
                        state.manifest_signer_id.clone(),
                        state.recipient_count,
                        0,
                        0,
                    )
                } else {
                    let pinned = state
                        .vault_registry
                        .as_ref()
                        .and_then(|registry| registry.pin_for(&vault.root))
                        .and_then(|pin| pin.pinned_manifest_signer.as_deref());
                    let cached = inactive_vault_cached_meta(&vault.root, vault.encrypted, pinned);
                    (
                        cached.signature_status,
                        cached.signer_id,
                        cached.recipient_count,
                        cached.structure_counts.0,
                        cached.structure_counts.1,
                    )
                };
                VaultDto {
                    id: vault.id.to_string(),
                    name: vault.name.clone(),
                    root: vault.root.display().to_string(),
                    branch: vault.branch.clone(),
                    encrypted: vault.encrypted,
                    active: vault.active,
                    expanded: state.vault_expanded(&vault.root),
                    connection_count: if vault.active {
                        state.connections.len()
                    } else {
                        0
                    },
                    locked_folder_count: if row_active {
                        if state.locked {
                            state.locked_folder_count
                        } else {
                            0
                        }
                    } else {
                        inactive_folders
                    },
                    locked_connection_count: if row_active {
                        if state.locked {
                            state.locked_connection_count
                        } else {
                            0
                        }
                    } else {
                        inactive_connections
                    },
                    manifest_signature_status,
                    manifest_signer_id,
                    recipient_count,
                }
            })
            .collect(),
        active_vault: ActiveVaultDto {
            name: state.active_vault.name.clone(),
            root: state.vault_root.display().to_string(),
            branch: state.active_vault.branch.clone(),
            encrypted: state.vault_encrypted,
            locked: state.locked,
            lock_label: state.vault_lock_label().to_owned(),
            lock_tone: tone_id(state.vault_lock_tone()).to_owned(),
            mode_label: state.vault_mode_label().to_owned(),
            git_remote: state.git_remote_display(),
            git_sync_mode: state.manifest.git_sync_mode.id().to_owned(),
            git_auto_pull_mins: state.manifest.git_auto_pull_mins,
            git_auth: if state.locked {
                git_auth_snapshot(&pylora_vault::GitAuthConfig::SystemDefault)
            } else {
                git_auth_snapshot(&state.overlay.git_auth)
            },
            working_tree_summary: working_tree_summary(state),
            has_keychain_passphrase: state.keychain_passphrase,
        },
        folders: state
            .folder_tree()
            .iter()
            .map(|node| FolderDto {
                id: node.folder.id.to_string(),
                name: node.folder.name.clone(),
                parent_id: node.folder.parent_id.map(|id| id.to_string()),
                depth: node.depth,
                has_children: node.has_children,
                expanded: node.expanded,
                count: node.count,
            })
            .collect(),
        vault_folder_trees: vault_folder_trees(state),
        connections: state
            .visible_connections()
            .iter()
            .map(|connection| connection_dto(state, connection, &folder_paths, &identity_names))
            .collect(),
        total_connections: state.connections.len(),
        discovered: state
            .discovered
            .iter()
            .enumerate()
            .map(|(index, device)| discovered_dto(index, device))
            .collect(),
        tags: state
            .tag_counts()
            .into_iter()
            .map(|(name, count)| TagDto {
                active: state.tag_filters.contains(&name),
                name,
                count,
            })
            .collect(),
        selection: SelectionDto {
            connection_id: state.selected.map(|id| id.to_string()),
            discovered_index: state
                .selected_discovered
                .as_deref()
                .and_then(|id| state.discovered.iter().position(|device| device.id == id)),
            show_discovered_folder: state.show_discovered_folder,
            folder_filter: state.folder_filter.map(|id| id.to_string()),
            protocol_filter: protocol_filter_id(state.protocol_filter).to_owned(),
            search_query: state.search_query.clone(),
        },
        inspector: inspector_dto(state),
        identities: identities_dto(state),
        providers: providers_dto(state),
        settings: settings_dto(state),
        notice: NoticeDto {
            message: state.status.text.clone(),
            tone: tone_id(state.status.tone).to_owned(),
            details: state.status.details.clone(),
        },
        notifications: if state.vault_encrypted && (state.locked || state.unlocked_key.is_none()) {
            Vec::new()
        } else {
            state.notifications.iter().map(notification_dto).collect()
        },
        probing_connection_id: state.probing_connection_id.map(|id| id.to_string()),
        current_os_user: current_os_user(),
        tour: TourDto {
            open: state.tour.open,
            step: state.tour.step,
            steps: STEPS
                .iter()
                .map(|step| TourStepDto {
                    title: step.title.to_owned(),
                    body: step.description.to_owned(),
                })
                .collect(),
        },
    }
}

fn connection_dto(
    state: &AppState,
    connection: &ConnectionEntry,
    folder_paths: &std::collections::HashMap<Uuid, String>,
    identity_names: &std::collections::HashMap<Uuid, String>,
) -> ConnectionDto {
    let locked = state.locked;
    let is_selected = state.selected == Some(connection.id);
    let pending_secret = state.pending_secret_approval(connection);
    let command_preview = if locked {
        None
    } else {
        state.command_approval_preview(connection)
    };
    let (local_override_username, local_override_identity_id) = if locked {
        (None, None)
    } else {
        let (username, identity_id) = state.local_override_for(connection.id);
        (username, identity_id.map(|id| id.to_string()))
    };
    let (host, resolved_username) = state.display_host_and_username(connection);
    ConnectionDto {
        id: connection.id.to_string(),
        name: connection.name.clone(),
        protocol: protocol_label(&connection.protocol).to_owned(),
        host,
        port: state.effective_port(connection),
        username: mask_when_locked(locked, connection.username.as_deref()),
        resolved_username,
        folder_id: connection.folder_id.map(|id| id.to_string()),
        folder_path: connection.folder_id.map_or_else(
            || "Root".to_owned(),
            |id| {
                folder_paths
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| state.folder_path(id))
            },
        ),
        tags: connection.tags.clone(),
        auth_method: connection
            .auth_method
            .map(auth_method_id)
            .map(str::to_owned),
        auth_method_label: connection.auth_method.map_or_else(
            || "Default — inferred at launch".to_owned(),
            |method| auth_method_label(method).to_owned(),
        ),
        identity_id: connection.identity_id.map(|id| id.to_string()),
        identity_name: connection.identity_id.and_then(|id| {
            identity_names
                .get(&id)
                .cloned()
                .or_else(|| identity_display_name(state, id))
        }),
        secret_ref: mask_when_locked(
            locked,
            connection
                .secret_ref
                .as_ref()
                .map(SecretRef::as_uri)
                .as_deref(),
        ),
        jump_host: mask_when_locked(locked, connection.jump_host.as_deref()),
        identity_file: mask_when_locked(locked, connection.identity_file.as_deref()),
        logging_enabled: connection.logging_enabled,
        ssh_keepalive_secs: pylora_launcher::parse_ssh_keepalive_secs(connection)
            .ok()
            .flatten(),
        pty_anti_idle: connection
            .extra
            .get("pty_anti_idle")
            .and_then(serde_json::Value::as_str)
            .filter(|value| matches!(*value, "inherit" | "true" | "false"))
            .map(str::to_owned),
        keepalive_max_idle_mins: connection
            .extra
            .get("keepalive_max_idle_mins")
            .and_then(serde_json::Value::as_str)
            .and_then(|value| {
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return None;
                }
                value.parse::<u32>().ok().filter(|mins| *mins <= 1440)
            }),
        ssh_forward_agent: matches!(
            connection
                .extra
                .get("ssh_forward_agent")
                .and_then(serde_json::Value::as_str),
            Some("true")
        ),
        has_local_override: !locked && state.has_local_override(connection),
        secret_approval_required: pending_secret.is_some(),
        pending_secret_ref: pending_secret
            .as_ref()
            .map(|(secret_ref, _host)| secret_ref.clone()),
        pending_secret_host: pending_secret
            .as_ref()
            .map(|(_secret_ref, host)| host.clone()),
        local_override_username,
        local_override_identity_id,
        ssh_cipher_tier: connection
            .extra
            .get("ssh_security_tier")
            .and_then(|value| value.as_str())
            .map(str::to_owned),
        launch_preview: if is_selected {
            state.launch_command_preview(connection)
        } else {
            String::new()
        },
        ssh_tunnels: connection
            .ssh_tunnels
            .iter()
            .map(|tunnel| ssh_tunnel_dto(locked, tunnel))
            .collect(),
        serial_config: connection.serial.as_ref().map(serial_config_dto),
        rdp_client: connection.rdp_client.map(rdp_client_id).map(str::to_owned),
        proxy_command: mask_when_locked(locked, connection.proxy_command.as_deref()),
        init_script: mask_when_locked(locked, connection.init_script.as_deref()),
        resolved_proxy_command: command_preview
            .as_ref()
            .and_then(|preview| preview.resolved_proxy_command.clone()),
        resolved_init_script: command_preview
            .as_ref()
            .and_then(|preview| preview.resolved_init_script.clone()),
        resolved_custom_command: command_preview
            .as_ref()
            .and_then(|preview| preview.resolved_custom_command.clone()),
        command_approval_digest: command_preview
            .as_ref()
            .and_then(|preview| preview.command_approval_digest.clone()),
        command_uses_shared_defaults: command_preview
            .as_ref()
            .is_some_and(|preview| preview.command_uses_shared_defaults),
    }
}

fn discovered_dto(index: usize, device: &DiscoveredDevice) -> DiscoveredDto {
    let (username, host, port) = split_endpoint(&device.endpoint);
    DiscoveredDto {
        index,
        name: device.label.clone(),
        host,
        port: port.unwrap_or(22),
        username,
        source: device.source.clone(),
        identity_file: None,
    }
}

fn inspector_dto(state: &AppState) -> InspectorDto {
    let selected = state.selected_connection();
    let local_bindings = selected
        .map(|connection| {
            state
                .local_bindings(connection)
                .into_iter()
                .map(|binding| BindingDto {
                    key: binding.key,
                    value: binding.value,
                    provenance: binding.provenance,
                })
                .collect()
        })
        .unwrap_or_default();
    let all_vault_sessions = state.sessions.iter().map(session_dto).collect::<Vec<_>>();
    let sessions = selected.map_or_else(Vec::new, |connection| {
        all_vault_sessions
            .iter()
            .filter(|session| session_matches_connection(&session.id, &connection.name))
            .cloned()
            .collect()
    });
    InspectorDto {
        local_bindings,
        git_scope: git_scope_id(state.git_scope).to_owned(),
        git_commits: state
            .active_git_history()
            .iter()
            .map(|commit| CommitDto {
                hash: commit.hash.clone(),
                short_hash: short_commit(&commit.hash),
                subject: commit.subject.clone(),
                author: commit.author.clone(),
                timestamp: commit.timestamp.clone(),
            })
            .collect(),
        inspected_commit_hash: state.expanded_commit_hash.clone(),
        inspected_diff: state.expanded_commit_files.clone(),
        sessions,
        all_vault_sessions,
        log_dir: state.log_dir_display.clone(),
        log_layout: log_layout_label(state.settings.logging.layout).to_owned(),
    }
}

fn session_dto(session: &SessionLogSummary) -> SessionDto {
    SessionDto {
        id: session.session_id.clone(),
        connection_name: session.session_id.clone(),
        started_at: session.started_at_unix,
        duration_ms: session.duration_ms,
        exit_code: session.exit_code,
        log_path: session
            .clean_path
            .as_ref()
            .map(|path| path.display().to_string()),
        raw_path: session
            .raw_path
            .as_ref()
            .map(|path| path.display().to_string()),
        cast_path: session
            .cast_path
            .as_ref()
            .map(|path| path.display().to_string()),
        size_bytes: session
            .raw_bytes
            .or(session.clean_bytes)
            .unwrap_or_default(),
    }
}

/// Slug `pylora-logging` derives from a connection name when it renders the
/// session id (`[A-Za-z0-9-]`, every other run collapsed into one dash).
///
/// Lowercased so the comparison against a session id is case-insensitive.
fn session_name_slug(name: &str) -> String {
    let mut slug = String::with_capacity(name.len());
    for character in name.chars() {
        if character.is_ascii_alphanumeric() {
            slug.push(character.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    slug.trim_matches('-').to_owned()
}

/// Whether one session id was produced for `connection_name`.
///
/// The name lands in the id as a whole slug fragment, delimited by the `-`/`_`
/// separators the filename template keeps, so `prod` never claims the
/// recordings of `prod-2`.
fn session_matches_connection(session_id: &str, connection_name: &str) -> bool {
    let slug = session_name_slug(connection_name);
    if slug.is_empty() {
        return false;
    }
    let haystack = session_id.to_ascii_lowercase();
    let bytes = haystack.as_bytes();
    let delimiter = |byte: u8| byte == b'-' || byte == b'_';
    let mut from = 0;
    while let Some(offset) = haystack[from..].find(&slug) {
        let start = from + offset;
        let end = start + slug.len();
        let left_delimited = start == 0 || delimiter(bytes[start - 1]);
        let right_delimited = end == bytes.len() || delimiter(bytes[end]);
        if left_delimited && right_delimited {
            return true;
        }
        from = end;
    }
    false
}

fn identities_dto(state: &AppState) -> IdentitiesDto {
    let vault_identities = if state.locked {
        Vec::new()
    } else {
        state
            .identities
            .iter()
            .map(|identity| vault_identity_dto(state, identity))
            .collect()
    };
    IdentitiesDto {
        summary: state.identities_summary(),
        vault_identities,
        personal_identities: state
            .personal_identities
            .iter()
            .map(personal_identity_dto)
            .collect(),
    }
}

fn vault_identity_dto(state: &AppState, identity: &IdentityEntry) -> IdentityDto {
    let resolved = state.resolved_identity(identity.id);
    IdentityDto {
        id: identity.id.to_string(),
        name: identity.name.clone(),
        auth_method: identity_auth_id(identity.auth_method).to_owned(),
        auth_method_label: identity_auth_label(identity.auth_method).to_owned(),
        share_bindings: identity.share_bindings,
        personal: false,
        username: field_text(identity.username.as_ref()),
        secret_ref: secret_text(identity.secret_ref.as_ref()),
        identity_file: field_text(identity.identity_file.as_ref()),
        resolved_username: resolved
            .as_ref()
            .map(|resolved| field_text(resolved.username.as_ref()))
            .unwrap_or_else(|| UNKNOWN.to_owned()),
        resolved_secret_ref: resolved
            .as_ref()
            .map(|resolved| secret_text(resolved.secret_ref.as_ref()))
            .unwrap_or_else(|| UNKNOWN.to_owned()),
        resolved_identity_file: resolved
            .as_ref()
            .map(|resolved| field_text(resolved.identity_file.as_ref()))
            .unwrap_or_else(|| UNKNOWN.to_owned()),
        has_local_override: resolved
            .as_ref()
            .is_some_and(|resolved| resolved.has_local_override),
        linked_personal_identity: resolved
            .as_ref()
            .and_then(|resolved| resolved.linked_personal_identity_name.clone()),
        linked_personal_identity_id: resolved
            .as_ref()
            .and_then(|r| r.linked_personal_identity_id.map(|id| id.to_string())),
    }
}

fn personal_identity_dto(identity: &IdentityEntry) -> IdentityDto {
    IdentityDto {
        id: identity.id.to_string(),
        name: identity.name.clone(),
        auth_method: identity_auth_id(identity.auth_method).to_owned(),
        auth_method_label: identity_auth_label(identity.auth_method).to_owned(),
        share_bindings: identity.share_bindings,
        personal: true,
        username: field_text(identity.username.as_ref()),
        secret_ref: secret_text(identity.secret_ref.as_ref()),
        identity_file: field_text(identity.identity_file.as_ref()),
        resolved_username: field_text(identity.username.as_ref()),
        resolved_secret_ref: secret_text(identity.secret_ref.as_ref()),
        resolved_identity_file: field_text(identity.identity_file.as_ref()),
        has_local_override: false,
        linked_personal_identity: None,
        linked_personal_identity_id: None,
    }
}

fn providers_dto(state: &AppState) -> ProvidersDto {
    ProvidersDto {
        items: state
            .provider_summaries()
            .into_iter()
            .map(|provider| ProviderDto {
                id: provider_id(provider.scheme),
                name: provider.name.to_owned(),
                label: provider.label,
                scheme: provider.scheme.to_owned(),
                tone: tone_id(provider.tone).to_owned(),
                detail: provider.status,
            })
            .collect(),
        password_manager_label: state.password_manager_label(),
        password_manager_tone: tone_id(state.password_manager_tone()).to_owned(),
        ssh_agent_label: state.ssh_agent_label(),
        ssh_agent_tone: tone_id(state.ssh_agent_tone()).to_owned(),
    }
}

fn settings_dto(state: &AppState) -> SettingsDto {
    let appearance = &state.settings.appearance;
    let logging = &state.settings.logging;
    SettingsDto {
        theme_preset: preset_id(appearance.theme),
        active_palette: palette_dto(state.palette()),
        presets: ThemePreset::ALL
            .iter()
            .map(|preset| ThemePresetDto {
                id: preset_id(*preset),
                label: preset.label().to_owned(),
                palette: palette_dto(preset.palette()),
            })
            .collect(),
        font_family: appearance.font_family.clone(),
        font_size: appearance.font_size,
        font_families: FONT_FAMILIES
            .iter()
            .map(|family| (*family).to_owned())
            .collect(),
        custom_bg: appearance.custom_bg.map(hex_color),
        custom_text: appearance.custom_text.map(hex_color),
        preferred_terminal: state.settings.preferred_terminal.clone(),
        available_terminals: state
            .available_terminals
            .iter()
            .map(|terminal| TerminalDto {
                id: terminal.binary().to_owned(),
                label: terminal.display_name().to_owned(),
            })
            .collect(),
        log_layout: log_layout_id(logging.layout).to_owned(),
        record_cast: logging.enable_cast,
        default_logging: logging.enabled,
        store_raw: logging.store_raw,
        store_clean: logging.store_clean,
        filename_template: logging.filename_template.clone(),
        redact_secrets: logging.redact_secrets,
        log_dir: state.log_dir_display.clone(),
        password_manager: password_manager_id(state.settings.password_manager).to_owned(),
        password_managers: PasswordManagerChoice::ALL
            .iter()
            .map(|choice| PasswordManagerDto {
                id: password_manager_id(*choice).to_owned(),
                label: choice.label().to_owned(),
            })
            .collect(),
        git_sync_mode: state.settings.git_sync_mode.id().to_owned(),
        git_auto_pull_mins: state.settings.git_auto_pull_mins,
        auto_lock_mins: state.settings.auto_lock_mins,
        ssh_keepalive_interval_secs: state.settings.ssh_keepalive_interval_secs,
        pty_anti_idle_enabled: state.settings.pty_anti_idle_enabled,
        keepalive_max_idle_mins: state.settings.keepalive_max_idle_mins,
        locale: state.settings.locale.clone(),
        app_version: env!("CARGO_PKG_VERSION").to_owned(),
        auto_check_updates: state.settings.auto_check_updates,
        notify_update_failures: state.settings.notify_update_failures,
        update_delay_hours: state.settings.update_delay_hours,
        update_channel: update_channel_id(state.settings.update_channel).to_owned(),
        skipped_update_version: state.settings.skipped_update_version.clone(),
    }
}

// ---------------------------------------------------------------------------
// Commands: read
// ---------------------------------------------------------------------------

/// Complete render model of the shell.
#[tauri::command]
pub fn get_snapshot(state: State<'_, SharedState>) -> Result<AppSnapshot, String> {
    let state = lock(&state)?;
    Ok(snapshot(&state))
}

/// List local serial/UART ports, including inactive interfaces on request.
#[tauri::command]
pub async fn list_serial_ports(
    include_inactive: Option<bool>,
) -> Result<Vec<SerialPortDto>, String> {
    let include_inactive = include_inactive.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        pylora_launcher::discover_serial_ports(include_inactive)
            .into_iter()
            .map(serial_port_dto)
            .collect()
    })
    .await
    .map_err(|error| format!("serial port scan failed: {error}"))
}

/// Send one ICMP echo probe off the UI thread.
#[tauri::command]
pub async fn net_ping_once(
    target: String,
    seq: u32,
    timeout_ms: Option<u64>,
) -> Result<pylora_launcher::PingSample, String> {
    let timeout_ms = timeout_ms.unwrap_or(2_000);
    tauri::async_runtime::spawn_blocking(move || {
        pylora_launcher::ping_once(&target, seq, timeout_ms)
    })
    .await
    .map_err(|error| format!("ping probe failed: {error}"))?
    .map_err(|error| error.to_string())
}

/// Trace the network path to a target off the UI thread.
#[tauri::command]
pub async fn net_traceroute(
    app: tauri::AppHandle,
    target: String,
    max_hops: Option<u8>,
    timeout_ms: Option<u64>,
) -> Result<pylora_launcher::TracerouteResult, String> {
    let max_hops = max_hops.unwrap_or(15);
    let timeout_ms = timeout_ms.unwrap_or(2_000);
    tauri::async_runtime::spawn_blocking(move || {
        pylora_launcher::traceroute_streaming(&target, max_hops, timeout_ms, |hop| {
            let _ = app.emit("net-traceroute-hop", hop.clone());
        })
    })
    .await
    .map_err(|error| format!("traceroute failed: {error}"))?
    .map_err(|error| error.to_string())
}

/// Check whether a TCP port accepts connections off the UI thread.
#[tauri::command]
pub async fn net_tcp_port_check(
    host: String,
    port: u16,
    timeout_ms: Option<u64>,
) -> Result<pylora_launcher::TcpCheckResult, String> {
    let timeout_ms = timeout_ms.unwrap_or(1_000);
    tauri::async_runtime::spawn_blocking(move || {
        pylora_launcher::tcp_port_check(&host, port, timeout_ms)
    })
    .await
    .map_err(|error| format!("TCP port check failed: {error}"))?
    .map_err(|error| error.to_string())
}

/// Resolve a hostname with the platform resolver off the UI thread.
#[tauri::command]
pub async fn net_dns_lookup(host: String) -> Result<pylora_launcher::DnsLookupResult, String> {
    tauri::async_runtime::spawn_blocking(move || pylora_launcher::dns_lookup(&host))
        .await
        .map_err(|error| format!("DNS lookup failed: {error}"))?
        .map_err(|error| error.to_string())
}

/// Probe every secret backend off the UI thread.
#[tauri::command]
pub async fn probe_providers(state: State<'_, SharedState>) -> Result<AppSnapshot, String> {
    {
        let mut state = lock(&state)?;
        state.provider_probe_started();
    }
    let probes = tauri::async_runtime::spawn_blocking(probe_all_providers_blocking)
        .await
        .map_err(|error| format!("provider probe failed: {error}"))?;
    let mut state = lock(&state)?;
    state.apply_provider_probes(probes);
    state.provider_notice();
    Ok(snapshot(&state))
}

/// List one password manager's live catalog for the secret browser.
///
/// Only metadata crosses IPC: item names, vault/group labels and the reference
/// base. Values stay in the provider; the UI inserts a reference such as
/// `op://vault/item/password` into the form.
#[tauri::command]
pub async fn list_secret_items(scheme: String) -> Result<Vec<SecretCatalogItemDto>, String> {
    let scheme = scheme.trim().to_ascii_lowercase();
    if !matches!(
        scheme.as_str(),
        "op" | "bw"
            | "pass"
            | "ssh-agent"
            | "keychain"
            | "keeper"
            | "protonpass"
            | "dashlane"
            | "doppler"
            | "infisical"
            | "keepassxc"
    ) {
        return Err(format!("unknown secret provider '{scheme}'"));
    }
    let items = tauri::async_runtime::spawn_blocking(move || {
        crate::state::fetch_live_secret_items_blocking(&scheme)
    })
    .await
    .map_err(|error| format!("secret listing failed: {error}"))?
    .map_err(|error| error.to_string())?;
    Ok(items.into_iter().map(secret_catalog_item_dto).collect())
}

// ---------------------------------------------------------------------------
// Commands: navigator, filters and selection
// ---------------------------------------------------------------------------

/// Apply the navigator search query.
#[tauri::command]
pub fn set_search(state: State<'_, SharedState>, query: String) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.set_search_query(&query);
    Ok(snapshot(&state))
}

/// Apply a protocol filter pill (`all`, `ssh`, `rdp` or `vnc`).
#[tauri::command]
pub fn set_protocol_filter(
    state: State<'_, SharedState>,
    filter: String,
) -> Result<AppSnapshot, String> {
    let filter = parse_protocol_filter(&filter)?;
    let mut state = lock(&state)?;
    state.set_protocol_filter(filter);
    Ok(snapshot(&state))
}

/// Click a vault row by its on-disk root.
///
/// Only roots the managed vault registry knows about are accepted, so the
/// webview can never point the vault loader at an arbitrary directory. An
/// inactive vault is switched to; either way every filter is dropped so the
/// table lists all of that vault's connections (the vault row doubles as the
/// tree's `All Connections` row).
#[tauri::command]
pub fn select_vault(state: State<'_, SharedState>, root: String) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    let root = managed_vault_root(&mut state, &root)?;
    state.select_vault_all_connections(root);
    Ok(snapshot(&state))
}

/// Fold or unfold one vault's folder tree.
#[tauri::command]
pub fn toggle_vault_expanded(
    state: State<'_, SharedState>,
    root: String,
) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.toggle_vault_expanded(PathBuf::from(root));
    Ok(snapshot(&state))
}

/// Filter the table to one folder, or show every connection.
#[tauri::command]
pub fn select_folder(
    state: State<'_, SharedState>,
    folder_id: Option<String>,
) -> Result<AppSnapshot, String> {
    let folder_id = folder_id.as_deref().map(parse_uuid).transpose()?;
    let mut state = lock(&state)?;
    match folder_id {
        Some(id) => state.select_folder(id),
        None => state.select_all_connections(),
    }
    Ok(snapshot(&state))
}

/// Fold or unfold one folder's subtree.
#[tauri::command]
pub fn toggle_folder_expanded(
    state: State<'_, SharedState>,
    folder_id: String,
) -> Result<AppSnapshot, String> {
    let folder_id = parse_uuid(&folder_id)?;
    let mut state = lock(&state)?;
    state.toggle_folder_expanded(folder_id);
    Ok(snapshot(&state))
}

/// Switch the table to the virtual `Discovered (SSH)` folder.
#[tauri::command]
pub fn select_discovered_folder(state: State<'_, SharedState>) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.select_discovered_folder();
    Ok(snapshot(&state))
}

/// Re-run live SSH-config discovery and return the refreshed snapshot.
#[tauri::command]
pub fn refresh_discovered(state: State<'_, SharedState>) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.refresh_discovered();
    Ok(snapshot(&state))
}

/// Toggle one tag chip (`multi` keeps the other chips selected).
#[tauri::command]
pub fn toggle_tag(
    state: State<'_, SharedState>,
    tag: String,
    multi: bool,
) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.select_tag(&tag, multi);
    Ok(snapshot(&state))
}

/// Clear the folder, tag and search filters.
#[tauri::command]
pub fn clear_filters(state: State<'_, SharedState>) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.clear_filters();
    Ok(snapshot(&state))
}

/// Select one vault connection.
#[tauri::command]
pub fn select_connection(state: State<'_, SharedState>, id: String) -> Result<AppSnapshot, String> {
    let id = parse_uuid(&id)?;
    let mut state = lock(&state)?;
    state.select_connection(id);
    Ok(snapshot(&state))
}

/// Preview one discovered host by its table index.
#[tauri::command]
pub fn select_discovered(
    state: State<'_, SharedState>,
    index: usize,
) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    let device_id = state
        .discovered
        .get(index)
        .map(|device| device.id.clone())
        .ok_or_else(|| format!("no discovered host at index {index}"))?;
    state.select_discovered(&device_id);
    Ok(snapshot(&state))
}

// ---------------------------------------------------------------------------
// Commands: launch and probing
// ---------------------------------------------------------------------------

/// Launch one vault connection into its external client.
///
/// Runs on a blocking worker: resolving an `op://`/keychain secret reference
/// shells out to a password-manager CLI and must never stall the IPC thread.
#[tauri::command(async)]
pub fn launch_connection(
    state: State<'_, SharedState>,
    id: String,
    force_new: Option<bool>,
    runtime_overrides: Option<BTreeMap<String, String>>,
) -> Result<AppSnapshot, String> {
    let id = parse_uuid(&id)?;
    let runtime_overrides = runtime_overrides.unwrap_or_default();
    crate::state::validate_runtime_overrides(&runtime_overrides)?;
    let mut state = lock(&state)?;
    state.launch_with_options_and_overrides(id, force_new.unwrap_or(false), runtime_overrides);
    Ok(snapshot(&state))
}

/// Launch one SSH connection's SFTP session into its external terminal.
///
/// Runs on a blocking worker for the same reason as [`launch_connection`]:
/// resolving an external secret reference may shell out to a manager CLI.
#[tauri::command(async)]
pub fn launch_sftp(
    state: State<'_, SharedState>,
    id: String,
    runtime_overrides: Option<BTreeMap<String, String>>,
) -> Result<AppSnapshot, String> {
    let id = parse_uuid(&id)?;
    let runtime_overrides = runtime_overrides.unwrap_or_default();
    crate::state::validate_runtime_overrides(&runtime_overrides)?;
    let mut state = lock(&state)?;
    state.launch_sftp_with_overrides(id, runtime_overrides);
    Ok(snapshot(&state))
}

/// Sign in to or unlock a secret provider without exposing secrets over IPC.
///
/// 1Password uses `op signin` in the background so the native desktop app
/// approval/biometric prompt is triggered without touching user profile,
/// vaults or items; Bitwarden still opens `bw unlock` in the configured
/// terminal because its CLI has no desktop approval socket.
#[tauri::command]
pub async fn unlock_secret_provider(
    state: State<'_, SharedState>,
    scheme: String,
) -> Result<(), String> {
    match scheme.as_str() {
        "op" => tauri::async_runtime::spawn_blocking(sign_in_to_one_password)
            .await
            .map_err(|error| format!("1Password sign-in failed to start: {error}"))?,
        "bw" => {
            let preferred = {
                let state = lock(&state)?;
                state.preferred_terminal()
            };
            crate::state::launch_provider_unlock_terminal(preferred, "bw")
        }
        other => Err(format!("unsupported secret provider scheme: {other}")),
    }
}

/// Wait up to 60 seconds for a background `op signin` to trigger and pass
/// 1Password desktop approval. Stdout is discarded; stderr is drained and its
/// first non-empty line is surfaced on failure.
fn sign_in_to_one_password() -> Result<(), String> {
    let mut direct = Command::new("op");
    direct
        .arg("signin")
        .env("OP_BIOMETRIC_UNLOCK_ENABLED", "true")
        .env_remove("PYLORA_VAULT_PASSPHRASE");
    let direct_result = wait_for_op_signin(&mut direct, "op signin");
    #[cfg(target_os = "linux")]
    if let Err(error) = &direct_result
        && error.to_ascii_lowercase().contains("connection reset")
    {
        let mut fallback = Command::new("systemd-run");
        fallback
            .args([
                "--user",
                "--wait",
                "--quiet",
                "--collect",
                "--setenv=OP_BIOMETRIC_UNLOCK_ENABLED=true",
                "op",
                "signin",
            ])
            .env_remove("PYLORA_VAULT_PASSPHRASE");
        return wait_for_op_signin(&mut fallback, "systemd-run op signin");
    }
    direct_result
}

/// Run one `op signin` command with detached stdin, discarded stdout, drained
/// stderr and the shared 60-second timeout.
fn wait_for_op_signin(cmd: &mut Command, label: &str) -> Result<(), String> {
    const TIMEOUT: Duration = Duration::from_secs(60);
    const STDERR_LIMIT: u64 = 8 * 1024;
    const INTEGRATION_HINT: &str =
        "Enable 1Password → Settings → Developer → Integrate with 1Password CLI, then try again.";
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound if label == "op signin" => {
            format!("The 1Password CLI ('op') is not installed. Install it and {INTEGRATION_HINT}")
        }
        _ => format!("Could not run '{label}': {error}. {INTEGRATION_HINT}"),
    })?;
    let stderr_rx = child.stderr.take().map(|mut pipe| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut limited = pipe.by_ref().take(STDERR_LIMIT);
            let mut buffer = Vec::new();
            let _ = limited.read_to_end(&mut buffer);
            let _ = tx.send(buffer);
        });
        rx
    });
    let deadline = Instant::now() + TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => {
                let stderr = stderr_rx
                    .as_ref()
                    .and_then(|rx| rx.recv_timeout(Duration::from_millis(250)).ok())
                    .unwrap_or_default();
                let detail = first_non_empty_stderr_line(&stderr);
                let message = match detail {
                    Some(detail) => {
                        format!("1Password sign-in did not complete ({status}): {detail}")
                    }
                    None => format!("1Password sign-in did not complete ({status})"),
                };
                return Err(format!("{message}. {INTEGRATION_HINT}"));
            }
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "Timed out waiting for 1Password desktop approval. {INTEGRATION_HINT}"
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "Could not wait for '{label}': {error}. {INTEGRATION_HINT}"
                ));
            }
        }
    }
}

/// First non-empty trimmed stderr line, capped at 200 characters.
fn first_non_empty_stderr_line(stderr: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stderr);
    let line = text.lines().map(str::trim).find(|line| !line.is_empty())?;
    if line.chars().count() <= 200 {
        return Some(line.to_owned());
    }
    let mut truncated: String = line.chars().take(199).collect();
    truncated.push('…');
    Some(truncated)
}

/// Launch one discovered host without importing it.
///
/// Runs on a blocking worker for the same reason as [`launch_connection`].
#[tauri::command(async)]
pub fn launch_discovered(
    state: State<'_, SharedState>,
    index: usize,
) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.launch_discovered(index);
    Ok(snapshot(&state))
}

/// Launch an ad-hoc serial/UART port in the configured terminal, wrapped in
/// session logging by default.
#[tauri::command(async)]
#[allow(clippy::too_many_arguments)]
pub fn launch_serial_port(
    state: State<'_, SharedState>,
    device: String,
    baud_rate: u32,
    data_bits: u8,
    parity: String,
    stop_bits: u8,
    flow_control: String,
    record_session: Option<bool>,
) -> Result<AppSnapshot, String> {
    let config = serial_config_from_dto(&SerialConfigDto {
        device,
        baud_rate,
        data_bits,
        parity,
        stop_bits,
        flow_control,
    })?;
    let mut state = lock(&state)?;
    state.launch_serial_port(config, record_session.unwrap_or(true))?;
    Ok(snapshot(&state))
}

/// Save a serial port configuration as a `Serial` vault connection.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn save_serial_port_to_vault(
    state: State<'_, SharedState>,
    name: String,
    folder_id: Option<String>,
    device: String,
    baud_rate: u32,
    data_bits: u8,
    parity: String,
    stop_bits: u8,
    flow_control: String,
) -> Result<AppSnapshot, String> {
    let folder_id = folder_id.as_deref().map(parse_uuid).transpose()?;
    let config = serial_config_from_dto(&SerialConfigDto {
        device,
        baud_rate,
        data_bits,
        parity,
        stop_bits,
        flow_control,
    })?;
    let mut state = lock(&state)?;
    state.save_serial_port_to_vault(&name, folder_id, config)?;
    Ok(snapshot(&state))
}

/// Import one discovered host as a real vault connection.
#[tauri::command]
pub fn import_discovered(
    state: State<'_, SharedState>,
    index: usize,
) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.import_discovered(index);
    Ok(snapshot(&state))
}

/// Probe one SSH connection's negotiated algorithms off the UI thread.
#[tauri::command]
pub async fn probe_ssh_ciphers(
    state: State<'_, SharedState>,
    id: String,
) -> Result<AppSnapshot, String> {
    let connection_id = parse_uuid(&id)?;
    let started = {
        let mut state = lock(&state)?;
        state.select_connection(connection_id);
        state.begin_ssh_probe()
    };
    let Some((connection_id, host, port)) = started else {
        let state = lock(&state)?;
        return Ok(snapshot(&state));
    };
    let result = match tauri::async_runtime::spawn_blocking(move || {
        pylora_launcher::probe_ssh_algorithms(&host, port)
    })
    .await
    {
        Ok(result) => result,
        Err(join_error) => {
            // A panicked worker must still clear `probingConnectionId`.
            let mut state = lock(&state)?;
            state.finish_ssh_probe(
                connection_id,
                Err(CoreError::Adapter(join_error.to_string())),
            );
            return Ok(snapshot(&state));
        }
    };
    let mut state = lock(&state)?;
    state.finish_ssh_probe(connection_id, result);
    Ok(snapshot(&state))
}

/// Prepare a bulk SSH cipher probe for a whole vault or folder subtree.
#[tauri::command]
pub fn prepare_bulk_ssh_probe(
    state: State<'_, SharedState>,
    vault_root: Option<String>,
    folder_id: Option<String>,
) -> Result<BulkSshProbePlanDto, String> {
    let folder_uuid = folder_id.as_deref().map(parse_uuid).transpose()?;
    let mut state = lock(&state)?;
    if let Some(root) = vault_root.as_deref() {
        let managed_root = managed_vault_root(&mut state, root)?;
        if managed_root != state.vault_root {
            state.select_vault_all_connections(managed_root);
        }
    }
    let targets = state.prepare_bulk_ssh_probe(folder_uuid)?;
    Ok(BulkSshProbePlanDto {
        vault_root: state.vault_root.display().to_string(),
        targets: targets
            .into_iter()
            .map(|target| BulkSshProbeTargetDto {
                connection_id: target.connection_id.to_string(),
                name: target.name,
                host: target.host,
                port: target.port,
                folder_name: target.folder_name,
                current_tier: target.current_tier,
                resolve_error: target.resolve_error,
            })
            .collect(),
    })
}

/// Probe one SSH connection's algorithms without persisting anything.
#[tauri::command]
pub async fn probe_ssh_ciphers_dry_run(
    state: State<'_, SharedState>,
    connection_id: String,
) -> Result<BulkSshProbeResultDto, String> {
    let connection_uuid = parse_uuid(&connection_id)?;
    let (vault_root, host, port) = {
        let state = lock(&state)?;
        let vault_root = state.vault_root.clone();
        let (host, port) = state.resolve_ssh_probe_target(connection_uuid)?;
        (vault_root, host, port)
    };
    let probe_host = host.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        pylora_launcher::probe_ssh_algorithms(&probe_host, port)
    })
    .await
    .map_err(|error| format!("SSH probe failed: {error}"))?
    .map_err(|error| error.to_string())?;
    // Record provenance against the vault/host/port captured when the
    // probe started, so apply can reject results that went stale while
    // this probe was in flight.
    {
        let mut state = lock(&state)?;
        state.record_bulk_ssh_probe(connection_uuid, vault_root, host, port, result.profile.tier);
    }
    Ok(BulkSshProbeResultDto {
        connection_id: connection_uuid.to_string(),
        host: result.host,
        port: result.port,
        tier: result.profile.tier.as_str().to_owned(),
        kex_algorithms: result.profile.kex_algorithms.to_owned(),
        ciphers: result.profile.ciphers.to_owned(),
        warnings: result.warnings,
    })
}

/// Apply user-selected bulk probe tiers in one commit.
#[tauri::command]
pub fn apply_bulk_ssh_probes(
    state: State<'_, SharedState>,
    vault_root: String,
    items: Vec<ApplyBulkSshProbeItemInput>,
) -> Result<AppSnapshot, String> {
    let mut parsed = Vec::with_capacity(items.len());
    for item in items {
        let tier = match item.tier.as_str() {
            "PostQuantum" => pylora_launcher::ssh_probe::SshSecurityTier::PostQuantum,
            "Modern" => pylora_launcher::ssh_probe::SshSecurityTier::Modern,
            "Compat" => pylora_launcher::ssh_probe::SshSecurityTier::Compat,
            "Legacy" => pylora_launcher::ssh_probe::SshSecurityTier::Legacy,
            "AncientLegacy" => pylora_launcher::ssh_probe::SshSecurityTier::AncientLegacy,
            other => return Err(format!("unknown SSH security tier '{other}'")),
        };
        parsed.push((parse_uuid(&item.connection_id)?, tier));
    }
    let mut state = lock(&state)?;
    state.apply_bulk_ssh_probes(Path::new(&vault_root), &parsed)?;
    Ok(snapshot(&state))
}

// ---------------------------------------------------------------------------
// Commands: connections and folders
// ---------------------------------------------------------------------------

/// Create or update one connection, commit it, and select it.
#[tauri::command]
pub fn save_connection(
    state: State<'_, SharedState>,
    payload: SaveConnectionInput,
) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    if let Some(target_root) = payload.vault_root.as_deref() {
        let managed_root = managed_vault_root(&mut state, target_root)?;
        if managed_root != state.vault_root {
            state.select_vault_all_connections(managed_root);
        }
    }
    let connection = connection_from_input(&state, payload)?;
    state.save_connection_entry(&connection)?;
    Ok(snapshot(&state))
}

/// Duplicate one connection under a new id and copy name.
#[tauri::command]
pub fn duplicate_connection(
    state: State<'_, SharedState>,
    id: String,
) -> Result<AppSnapshot, String> {
    let id = parse_uuid(&id)?;
    let mut state = lock(&state)?;
    state.duplicate_connection(id)?;
    Ok(snapshot(&state))
}

/// Quick-connect to a host, optionally saving the connection to the vault.
#[tauri::command(async)]
pub fn quick_connect(
    state: State<'_, SharedState>,
    protocol: String,
    host: String,
    port: Option<u16>,
    username: Option<String>,
    save_to_vault: bool,
    name: Option<String>,
) -> Result<AppSnapshot, String> {
    let protocol = parse_protocol(&protocol)?;
    let mut state = lock(&state)?;
    state.quick_connect(protocol, host, port, username, save_to_vault, name)?;
    Ok(snapshot(&state))
}

/// Delete one connection and commit the removal.
#[tauri::command]
pub fn delete_connection(state: State<'_, SharedState>, id: String) -> Result<AppSnapshot, String> {
    let id = parse_uuid(&id)?;
    let mut state = lock(&state)?;
    state.delete_connection(id);
    Ok(snapshot(&state))
}

/// Delete multiple connections in one vault commit.
#[tauri::command]
pub fn bulk_delete_connections(
    state: State<'_, SharedState>,
    connection_ids: Vec<String>,
) -> Result<AppSnapshot, String> {
    let ids = connection_ids
        .iter()
        .map(|id| parse_uuid(id))
        .collect::<Result<Vec<_>, _>>()?;
    let mut state = lock(&state)?;
    state.bulk_delete_connections(&ids)?;
    Ok(snapshot(&state))
}

/// Move multiple connections into one folder (`None` = vault root).
#[tauri::command]
pub fn bulk_move_connections(
    state: State<'_, SharedState>,
    connection_ids: Vec<String>,
    folder_id: Option<String>,
) -> Result<AppSnapshot, String> {
    let ids = connection_ids
        .iter()
        .map(|id| parse_uuid(id))
        .collect::<Result<Vec<_>, _>>()?;
    let folder_id = folder_id.as_deref().map(parse_uuid).transpose()?;
    let mut state = lock(&state)?;
    state.bulk_move_connections(&ids, folder_id)?;
    Ok(snapshot(&state))
}

/// Add and/or remove tags on multiple connections.
#[tauri::command]
pub fn bulk_tag_connections(
    state: State<'_, SharedState>,
    connection_ids: Vec<String>,
    add_tags: Vec<String>,
    remove_tags: Vec<String>,
) -> Result<AppSnapshot, String> {
    let ids = connection_ids
        .iter()
        .map(|id| parse_uuid(id))
        .collect::<Result<Vec<_>, _>>()?;
    let mut state = lock(&state)?;
    state.bulk_tag_connections(&ids, &add_tags, &remove_tags)?;
    Ok(snapshot(&state))
}

/// Approve the vault-defined commands on one connection locally.
#[tauri::command]
pub fn approve_connection_command(
    state: State<'_, SharedState>,
    connection_id: String,
    expected_digest: String,
) -> Result<AppSnapshot, String> {
    let connection_id = parse_uuid(&connection_id)?;
    let mut state = lock(&state)?;
    state.approve_connection_command(connection_id, &expected_digest)?;
    Ok(snapshot(&state))
}

/// Create one folder and commit it.
#[tauri::command]
pub fn create_folder(
    state: State<'_, SharedState>,
    name: String,
    parent_id: Option<String>,
) -> Result<AppSnapshot, String> {
    let parent_id = parent_id.as_deref().map(parse_uuid).transpose()?;
    let mut state = lock(&state)?;
    state.create_folder_entry(&name, parent_id)?;
    Ok(snapshot(&state))
}

/// Move one folder up or down among its siblings.
#[tauri::command]
pub fn move_folder(
    state: State<'_, SharedState>,
    id: String,
    up: bool,
) -> Result<AppSnapshot, String> {
    let id = parse_uuid(&id)?;
    let mut state = lock(&state)?;
    state.move_folder(id, up);
    Ok(snapshot(&state))
}

/// Delete one folder, reparenting its contents to its parent.
#[tauri::command]
pub fn delete_folder(state: State<'_, SharedState>, id: String) -> Result<AppSnapshot, String> {
    let id = parse_uuid(&id)?;
    let mut state = lock(&state)?;
    state.delete_folder(id);
    Ok(snapshot(&state))
}

/// Drag-and-drop reorder: drop `dragged_id` into `target_id`'s sibling slot.
#[tauri::command]
pub fn reorder_folder(
    state: State<'_, SharedState>,
    dragged_id: String,
    target_id: String,
) -> Result<AppSnapshot, String> {
    let dragged_id = parse_uuid(&dragged_id)?;
    let target_id = parse_uuid(&target_id)?;
    let mut state = lock(&state)?;
    state.reorder_folder_before(dragged_id, target_id);
    Ok(snapshot(&state))
}

/// Drag-and-drop reparenting: drop `folder_id` into `parent_id` (`null` = root).
#[tauri::command]
pub fn move_folder_to_parent(
    folder_id: String,
    parent_id: Option<String>,
    state: State<'_, SharedState>,
) -> Result<AppSnapshot, String> {
    let folder_id = parse_uuid(&folder_id)?;
    let parent_id = parent_id.as_deref().map(parse_uuid).transpose()?;
    let mut state = lock(&state)?;
    state.reparent_folder(folder_id, parent_id)?;
    Ok(snapshot(&state))
}

// ---------------------------------------------------------------------------
// Commands: vaults
// ---------------------------------------------------------------------------

/// Create a new vault (`encrypt` requires a password) and switch to it.
#[tauri::command]
pub async fn create_vault(
    state: State<'_, SharedState>,
    name: String,
    encrypt: bool,
    password: Option<String>,
    remember_in_keychain: Option<bool>,
) -> Result<AppSnapshot, String> {
    // Zeroize the incoming allocation as soon as the password is copied into
    // the secret buffer.
    let password = password.map(Zeroizing::new);
    let secret = password
        .as_ref()
        .map(|password| SecretString::from(password.as_str()));
    let remember = remember_in_keychain.unwrap_or(true);
    let mut state = lock(&state)?;
    state.create_vault_with_password(&name, encrypt, secret)?;
    if remember && state.vault_encrypted {
        remember_vmk(&mut state);
    }
    Ok(snapshot(&state))
}

/// Clone a Git vault off the UI thread and switch to it.
#[tauri::command]
pub async fn clone_vault(
    state: State<'_, SharedState>,
    name: String,
    url: String,
) -> Result<AppSnapshot, String> {
    let prepared = {
        let mut state = lock(&state)?;
        state.begin_clone_vault_with(&name, &url)
    };
    let Ok((url, destination)) = prepared else {
        let state = lock(&state)?;
        return Ok(snapshot(&state));
    };
    let clone_destination = destination.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        GitRepo::clone_repo(&url, &clone_destination).map(|_repo| ())
    })
    .await
    .map_err(|error| format!("git clone task failed: {error}"))?;
    let mut state = lock(&state)?;
    state.finish_clone_vault(destination, result);
    Ok(snapshot(&state))
}

/// Unlock an encrypted vault with its password.
#[tauri::command]
pub async fn unlock_vault(
    state: State<'_, SharedState>,
    password: String,
    remember_in_keychain: Option<bool>,
) -> Result<AppSnapshot, String> {
    // Zeroize the incoming allocation as soon as the password is copied into
    // the secret buffer.
    let password = Zeroizing::new(password);
    let remember = remember_in_keychain.unwrap_or(true);
    let mut state = lock(&state)?;
    state.unlock_with_password(SecretString::from(password.as_str()))?;
    if remember {
        remember_vmk(&mut state);
    }
    Ok(snapshot(&state))
}

/// Unlock the active vault with the master-key handle saved in the OS keychain.
///
/// The keychain lookup runs off the IPC thread (it shells out to the
/// platform credential store); the state lock is only held to read the
/// vault id and to apply the unlock.
#[tauri::command(async)]
pub async fn unlock_vault_from_keychain(
    state: State<'_, SharedState>,
) -> Result<AppSnapshot, String> {
    let vault_id = {
        let state = lock(&state)?;
        if !state.locked {
            return Ok(snapshot(&state));
        }
        state.active_vault.id
    };
    let loaded = tauri::async_runtime::spawn_blocking(move || {
        crate::vault_keychain::load_vault_vmk(vault_id)
    })
    .await
    .map_err(|error| format!("keychain lookup task failed: {error}"))??;
    let Some(vmk) = loaded else {
        return Err(
            "No saved key found in the system keychain for this vault — unlock with your password once to save one"
                .to_owned(),
        );
    };
    let mut state = lock(&state)?;
    // The vault may have been switched while the keychain lookup ran: the
    // saved key is only valid for the vault it was fetched for.
    if state.active_vault.id != vault_id {
        return Err("Vault changed while loading the saved key".to_owned());
    }
    if !state.locked {
        return Ok(snapshot(&state));
    }
    state.unlock_with_vmk(vmk)?;
    state.keychain_passphrase = true;
    Ok(snapshot(&state))
}

/// Unlock the active encrypted vault using a team recipient key file.
///
/// The key JSON is consumed once; nothing is persisted or logged.
#[tauri::command(async)]
pub fn unlock_vault_with_recipient(
    state: State<'_, SharedState>,
    secret_key_json: String,
) -> Result<AppSnapshot, String> {
    let borrowed = Zeroizing::new(secret_key_json);
    let trimmed = borrowed.trim();
    if trimmed.is_empty() {
        return Err("Paste or choose a recipient key file to unlock".to_owned());
    }
    // Validate the outer JSON object shape without copying key material into
    // a non-zeroizing intermediate value.
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err("Invalid key file JSON: expected a JSON object".to_owned());
    }
    let mut state = lock(&state)?;
    if !state.vault_encrypted {
        return Err("This vault is not encrypted — nothing to unlock".to_owned());
    }
    if !state.locked {
        return Ok(snapshot(&state));
    }
    state.unlock_with_recipient_key_json(trimmed)?;
    Ok(snapshot(&state))
}

/// List enrolled team recipients of the active encrypted vault.
#[tauri::command]
pub fn list_vault_recipients(
    state: State<'_, SharedState>,
) -> Result<Vec<VaultRecipientDto>, String> {
    let state = lock(&state)?;
    Ok(state
        .list_vault_recipients()?
        .into_iter()
        .map(vault_recipient_dto)
        .collect())
}

/// Enrol a team recipient by its public key JSON.
#[tauri::command]
pub fn add_vault_recipient(
    state: State<'_, SharedState>,
    recipient_id: String,
    public_key_json: String,
) -> Result<AppSnapshot, String> {
    let public_key: pylora_vault::crypto::HybridKemPublicKey = serde_json::from_str(
        public_key_json.trim(),
    )
    .map_err(|error| {
        format!(
            "Invalid recipient public key JSON — paste the full JSON recipient public key ({error})"
        )
    })?;
    let mut state = lock(&state)?;
    state.add_vault_recipient(&recipient_id, &public_key)?;
    Ok(snapshot(&state))
}

/// Remove a team recipient, optionally rotating the vault key.
#[tauri::command]
pub fn remove_vault_recipient(
    state: State<'_, SharedState>,
    recipient_id: String,
    rotate_vmk: Option<bool>,
    passphrase: Option<String>,
) -> Result<AppSnapshot, String> {
    let passphrase = passphrase
        .map(Zeroizing::new)
        .filter(|value| !value.is_empty())
        .map(|value| SecretString::from(value.as_str()));
    let mut state = lock(&state)?;
    state.remove_vault_recipient(&recipient_id, rotate_vmk.unwrap_or(false), passphrase)?;
    Ok(snapshot(&state))
}

/// Verify the persisted manifest signature of the active vault.
#[tauri::command]
pub fn verify_vault_signature(
    state: State<'_, SharedState>,
) -> Result<ManifestSignatureStatusDto, String> {
    let mut state = lock(&state)?;
    let check = state.verify_vault_signature()?;
    Ok(ManifestSignatureStatusDto {
        status: check.status,
        signer_id: check.signer_id,
        fingerprint: check.fingerprint,
        detail: check.detail,
    })
}

/// Lock the active vault, dropping the VMK/// Lock the active vault, dropping the VMK and every decrypted entity.
#[tauri::command]
pub fn lock_vault(state: State<'_, SharedState>) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.lock_vault();
    Ok(snapshot(&state))
}

/// Append a local notification to the active vault's history.
#[tauri::command]
pub fn record_notification(
    state: State<'_, SharedState>,
    tone: String,
    message: String,
    details: Option<String>,
) -> Result<AppSnapshot, String> {
    let tone = parse_notification_tone(&tone)?;
    let mut state = lock(&state)?;
    state.record_notification(tone, message, details);
    Ok(snapshot(&state))
}

/// Mark every local notification in the active vault as read.
#[tauri::command]
pub fn mark_notifications_read(state: State<'_, SharedState>) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.mark_notifications_read();
    Ok(snapshot(&state))
}

/// Clear the active vault's local notification history.
#[tauri::command]
pub fn clear_notifications(state: State<'_, SharedState>) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.clear_notifications();
    Ok(snapshot(&state))
}

/// Remove one local notification from the active vault's history.
#[tauri::command]
pub fn dismiss_notification(
    state: State<'_, SharedState>,
    id: String,
) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.dismiss_notification(&id);
    Ok(snapshot(&state))
}

/// Seal every entity of a plaintext vault with a new password.
#[tauri::command]
pub async fn encrypt_vault(
    state: State<'_, SharedState>,
    password: String,
    remember_in_keychain: Option<bool>,
) -> Result<AppSnapshot, String> {
    // Zeroize the incoming allocation as soon as the password is copied into
    // the secret buffer.
    let password = Zeroizing::new(password);
    let remember = remember_in_keychain.unwrap_or(true);
    let mut state = lock(&state)?;
    state.encrypt_with_password(SecretString::from(password.as_str()))?;
    if remember {
        remember_vmk(&mut state);
    }
    Ok(snapshot(&state))
}

/// Delete the active vault's saved key handle from the OS keychain.
#[tauri::command]
pub fn forget_vault_passphrase(state: State<'_, SharedState>) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    let vault_id = state.active_vault.id;
    let vault_name = state.active_vault.name.clone();
    match vault_keychain::delete_vault_vmk(vault_id) {
        Ok(()) => {
            state.keychain_passphrase = false;
            state.status = StatusMessage {
                text: format!("Removed the saved key for '{vault_name}' from the system keychain"),
                tone: Tone::Success,
                details: None,
            };
        }
        Err(error) => {
            state.status = StatusMessage {
                text: format!("Cannot remove the saved key: {error}"),
                tone: Tone::Error,
                details: None,
            };
        }
    }
    Ok(snapshot(&state))
}

/// Cache the active vault's master-key handle without failing the operation.
///
/// An absent CLI or a locked keychain only produces a warning: the unlock or
/// encrypt already succeeded and must stay successful. The vault password is
/// never written to the keychain.
fn remember_vmk(state: &mut AppState) {
    let vault_id = state.active_vault.id;
    let vault_name = state.active_vault.name.clone();
    let exported = match state.export_vmk_bytes_for_keychain() {
        Ok(bytes) => bytes,
        Err(error) => {
            state.status = StatusMessage {
                text: format!("The system keychain was not updated: {error}"),
                tone: Tone::Warning,
                details: None,
            };
            return;
        }
    };
    match vault_keychain::store_vault_vmk(vault_id, &vault_name, &exported) {
        Ok(()) => state.keychain_passphrase = true,
        Err(error) => {
            state.status = StatusMessage {
                text: format!("The system keychain was not updated: {error}"),
                tone: Tone::Warning,
                details: None,
            };
        }
    }
}

// ---------------------------------------------------------------------------
// Commands: Git
// ---------------------------------------------------------------------------

/// Re-read commit history and working-tree status.
#[tauri::command]
pub fn git_refresh(state: State<'_, SharedState>) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.git_refresh();
    Ok(snapshot(&state))
}

/// Fetch and fast-forward the vault from `origin` off the IPC thread.
///
/// The state lock is released before the network operation: only the vault root
/// and branch are read under lock, and the state is re-locked afterwards to
/// refresh the catalog and Git status.
#[tauri::command(async)]
pub async fn git_pull(state: State<'_, SharedState>) -> Result<AppSnapshot, String> {
    let (prepared, ssh_auth) = {
        let state = lock(&state)?;
        (state.begin_git_sync("pull"), state.git_ssh_auth())
    };
    let (repo_root, branch) = match prepared {
        Ok(target) => target,
        Err(message) => {
            let mut state = lock(&state)?;
            state.finish_git_pull(String::new(), Err(message));
            return Ok(snapshot(&state));
        }
    };
    let pull_branch = branch.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        pull_vault_blocking(&repo_root, &pull_branch, ssh_auth)
    })
    .await
    .map_err(|error| format!("git pull task failed: {error}"))?;
    let mut state = lock(&state)?;
    state.finish_git_pull(branch, result);
    Ok(snapshot(&state))
}

/// Push the current branch to `origin` off the IPC thread.
#[tauri::command(async)]
pub async fn git_push(state: State<'_, SharedState>) -> Result<AppSnapshot, String> {
    let (prepared, ssh_auth) = {
        let state = lock(&state)?;
        (state.begin_git_sync("push"), state.git_ssh_auth())
    };
    let (repo_root, branch) = match prepared {
        Ok(target) => target,
        Err(message) => {
            let mut state = lock(&state)?;
            state.finish_git_push(String::new(), Err(message));
            return Ok(snapshot(&state));
        }
    };
    let push_branch = branch.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        push_vault_blocking(&repo_root, &push_branch, ssh_auth)
    })
    .await
    .map_err(|error| format!("git push task failed: {error}"))?;
    let mut state = lock(&state)?;
    state.finish_git_push(branch, result);
    Ok(snapshot(&state))
}

/// Pull then push the vault in one background round trip.
///
/// Used by instant auto-sync after a vault edit and by the explicit `Sync`
/// button. A vault without a configured remote is left untouched and reported
/// quietly: there is nothing to sync and no error to raise.
#[tauri::command(async)]
pub async fn git_sync_now(state: State<'_, SharedState>) -> Result<AppSnapshot, String> {
    let (prepared, ssh_auth) = {
        let state = lock(&state)?;
        if state.locked {
            return Err("Vault is locked — unlock it before Git sync".to_owned());
        }
        if state
            .git_remote_url
            .as_deref()
            .is_none_or(|url| url.trim().is_empty())
        {
            return Ok(snapshot(&state));
        }
        let auth = state.git_ssh_auth();
        (state.begin_git_sync("sync"), auth)
    };
    let (repo_root, branch) = match prepared {
        Ok(target) => target,
        Err(message) => {
            let mut state = lock(&state)?;
            state.finish_git_pull(String::new(), Err(message));
            return Ok(snapshot(&state));
        }
    };
    let pull_branch = branch.clone();
    let push_branch = branch.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        pull_vault_blocking(&repo_root, &pull_branch, ssh_auth.clone())?;
        push_vault_blocking(&repo_root, &push_branch, ssh_auth)
    })
    .await
    .map_err(|error| format!("git sync task failed: {error}"))?;
    let mut state = lock(&state)?;
    match result {
        Ok(()) => {
            state.finish_git_pull(branch.clone(), Ok(()));
            state.finish_git_push(branch, Ok(()));
        }
        Err(message) => state.finish_git_pull(branch, Err(message)),
    }
    Ok(snapshot(&state))
}

/// Stage and commit the vault's own paths with an optional subject.
#[tauri::command]
pub fn git_commit_all(
    state: State<'_, SharedState>,
    message: Option<String>,
) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.git_commit_all_with(message.as_deref())?;
    Ok(snapshot(&state))
}

/// Scope the Git inspector to the selected connection or the whole vault.
#[tauri::command]
pub fn git_set_scope(state: State<'_, SharedState>, scope: String) -> Result<AppSnapshot, String> {
    let scope = parse_git_scope(&scope)?;
    let mut state = lock(&state)?;
    state.set_git_scope(scope);
    Ok(snapshot(&state))
}

/// Expand or collapse one commit's patch in the inspector.
#[tauri::command]
pub fn git_inspect_commit(
    state: State<'_, SharedState>,
    hash: String,
) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.toggle_inspect_commit(hash);
    Ok(snapshot(&state))
}

/// Revert one commit as a new commit.
#[tauri::command]
pub fn git_revert_commit(
    state: State<'_, SharedState>,
    hash: String,
) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.revert_commit_now(&hash);
    Ok(snapshot(&state))
}

/// Restore the entire vault to the tree of one commit as a new commit.
#[tauri::command]
pub fn git_restore_vault_to_commit(
    state: State<'_, SharedState>,
    hash: String,
) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.restore_vault_to_commit(&hash);
    Ok(snapshot(&state))
}

/// Restore one connection entity to its state at a commit as a new commit.
#[tauri::command]
pub fn git_restore_connection_to_commit(
    state: State<'_, SharedState>,
    id: String,
    hash: String,
) -> Result<AppSnapshot, String> {
    let id = parse_uuid(&id)?;
    let mut state = lock(&state)?;
    state.restore_connection_to_commit(id, &hash);
    Ok(snapshot(&state))
}

/// Point the vault's `origin` remote at a new URL.
#[tauri::command]
pub fn set_git_remote(state: State<'_, SharedState>, url: String) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.set_git_remote_url(&url)?;
    Ok(snapshot(&state))
}

/// Result of testing a candidate Git remote with `git ls-remote`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GitRemoteTestResult {
    pub ok: bool,
    pub message: String,
}

impl From<StateGitRemoteTestResult> for GitRemoteTestResult {
    fn from(result: StateGitRemoteTestResult) -> Self {
        Self {
            ok: result.ok,
            message: result.message,
        }
    }
}

/// Update the active vault's per-vault Git sync settings (`vault.json`,
/// committed locally). Absent fields keep their current values.
#[tauri::command]
pub fn update_vault_git_sync(
    state: State<'_, SharedState>,
    git_sync_mode: Option<String>,
    git_auto_pull_mins: Option<u32>,
) -> Result<AppSnapshot, String> {
    let mode = git_sync_mode
        .as_deref()
        .filter(|raw| !raw.trim().is_empty())
        .map(parse_git_sync_mode)
        .transpose()?;
    let mut state = lock(&state)?;
    state.update_vault_git_sync(mode, git_auto_pull_mins)?;
    Ok(snapshot(&state))
}

/// Save the active vault's Git SSH auth into the strictly-local overlay
/// (never written to Git-tracked files).
#[tauri::command]
pub fn set_vault_git_auth(
    state: State<'_, SharedState>,
    mode: String,
    identity_file: Option<String>,
    personal_identity_id: Option<String>,
    ssh_agent_ref: Option<String>,
) -> Result<AppSnapshot, String> {
    let parsed_id = parse_optional_uuid(personal_identity_id)?;
    let config = match parse_git_auth_mode(&mode)? {
        GitAuthConfig::SystemDefault => GitAuthConfig::SystemDefault,
        GitAuthConfig::SshKey { .. } => GitAuthConfig::SshKey {
            identity_file: non_empty_string(identity_file),
            personal_identity_id: parsed_id,
            ssh_agent_ref: non_empty_string(ssh_agent_ref),
        },
    };
    let mut state = lock(&state)?;
    state.set_vault_git_auth(config)?;
    Ok(snapshot(&state))
}

/// Test a candidate remote URL with `git ls-remote`, using the given auth
/// overrides or the active vault's saved auth. Credentials are redacted
/// from the returned message.
#[tauri::command]
pub fn test_git_remote(
    state: State<'_, SharedState>,
    url: String,
    identity_file: Option<String>,
    personal_identity_id: Option<String>,
) -> Result<GitRemoteTestResult, String> {
    let parsed_id = parse_optional_uuid(personal_identity_id)?;
    let state = lock(&state)?;
    Ok(state
        .test_git_remote(
            &url,
            identity_file
                .as_deref()
                .filter(|raw| !raw.trim().is_empty()),
            parsed_id,
        )
        .into())
}

/// Remove the `origin` remote from the active vault.
#[tauri::command]
pub fn remove_git_remote(state: State<'_, SharedState>) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.remove_git_remote()?;
    Ok(snapshot(&state))
}

/// Point `origin` at `url`; when `push_initial`, push the current branch
/// with `-u` using the vault's saved SSH auth.
#[tauri::command]
pub fn connect_git_remote(
    state: State<'_, SharedState>,
    url: String,
    push_initial: bool,
) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    state.connect_git_remote(&url, push_initial)?;
    Ok(snapshot(&state))
}

// ---------------------------------------------------------------------------
// Commands: identities and local overlay
// ---------------------------------------------------------------------------

/// Create or update a shared vault identity or a personal identity.
#[tauri::command]
pub fn save_identity(
    state: State<'_, SharedState>,
    payload: SaveIdentityInput,
) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    let personal = payload.personal;
    let identity = identity_from_input(&state, payload)?;
    state.save_identity_entry(&identity, personal)?;
    Ok(snapshot(&state))
}

/// Delete one shared vault identity or one personal identity.
#[tauri::command]
pub fn delete_identity(
    state: State<'_, SharedState>,
    id: String,
    personal: bool,
) -> Result<AppSnapshot, String> {
    let id = parse_uuid(&id)?;
    let mut state = lock(&state)?;
    if personal {
        state.delete_personal_identity(id);
    } else {
        state.delete_identity(id);
    }
    Ok(snapshot(&state))
}

/// Link (or clear the link of) a shared vault identity to a local personal
/// identity. The link is stored only in the local overlay (never in Git).
/// An empty/whitespace `personal_identity_id` clears the link.
#[tauri::command]
pub fn link_vault_identity(
    state: State<'_, SharedState>,
    vault_identity_id: String,
    personal_identity_id: Option<String>,
) -> Result<AppSnapshot, String> {
    let vault_id = parse_uuid(&vault_identity_id)?;
    let personal_id = personal_identity_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(parse_uuid)
        .transpose()?;
    let mut state = lock(&state)?;
    state.link_vault_identity(vault_id, personal_id)?;
    Ok(snapshot(&state))
}

/// Approve one `(secret_ref, host)` pair for the active shared vault.
///
/// The approval is stored locally (owner-only, outside Git) keyed by the
/// canonical vault root, so a later launch may resolve that exact reference
/// against that exact host.
#[tauri::command]
pub fn approve_secret_host(
    state: State<'_, SharedState>,
    connection_id: String,
    secret_ref: String,
    host: String,
) -> Result<AppSnapshot, String> {
    let connection_id = parse_uuid(&connection_id)?;
    let mut state = lock(&state)?;
    state.approve_secret_for_connection(connection_id, &secret_ref, &host)?;
    Ok(snapshot(&state))
}

// ---------------------------------------------------------------------------
// Commands: session logs
// ---------------------------------------------------------------------------

/// Open one recorded session artifact in the OS handler.
///
/// The webview names a session id and an artifact kind only; the path is always
/// resolved from the managed session list, so a crafted request can never open
/// an arbitrary file.
#[tauri::command]
pub fn open_session_log(
    state: State<'_, SharedState>,
    session_id: String,
    artifact: String,
) -> Result<AppSnapshot, String> {
    let artifact = SessionArtifact::parse(&artifact)?;
    let mut state = lock(&state)?;
    if state.locked {
        state.status =
            StatusMessage::error("Cannot open session log: vault is locked — unlock it first");
        return Ok(snapshot(&state));
    }
    let path = session_artifact_path(&state, &session_id, artifact)?;
    state.open_session_log(&path);
    Ok(snapshot(&state))
}

/// Read a bounded page of one session's clean `.log` transcript.
///
/// Refused while the active vault is locked, matching [`open_session_log`];
/// the session id is validated by `SessionLogStore`.
#[tauri::command]
pub fn read_session_log(
    state: State<'_, SharedState>,
    session_id: String,
    offset_lines: Option<usize>,
    max_lines: Option<usize>,
) -> Result<LogReadPageDto, String> {
    // Snapshot the active vault and log store, then release the state mutex
    // before touching the filesystem so log I/O never blocks other commands.
    let (vault_id, store) = {
        let state = lock(&state)?;
        if state.locked {
            return Err("Cannot read session log: vault is locked — unlock it first".to_owned());
        }
        (state.active_vault.id, state.log_store()?)
    };
    let options = LogReadOptions {
        offset_lines: offset_lines.unwrap_or(0).min(100_000),
        max_lines: max_lines.unwrap_or(300).clamp(1, 1000),
        max_bytes: 512 * 1024,
    };
    let page = store
        .read_clean_log(vault_id, &session_id, &options)
        .map_err(|error| error.to_string())?;
    Ok(log_read_page_dto(page))
}

/// Search clean `.log` transcripts across this vault's sessions.
///
/// When `connection_id` is supplied, only sessions belonging to that
/// connection are returned. Refused while the active vault is locked.
#[tauri::command]
pub fn search_session_logs(
    state: State<'_, SharedState>,
    query: String,
    case_sensitive: Option<bool>,
    max_matches: Option<usize>,
    connection_id: Option<String>,
) -> Result<Vec<LogSearchMatchDto>, String> {
    // Snapshot the active vault and log store, then release the state mutex
    // before searching so log scans never block other commands.
    let (vault_id, store, connection_name) = {
        let state = lock(&state)?;
        if state.locked {
            return Err("Cannot search session logs: vault is locked — unlock it first".to_owned());
        }
        let connection_name = match connection_id.as_deref() {
            Some(raw) => {
                let id = parse_uuid(raw)?;
                let connection = state
                    .connections
                    .iter()
                    .find(|connection| connection.id == id)
                    .ok_or_else(|| format!("unknown connection id: {raw}"))?;
                Some(connection.name.clone())
            }
            None => None,
        };
        (state.active_vault.id, state.log_store()?, connection_name)
    };
    let query = clamp_search_query(&query);
    let max_matches = max_matches.unwrap_or(100).clamp(1, 200);
    let matches = store
        .search_clean_logs(
            vault_id,
            query,
            case_sensitive.unwrap_or(false),
            max_matches,
        )
        .map_err(|error| error.to_string())?;
    Ok(matches
        .into_iter()
        .map(log_search_match_dto)
        .filter(|matched| match connection_name.as_deref() {
            None => true,
            Some(name) => {
                session_matches_connection(&matched.session_id, name)
                    || matched.connection_name.as_deref() == Some(name)
            }
        })
        .collect())
}

/// Cap a user-supplied log search query to at most 256 bytes on a UTF-8
/// character boundary.
fn clamp_search_query(query: &str) -> &str {
    const MAX_QUERY_BYTES: usize = 256;
    if query.len() <= MAX_QUERY_BYTES {
        return query;
    }
    let mut end = MAX_QUERY_BYTES;
    while end > 0 && !query.is_char_boundary(end) {
        end -= 1;
    }
    &query[..end]
}

/// Discover local containers/pods/WSL distributions without failing the whole
/// list when one external tool is missing or errors.
#[tauri::command]
pub fn list_discovered_containers() -> Result<Vec<DiscoveredDto>, String> {
    let mut devices = Vec::new();
    for mut found in [
        DockerDiscovery::new().discover(),
        PodmanDiscovery::new().discover(),
        KubernetesDiscovery::new().discover(),
        WslDiscovery::new().discover(),
    ]
    .into_iter()
    .flatten()
    {
        devices.append(&mut found);
    }
    Ok(devices
        .iter()
        .enumerate()
        .map(|(index, device)| discovered_dto(index, device))
        .collect())
}

fn log_read_page_dto(page: LogReadPage) -> LogReadPageDto {
    LogReadPageDto {
        lines: page.lines,
        total_lines_scanned: page.total_lines_scanned,
        truncated: page.truncated,
    }
}

fn log_search_match_dto(matched: LogSearchMatch) -> LogSearchMatchDto {
    LogSearchMatchDto {
        session_id: matched.session_id,
        connection_name: matched.connection_name,
        line_number: matched.line_number,
        line: matched.line,
    }
}

/// Open this vault's log directory in the OS file manager.
///
/// When `session_id` is supplied, reveal that session's exact `.log` file.
#[tauri::command]
pub fn open_logs_folder(
    state: State<'_, SharedState>,
    session_id: Option<String>,
) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    if state.locked {
        state.status =
            StatusMessage::error("Cannot open logs folder: vault is locked — unlock it first");
        return Ok(snapshot(&state));
    }
    state.open_logs_folder(session_id.as_deref());
    Ok(snapshot(&state))
}

#[tauri::command]
pub fn refresh_sessions(state: State<'_, SharedState>) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    if !state.locked {
        state.load_sessions();
    }
    Ok(snapshot(&state))
}

// ---------------------------------------------------------------------------
// Commands: settings and tour
// ---------------------------------------------------------------------------

/// Apply a partial settings update and persist it.
#[tauri::command]
pub fn update_settings(
    state: State<'_, SharedState>,
    patch: SettingsPatchInput,
) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    apply_settings_patch(&mut state, patch)?;
    Ok(snapshot(&state))
}

/// Return the built-in network filter catalog shipped in Rust code.
#[tauri::command]
pub fn get_mcp_builtin_filters() -> Vec<pylora_mcp::BuiltinFilterRuleView> {
    pylora_mcp::builtin_network_filters()
}

/// Read persistent local-only MCP connector settings.
#[tauri::command]
pub fn get_mcp_settings() -> Result<pylora_mcp::McpSettings, String> {
    pylora_mcp::load_mcp_settings()
}

/// Persist local-only MCP connector settings (owner-only `mcp-settings.json`).
#[tauri::command]
pub fn save_mcp_settings(
    mut settings: pylora_mcp::McpSettings,
) -> Result<pylora_mcp::McpSettings, String> {
    settings.local_only = true;
    pylora_mcp::save_mcp_settings(&settings)?;
    Ok(settings)
}

/// Read local-only AI-assisted terminal settings and detect installed AI CLIs.
#[tauri::command]
pub fn get_ai_terminal_settings() -> Result<AiTerminalSettingsBundleDto, String> {
    let settings = pylora_mcp::load_ai_terminal_settings()?;
    let providers =
        pylora_mcp::detect_ai_providers(settings.binary_override.as_deref(), settings.provider);
    Ok(AiTerminalSettingsBundleDto {
        settings,
        providers,
    })
}

/// Persist local-only AI-assisted terminal settings (`ai-terminal-settings.json`, `0600`).
#[tauri::command]
pub fn save_ai_terminal_settings(
    mut settings: pylora_mcp::AiTerminalSettings,
) -> Result<AiTerminalSettingsBundleDto, String> {
    settings.sanitize();
    pylora_mcp::save_ai_terminal_settings(&settings)?;
    let providers =
        pylora_mcp::detect_ai_providers(settings.binary_override.as_deref(), settings.provider);
    Ok(AiTerminalSettingsBundleDto {
        settings,
        providers,
    })
}

/// Open a local interactive PTY shell in the integrated AI-assisted terminal.
#[tauri::command]
pub fn terminal_open_local(
    terminals: State<'_, TerminalManagerState>,
    cols: Option<u16>,
    rows: Option<u16>,
) -> Result<pylora_mcp::TerminalSessionInfo, String> {
    let ai_settings = pylora_mcp::load_ai_terminal_settings().unwrap_or_default();
    let mcp_settings = pylora_mcp::load_mcp_settings().unwrap_or_default();
    let spec = pylora_mcp::InteractiveTerminalManager::default_local_shell_spec();
    let shell_name = Path::new(&spec.program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("shell");
    let request = pylora_mcp::OpenTerminalRequest {
        title: "Local Shell".to_owned(),
        kind: pylora_mcp::TerminalTargetKind::Local,
        connection_id: None,
        host_label: Some(format!("localhost ({shell_name})")),
        spec,
        cols: cols.unwrap_or(110),
        rows: rows.unwrap_or(32),
        policy: ai_settings.default_policy,
        device_profile: pylora_mcp::DeviceProfile::Linux,
        keepalive: pylora_logging::PtyKeepaliveConfig::default(),
        cwd: std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .ok(),
    };
    terminals.0.open_session(request, &mcp_settings)
}

/// Open a vault SSH connection in the integrated AI-assisted terminal.
#[tauri::command(async)]
pub fn terminal_open_ssh(
    state: State<'_, SharedState>,
    terminals: State<'_, TerminalManagerState>,
    connection_id: String,
    cols: Option<u16>,
    rows: Option<u16>,
    runtime_overrides: Option<BTreeMap<String, String>>,
) -> Result<pylora_mcp::TerminalSessionInfo, String> {
    let id = parse_uuid(&connection_id)?;
    let ai_settings = pylora_mcp::load_ai_terminal_settings().unwrap_or_default();
    let mcp_settings = pylora_mcp::load_mcp_settings().unwrap_or_default();
    let request = {
        let mut state = lock(&state)?;
        state.prepare_embedded_ssh_request(
            id,
            cols.unwrap_or(110),
            rows.unwrap_or(32),
            runtime_overrides.unwrap_or_default(),
            &ai_settings,
        )?
    };
    terminals.0.open_session(request, &mcp_settings)
}

/// List all active integrated terminal sessions.
#[tauri::command]
pub fn terminal_list_sessions(
    terminals: State<'_, TerminalManagerState>,
) -> Result<Vec<pylora_mcp::TerminalSessionInfo>, String> {
    Ok(terminals.0.list_sessions())
}

/// Send user input (typing, Autofill, or Approve & Run) to a terminal session.
#[tauri::command]
pub fn terminal_write(
    terminals: State<'_, TerminalManagerState>,
    session_id: String,
    data: String,
) -> Result<(), String> {
    terminals.0.write_input(&session_id, &data)
}

/// Resize a terminal session's PTY dimensions.
#[tauri::command]
pub fn terminal_resize(
    terminals: State<'_, TerminalManagerState>,
    session_id: String,
    cols: u16,
    rows: u16,
) -> Result<(), String> {
    terminals.0.resize_session(&session_id, cols, rows)
}

/// Close an integrated terminal session and terminate its child process.
#[tauri::command]
pub fn terminal_close(
    terminals: State<'_, TerminalManagerState>,
    session_id: String,
) -> Result<(), String> {
    terminals.0.close_session(&session_id);
    Ok(())
}

/// Update runtime risk policy and device profile for a session, optionally
/// persisting the override locally for this vault connection (outside Git).
#[tauri::command]
pub fn terminal_update_session_policy(
    terminals: State<'_, TerminalManagerState>,
    session_id: String,
    policy: pylora_mcp::AiExecutionPolicy,
    device_profile: pylora_mcp::DeviceProfile,
    persist_for_host: Option<bool>,
) -> Result<pylora_mcp::TerminalSessionInfo, String> {
    if persist_for_host.unwrap_or(false) {
        let current = terminals
            .0
            .list_sessions()
            .into_iter()
            .find(|s| s.session_id == session_id)
            .ok_or_else(|| format!("terminal session '{session_id}' not found"))?;
        if let Some(conn_id_str) = &current.connection_id
            && let Ok(conn_id) = Uuid::parse_str(conn_id_str)
        {
            let mut settings = pylora_mcp::load_ai_terminal_settings().unwrap_or_default();
            settings.per_host_overrides.insert(
                conn_id,
                pylora_mcp::HostAiTerminalOverride {
                    policy: Some(policy),
                    device_profile,
                },
            );
            pylora_mcp::save_ai_terminal_settings(&settings)?;
        }
    }
    terminals
        .0
        .update_session_policy(&session_id, policy, device_profile)
}

/// Submit a prompt to the AI terminal assistant for a live session.
#[tauri::command]
pub fn terminal_ai_prompt(
    terminals: State<'_, TerminalManagerState>,
    session_id: String,
    prompt: String,
    include_context: Option<bool>,
) -> Result<AiPromptRunDto, String> {
    let ai_settings = pylora_mcp::load_ai_terminal_settings().unwrap_or_default();
    let mcp_settings = pylora_mcp::load_mcp_settings().unwrap_or_default();
    let run_id = terminals.0.start_ai_prompt(
        &session_id,
        prompt,
        include_context.unwrap_or(ai_settings.include_terminal_context_by_default),
        ai_settings,
        mcp_settings,
    )?;
    Ok(AiPromptRunDto { run_id })
}

/// Cancel an in-progress AI assistant run for a terminal session.
#[tauri::command]
pub fn terminal_ai_cancel(
    terminals: State<'_, TerminalManagerState>,
    session_id: String,
) -> Result<(), String> {
    terminals.0.cancel_ai_run(&session_id);
    Ok(())
}

/// Check the configured release channel for a hybrid-PQC verified update.
#[tauri::command]
pub async fn check_for_updates(state: State<'_, SharedState>) -> Result<UpdateCheckDto, String> {
    let (channel, skipped_version, update_delay_hours) = {
        let state = lock(&state)?;
        (
            state.settings.update_channel,
            state.settings.skipped_update_version.clone(),
            state.settings.update_delay_hours,
        )
    };
    let (dto, pending) =
        run_update_check(channel, skipped_version.as_deref(), update_delay_hours).await;
    let mut state = lock(&state)?;
    state.pending_update = pending;
    Ok(dto)
}

/// Download, verify and install the pending Rust-verified update.
#[tauri::command]
pub async fn install_verified_update(
    app: tauri::AppHandle,
    state: State<'_, SharedState>,
    expected_version: String,
) -> Result<(), String> {
    let pending = {
        let state = lock(&state)?;
        state
            .pending_update
            .clone()
            .ok_or_else(|| "no verified update is pending".to_owned())?
    };
    let expected = expected_version.trim().trim_start_matches('v');
    let actual = pending.manifest.version.trim().trim_start_matches('v');
    if expected != actual {
        return Err(format!(
            "requested update version {expected:?} does not match pending verified version {actual:?}"
        ));
    }
    crate::updater::install_verified_update(app, pending).await
}

/// Describe how this installation was deployed and whether it can self-upgrade.
#[tauri::command]
pub async fn get_install_info() -> Result<InstallInfoDto, String> {
    let info = detect_install_info_cached().await;
    Ok(InstallInfoDto::from(&info))
}

/// Run the allowlisted package-manager upgrade for this installation.
#[tauri::command]
pub async fn run_package_manager_upgrade() -> Result<PackageManagerUpgradeDto, String> {
    run_upgrade().await
}

/// Check whether the on-disk binary was replaced outside the in-app updater.
#[tauri::command]
pub fn check_external_update(
    watch: State<'_, BinaryWatchState>,
) -> Result<ExternalUpdateStatusDto, String> {
    Ok(watch.check())
}

/// Restart the desktop shell after a package-manager or external upgrade.
#[tauri::command]
pub fn restart_app(app: tauri::AppHandle) -> Result<(), String> {
    app.restart()
}

/// Persist a skipped update version (`None` clears the skip).
#[tauri::command]
pub fn skip_update_version(
    version: Option<String>,
    state: State<'_, SharedState>,
) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    let skipped = version.and_then(|value| non_empty(&value));
    if state.settings.skipped_update_version != skipped {
        state.settings.skipped_update_version = skipped;
        let message = if state.settings.skipped_update_version.is_some() {
            "Update version skipped".to_owned()
        } else {
            "Skipped update version cleared".to_owned()
        };
        persist_settings_patch(&mut state, message);
    }
    Ok(snapshot(&state))
}

/// Drive the welcome guide (`open`, `next`, `prev`, `dismiss`).
#[tauri::command]
pub fn tour_action(state: State<'_, SharedState>, action: String) -> Result<AppSnapshot, String> {
    let mut state = lock(&state)?;
    match action.as_str() {
        "open" => state.open_tour(),
        "next" => state.tour_next(),
        "prev" => state.tour_prev(),
        "dismiss" => state.dismiss_tour(),
        other => return Err(format!("unknown tour action '{other}'")),
    }
    Ok(snapshot(&state))
}

// ---------------------------------------------------------------------------
// Input translation
// ---------------------------------------------------------------------------

/// Map one live catalog entry onto its IPC DTO.
///
/// `default_attribute` is the attribute the provider's reference resolves by
/// default; the browser lets the user change it before inserting the reference.
fn secret_catalog_item_dto(item: SecretCatalogItem) -> SecretCatalogItemDto {
    let scheme = item.scheme.to_owned();
    let default_attribute = if scheme == "ssh-agent" {
        "private key"
    } else {
        "password"
    };
    // Catalog bases normally omit the scheme; tolerate entries that carry
    // it so the finished reference never doubles the `scheme://` prefix.
    let reference_base = item
        .reference_base
        .strip_prefix(&format!("{scheme}://"))
        .unwrap_or(&item.reference_base)
        .to_owned();
    SecretCatalogItemDto {
        secret_ref: format!("{scheme}://{reference_base}"),
        scheme,
        vault_or_group: item.vault.unwrap_or_default(),
        item_name: item.name,
        default_attribute: default_attribute.to_owned(),
    }
}

/// Artifact kinds a session-log request may name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionArtifact {
    Log,
    Raw,
    Cast,
}

impl SessionArtifact {
    /// Extension of the artifact on disk.
    fn extension(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Raw => "raw",
            Self::Cast => "cast",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "log" => Ok(Self::Log),
            "raw" => Ok(Self::Raw),
            "cast" => Ok(Self::Cast),
            other => Err(format!("unknown session artifact '{other}'")),
        }
    }
}

/// Resolve one artifact path from the managed session list.
///
/// The path never comes from the request: an unknown session id or a missing
/// artifact is an error instead.
fn session_artifact_path(
    state: &AppState,
    session_id: &str,
    artifact: SessionArtifact,
) -> Result<PathBuf, String> {
    let session = state
        .sessions
        .iter()
        .find(|session| session.session_id == session_id)
        .ok_or_else(|| format!("unknown session '{session_id}'"))?;
    let path = match artifact {
        SessionArtifact::Log => session.clean_path.clone(),
        SessionArtifact::Raw => session.raw_path.clone(),
        SessionArtifact::Cast => session.cast_path.clone(),
    };
    path.ok_or_else(|| {
        format!(
            "session '{session_id}' has no .{} artifact",
            artifact.extension()
        )
    })
}

/// Accept only vault roots the managed registry knows about.
///
/// A rescan runs once before rejecting, so a vault created outside the UI is
/// picked up while a path outside `vaults_root` never reaches the loader.
fn managed_vault_root(state: &mut AppState, root: &str) -> Result<PathBuf, String> {
    let root = PathBuf::from(root);
    if !state.vaults.iter().any(|vault| vault.root == root) {
        state.refresh_vaults();
        if !state.vaults.iter().any(|vault| vault.root == root) {
            return Err("unknown vault".to_owned());
        }
    }
    Ok(root)
}

/// Validate an IPC connection payload through the shared form rules and
/// materialise it as a [`ConnectionEntry`].
fn connection_from_input(
    state: &AppState,
    input: SaveConnectionInput,
) -> Result<ConnectionEntry, String> {
    let existing = match input.id.as_deref() {
        Some(raw) => {
            let id = parse_uuid(raw)?;
            Some(
                state
                    .connections
                    .iter()
                    .find(|connection| connection.id == id)
                    .cloned()
                    .ok_or_else(|| "connection not found".to_owned())?,
            )
        }
        None => None,
    };

    let protocol = parse_protocol(&input.protocol)?;
    let folder_id = input.folder_id.as_deref().map(parse_uuid).transpose()?;
    if let Some(folder_id) = folder_id
        && !state.folders.iter().any(|folder| folder.id == folder_id)
    {
        return Err("folder not found".to_owned());
    }
    let auth_method = match input.auth_method.as_deref() {
        Some(raw) if !raw.is_empty() => Some(parse_auth_method(raw)?),
        _ => None,
    };
    let serial_config = input
        .serial_config
        .as_ref()
        .map(serial_config_from_dto)
        .transpose()?;
    let rdp_client = match input.rdp_client.as_deref() {
        Some(raw) => Some(parse_optional_rdp_client(raw)?),
        None => None,
    };

    let mut form = match existing.as_ref() {
        Some(connection) => ConnectionFormState::new_edit(connection),
        None => ConnectionFormState::new_add(folder_id),
    };
    form.name = input.name;
    form.host = input.host;
    if form.host.trim().is_empty()
        && protocol == ProtocolKind::Serial
        && let Some(serial) = &serial_config
    {
        form.host = serial.device.clone();
    }
    form.protocol = protocol.clone();
    form.port = input.port.map_or_else(
        || ConnectionFormState::default_port(&protocol).to_owned(),
        |port| port.to_string(),
    );
    form.username = input.username.unwrap_or_default();
    form.folder_id = folder_id;
    form.secret_ref = input.secret_ref.unwrap_or_default();
    form.jump_host = input.jump_host.unwrap_or_default();
    form.identity_file = input.identity_file.unwrap_or_default();
    form.tags = input.tags.join(", ");
    form.logging_enabled = input.logging_enabled;
    form.auth_method = auth_method;
    form.identity_id = input.identity_id.as_deref().map(parse_uuid).transpose()?;
    let mut connection = form.to_connection(existing.as_ref())?;
    if let Some(serial) = serial_config {
        connection.serial = Some(serial);
    }
    if protocol == ProtocolKind::Serial && connection.serial.is_none() {
        return Err("Serial connections require serial settings".to_owned());
    }
    if let Some(rdp_client) = rdp_client {
        connection.rdp_client = rdp_client;
    }
    if let Some(proxy_command) = input.proxy_command {
        connection.proxy_command = non_empty(&proxy_command);
    }
    if let Some(secs) = input.ssh_keepalive_secs {
        if secs != 0 && !(5..=300).contains(&secs) {
            return Err(
                "SSH keep-alive interval must be 0 or between 5 and 300 seconds".to_owned(),
            );
        }
        connection.extra.insert(
            "ssh_keepalive_secs".to_owned(),
            serde_json::Value::String(secs.to_string()),
        );
    } else {
        connection.extra.remove("ssh_keepalive_secs");
    }
    match input.pty_anti_idle.as_deref() {
        None | Some("inherit") => {
            connection.extra.remove("pty_anti_idle");
        }
        Some(value @ ("true" | "false")) => {
            connection.extra.insert(
                "pty_anti_idle".to_owned(),
                serde_json::Value::String(value.to_owned()),
            );
        }
        Some(other) => {
            return Err(format!(
                "Invalid switch anti-idle setting '{other}' (expected inherit, true or false)"
            ));
        }
    }
    if let Some(mins) = input.keepalive_max_idle_mins {
        if mins > 1440 {
            return Err("Keep-alive max idle minutes must be between 0 and 1440".to_owned());
        }
        connection.extra.insert(
            "keepalive_max_idle_mins".to_owned(),
            serde_json::Value::String(mins.to_string()),
        );
    } else {
        connection.extra.remove("keepalive_max_idle_mins");
    }
    if input.ssh_forward_agent {
        connection.extra.insert(
            "ssh_forward_agent".to_owned(),
            serde_json::Value::String("true".to_owned()),
        );
    } else {
        connection.extra.remove("ssh_forward_agent");
    }
    if let Some(init_script) = input.init_script {
        connection.init_script = non_empty(&init_script);
    }
    if protocol == ProtocolKind::Ssh {
        if let Some(tunnels) = input.ssh_tunnels {
            connection.ssh_tunnels = tunnels
                .iter()
                .map(ssh_tunnel_from_dto)
                .collect::<Result<Vec<_>, _>>()?;
        }
    } else {
        connection.ssh_tunnels.clear();
    }
    Ok(connection)
}

/// Validate an IPC identity payload through the shared form rules.
fn identity_from_input(
    state: &AppState,
    input: SaveIdentityInput,
) -> Result<IdentityEntry, String> {
    let existing = match input.id.as_deref() {
        Some(raw) => {
            let id = parse_uuid(raw)?;
            let found = if input.personal {
                state.personal_identity(id)
            } else {
                state.identity(id)
            };
            Some(
                found
                    .cloned()
                    .ok_or_else(|| "identity not found".to_owned())?,
            )
        }
        None => None,
    };

    let mut form = IdentityFormState::new_add();
    form.editing_id = existing.as_ref().map(|identity| identity.id);
    form.name = input.name;
    form.auth_method = match input.auth_method.as_deref() {
        Some(raw) if !raw.is_empty() => parse_identity_auth(raw)?,
        _ => existing
            .as_ref()
            .map_or(IdentityAuthMethod::SshKey, |identity| identity.auth_method),
    };
    form.share_bindings = input.share_bindings;
    form.username = input.username.unwrap_or_default();
    form.secret_ref = input.secret_ref.unwrap_or_default();
    form.identity_file = input.identity_file.unwrap_or_default();
    form.custom_fields = existing
        .as_ref()
        .map_or_else(BTreeMap::new, |identity| identity.custom_fields.clone());
    form.to_identity(existing.as_ref())
}

/// Apply a partial settings patch, touching only the fields that are present.
fn apply_settings_patch(state: &mut AppState, patch: SettingsPatchInput) -> Result<(), String> {
    if let Some(theme) = patch.theme_preset {
        state.set_theme(parse_theme(&theme)?);
    }
    if let Some(family) = patch.font_family {
        state.set_font_family(non_empty(&family));
    }
    if let Some(size) = patch.font_size {
        state.set_font_size(size);
    }
    if let Some(color) = patch.custom_bg {
        state.set_custom_bg(parse_optional_color(&color)?);
    }
    if let Some(color) = patch.custom_text {
        state.set_custom_text(parse_optional_color(&color)?);
    }
    if let Some(terminal) = patch.preferred_terminal {
        state.set_preferred_terminal(non_empty(&terminal));
    }
    if let Some(choice) = patch.password_manager {
        state.set_password_manager(parse_password_manager(&choice)?);
    }
    if let Some(mode) = patch.git_sync_mode {
        let mode = parse_git_sync_mode(&mode)?;
        if state.settings.git_sync_mode != mode {
            state.settings.git_sync_mode = mode;
            persist_settings_patch(state, format!("Git sync: {}", mode.label()));
        }
    }
    if let Some(mins) = patch.git_auto_pull_mins
        && state.settings.git_auto_pull_mins != mins
    {
        state.settings.git_auto_pull_mins = mins;
        let message = if mins == 0 {
            "Automatic Git pull disabled".to_owned()
        } else {
            format!("Automatic Git pull every {mins} min")
        };
        persist_settings_patch(state, message);
    }
    if let Some(mins) = patch.auto_lock_mins {
        // `0` disables auto-lock; anything above a day is clamped to 1440.
        let clamped = mins.min(1440);
        if state.settings.auto_lock_mins != clamped {
            state.settings.auto_lock_mins = clamped;
            let message = if clamped == 0 {
                "Automatic vault lock disabled".to_owned()
            } else {
                format!("Automatic vault lock after {clamped} min")
            };
            persist_settings_patch(state, message);
        }
    }
    if let Some(secs) = patch.ssh_keepalive_interval_secs {
        if secs != 0 && !(5..=300).contains(&secs) {
            return Err(
                "SSH keep-alive interval must be 0 or between 5 and 300 seconds".to_owned(),
            );
        }
        if state.settings.ssh_keepalive_interval_secs != secs {
            state.settings.ssh_keepalive_interval_secs = secs;
            let message = if secs == 0 {
                "SSH keep-alive disabled".to_owned()
            } else {
                format!("SSH keep-alive every {secs} seconds")
            };
            persist_settings_patch(state, message);
        }
    }
    if let Some(enabled) = patch.pty_anti_idle_enabled
        && state.settings.pty_anti_idle_enabled != enabled
    {
        state.settings.pty_anti_idle_enabled = enabled;
        persist_settings_patch(
            state,
            if enabled {
                "PTY anti-idle keep-alive enabled".to_owned()
            } else {
                "PTY anti-idle keep-alive disabled".to_owned()
            },
        );
    }
    if let Some(mins) = patch.keepalive_max_idle_mins {
        let clamped = mins.min(1440);
        if state.settings.keepalive_max_idle_mins != clamped {
            state.settings.keepalive_max_idle_mins = clamped;
            let message = if clamped == 0 {
                "Keep-alive idle timeout disabled".to_owned()
            } else {
                format!("Keep-alive pauses after {clamped} min idle")
            };
            persist_settings_patch(state, message);
        }
    }
    if let Some(locale) = patch.locale {
        let locale = locale.trim();
        if locale.is_empty() {
            return Err("Language cannot be empty".to_owned());
        }
        if state.settings.locale != locale {
            state.settings.locale = locale.to_owned();
            persist_settings_patch(state, format!("Language: {locale}"));
        }
    }
    if let Some(enabled) = patch.auto_check_updates
        && state.settings.auto_check_updates != enabled
    {
        state.settings.auto_check_updates = enabled;
        persist_settings_patch(
            state,
            if enabled {
                "Automatic update checks enabled".to_owned()
            } else {
                "Automatic update checks disabled".to_owned()
            },
        );
    }
    if let Some(enabled) = patch.notify_update_failures
        && state.settings.notify_update_failures != enabled
    {
        state.settings.notify_update_failures = enabled;
        persist_settings_patch(
            state,
            if enabled {
                "Update failure notifications enabled".to_owned()
            } else {
                "Update failure notifications disabled".to_owned()
            },
        );
    }
    if let Some(hours) = patch.update_delay_hours
        && state.settings.update_delay_hours != hours
    {
        state.settings.update_delay_hours = hours;
        let message = if hours == 0 {
            "Supply-chain update delay disabled".to_owned()
        } else {
            format!("Supply-chain update delay: {hours} hours")
        };
        persist_settings_patch(state, message);
    }
    if let Some(channel) = patch.update_channel {
        let channel = parse_update_channel(&channel)?;
        if state.settings.update_channel != channel {
            state.settings.update_channel = channel;
            persist_settings_patch(
                state,
                format!("Update channel: {}", update_channel_id(channel)),
            );
        }
    }
    if let Some(version) = patch.skipped_update_version {
        let version = non_empty(&version);
        if state.settings.skipped_update_version != version {
            state.settings.skipped_update_version = version;
            persist_settings_patch(state, "Skipped update version updated".to_owned());
        }
    }
    if let Some(layout) = patch.log_layout {
        state.set_log_layout(parse_log_layout(&layout)?);
    }
    if let Some(template) = patch.filename_template {
        state.set_filename_template(&template);
    }
    // Each switch persists itself, so only real changes are written.
    if let Some(enabled) = patch.default_logging
        && state.settings.logging.enabled != enabled
    {
        state.toggle_logging_enabled();
    }
    if let Some(enabled) = patch.record_cast
        && state.settings.logging.enable_cast != enabled
    {
        state.toggle_log_cast();
    }
    if let Some(enabled) = patch.store_raw
        && state.settings.logging.store_raw != enabled
    {
        state.toggle_store_raw();
    }
    if let Some(enabled) = patch.store_clean
        && state.settings.logging.store_clean != enabled
    {
        state.toggle_store_clean();
    }
    if let Some(enabled) = patch.redact_secrets
        && state.settings.logging.redact_secrets != enabled
    {
        state.toggle_redact_secrets();
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Parsers and formatting helpers
// ---------------------------------------------------------------------------

/// Persist the settings after a patch and report the outcome.
///
/// Mirrors `AppState`'s settings setters: the status bar carries the message,
/// and a settings file that cannot be written is reported instead of lost.
fn persist_settings_patch(state: &mut AppState, message: String) {
    let error = state
        .settings_path
        .as_ref()
        .and_then(|path| state.settings.save_to_path(path).err());
    state.status = match error {
        Some(error) => StatusMessage {
            text: format!("Cannot save settings: {error}"),
            tone: Tone::Error,
            details: None,
        },
        None => StatusMessage {
            text: message,
            tone: Tone::Success,
            details: None,
        },
    };
}

/// Structure-only folder/connection counts from a locked or inactive encrypted vault.
fn parse_serial_parity(raw: &str) -> Result<SerialParity, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "none" => Ok(SerialParity::None),
        "odd" => Ok(SerialParity::Odd),
        "even" => Ok(SerialParity::Even),
        other => Err(format!("unknown serial parity '{other}'")),
    }
}

fn parse_serial_flow_control(raw: &str) -> Result<SerialFlowControl, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "none" => Ok(SerialFlowControl::None),
        "hardware" => Ok(SerialFlowControl::Hardware),
        "software" => Ok(SerialFlowControl::Software),
        other => Err(format!("unknown serial flow control '{other}'")),
    }
}

fn serial_config_from_dto(dto: &SerialConfigDto) -> Result<SerialConfig, String> {
    let config = SerialConfig {
        device: dto.device.trim().to_owned(),
        baud_rate: dto.baud_rate,
        data_bits: dto.data_bits,
        parity: parse_serial_parity(&dto.parity)?,
        stop_bits: dto.stop_bits,
        flow_control: parse_serial_flow_control(&dto.flow_control)?,
    };
    validate_serial_config(&config)
        .map_err(|error| format!("Invalid serial configuration: {error}"))?;
    Ok(config)
}

fn ssh_tunnel_from_dto(dto: &SshTunnelDto) -> Result<SshTunnel, String> {
    let kind = match dto.kind.trim().to_ascii_lowercase().as_str() {
        "local" => TunnelKind::Local,
        "remote" => TunnelKind::Remote,
        "dynamic" => TunnelKind::Dynamic,
        other => return Err(format!("Unsupported SSH tunnel kind '{other}'")),
    };
    let bind_address = dto.bind_address.as_deref().and_then(non_empty);
    let target_host = dto.target_host.as_deref().and_then(non_empty);
    let target_port = dto.target_port;
    let label = dto.label.as_deref().and_then(non_empty);
    if let Some(ref text) = label {
        if text.chars().count() > 128 {
            return Err("Invalid SSH tunnel: label exceeds 128 characters".to_owned());
        }
        if text.chars().any(char::is_control) {
            return Err("Invalid SSH tunnel: label contains control characters".to_owned());
        }
    }
    let tunnel = SshTunnel {
        kind,
        bind_address,
        bind_port: dto.bind_port,
        target_host,
        target_port,
        label,
    };
    validate_ssh_tunnel(&tunnel).map_err(|error| format!("Invalid SSH tunnel: {error}"))?;
    Ok(tunnel)
}

fn ssh_tunnel_dto(locked: bool, tunnel: &SshTunnel) -> SshTunnelDto {
    let kind = match tunnel.kind {
        TunnelKind::Local => "local",
        TunnelKind::Remote => "remote",
        TunnelKind::Dynamic => "dynamic",
    };
    SshTunnelDto {
        kind: kind.to_owned(),
        bind_address: mask_when_locked(locked, tunnel.bind_address.as_deref()),
        bind_port: tunnel.bind_port,
        target_host: mask_when_locked(locked, tunnel.target_host.as_deref()),
        target_port: tunnel.target_port,
        label: tunnel.label.clone(),
    }
}

fn serial_config_dto(config: &SerialConfig) -> SerialConfigDto {
    SerialConfigDto {
        device: config.device.clone(),
        baud_rate: config.baud_rate,
        data_bits: config.data_bits,
        parity: config.parity.as_str().to_owned(),
        stop_bits: config.stop_bits,
        flow_control: config.flow_control.as_str().to_owned(),
    }
}

fn rdp_client_id(kind: RdpClientKind) -> &'static str {
    match kind {
        RdpClientKind::Auto => "auto",
        RdpClientKind::FreeRdp => "freerdp",
        RdpClientKind::Mstsc => "mstsc",
        RdpClientKind::Remmina => "remmina",
        RdpClientKind::WindowsApp => "windows-app",
    }
}

fn parse_optional_rdp_client(raw: &str) -> Result<Option<RdpClientKind>, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" => Ok(None),
        "auto" => Ok(Some(RdpClientKind::Auto)),
        "freerdp" | "free-rdp" => Ok(Some(RdpClientKind::FreeRdp)),
        "mstsc" => Ok(Some(RdpClientKind::Mstsc)),
        "remmina" => Ok(Some(RdpClientKind::Remmina)),
        "windows-app" | "windowsapp" | "windows app" => Ok(Some(RdpClientKind::WindowsApp)),
        other => Err(format!("unknown RDP client '{other}'")),
    }
}

fn serial_port_dto(info: pylora_launcher::SerialPortInfo) -> SerialPortDto {
    SerialPortDto {
        device: info.device,
        label: info.label,
        is_active: info.is_active,
        is_usb: info.is_usb,
        manufacturer: info.manufacturer,
        product: info.product,
        detected_baud_rate: info.detected_baud_rate,
        detected_data_bits: info.detected_data_bits,
        detected_parity: info
            .detected_parity
            .map(|parity| parity.as_str().to_owned()),
        detected_stop_bits: info.detected_stop_bits,
    }
}

fn iso8601_utc(unix_secs: u64) -> Option<String> {
    if unix_secs == 0 {
        return None;
    }
    let (year, month, day, hour, minute, second) = utc_datetime(unix_secs);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

fn vault_recipient_dto(info: RecipientInfo) -> VaultRecipientDto {
    VaultRecipientDto {
        recipient_id: info.recipient_id,
        public_key_fingerprint: info.key_fingerprint,
        created_at: iso8601_utc(info.created_at),
    }
}

const UNKNOWN: &str = "—";

fn tone_id(tone: Tone) -> &'static str {
    match tone {
        Tone::Idle => "idle",
        Tone::Success => "success",
        Tone::Warning => "warning",
        Tone::Error => "error",
    }
}

fn notification_tone_id(tone: NotificationTone) -> &'static str {
    match tone {
        NotificationTone::Info => "info",
        NotificationTone::Success => "success",
        NotificationTone::Warning => "warning",
        NotificationTone::Error => "error",
    }
}

fn parse_notification_tone(raw: &str) -> Result<NotificationTone, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "info" => Ok(NotificationTone::Info),
        "success" => Ok(NotificationTone::Success),
        "warning" => Ok(NotificationTone::Warning),
        "error" => Ok(NotificationTone::Error),
        other => Err(format!("unknown notification tone: {other}")),
    }
}

fn notification_dto(entry: &NotificationEntry) -> NotificationDto {
    NotificationDto {
        id: entry.id.clone(),
        tone: notification_tone_id(entry.tone).to_owned(),
        message: entry.message.clone(),
        details: entry.details.clone(),
        timestamp_ms: entry.timestamp_ms,
        read: entry.read,
    }
}

fn protocol_filter_id(filter: ProtocolFilter) -> &'static str {
    match filter {
        ProtocolFilter::All => "all",
        ProtocolFilter::Ssh => "ssh",
        ProtocolFilter::Rdp => "rdp",
        ProtocolFilter::Vnc => "vnc",
    }
}

fn parse_protocol_filter(raw: &str) -> Result<ProtocolFilter, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "all" => Ok(ProtocolFilter::All),
        "ssh" => Ok(ProtocolFilter::Ssh),
        "rdp" => Ok(ProtocolFilter::Rdp),
        "vnc" => Ok(ProtocolFilter::Vnc),
        other => Err(format!("unknown protocol filter '{other}'")),
    }
}

fn parse_protocol(raw: &str) -> Result<ProtocolKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ssh" => Ok(ProtocolKind::Ssh),
        "rdp" => Ok(ProtocolKind::Rdp),
        "vnc" => Ok(ProtocolKind::Vnc),
        "serial" => Ok(ProtocolKind::Serial),
        other => Err(format!("unknown protocol '{other}'")),
    }
}

fn auth_method_id(method: AuthMethod) -> &'static str {
    match method {
        AuthMethod::SshAgent => "ssh-agent",
        AuthMethod::SshKey => "ssh-key",
        AuthMethod::Password => "password",
        AuthMethod::SharedIdentity => "shared-identity",
    }
}

fn parse_auth_method(raw: &str) -> Result<AuthMethod, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ssh-agent" => Ok(AuthMethod::SshAgent),
        "ssh-key" => Ok(AuthMethod::SshKey),
        "password" => Ok(AuthMethod::Password),
        "shared-identity" => Ok(AuthMethod::SharedIdentity),
        other => Err(format!("unknown auth method '{other}'")),
    }
}

fn identity_auth_id(method: IdentityAuthMethod) -> &'static str {
    match method {
        IdentityAuthMethod::SshKey => "ssh-key",
        IdentityAuthMethod::Password => "password",
        IdentityAuthMethod::SshAgent => "ssh-agent",
    }
}

fn parse_identity_auth(raw: &str) -> Result<IdentityAuthMethod, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ssh-key" => Ok(IdentityAuthMethod::SshKey),
        "password" => Ok(IdentityAuthMethod::Password),
        "ssh-agent" => Ok(IdentityAuthMethod::SshAgent),
        other => Err(format!("unknown identity auth method '{other}'")),
    }
}

fn git_scope_id(scope: GitHistoryScope) -> &'static str {
    match scope {
        GitHistoryScope::SelectedConnection => "selected-connection",
        GitHistoryScope::EntireVault => "entire-vault",
    }
}

fn parse_git_scope(raw: &str) -> Result<GitHistoryScope, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "selected-connection" | "selected" => Ok(GitHistoryScope::SelectedConnection),
        "entire-vault" | "vault" => Ok(GitHistoryScope::EntireVault),
        other => Err(format!("unknown Git scope '{other}'")),
    }
}

fn log_layout_id(layout: LogFolderLayout) -> &'static str {
    match layout {
        LogFolderLayout::YearMonth => "year-month",
        LogFolderLayout::Flat => "flat",
    }
}

fn parse_log_layout(raw: &str) -> Result<LogFolderLayout, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "year-month" => Ok(LogFolderLayout::YearMonth),
        "flat" => Ok(LogFolderLayout::Flat),
        other => Err(format!("unknown log layout '{other}'")),
    }
}

fn password_manager_id(choice: PasswordManagerChoice) -> &'static str {
    match choice {
        PasswordManagerChoice::Auto => "auto",
        PasswordManagerChoice::Keychain => "keychain",
        PasswordManagerChoice::OnePassword => "one-password",
        PasswordManagerChoice::Bitwarden => "bitwarden",
        PasswordManagerChoice::KeePassXc => "keepassxc",
        PasswordManagerChoice::Pass => "pass",
        PasswordManagerChoice::Keeper => "keeper",
        PasswordManagerChoice::ProtonPass => "proton-pass",
        PasswordManagerChoice::Dashlane => "dashlane",
        PasswordManagerChoice::Doppler => "doppler",
        PasswordManagerChoice::Infisical => "infisical",
    }
}

fn git_auth_snapshot(config: &GitAuthConfig) -> GitAuthSnapshot {
    match config {
        GitAuthConfig::SystemDefault => GitAuthSnapshot {
            mode: "system-default".to_owned(),
            identity_file: None,
            personal_identity_id: None,
            ssh_agent_ref: None,
        },
        GitAuthConfig::SshKey {
            identity_file,
            personal_identity_id,
            ssh_agent_ref,
        } => GitAuthSnapshot {
            mode: "ssh-key".to_owned(),
            identity_file: identity_file.clone(),
            personal_identity_id: personal_identity_id.map(|id| id.to_string()),
            ssh_agent_ref: ssh_agent_ref.clone(),
        },
    }
}

fn parse_git_auth_mode(raw: &str) -> Result<GitAuthConfig, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "system-default" | "system" | "default" => Ok(GitAuthConfig::SystemDefault),
        "ssh-key" | "sshkey" | "ssh" => Ok(GitAuthConfig::SshKey {
            identity_file: None,
            personal_identity_id: None,
            ssh_agent_ref: None,
        }),
        other => Err(format!("unknown git auth mode '{other}'")),
    }
}

fn parse_optional_uuid(raw: Option<String>) -> Result<Option<Uuid>, String> {
    match raw.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(text) => Uuid::parse_str(text)
            .map(Some)
            .map_err(|error| format!("invalid personal identity id '{text}': {error}")),
    }
}

fn non_empty_string(value: Option<String>) -> Option<String> {
    value.filter(|text| !text.trim().is_empty())
}

fn parse_update_channel(raw: &str) -> Result<UpdateChannel, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "stable" => Ok(UpdateChannel::Stable),
        "prerelease" | "pre-release" => Ok(UpdateChannel::Prerelease),
        other => Err(format!("unknown update channel '{other}'")),
    }
}

fn update_channel_id(channel: UpdateChannel) -> &'static str {
    match channel {
        UpdateChannel::Stable => "stable",
        UpdateChannel::Prerelease => "prerelease",
    }
}

fn parse_git_sync_mode(raw: &str) -> Result<GitSyncMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "instant" => Ok(GitSyncMode::Instant),
        "manual" => Ok(GitSyncMode::Manual),
        other => Err(format!("unknown git sync mode '{other}'")),
    }
}

fn parse_password_manager(raw: &str) -> Result<PasswordManagerChoice, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(PasswordManagerChoice::Auto),
        "keychain" => Ok(PasswordManagerChoice::Keychain),
        "one-password" | "onepassword" | "1password" => Ok(PasswordManagerChoice::OnePassword),
        "bitwarden" => Ok(PasswordManagerChoice::Bitwarden),
        "keepassxc" => Ok(PasswordManagerChoice::KeePassXc),
        "pass" => Ok(PasswordManagerChoice::Pass),
        "keeper" => Ok(PasswordManagerChoice::Keeper),
        "proton-pass" | "protonpass" => Ok(PasswordManagerChoice::ProtonPass),
        "dashlane" => Ok(PasswordManagerChoice::Dashlane),
        "doppler" => Ok(PasswordManagerChoice::Doppler),
        "infisical" => Ok(PasswordManagerChoice::Infisical),
        other => Err(format!("unknown password manager '{other}'")),
    }
}

fn preset_id(preset: ThemePreset) -> String {
    serde_json::to_value(preset)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| preset.label().to_owned())
}

fn parse_theme(raw: &str) -> Result<ThemePreset, String> {
    let wanted = raw.trim();
    ThemePreset::ALL
        .iter()
        .copied()
        .find(|preset| {
            preset_id(*preset).eq_ignore_ascii_case(wanted)
                || preset.label().eq_ignore_ascii_case(wanted)
        })
        .ok_or_else(|| format!("unknown theme preset '{wanted}'"))
}

/// Parse `#rrggbb` / `rrggbb`, where an empty string clears the override.
fn parse_optional_color(raw: &str) -> Result<Option<u32>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    crate::theme::parse_hex_color(trimmed)
        .map(Some)
        .ok_or_else(|| format!("'{trimmed}' is not a #rrggbb colour"))
}

fn palette_dto(palette: ThemePalette) -> ThemePaletteDto {
    ThemePaletteDto {
        canvas: hex_color(palette.canvas),
        panel: hex_color(palette.panel),
        surface: hex_color(palette.surface),
        border: hex_color(palette.border),
        text: hex_color(palette.text),
        muted: hex_color(palette.muted),
        accent: hex_color(palette.accent),
        green: hex_color(palette.green),
        amber: hex_color(palette.amber),
        red: hex_color(palette.red),
    }
}

fn hex_color(color: u32) -> String {
    format!("#{:06x}", color & 0x00ff_ffff)
}

fn provider_id(scheme: &str) -> String {
    // Provider DTO ids are the bare secret-reference schemes (the
    // `scheme://` label minus its separator), spelled out per backend.
    match scheme.trim_end_matches("://") {
        "keychain" => "keychain".to_owned(),
        "op" => "op".to_owned(),
        "bw" => "bw".to_owned(),
        "keepassxc" => "keepassxc".to_owned(),
        "pass" => "pass".to_owned(),
        "keeper" => "keeper".to_owned(),
        "protonpass" => "protonpass".to_owned(),
        "dashlane" => "dashlane".to_owned(),
        "doppler" => "doppler".to_owned(),
        "infisical" => "infisical".to_owned(),
        "ssh-agent" => "ssh-agent".to_owned(),
        other => other.to_owned(),
    }
}

fn parse_uuid(raw: &str) -> Result<Uuid, String> {
    Uuid::parse_str(raw.trim()).map_err(|_| format!("'{raw}' is not a valid identifier"))
}

fn non_empty(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Login name of the user running the shell.
fn current_os_user() -> Option<String> {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .ok()
        .filter(|name| !name.trim().is_empty())
}

fn mask_when_locked(locked: bool, value: Option<&str>) -> Option<String> {
    value.map(|value| {
        if locked {
            "[locked]".to_owned()
        } else {
            value.to_owned()
        }
    })
}

fn field_text(value: Option<&FieldValue>) -> String {
    match value {
        Some(FieldValue::Text(text)) => text.clone(),
        Some(FieldValue::SecretRef(reference)) => reference.as_uri(),
        None => UNKNOWN.to_owned(),
    }
}

fn secret_text(reference: Option<&SecretRef>) -> String {
    reference.map_or_else(|| UNKNOWN.to_owned(), SecretRef::as_uri)
}

fn identity_display_name(state: &AppState, id: Uuid) -> Option<String> {
    state.identity_name(id).map(str::to_owned).or_else(|| {
        state
            .personal_identity(id)
            .map(|identity| identity.name.clone())
    })
}

fn working_tree_summary(state: &AppState) -> String {
    if state.git_status.is_empty() {
        "Working tree clean".to_owned()
    } else {
        format!("{} changed file(s)", state.git_status.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pylora_logging::SessionLogSummary;
    use pylora_vault::OverlayStore;

    /// Minimal RAII temporary directory (no extra crates).
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "pylora-ipc-{tag}-{}-{}",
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

    #[test]
    fn snapshot_carries_manifest_git_sync_and_local_git_auth() {
        let (_temp, mut state) = state();
        state
            .update_vault_git_sync(Some(GitSyncMode::Manual), Some(9))
            .expect("update sync");
        let pid = Uuid::from_u128(0xb17);
        state
            .set_vault_git_auth(GitAuthConfig::SshKey {
                identity_file: Some("/keys/id".to_owned()),
                personal_identity_id: Some(pid),
                ssh_agent_ref: Some("ssh-agent://work".to_owned()),
            })
            .expect("set auth");

        let snap = snapshot(&state);
        assert_eq!(snap.active_vault.git_sync_mode, "manual");
        assert_eq!(snap.active_vault.git_auto_pull_mins, 9);
        assert_eq!(snap.active_vault.git_auth.mode, "ssh-key");
        assert_eq!(
            snap.active_vault.git_auth.identity_file.as_deref(),
            Some("/keys/id")
        );
        assert_eq!(
            snap.active_vault.git_auth.personal_identity_id.as_deref(),
            Some(pid.to_string().as_str())
        );
        assert_eq!(
            snap.active_vault.git_auth.ssh_agent_ref.as_deref(),
            Some("ssh-agent://work")
        );

        // Serialized snapshot exposes the per-vault fields camelCased.
        let json = serde_json::to_string(&snap.active_vault).expect("serialize");
        assert!(json.contains("\"gitSyncMode\":\"manual\""), "{json}");
        assert!(json.contains("\"gitAutoPullMins\":9"), "{json}");
        assert!(json.contains("\"gitAuth\""), "{json}");

        // Auth-mode parser accepts both documented modes, rejects junk.
        assert!(
            parse_git_auth_mode("system-default")
                .expect("sys")
                .is_system_default()
        );
        assert!(matches!(
            parse_git_auth_mode("ssh-key").expect("key"),
            GitAuthConfig::SshKey { .. }
        ));
        assert!(parse_git_auth_mode("bogus").is_err());
        assert_eq!(
            parse_optional_uuid(Some("  ".to_owned())).expect("empty"),
            None
        );
        assert!(parse_optional_uuid(Some("not-a-uuid".to_owned())).is_err());
    }

    #[test]
    fn locked_vault_rejects_git_sync_and_remote_commands_via_state() {
        let (_temp, mut state) = state();
        state.locked = true;
        assert!(
            state
                .update_vault_git_sync(Some(GitSyncMode::Manual), None)
                .expect_err("locked")
                .contains("locked")
        );
        assert!(
            state
                .remove_git_remote()
                .expect_err("locked")
                .contains("locked")
        );
        assert!(
            state
                .connect_git_remote("https://example.com/x.git", false)
                .expect_err("locked")
                .contains("locked")
        );
    }

    /// Real vault plus one recorded session that only has `.log` and `.raw`.
    fn state() -> (TempDir, AppState) {
        let temp = TempDir::new("commands");
        let mut state =
            AppState::load_from_paths(temp.join("vault"), OverlayStore::new(temp.join("overlays")));
        state.sessions.push(SessionLogSummary {
            session_id: "session-1".to_owned(),
            raw_path: Some(PathBuf::from("/logs/session-1.raw")),
            clean_path: Some(PathBuf::from("/logs/session-1.log")),
            cast_path: None,
            raw_bytes: Some(1024),
            clean_bytes: Some(512),
            exit_code: Some(0),
            duration_ms: Some(1500),
            started_at_unix: Some(1_700_000_000),
        });
        (temp, state)
    }

    #[test]
    fn open_session_log_rejects_unknown_sessions_and_artifacts() {
        let (_temp, state) = state();

        for valid in ["log", "raw", "cast"] {
            assert!(SessionArtifact::parse(valid).is_ok(), "{valid} must parse");
        }
        let error = SessionArtifact::parse("meta").expect_err("unknown artifact");
        assert!(error.contains("unknown session artifact"), "{error}");

        let error = session_artifact_path(&state, "no-such-session", SessionArtifact::Log)
            .expect_err("unknown session must be rejected");
        assert!(error.contains("unknown session"), "{error}");

        let error = session_artifact_path(&state, "session-1", SessionArtifact::Cast)
            .expect_err("missing artifact must be rejected");
        assert!(error.contains("no .cast artifact"), "{error}");

        let path = session_artifact_path(&state, "session-1", SessionArtifact::Log)
            .expect("managed log path");
        assert_eq!(path, PathBuf::from("/logs/session-1.log"));
    }

    #[test]
    fn sessions_are_matched_to_the_connection_that_produced_them() {
        assert!(session_matches_connection(
            "20251211-120000_prod-bastion-1_bastion1.acme.internal_a1b2c3",
            "prod-bastion-1"
        ));
        assert!(session_matches_connection(
            "20251211-120000_prod-bastion-1-a1b2c3",
            "Prod Bastion 1"
        ));
        // Substring of a longer name never claims another connection's log.
        assert!(!session_matches_connection(
            "20251211-120000_prod-bastion-11_bastion1_a1b2c3",
            "prod-bastion-1"
        ));
        assert!(!session_matches_connection("session-1", "prod-bastion-1"));
        assert!(!session_matches_connection("session-1", " "));
    }

    #[test]
    fn select_vault_rejects_unmanaged_roots() {
        let (_temp, mut state) = state();
        let active_root = state.vault_root.clone();
        assert_eq!(
            managed_vault_root(&mut state, &active_root.display().to_string())
                .expect("the active vault is managed"),
            active_root
        );

        let error = managed_vault_root(&mut state, "/tmp/not-a-pylora-vault")
            .expect_err("unmanaged roots must be rejected");
        assert_eq!(error, "unknown vault");
    }

    fn dto_for(state: &AppState, name: &str) -> ConnectionDto {
        let connection = state
            .connections
            .iter()
            .find(|connection| connection.name == name)
            .expect("named connection")
            .clone();
        let empty_folders = std::collections::HashMap::new();
        let empty_identities = std::collections::HashMap::new();
        connection_dto(state, &connection, &empty_folders, &empty_identities)
    }

    fn set_secret_ref(state: &mut AppState, name: &str, uri: &str) {
        let secret_ref = SecretRef::parse(uri).expect("parse secret ref");
        for connection in &mut state.connections {
            if connection.name == name {
                connection.secret_ref = Some(secret_ref.clone());
            }
        }
    }

    #[test]
    fn remote_vault_secret_needs_approval_until_approved() {
        let (_temp, mut state) = state();
        state.git_remote_url = Some("https://example.com/team-infra.git".to_owned());
        set_secret_ref(&mut state, "prod-bastion-1", "op://vault/item/password");

        let dto = dto_for(&state, "prod-bastion-1");
        assert!(dto.secret_approval_required);
        assert_eq!(
            dto.pending_secret_ref.as_deref(),
            Some("op://vault/item/password")
        );
        assert_eq!(
            dto.pending_secret_host.as_deref(),
            Some("bastion1.acme.internal")
        );

        state.approve_secret_for_host("op://vault/item/password", "bastion1.acme.internal");
        let dto = dto_for(&state, "prod-bastion-1");
        assert!(!dto.secret_approval_required);
        assert_eq!(dto.pending_secret_ref, None);
        assert_eq!(dto.pending_secret_host, None);
    }

    #[test]
    fn approve_secret_for_connection_requires_matching_pending_pair() {
        let (_temp, mut state) = state();
        state.git_remote_url = Some("https://example.com/team-infra.git".to_owned());
        set_secret_ref(&mut state, "prod-bastion-1", "op://vault/item/password");
        let connection_id = state
            .connections
            .iter()
            .find(|connection| connection.name == "prod-bastion-1")
            .expect("prod-bastion-1")
            .id;

        // Mismatched host and mismatched secret are both rejected and
        // record no approval.
        for (secret_ref, host) in [
            ("op://vault/item/password", "other.example.com"),
            ("op://vault/other/password", "bastion1.acme.internal"),
        ] {
            let error = state
                .approve_secret_for_connection(connection_id, secret_ref, host)
                .expect_err("mismatched pair must be rejected");
            assert!(
                error.contains("Pending secret or host has changed"),
                "{error}"
            );
            assert!(
                !state.is_secret_approved_for_host(secret_ref, host),
                "mismatched approval is not recorded"
            );
        }

        // The exact recomputed pending pair succeeds.
        state
            .approve_secret_for_connection(
                connection_id,
                "op://vault/item/password",
                "bastion1.acme.internal",
            )
            .expect("matching pending pair approves");
        assert!(
            state.is_secret_approved_for_host("op://vault/item/password", "bastion1.acme.internal")
        );
        // Once approved there is no pending pair left to approve.
        let error = state
            .approve_secret_for_connection(
                connection_id,
                "op://vault/item/password",
                "bastion1.acme.internal",
            )
            .expect_err("no pending approval remains");
        assert!(error.contains("No pending secret approval"), "{error}");

        // Unknown connection is rejected.
        let error = state
            .approve_secret_for_connection(
                Uuid::new_v4(),
                "op://vault/item/password",
                "bastion1.acme.internal",
            )
            .expect_err("unknown connection");
        assert_eq!(error, "Connection not found");
    }

    #[test]
    fn approve_secret_for_connection_rejects_local_only_and_locked_vaults() {
        // Local-only vault: no remote, so approval does not apply (and no
        // pending pair is ever reported).
        let (_temp, mut local) = state();
        assert_eq!(local.git_remote_url, None);
        set_secret_ref(&mut local, "prod-bastion-1", "op://vault/item/password");
        let local_id = local
            .connections
            .iter()
            .find(|connection| connection.name == "prod-bastion-1")
            .expect("prod-bastion-1")
            .id;
        let error = local
            .approve_secret_for_connection(
                local_id,
                "op://vault/item/password",
                "bastion1.acme.internal",
            )
            .expect_err("local-only vault rejects approval");
        assert!(
            error.contains("only applies to remote-backed shared vaults"),
            "{error}"
        );
        assert!(
            !local
                .is_secret_approved_for_host("op://vault/item/password", "bastion1.acme.internal")
        );

        // Locked vault: approval is refused even on a remote-backed vault.
        let (_temp, mut locked_state) = state();
        locked_state.git_remote_url = Some("https://example.com/team-infra.git".to_owned());
        set_secret_ref(
            &mut locked_state,
            "prod-bastion-1",
            "op://vault/item/password",
        );
        let locked_id = locked_state
            .connections
            .iter()
            .find(|connection| connection.name == "prod-bastion-1")
            .expect("prod-bastion-1")
            .id;
        locked_state.locked = true;
        let error = locked_state
            .approve_secret_for_connection(
                locked_id,
                "op://vault/item/password",
                "bastion1.acme.internal",
            )
            .expect_err("locked vault rejects approval");
        assert!(error.contains("locked"), "{error}");
        assert!(
            !locked_state
                .is_secret_approved_for_host("op://vault/item/password", "bastion1.acme.internal")
        );
    }

    #[test]
    fn shared_identity_secret_reports_pending_approval_in_dto() {
        let (_temp, mut state) = state();
        state.git_remote_url = Some("https://example.com/team-infra.git".to_owned());

        // Shared identity supplies the secret: the raw connection has no
        // secret_ref, but the effective (launch-time) connection does, so
        // the DTO must report the pending approval with the identity URI.
        let identity_id = Uuid::new_v4();
        state.identities = vec![IdentityEntry {
            id: identity_id,
            name: "team-admin".to_owned(),
            auth_method: IdentityAuthMethod::Password,
            share_bindings: true,
            username: Some(FieldValue::Text("deploy".to_owned())),
            secret_ref: Some(SecretRef::OnePassword(
                "acme-infra/team-admin/password".to_owned(),
            )),
            identity_file: None,
            custom_fields: BTreeMap::new(),
        }];
        for connection in &mut state.connections {
            if connection.name == "prod-bastion-1" {
                connection.auth_method = Some(AuthMethod::SharedIdentity);
                connection.identity_id = Some(identity_id);
                connection.secret_ref = None;
            }
        }
        let dto = dto_for(&state, "prod-bastion-1");
        assert!(dto.secret_approval_required);
        assert_eq!(
            dto.pending_secret_ref.as_deref(),
            Some("op://acme-infra/team-admin/password")
        );
        assert_eq!(
            dto.pending_secret_host.as_deref(),
            Some("bastion1.acme.internal")
        );

        // A directly-bound personal identity likewise supplies the secret
        // for the effective connection, even though the raw connection
        // names none.
        let personal_id = Uuid::new_v4();
        state.personal_identities.push(IdentityEntry {
            id: personal_id,
            name: "alice-laptop".to_owned(),
            auth_method: IdentityAuthMethod::Password,
            share_bindings: true,
            username: Some(FieldValue::Text("alice".to_owned())),
            secret_ref: Some(SecretRef::Keychain("pylora/alice-staging".to_owned())),
            identity_file: None,
            custom_fields: BTreeMap::new(),
        });
        for connection in &mut state.connections {
            if connection.name == "staging-web" {
                connection.auth_method = Some(AuthMethod::SharedIdentity);
                connection.identity_id = Some(personal_id);
                connection.secret_ref = None;
            }
        }
        let dto = dto_for(&state, "staging-web");
        assert!(dto.secret_approval_required);
        assert_eq!(
            dto.pending_secret_ref.as_deref(),
            Some("keychain://pylora/alice-staging")
        );
        assert_eq!(
            dto.pending_secret_host.as_deref(),
            Some("web.staging.acme.internal")
        );
    }

    #[test]
    fn locked_vault_masks_username_secret_ref_and_local_override_in_dto() {
        let (_temp, mut state) = state();
        state.git_remote_url = Some("https://example.com/team-infra.git".to_owned());
        set_secret_ref(&mut state, "prod-bastion-1", "op://vault/item/password");
        let connection_id = state
            .connections
            .iter()
            .find(|connection| connection.name == "prod-bastion-1")
            .expect("prod-bastion-1")
            .id;
        state
            .save_local_override(connection_id, Some("alice.local".to_owned()), None)
            .expect("save local override");
        let dto = dto_for(&state, "prod-bastion-1");
        assert!(dto.has_local_override, "override present before locking");
        assert_eq!(dto.local_override_username.as_deref(), Some("alice.local"));

        state.locked = true;
        let dto = dto_for(&state, "prod-bastion-1");
        assert_eq!(dto.username.as_deref(), Some("[locked]"), "username masked");
        assert_eq!(
            dto.secret_ref.as_deref(),
            Some("[locked]"),
            "secret ref masked"
        );
        assert!(!dto.has_local_override);
        assert!(!dto.secret_approval_required);
        assert_eq!(dto.pending_secret_ref, None);
        assert_eq!(dto.pending_secret_host, None);
        assert_eq!(dto.local_override_username, None);
        assert_eq!(dto.local_override_identity_id, None);
    }

    #[test]
    fn locked_vault_never_reports_pending_secret_approval() {
        let (_temp, mut state) = state();
        state.git_remote_url = Some("https://example.com/team-infra.git".to_owned());
        set_secret_ref(&mut state, "prod-bastion-1", "op://vault/item/password");
        state.locked = true;

        let dto = dto_for(&state, "prod-bastion-1");
        assert!(!dto.secret_approval_required);
        assert_eq!(dto.pending_secret_ref, None);
        assert_eq!(dto.pending_secret_host, None);

        state.approve_secret_for_host("op://vault/item/password", "bastion1.acme.internal");
        assert!(
            !state
                .is_secret_approved_for_host("op://vault/item/password", "bastion1.acme.internal"),
            "approval must be refused while locked"
        );
    }

    #[test]
    fn local_override_save_and_clear_are_reported_in_the_dto() {
        let (_temp, mut state) = state();
        let personal_id = Uuid::new_v4();
        let shared_identity_id = Uuid::new_v4();
        state.personal_identities.push(IdentityEntry {
            id: personal_id,
            name: "alice-laptop".to_owned(),
            auth_method: IdentityAuthMethod::SshKey,
            share_bindings: true,
            username: Some(FieldValue::Text("alice".to_owned())),
            secret_ref: None,
            identity_file: None,
            custom_fields: BTreeMap::new(),
        });
        let connection_id = {
            let connection = state
                .connections
                .iter_mut()
                .find(|connection| connection.name == "staging-web")
                .expect("staging-web connection");
            connection.identity_id = Some(shared_identity_id);
            connection.id
        };

        let dto = dto_for(&state, "staging-web");
        assert!(!dto.has_local_override);
        assert_eq!(dto.local_override_username, None);
        assert_eq!(dto.local_override_identity_id, None);

        state
            .save_local_override(
                connection_id,
                Some("alice.local".to_owned()),
                Some(personal_id),
            )
            .expect("save local override");
        let dto = dto_for(&state, "staging-web");
        assert!(dto.has_local_override);
        assert_eq!(dto.local_override_username.as_deref(), Some("alice.local"));
        assert_eq!(
            dto.local_override_identity_id.as_deref(),
            Some(personal_id.to_string().as_str())
        );

        state
            .clear_local_override(connection_id)
            .expect("clear local override");
        let dto = dto_for(&state, "staging-web");
        assert!(!dto.has_local_override);
        assert_eq!(dto.local_override_username, None);
        assert_eq!(dto.local_override_identity_id, None);
    }

    #[test]
    fn snapshot_serialization_carries_only_the_secret_reference() {
        let (_temp, mut state) = state();
        state.git_remote_url = Some("https://example.com/team-infra.git".to_owned());
        set_secret_ref(&mut state, "prod-bastion-1", "op://vault/item/password");

        let json = serde_json::to_string(&snapshot(&state)).expect("serialize snapshot");
        assert!(
            json.contains("\"secretRef\":\"op://vault/item/password\""),
            "{json}"
        );
        assert!(
            json.contains("\"pendingSecretRef\":\"op://vault/item/password\""),
            "{json}"
        );
        assert!(
            !json.contains("hunter2"),
            "secret values must never cross IPC: {json}"
        );
        assert!(!json.contains("secretValue"), "{json}");
    }

    #[test]
    fn auto_lock_mins_patch_defaults_clamps_and_serializes() {
        let (temp, mut state) = state();
        // Persist into the temp dir, never the developer's real settings.
        state.settings_path = Some(temp.join("settings.json"));
        // Pin the starting value: load_from_paths may have read a real
        // settings.json on a developer machine.
        state.settings.auto_lock_mins = 15;
        assert_eq!(settings_dto(&state).auto_lock_mins, 15);
        let json = serde_json::to_string(&settings_dto(&state)).expect("serialize settings dto");
        assert!(json.contains("\"autoLockMins\":15"), "{json}");

        // Absent field leaves the value untouched.
        apply_settings_patch(&mut state, SettingsPatchInput::default()).expect("empty patch");
        assert_eq!(state.settings.auto_lock_mins, 15);

        // The camelCase wire name decodes, and out-of-range values clamp.
        let patch: SettingsPatchInput =
            serde_json::from_str("{\"autoLockMins\": 9999}").expect("decode patch");
        assert_eq!(patch.auto_lock_mins, Some(9999));
        apply_settings_patch(&mut state, patch).expect("clamping patch");
        assert_eq!(state.settings.auto_lock_mins, 1440);
        assert_eq!(settings_dto(&state).auto_lock_mins, 1440);

        // `0` disables auto-lock and persists like any other change.
        apply_settings_patch(
            &mut state,
            SettingsPatchInput {
                auto_lock_mins: Some(0),
                ..SettingsPatchInput::default()
            },
        )
        .expect("disabling patch");
        assert_eq!(state.settings.auto_lock_mins, 0);
        let persisted =
            std::fs::read_to_string(temp.join("settings.json")).expect("persisted settings");
        assert!(persisted.contains("\"auto_lock_mins\": 0"), "{persisted}");
    }

    #[test]
    fn keepalive_settings_patch_validates_clamps_and_serializes() {
        let (temp, mut state) = state();
        state.settings_path = Some(temp.join("settings.json"));
        state.settings.ssh_keepalive_interval_secs = 30;
        state.settings.pty_anti_idle_enabled = false;
        state.settings.keepalive_max_idle_mins = 60;

        let dto = settings_dto(&state);
        assert_eq!(dto.ssh_keepalive_interval_secs, 30);
        assert!(!dto.pty_anti_idle_enabled);
        assert_eq!(dto.keepalive_max_idle_mins, 60);
        let json = serde_json::to_string(&dto).expect("serialize settings dto");
        assert!(json.contains("\"sshKeepaliveIntervalSecs\":30"), "{json}");
        assert!(json.contains("\"ptyAntiIdleEnabled\":false"), "{json}");
        assert!(json.contains("\"keepaliveMaxIdleMins\":60"), "{json}");

        for invalid in [1_u16, 4, 301] {
            let result = apply_settings_patch(
                &mut state,
                SettingsPatchInput {
                    ssh_keepalive_interval_secs: Some(invalid),
                    ..SettingsPatchInput::default()
                },
            );
            assert!(result.is_err(), "{invalid} must be rejected");
        }
        for valid in [0_u16, 5, 300] {
            apply_settings_patch(
                &mut state,
                SettingsPatchInput {
                    ssh_keepalive_interval_secs: Some(valid),
                    ..SettingsPatchInput::default()
                },
            )
            .expect("valid keepalive interval");
            assert_eq!(state.settings.ssh_keepalive_interval_secs, valid);
        }

        let patch: SettingsPatchInput =
            serde_json::from_str(r#"{"ptyAntiIdleEnabled": true, "keepaliveMaxIdleMins": 9999}"#)
                .expect("decode keepalive patch");
        apply_settings_patch(&mut state, patch).expect("apply keepalive patch");
        assert!(state.settings.pty_anti_idle_enabled);
        assert_eq!(state.settings.keepalive_max_idle_mins, 1440);
        let persisted =
            std::fs::read_to_string(temp.join("settings.json")).expect("persisted settings");
        assert!(
            persisted.contains("\"keepalive_max_idle_mins\": 1440"),
            "{persisted}"
        );
        assert!(
            persisted.contains("\"pty_anti_idle_enabled\": true"),
            "{persisted}"
        );

        apply_settings_patch(
            &mut state,
            SettingsPatchInput {
                keepalive_max_idle_mins: Some(0),
                ..SettingsPatchInput::default()
            },
        )
        .expect("disable idle cap");
        assert_eq!(state.settings.keepalive_max_idle_mins, 0);
    }

    #[test]
    fn duplicate_connection_copies_name_and_refuses_when_locked() {
        let (_temp, mut state) = state();
        let source = state.connections[0].clone();
        let new_id = state.duplicate_connection(source.id).expect("duplicate");
        assert_ne!(new_id, source.id);
        let copy = state
            .connections
            .iter()
            .find(|connection| connection.id == new_id)
            .expect("copied connection");
        assert_eq!(copy.name, format!("{} (Copy)", source.name));
        assert_eq!(state.selected, Some(new_id));
        assert!(matches!(state.status.tone, Tone::Success));

        state.locked = true;
        let error = state
            .duplicate_connection(source.id)
            .expect_err("locked duplicate must be refused");
        assert!(error.to_ascii_lowercase().contains("unlock"), "{error}");
    }

    #[test]
    fn quick_connect_validates_host_port_username_and_protocol() {
        let (_temp, mut state) = state();
        assert!(
            state
                .quick_connect(
                    ProtocolKind::Ssh,
                    "-oProxyCommand=sh".to_owned(),
                    Some(22),
                    None,
                    false,
                    None,
                )
                .is_err()
        );
        assert!(
            state
                .quick_connect(
                    ProtocolKind::Ssh,
                    "example.com".to_owned(),
                    Some(0),
                    None,
                    false,
                    None,
                )
                .is_err()
        );
        assert!(
            state
                .quick_connect(
                    ProtocolKind::Ssh,
                    "example.com".to_owned(),
                    Some(22),
                    Some("-oProxyCommand=sh".to_owned()),
                    false,
                    None,
                )
                .is_err()
        );
        assert!(
            state
                .quick_connect(
                    ProtocolKind::Serial,
                    "/dev/ttyUSB0".to_owned(),
                    None,
                    None,
                    false,
                    None,
                )
                .is_err()
        );
        assert!(
            state
                .quick_connect(
                    ProtocolKind::Custom("x".to_owned()),
                    "example.com".to_owned(),
                    None,
                    None,
                    false,
                    None,
                )
                .is_err()
        );

        state.locked = true;
        let error = state
            .quick_connect(
                ProtocolKind::Ssh,
                "example.com".to_owned(),
                Some(22),
                Some("alice".to_owned()),
                true,
                None,
            )
            .expect_err("saving while locked must fail");
        assert!(error.to_ascii_lowercase().contains("unlock"), "{error}");
    }

    #[test]
    fn connection_keepalive_and_forward_agent_fields_round_trip() {
        let (_temp, mut state) = state();
        let input: SaveConnectionInput = serde_json::from_str(
            r#"{
                "name": "keepalive-host",
                "protocol": "ssh",
                "host": "example.com",
                "port": 22,
                "sshKeepaliveSecs": 45,
                "ptyAntiIdle": "true",
                "keepaliveMaxIdleMins": 90,
                "sshForwardAgent": true
            }"#,
        )
        .expect("decode keepalive input");
        let connection = connection_from_input(&state, input).expect("keepalive connection");
        let extra = &connection.extra;
        assert_eq!(
            extra.get("ssh_keepalive_secs").and_then(|v| v.as_str()),
            Some("45")
        );
        assert_eq!(
            extra.get("pty_anti_idle").and_then(|v| v.as_str()),
            Some("true")
        );
        assert_eq!(
            extra
                .get("keepalive_max_idle_mins")
                .and_then(|v| v.as_str()),
            Some("90")
        );
        assert_eq!(
            extra.get("ssh_forward_agent").and_then(|v| v.as_str()),
            Some("true")
        );
        state
            .save_connection_entry(&connection)
            .expect("save keepalive connection");

        let dto = dto_for(&state, "keepalive-host");
        assert_eq!(dto.ssh_keepalive_secs, Some(45));
        assert_eq!(dto.pty_anti_idle.as_deref(), Some("true"));
        assert_eq!(dto.keepalive_max_idle_mins, Some(90));
        assert!(dto.ssh_forward_agent);

        // Clearing fields removes the vault extras.
        let cleared: SaveConnectionInput = serde_json::from_str(&format!(
            r#"{{
                "id": "{}",
                "name": "keepalive-host",
                "protocol": "ssh",
                "host": "example.com",
                "port": 22,
                "ptyAntiIdle": "inherit"
            }}"#,
            connection.id
        ))
        .expect("decode cleared input");
        let cleared = connection_from_input(&state, cleared).expect("cleared connection");
        for key in [
            "ssh_keepalive_secs",
            "pty_anti_idle",
            "keepalive_max_idle_mins",
            "ssh_forward_agent",
        ] {
            assert!(!cleared.extra.contains_key(key), "{key} must be removed");
        }
        state
            .save_connection_entry(&cleared)
            .expect("save cleared connection");
        let dto = dto_for(&state, "keepalive-host");
        assert_eq!(dto.ssh_keepalive_secs, None);
        assert_eq!(dto.pty_anti_idle, None);
        assert_eq!(dto.keepalive_max_idle_mins, None);
        assert!(!dto.ssh_forward_agent);

        for invalid in [
            r#"{"name":"bad","protocol":"ssh","host":"example.com","sshKeepaliveSecs":4}"#,
            r#"{"name":"bad","protocol":"ssh","host":"example.com","keepaliveMaxIdleMins":1441}"#,
            r#"{"name":"bad","protocol":"ssh","host":"example.com","ptyAntiIdle":"maybe"}"#,
        ] {
            let input: SaveConnectionInput =
                serde_json::from_str(invalid).expect("decode invalid input");
            assert!(
                connection_from_input(&state, input).is_err(),
                "{invalid} must be rejected"
            );
        }
    }

    #[test]
    fn snapshot_exposes_serial_rdp_command_locale_and_locked_vault_fields() {
        let (temp, mut state) = state();
        state.settings_path = Some(temp.join("settings.json"));

        // RDP client and vault-defined command fields round-trip through save.
        let rdp_input: SaveConnectionInput = serde_json::from_str(
            r#"{
                "name": "win-rdp",
                "protocol": "rdp",
                "host": "win.example.com",
                "port": 3389,
                "loggingEnabled": false,
                "rdpClient": "mstsc",
                "proxyCommand": "ssh -W %h:%p bastion",
                "initScript": "tmux attach"
            }"#,
        )
        .expect("decode rdp input");
        let rdp = connection_from_input(&state, rdp_input).expect("rdp connection");
        assert_eq!(rdp.rdp_client, Some(RdpClientKind::Mstsc));
        assert_eq!(rdp.proxy_command.as_deref(), Some("ssh -W %h:%p bastion"));
        assert_eq!(rdp.init_script.as_deref(), Some("tmux attach"));
        state.save_connection_entry(&rdp).expect("save rdp");

        let serial_input: SaveConnectionInput = serde_json::from_str(
            r#"{
                "name": "usb-console",
                "protocol": "serial",
                "host": "",
                "port": 0,
                "loggingEnabled": true,
                "serialConfig": {
                    "device": "/dev/ttyUSB0",
                    "baudRate": 115200,
                    "dataBits": 8,
                    "parity": "even",
                    "stopBits": 1,
                    "flowControl": "hardware"
                }
            }"#,
        )
        .expect("decode serial input");
        let serial = connection_from_input(&state, serial_input).expect("serial connection");
        assert_eq!(serial.protocol, ProtocolKind::Serial);
        assert_eq!(serial.host, "/dev/ttyUSB0");
        let config = serial.serial.as_ref().expect("serial config");
        assert_eq!(config.parity, SerialParity::Even);
        assert_eq!(config.flow_control, SerialFlowControl::Hardware);
        state.save_connection_entry(&serial).expect("save serial");

        let bad_serial: SaveConnectionInput = serde_json::from_str(
            r#"{
                "name": "bad-usb",
                "protocol": "serial",
                "host": "/dev/ttyUSB0",
                "loggingEnabled": true,
                "serialConfig": {
                    "device": "/dev/ttyUSB0",
                    "parity": "quartz"
                }
            }"#,
        )
        .expect("decode bad serial");
        assert!(connection_from_input(&state, bad_serial).is_err());

        let tunnel_input: SaveConnectionInput = serde_json::from_str(
            r#"{
                "name": "bastion-tunnel",
                "protocol": "ssh",
                "host": "bastion.example.com",
                "port": 22,
                "loggingEnabled": true,
                "sshTunnels": [
                    {
                        "kind": "local",
                        "bindAddress": "127.0.0.1",
                        "bindPort": 5432,
                        "targetHost": "10.0.0.12",
                        "targetPort": 5432,
                        "label": "Postgres"
                    },
                    {
                        "kind": "dynamic",
                        "bindAddress": "127.0.0.1",
                        "bindPort": 1080,
                        "label": "SOCKS proxy"
                    }
                ]
            }"#,
        )
        .expect("decode ssh tunnel input");
        let tunneled = connection_from_input(&state, tunnel_input).expect("tunneled connection");
        assert_eq!(tunneled.ssh_tunnels.len(), 2);
        assert_eq!(tunneled.ssh_tunnels[0].kind, TunnelKind::Local);
        assert_eq!(tunneled.ssh_tunnels[0].bind_port, 5432);
        assert_eq!(tunneled.ssh_tunnels[1].kind, TunnelKind::Dynamic);
        assert_eq!(tunneled.ssh_tunnels[1].target_host, None);
        state
            .save_connection_entry(&tunneled)
            .expect("save tunneled");

        let bad_tunnel_input: SaveConnectionInput = serde_json::from_str(
            r#"{
                "name": "bad-tunnel",
                "protocol": "ssh",
                "host": "bastion.example.com",
                "loggingEnabled": true,
                "sshTunnels": [
                    {
                        "kind": "local",
                        "bindAddress": "0.0.0.0",
                        "bindPort": 5432,
                        "targetHost": "10.0.0.12",
                        "targetPort": 5432
                    }
                ]
            }"#,
        )
        .expect("decode bad tunnel input");
        assert!(connection_from_input(&state, bad_tunnel_input).is_err());

        let bad_dynamic_tunnel: SaveConnectionInput = serde_json::from_str(
            r#"{
                "name": "bad-dynamic",
                "protocol": "ssh",
                "host": "bastion.example.com",
                "loggingEnabled": true,
                "sshTunnels": [
                    {
                        "kind": "dynamic",
                        "bindAddress": "127.0.0.1",
                        "bindPort": 1080,
                        "targetHost": "example.com",
                        "targetPort": 80
                    }
                ]
            }"#,
        )
        .expect("decode bad dynamic tunnel input");
        assert!(connection_from_input(&state, bad_dynamic_tunnel).is_err());

        let bad_label_tunnel: SaveConnectionInput = serde_json::from_str(
            r#"{
                "name": "bad-label",
                "protocol": "ssh",
                "host": "bastion.example.com",
                "loggingEnabled": true,
                "sshTunnels": [
                    {
                        "kind": "dynamic",
                        "bindAddress": "127.0.0.1",
                        "bindPort": 1080,
                        "label": "line1\nline2"
                    }
                ]
            }"#,
        )
        .expect("decode bad label tunnel input");
        assert!(connection_from_input(&state, bad_label_tunnel).is_err());

        apply_settings_patch(
            &mut state,
            SettingsPatchInput {
                locale: Some("de".to_owned()),
                ..SettingsPatchInput::default()
            },
        )
        .expect("patch locale");
        assert_eq!(settings_dto(&state).locale, "de");
        let saved_settings =
            std::fs::read_to_string(temp.join("settings.json")).expect("settings persisted");
        assert!(
            saved_settings.contains("\"locale\": \"de\""),
            "{saved_settings}"
        );
        assert!(
            apply_settings_patch(
                &mut state,
                SettingsPatchInput {
                    locale: Some("  ".to_owned()),
                    ..SettingsPatchInput::default()
                }
            )
            .is_err()
        );

        let snap = snapshot(&state);
        let rdp_dto = snap
            .connections
            .iter()
            .find(|dto| dto.name == "win-rdp")
            .expect("rdp dto");
        assert_eq!(rdp_dto.rdp_client.as_deref(), Some("mstsc"));
        assert_eq!(
            rdp_dto.proxy_command.as_deref(),
            Some("ssh -W %h:%p bastion")
        );
        assert_eq!(rdp_dto.init_script.as_deref(), Some("tmux attach"));
        assert_eq!(
            rdp_dto.resolved_proxy_command.as_deref(),
            Some("ssh -W %h:%p bastion")
        );
        assert_eq!(rdp_dto.resolved_init_script.as_deref(), Some("tmux attach"));
        assert!(
            rdp_dto
                .command_approval_digest
                .as_deref()
                .is_some_and(|digest| !digest.is_empty())
        );
        assert!(!rdp_dto.command_uses_shared_defaults);
        let serial_dto = snap
            .connections
            .iter()
            .find(|dto| dto.name == "usb-console")
            .expect("serial dto");
        let serial_json = serde_json::to_string(serial_dto).expect("serialize serial dto");
        assert!(serial_json.contains("\"serialConfig\":{"), "{serial_json}");
        assert!(serial_json.contains("\"baudRate\":115200"), "{serial_json}");
        assert!(
            serial_json.contains("\"flowControl\":\"hardware\""),
            "{serial_json}"
        );
        assert_eq!(snap.settings.locale, "de");

        // Locked encrypted vault rows carry structure counts and signature state.
        state.locked_folder_count = 2;
        state.locked_connection_count = 3;
        state.locked = true;
        state.manifest_signature_status = "verified".to_owned();
        state.manifest_signer_id = Some("alice@team".to_owned());
        state.recipient_count = 2;
        let locked_snap = snapshot(&state);
        let row = locked_snap
            .vaults
            .iter()
            .find(|vault| vault.active)
            .expect("active vault row");
        assert_eq!(row.locked_folder_count, 2);
        assert_eq!(row.locked_connection_count, 3);
        assert_eq!(row.manifest_signature_status, "verified");
        assert_eq!(row.manifest_signer_id.as_deref(), Some("alice@team"));
        assert_eq!(row.recipient_count, 2);
        let row_json = serde_json::to_string(row).expect("serialize vault row");
        assert!(row_json.contains("\"lockedFolderCount\":2"), "{row_json}");
        assert!(
            row_json.contains("\"lockedConnectionCount\":3"),
            "{row_json}"
        );
        assert!(
            row_json.contains("\"manifestSignatureStatus\":\"verified\""),
            "{row_json}"
        );

        // Masked command fields never leak while locked.
        let masked = snapshot(&state);
        let masked_rdp = masked
            .connections
            .iter()
            .find(|dto| dto.name == "win-rdp")
            .expect("masked rdp dto");
        assert_eq!(masked_rdp.proxy_command.as_deref(), Some("[locked]"));
        assert_eq!(masked_rdp.init_script.as_deref(), Some("[locked]"));
        assert_eq!(masked_rdp.resolved_proxy_command, None);
        assert_eq!(masked_rdp.resolved_init_script, None);
        assert_eq!(masked_rdp.resolved_custom_command, None);
        assert_eq!(masked_rdp.command_approval_digest, None);
        assert!(!masked_rdp.command_uses_shared_defaults);
    }

    #[test]
    fn recipient_and_serial_port_dtos_use_camel_case_wire_names() {
        let recipient = vault_recipient_dto(pylora_vault::RecipientInfo {
            recipient_id: "alice".to_owned(),
            label: "Alice".to_owned(),
            key_fingerprint: "abc123".to_owned(),
            created_at: 1_700_000_000,
        });
        assert_eq!(
            recipient.created_at.as_deref(),
            Some("2023-11-14T22:13:20Z")
        );
        let json = serde_json::to_string(&recipient).expect("serialize recipient");
        assert!(json.contains("\"recipientId\":\"alice\""), "{json}");
        assert!(
            json.contains("\"publicKeyFingerprint\":\"abc123\""),
            "{json}"
        );

        let port = serial_port_dto(pylora_launcher::SerialPortInfo {
            device: "/dev/ttyUSB0".to_owned(),
            label: "USB UART".to_owned(),
            is_active: true,
            is_usb: true,
            manufacturer: Some("FTDI".to_owned()),
            product: Some("FT232R".to_owned()),
            detected_baud_rate: Some(115_200),
            detected_data_bits: Some(8),
            detected_parity: Some(SerialParity::Even),
            detected_stop_bits: Some(1),
        });
        let json = serde_json::to_string(&port).expect("serialize port");
        assert!(json.contains("\"isActive\":true"), "{json}");
        assert!(json.contains("\"detectedBaudRate\":115200"), "{json}");
        assert!(json.contains("\"detectedParity\":\"even\""), "{json}");

        let signature = ManifestSignatureStatusDto {
            status: "unsigned".to_owned(),
            signer_id: None,
            fingerprint: None,
            detail: None,
        };
        let json = serde_json::to_string(&signature).expect("serialize signature");
        assert!(json.contains("\"signerId\":null"), "{json}");
    }

    #[test]
    #[ignore = "performance benchmark — run explicitly with --release -- --ignored --nocapture"]
    fn bench_snapshot_500_connections() {
        use std::time::Instant;

        let temp =
            std::env::temp_dir().join(format!("pylora-gui-snapshot-bench-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        let vault_root = temp.join("vault");
        let overlays_root = temp.join("overlays");
        let store = pylora_vault::OverlayStore::new(&overlays_root);
        let mut state = AppState::load_from_paths(vault_root, store);

        let mut folders: Vec<pylora_core::FolderEntry> = Vec::with_capacity(25);
        for f in 0..25 {
            let parent = if f >= 5 {
                Some(folders[f % 5].id)
            } else {
                None
            };
            let mut defaults = BTreeMap::new();
            defaults.insert("env".to_owned(), format!("tier-{}", f % 3));
            folders.push(pylora_core::FolderEntry {
                id: Uuid::new_v4(),
                name: format!("Region-{f}"),
                parent_id: parent,
                sort_order: f as i32,
                defaults,
            });
        }

        let mut connections = Vec::with_capacity(500);
        for i in 0..500 {
            let protocol = match i % 10 {
                0 => ProtocolKind::Rdp,
                1 => ProtocolKind::Vnc,
                _ => ProtocolKind::Ssh,
            };
            connections.push(ConnectionEntry {
                id: Uuid::new_v4(),
                name: format!("host-{i:04}"),
                folder_id: Some(folders[i % folders.len()].id),
                protocol,
                host: format!("srv-{i:04}.prod.example.internal"),
                port: None,
                username: Some("{{ user }}".to_owned()),
                secret_ref: None,
                jump_host: None,
                identity_file: None,
                auth_method: None,
                identity_id: None,
                tags: vec![
                    if i % 2 == 0 {
                        "prod".to_owned()
                    } else {
                        "staging".to_owned()
                    },
                    format!("rack-{}", i % 12),
                ],
                logging_enabled: false,
                serial: None,
                ssh_tunnels: Vec::new(),
                rdp_client: None,
                proxy_command: None,
                init_script: None,
                custom_command: None,
                command_signature: None,
                extra: BTreeMap::new(),
            });
        }

        state.folders = folders;
        state.connections = connections;
        state.folder_filter = None;
        state.tag_filters.clear();
        state.search_query.clear();
        state
            .overlay
            .vault_vars
            .insert("user".to_owned(), "ops".to_owned());
        state.selected = state.connections.first().map(|c| c.id);
        assert_eq!(state.connections.len(), 500);

        // Warmup
        let warm = snapshot(&state);
        let warm_bytes = serde_json::to_vec(&warm).expect("json").len();

        let iters = 30usize;
        let start = Instant::now();
        let mut total_conns = 0usize;
        for _ in 0..iters {
            let snap = snapshot(&state);
            total_conns += snap.connections.len();
        }
        let snap_elapsed = start.elapsed();

        state.search_query = "prod".to_owned();
        let search_start = Instant::now();
        let mut matched = 0usize;
        for _ in 0..100 {
            matched += state.visible_connections().len();
        }
        let search_elapsed = search_start.elapsed();

        println!(
            "BENCH gui_snapshot_500: {} snaps in {:.2} ms ({:.2} ms/snap, json_bytes={}, total_conns={})",
            iters,
            snap_elapsed.as_secs_f64() * 1000.0,
            (snap_elapsed.as_secs_f64() * 1000.0) / iters as f64,
            warm_bytes,
            total_conns
        );
        println!(
            "BENCH gui_search_500: 100 searches in {:.2} ms ({:.3} ms/search, matched={})",
            search_elapsed.as_secs_f64() * 1000.0,
            (search_elapsed.as_secs_f64() * 1000.0) / 100.0,
            matched / 100
        );
        let _ = std::fs::remove_dir_all(&temp);
    }
}
