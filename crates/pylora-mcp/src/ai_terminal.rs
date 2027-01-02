//! Headless AI-assisted terminal engine, local-only policy settings, provider
//! adapters (`pi.dev`, `claude`, `codex`, `gemini`, `opencode`, `ollama`), and
//! authoritative command-guard classification.
//!
//! Security invariants:
//! - Settings live strictly locally (`ai-terminal-settings.json`, `0600`,
//!   symlink-refusing atomic write) and are never written into Git vaults.
//! - AI CLIs are invoked via `Command::arg` arrays with tool/MCP execution
//!   disabled where supported (e.g. `pi --print --no-tools --no-mcp ...`),
//!   never through a shell.
//! - `PYLORA_VAULT_PASSPHRASE` is always stripped from child environments.
//! - All terminal context and command outputs are scrubbed through
//!   [`pylora_logging::SecretRedactor`] before entering an AI prompt.
//! - Every AI-suggested command is classified server-side by Pylora's own
//!   [`SshCommandGuard`] using the user's existing [`McpSettings`] (built-in
//!   vendor presets, `network_filters`, `custom_deny_patterns`, and live
//!   config-mode prompt status). AI self-assessments are never trusted.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use pylora_core::Uuid;
use pylora_logging::SecretRedactor;
use serde::{Deserialize, Serialize};

use crate::guard::{SshCommandGuard, SshMode};
use crate::settings::{McpSettings, mcp_settings_path};

const FILE_NAME: &str = "ai-terminal-settings.json";
const MAX_SETTINGS_BYTES: u64 = 256 * 1024;
const MAX_AI_STDOUT_BYTES: u64 = 512 * 1024;
const MAX_AI_STDERR_BYTES: u64 = 32 * 1024;
const MAX_CONTEXT_BYTES: usize = 16 * 1024;
const MAX_CONTEXT_LINES: usize = 120;
const MAX_SUGGESTED_COMMANDS: usize = 10;
const DEFAULT_AI_TIMEOUT_SECS: u64 = 90;

/// Supported external AI CLI providers for the integrated terminal assistant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AiProviderKind {
    /// pi.dev (`pi`) — first-class default provider.
    #[default]
    Pi,
    /// Claude CLI (`claude`).
    Claude,
    /// Codex CLI (`codex`).
    Codex,
    /// Gemini CLI (`gemini`).
    Gemini,
    /// OpenCode CLI (`opencode`).
    OpenCode,
    /// Local Ollama CLI (`ollama`).
    Ollama,
}

impl AiProviderKind {
    /// All supported providers in display order.
    pub const ALL: [Self; 6] = [
        Self::Pi,
        Self::Claude,
        Self::Codex,
        Self::Gemini,
        Self::OpenCode,
        Self::Ollama,
    ];

    /// Stable kebab-case identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Pi => "pi",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Gemini => "gemini",
            Self::OpenCode => "opencode",
            Self::Ollama => "ollama",
        }
    }

    /// Human-readable label shown in the UI.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pi => "pi.dev (pi)",
            Self::Claude => "Claude CLI",
            Self::Codex => "Codex CLI",
            Self::Gemini => "Gemini CLI",
            Self::OpenCode => "OpenCode CLI",
            Self::Ollama => "Ollama (Local)",
        }
    }

    /// Default executable name for this provider.
    #[must_use]
    pub const fn default_binary(self) -> &'static str {
        match self {
            Self::Pi => "pi",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Gemini => "gemini",
            Self::OpenCode => "opencode",
            Self::Ollama => "ollama",
        }
    }

    /// Short hint explaining configuration or model selection.
    #[must_use]
    pub const fn hint(self) -> &'static str {
        match self {
            Self::Pi => {
                "Runs in isolated --print --no-tools --no-mcp mode; Pylora owns all execution."
            }
            Self::Claude => "Runs in non-interactive -p mode with tools disabled.",
            Self::Codex => {
                "Runs in ephemeral read-only mode; commands execute only through Pylora."
            }
            Self::Gemini => {
                "Runs in headless -p prompt mode; commands execute only through Pylora."
            }
            Self::OpenCode => "Runs via `opencode run`; commands execute only through Pylora.",
            Self::Ollama => {
                "Local offline models via `ollama run <model>` (set a model name such as qwen2.5-coder)."
            }
        }
    }
}

/// Detection status of one external AI CLI provider on the local machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiProviderStatus {
    pub id: AiProviderKind,
    pub label: String,
    pub binary: String,
    pub installed: bool,
    pub resolved_path: Option<String>,
    pub hint: String,
}

/// Execution / approval policy for AI-suggested commands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AiExecutionPolicy {
    /// Never auto-run anything; operator must click Autofill or Approve & Run.
    SuggestOnly,
    /// Default: auto-run read-only commands permitted by strict `NetworkReadOnly`
    /// allowlists (network devices + enabled `linux-read-only` preset), then pause
    /// for operator approval on anything outside the allowlist.
    #[default]
    AutoReadOnlyStrict,
    /// Auto-run general read-only commands permitted by `SshMode::ReadOnly`
    /// denylist, then pause for approval on mutating/destructive commands.
    AutoReadOnlyGeneral,
    /// Opt-in high-risk mode: auto-run commands unless blocked by user
    /// `custom_deny_patterns` or live config-mode prompt guard.
    AutoApprove,
}

impl AiExecutionPolicy {
    /// Short human-readable label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::SuggestOnly => "Suggest Only",
            Self::AutoReadOnlyStrict => "Auto Read-Only (Strict)",
            Self::AutoReadOnlyGeneral => "Auto Read-Only (General)",
            Self::AutoApprove => "Auto-Approve (High Risk)",
        }
    }
}

/// Target operating system / network NOS hint for prompt tailoring and guard context.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceProfile {
    #[default]
    Auto,
    Linux,
    NetworkDevice,
    CiscoArista,
    HuaweiH3c,
    JuniperJunos,
    MikrotikRouterOs,
    FortiOsPanOs,
}

impl DeviceProfile {
    /// Human-readable description injected into the system prompt.
    #[must_use]
    pub const fn prompt_description(self) -> &'static str {
        match self {
            Self::Auto => {
                "Auto-detect OS or network device CLI from terminal context (inspect safely first if unsure)"
            }
            Self::Linux => "Linux / Unix shell (POSIX/bash)",
            Self::NetworkDevice => {
                "Network switch / router / firewall CLI (Cisco, Huawei, Arista, Juniper, MikroTik, FortiOS, PAN-OS)"
            }
            Self::CiscoArista => "Cisco IOS / IOS-XE / NX-OS or Arista EOS CLI",
            Self::HuaweiH3c => "Huawei VRP / H3C Comware CLI (`display ...`, `system-view`)",
            Self::JuniperJunos => "Juniper Junos OS CLI (`show ...`, `configure`)",
            Self::MikrotikRouterOs => {
                "MikroTik RouterOS CLI (`/interface print`, `/ip route print`)"
            }
            Self::FortiOsPanOs => {
                "FortiOS or Palo Alto PAN-OS CLI (`get ...`, `diagnose ...`, `show ...`)"
            }
        }
    }
}

/// Per-connection AI terminal policy override (stored locally outside Git).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HostAiTerminalOverride {
    /// Override global [`AiExecutionPolicy`] for this connection (`None` = inherit).
    pub policy: Option<AiExecutionPolicy>,
    /// Device profile hint for this connection.
    pub device_profile: DeviceProfile,
}

fn default_max_auto_steps() -> u8 {
    5
}

fn default_include_context() -> bool {
    true
}

/// Local-only AI-assisted terminal preferences (`ai-terminal-settings.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AiTerminalSettings {
    pub provider: AiProviderKind,
    pub binary_override: Option<String>,
    pub model: Option<String>,
    pub thinking: Option<String>,
    pub default_policy: AiExecutionPolicy,
    /// Maximum automatic read-only exploration steps per user prompt (`1..=15`).
    #[serde(default = "default_max_auto_steps")]
    pub max_auto_steps: u8,
    /// Include redacted recent terminal scrollback in prompts by default.
    #[serde(default = "default_include_context")]
    pub include_terminal_context_by_default: bool,
    /// Per-host policy & device profile overrides keyed by connection UUID.
    #[serde(default)]
    pub per_host_overrides: BTreeMap<Uuid, HostAiTerminalOverride>,
}

impl Default for AiTerminalSettings {
    fn default() -> Self {
        Self {
            provider: AiProviderKind::Pi,
            binary_override: None,
            model: None,
            thinking: None,
            default_policy: AiExecutionPolicy::AutoReadOnlyStrict,
            max_auto_steps: default_max_auto_steps(),
            include_terminal_context_by_default: default_include_context(),
            per_host_overrides: BTreeMap::new(),
        }
    }
}

impl AiTerminalSettings {
    /// Normalise/clamp settings fields to safe bounds.
    pub fn sanitize(&mut self) {
        self.max_auto_steps = self.max_auto_steps.clamp(1, 15);
        self.binary_override = self
            .binary_override
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        self.model = self
            .model
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        self.thinking = self
            .thinking
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
    }

    /// Resolve effective `(policy, device_profile)` for an optional connection ID.
    #[must_use]
    pub fn effective_for_host(
        &self,
        connection_id: Option<Uuid>,
    ) -> (AiExecutionPolicy, DeviceProfile) {
        let Some(id) = connection_id else {
            return (self.default_policy, DeviceProfile::Auto);
        };
        let Some(override_entry) = self.per_host_overrides.get(&id) else {
            return (self.default_policy, DeviceProfile::Auto);
        };
        (
            override_entry.policy.unwrap_or(self.default_policy),
            override_entry.device_profile,
        )
    }

    /// Load settings from an explicit path, or return defaults if absent.
    ///
    /// # Errors
    ///
    /// Returns an error if the path is a symlink or contains invalid JSON.
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        if let Ok(metadata) = std::fs::symlink_metadata(path)
            && metadata.file_type().is_symlink()
        {
            return Err(format!(
                "refusing symlinked AI terminal settings file: {}",
                path.display()
            ));
        }
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        let mut buf = Vec::new();
        Read::take(file, MAX_SETTINGS_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        if buf.len() as u64 > MAX_SETTINGS_BYTES {
            return Err(format!(
                "{}: settings file exceeds {} bytes",
                path.display(),
                MAX_SETTINGS_BYTES
            ));
        }
        let contents =
            String::from_utf8(buf).map_err(|error| format!("{}: {error}", path.display()))?;
        let mut settings: Self = serde_json::from_str(&contents)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        settings.sanitize();
        Ok(settings)
    }

    /// Persist settings atomically with owner-only (`0600`) permissions.
    ///
    /// # Errors
    ///
    /// Returns an error if any path component is a symlink or write fails.
    pub fn save_to_path(&self, path: &Path) -> Result<(), String> {
        reject_symlink(path)?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if parent.is_symlink() {
            return Err(format!(
                "refusing to write AI terminal settings through a symlink: {}",
                path.display()
            ));
        }
        create_private_dir(parent)?;
        let mut sanitized = self.clone();
        sanitized.sanitize();
        let contents = serde_json::to_string_pretty(&sanitized)
            .map_err(|error| format!("cannot serialise AI terminal settings: {error}"))?;
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .unwrap_or(FILE_NAME);
        let temp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4().simple()));
        let result = (|| -> Result<(), String> {
            let mut file = open_private_new(&temp_path)
                .map_err(|error| format!("{}: {error}", temp_path.display()))?;
            file.write_all(contents.as_bytes())
                .and_then(|()| file.write_all(b"\n"))
                .and_then(|()| file.sync_all())
                .map_err(|error| format!("{}: {error}", temp_path.display()))?;
            drop(file);
            reject_symlink(path)?;
            #[cfg(windows)]
            if path.exists() {
                let _ = std::fs::remove_file(path);
            }
            std::fs::rename(&temp_path, path)
                .map_err(|error| format!("{}: {error}", path.display()))
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temp_path);
        }
        result
    }
}

/// Default local-only path for `ai-terminal-settings.json` beside `mcp-settings.json`.
#[must_use]
pub fn ai_terminal_settings_path() -> PathBuf {
    mcp_settings_path()
        .as_deref()
        .and_then(Path::parent)
        .map_or_else(|| PathBuf::from(FILE_NAME), |dir| dir.join(FILE_NAME))
}

/// Load AI terminal settings from the default config path.
///
/// # Errors
///
/// Returns a user-facing message on symlink or parse errors.
pub fn load_ai_terminal_settings() -> Result<AiTerminalSettings, String> {
    AiTerminalSettings::load_from_path(&ai_terminal_settings_path())
}

/// Save AI terminal settings to the default config path.
///
/// # Errors
///
/// Returns a user-facing message on I/O or symlink errors.
pub fn save_ai_terminal_settings(settings: &AiTerminalSettings) -> Result<(), String> {
    settings.save_to_path(&ai_terminal_settings_path())
}

/// Authoritative server-side classification of an AI-suggested command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CommandGuardVerdict {
    /// Permitted by read-only guard.
    ReadOnly,
    /// Outside read-only rules or in config mode — requires explicit approval.
    NeedsApproval,
    /// Hard-blocked by user `custom_deny_patterns`.
    BlockedByDenyList,
}

/// Classification result attached to every command returned to the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandClassification {
    pub verdict: CommandGuardVerdict,
    pub auto_runnable: bool,
    pub reason: String,
}

/// One raw command suggestion parsed from AI output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawCommandSuggestion {
    pub command: String,
    pub explanation: String,
}

/// One classified command suggestion ready for the UI / auto-explore loop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassifiedCommandSuggestion {
    pub command: String,
    pub explanation: String,
    pub verdict: CommandGuardVerdict,
    pub auto_runnable: bool,
    pub guard_reason: String,
}

/// Parsed response from one AI assistant turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiAssistantResponse {
    pub summary: String,
    pub done: bool,
    pub commands: Vec<RawCommandSuggestion>,
}

/// Previously executed step fed back to the AI (redacted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiStepRecord {
    pub command: String,
    pub output: String,
}

/// Classify a command suggestion server-side using Pylora's [`SshCommandGuard`]
/// and the user's [`McpSettings`] (built-in presets, custom allowlists, and
/// `custom_deny_patterns`).
#[must_use]
pub fn classify_ai_command(
    command: &str,
    policy: AiExecutionPolicy,
    device_profile: DeviceProfile,
    mcp_settings: &McpSettings,
    in_config_mode: bool,
) -> CommandClassification {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return CommandClassification {
            verdict: CommandGuardVerdict::NeedsApproval,
            auto_runnable: false,
            reason: "Command is empty".to_owned(),
        };
    }

    // Reject control characters (including DEL 0x7f) / multi-line injection attempts.
    if trimmed
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0x00 || b == 0x7f || (b < 0x20 && b != b'\t'))
    {
        return CommandClassification {
            verdict: CommandGuardVerdict::NeedsApproval,
            auto_runnable: false,
            reason: "Multi-line or control-character commands always require manual review"
                .to_owned(),
        };
    }

    // 1. Custom deny patterns always win in EVERY policy (including AutoApprove).
    let full_guard = SshCommandGuard::with_network_config(
        SshMode::Full,
        mcp_settings.custom_deny_patterns.clone(),
        mcp_settings.network_filters.clone(),
    );
    if let Err(reason) = full_guard.check_command(trimmed) {
        return CommandClassification {
            verdict: CommandGuardVerdict::BlockedByDenyList,
            auto_runnable: false,
            reason,
        };
    }

    // 2. Live config-mode prompt guard blocks automatic execution in EVERY policy.
    if in_config_mode && mcp_settings.network_filters.block_config_prompts {
        return CommandClassification {
            verdict: CommandGuardVerdict::NeedsApproval,
            auto_runnable: false,
            reason:
                "Terminal prompt indicates device configuration mode — manual approval required"
                    .to_owned(),
        };
    }

    let strict_guard = SshCommandGuard::with_network_config(
        SshMode::NetworkReadOnly,
        mcp_settings.custom_deny_patterns.clone(),
        mcp_settings.network_filters.clone(),
    );
    let general_guard = SshCommandGuard::with_network_config(
        SshMode::ReadOnly,
        mcp_settings.custom_deny_patterns.clone(),
        mcp_settings.network_filters.clone(),
    );

    let strict_result = strict_guard.check_command(trimmed);
    let general_result = general_guard.check_command(trimmed);

    // Network-device profiles keep strict allowlist precedence; Linux/Auto can
    // distinguish strict allowlist vs general denylist according to `policy`.
    let is_network_profile = matches!(
        device_profile,
        DeviceProfile::NetworkDevice
            | DeviceProfile::CiscoArista
            | DeviceProfile::HuaweiH3c
            | DeviceProfile::JuniperJunos
            | DeviceProfile::MikrotikRouterOs
            | DeviceProfile::FortiOsPanOs
    );

    if strict_result.is_ok() {
        let auto_runnable = matches!(
            policy,
            AiExecutionPolicy::AutoReadOnlyStrict
                | AiExecutionPolicy::AutoReadOnlyGeneral
                | AiExecutionPolicy::AutoApprove
        );
        return CommandClassification {
            verdict: CommandGuardVerdict::ReadOnly,
            auto_runnable,
            reason: if auto_runnable {
                "Permitted by strict read-only allowlist (eligible for automatic exploration)"
                    .to_owned()
            } else {
                "Permitted by strict read-only allowlist (Suggest Only mode — manual action required)"
                    .to_owned()
            },
        };
    }

    if !is_network_profile && general_result.is_ok() {
        return match policy {
            AiExecutionPolicy::AutoReadOnlyGeneral | AiExecutionPolicy::AutoApprove => {
                CommandClassification {
                    verdict: CommandGuardVerdict::ReadOnly,
                    auto_runnable: true,
                    reason: "Permitted by general read-only guard".to_owned(),
                }
            }
            AiExecutionPolicy::SuggestOnly => CommandClassification {
                verdict: CommandGuardVerdict::ReadOnly,
                auto_runnable: false,
                reason: "Permitted by general read-only guard (Suggest Only mode)".to_owned(),
            },
            AiExecutionPolicy::AutoReadOnlyStrict => CommandClassification {
                verdict: CommandGuardVerdict::NeedsApproval,
                auto_runnable: false,
                reason: strict_result.err().unwrap_or_else(|| {
                    "Outside strict read-only allowlist — approval required".to_owned()
                }),
            },
        };
    }

    let reason = if is_network_profile {
        strict_result
            .err()
            .or_else(|| general_result.err())
            .unwrap_or_else(|| "Outside network read-only allowlist — approval required".to_owned())
    } else {
        general_result
            .err()
            .or_else(|| strict_result.err())
            .unwrap_or_else(|| "Mutating or privileged command — approval required".to_owned())
    };

    CommandClassification {
        verdict: CommandGuardVerdict::NeedsApproval,
        auto_runnable: matches!(policy, AiExecutionPolicy::AutoApprove),
        reason,
    }
}

/// Detect installed AI CLI providers without executing them.
#[must_use]
pub fn detect_ai_providers(
    binary_override: Option<&str>,
    active: AiProviderKind,
) -> Vec<AiProviderStatus> {
    AiProviderKind::ALL
        .into_iter()
        .map(|provider| {
            let binary = if provider == active {
                binary_override
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| provider.default_binary())
            } else {
                provider.default_binary()
            };
            let resolved = resolve_executable_path(binary, provider);
            AiProviderStatus {
                id: provider,
                label: provider.label().to_owned(),
                binary: binary.to_owned(),
                installed: resolved.is_some(),
                resolved_path: resolved.map(|path| path.display().to_string()),
                hint: provider.hint().to_owned(),
            }
        })
        .collect()
}

/// Validate a CLI executable override or model/thinking token.
fn validate_cli_value(field: &str, value: &str, allow_path_separators: bool) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("{field} cannot be empty"));
    }
    if trimmed.starts_with('-') {
        return Err(format!("{field} cannot start with '-'"));
    }
    if trimmed
        .bytes()
        .any(|b| b == 0 || b == b'\r' || b == b'\n' || b < 0x20)
    {
        return Err(format!("{field} contains disallowed control characters"));
    }
    if !allow_path_separators && trimmed.contains(char::is_whitespace) {
        return Err(format!("{field} cannot contain whitespace"));
    }
    Ok(())
}

/// Built invocation spec (`argv` only, never a shell command).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderInvocation {
    pub program: String,
    pub args: Vec<String>,
    pub stdin_payload: Option<String>,
}

/// Construct the safe `argv` invocation for the chosen AI provider.
///
/// # Errors
///
/// Returns an error if an override/model/thinking option fails validation or
/// Ollama is selected without a model name.
pub fn build_provider_invocation(
    provider: AiProviderKind,
    binary_override: Option<&str>,
    model: Option<&str>,
    thinking: Option<&str>,
    system_prompt: &str,
    user_prompt: &str,
) -> Result<ProviderInvocation, String> {
    let program = match binary_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => {
            validate_cli_value("binary_override", custom, true)?;
            custom.to_owned()
        }
        None => resolve_executable_path(provider.default_binary(), provider).map_or_else(
            || provider.default_binary().to_owned(),
            |p| p.display().to_string(),
        ),
    };

    let model = match model.map(str::trim).filter(|s| !s.is_empty()) {
        Some(value) => {
            validate_cli_value("model", value, false)?;
            Some(value.to_owned())
        }
        None => None,
    };
    let thinking = match thinking.map(str::trim).filter(|s| !s.is_empty()) {
        Some(value) => {
            validate_cli_value("thinking", value, false)?;
            Some(value.to_owned())
        }
        None => None,
    };

    let combined_prompt =
        format!("SYSTEM INSTRUCTIONS:\n{system_prompt}\n\nUSER REQUEST:\n{user_prompt}");

    match provider {
        AiProviderKind::Pi => {
            let mut args = vec![
                "--print".to_owned(),
                "--no-session".to_owned(),
                "--no-tools".to_owned(),
                "--no-extensions".to_owned(),
                "--no-skills".to_owned(),
                "--no-prompt-templates".to_owned(),
                "--no-themes".to_owned(),
                "--no-context-files".to_owned(),
                "--no-mcp".to_owned(),
                "--no-approve".to_owned(),
                "--system-prompt".to_owned(),
                system_prompt.to_owned(),
            ];
            if let Some(model) = model {
                args.push("--model".to_owned());
                args.push(model);
            }
            if let Some(thinking) = thinking {
                args.push("--thinking".to_owned());
                args.push(thinking);
            }
            args.push("--".to_owned());
            args.push(user_prompt.to_owned());
            Ok(ProviderInvocation {
                program,
                args,
                stdin_payload: None,
            })
        }
        AiProviderKind::Claude => {
            let mut args = vec![
                "-p".to_owned(),
                "--no-session-persistence".to_owned(),
                "--tools".to_owned(),
                String::new(),
                "--strict-mcp-config".to_owned(),
                "--system-prompt".to_owned(),
                system_prompt.to_owned(),
            ];
            if let Some(model) = model {
                args.push("--model".to_owned());
                args.push(model);
            }
            // Pass the redacted user prompt over stdin instead of argv.
            Ok(ProviderInvocation {
                program,
                args,
                stdin_payload: Some(user_prompt.to_owned()),
            })
        }
        AiProviderKind::Codex => {
            let mut args = vec![
                "exec".to_owned(),
                "--sandbox".to_owned(),
                "read-only".to_owned(),
                "--ephemeral".to_owned(),
            ];
            if let Some(model) = model {
                args.push("--model".to_owned());
                args.push(model);
            }
            args.push("--".to_owned());
            args.push("-".to_owned());
            Ok(ProviderInvocation {
                program,
                args,
                stdin_payload: Some(combined_prompt),
            })
        }
        AiProviderKind::Gemini => {
            let mut args = Vec::new();
            if let Some(model) = model {
                args.push("--model".to_owned());
                args.push(model);
            }
            args.push("-p".to_owned());
            args.push(combined_prompt);
            Ok(ProviderInvocation {
                program,
                args,
                stdin_payload: None,
            })
        }
        AiProviderKind::OpenCode => {
            let mut args = vec!["run".to_owned()];
            if let Some(model) = model {
                args.push("--model".to_owned());
                args.push(model);
            }
            args.push("--".to_owned());
            args.push(combined_prompt);
            Ok(ProviderInvocation {
                program,
                args,
                stdin_payload: None,
            })
        }
        AiProviderKind::Ollama => {
            let Some(model) = model else {
                return Err(
                    "Ollama requires a model name in AI Terminal settings (e.g. qwen2.5-coder:7b)"
                        .to_owned(),
                );
            };
            Ok(ProviderInvocation {
                program,
                args: vec!["run".to_owned(), model],
                stdin_payload: Some(combined_prompt),
            })
        }
    }
}

/// Build the system prompt instructing the AI to return structured JSON commands.
#[must_use]
pub fn build_system_prompt(
    target_label: &str,
    target_kind: &str,
    device_profile: DeviceProfile,
    policy: AiExecutionPolicy,
    in_config_mode: bool,
) -> String {
    let config_note = if in_config_mode {
        "\nIMPORTANT: The terminal currently appears to be in network-device configuration mode. Do not suggest write/config changes without noting that the operator should confirm or exit config mode first."
    } else {
        ""
    };
    format!(
        "You are Pylora's built-in terminal co-pilot helping an operator on target '{target_label}' ({target_kind}).\n\
         Target profile: {profile}.\n\
         Active execution policy: {policy_label}.{config_note}\n\
         \n\
         Rules:\n\
         1. Return ONLY a single valid JSON object (no markdown prose outside JSON) with this exact schema:\n\
            {{\"summary\": \"short explanation\", \"done\": false, \"commands\": [{{\"command\": \"single-line command\", \"explanation\": \"why this command\"}}]}}\n\
         2. Start with safe, non-interactive read-only inspection commands to understand the system or device before proposing state-changing commands (for example, check OS/distro or switch status before proposing updates or config changes).\n\
         3. Keep each command strictly single-line (no newlines) and non-interactive where possible (avoid pagers or editors like vim/less; e.g. use `--no-pager`, `| no-more`, or concise flags).\n\
         4. Never ask for or invent passwords, private keys, or tokens.\n\
         5. Set \"done\": true and \"commands\": [] once the user's question is answered or the task is complete.\n\
         6. Use Australian English in your summary and explanations.",
        profile = device_profile.prompt_description(),
        policy_label = policy.label(),
    )
}

/// Build a secret-redacted user prompt combining the operator's request, recent
/// clean terminal scrollback, and any previous exploration steps.
#[must_use]
pub fn build_redacted_user_prompt(
    user_prompt: &str,
    clean_terminal_context: Option<&str>,
    previous_steps: &[AiStepRecord],
) -> String {
    let mut redactor = SecretRedactor::new();
    let mut sections = Vec::new();
    let redacted_request = redactor.redact_str(user_prompt.trim());
    sections.push(format!("Operator request:\n{redacted_request}"));

    if let Some(context) = clean_terminal_context {
        let trimmed = truncate_tail_lines(context, MAX_CONTEXT_LINES, MAX_CONTEXT_BYTES);
        if !trimmed.is_empty() {
            let redacted = redactor.redact_str(&trimmed);
            sections.push(format!(
                "Recent terminal output (secret-redacted):\n```\n{redacted}\n```"
            ));
        }
    }

    if !previous_steps.is_empty() {
        let mut history =
            String::from("Commands already run in this assistant session (secret-redacted):\n");
        for (index, step) in previous_steps.iter().enumerate() {
            let redacted_cmd = redactor.redact_str(&step.command);
            let truncated_out = truncate_tail_lines(&step.output, 60, 6 * 1024);
            let redacted_out = redactor.redact_str(&truncated_out);
            history.push_str(&format!(
                "\nStep {}: `{}`\nOutput:\n```\n{}\n```\n",
                index + 1,
                redacted_cmd,
                redacted_out
            ));
        }
        sections.push(history);
    }

    sections.join("\n\n")
}

/// Parse an AI provider's raw stdout into an [`AiAssistantResponse`].
///
/// Prefers strict JSON (stripping optional markdown code fences). Falls back to
/// extracting fenced shell blocks if a smaller model returns prose instead of JSON.
#[must_use]
pub fn parse_ai_response(raw_stdout: &str) -> AiAssistantResponse {
    let trimmed = raw_stdout.trim();
    if trimmed.is_empty() {
        return AiAssistantResponse {
            summary: "The AI provider returned an empty response.".to_owned(),
            done: true,
            commands: Vec::new(),
        };
    }

    if let Some(parsed) = try_parse_json_response(trimmed) {
        return parsed;
    }

    // Fallback: extract single-line commands from fenced code blocks.
    let mut commands = Vec::new();
    let mut in_fence = false;
    let mut prose_lines = Vec::new();
    for line in trimmed.lines() {
        let t = line.trim();
        if t.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            if !t.is_empty() && !t.starts_with('#') && commands.len() < MAX_SUGGESTED_COMMANDS {
                commands.push(RawCommandSuggestion {
                    command: t.to_owned(),
                    explanation: "Suggested command extracted from assistant reply".to_owned(),
                });
            }
        } else if !t.is_empty() {
            prose_lines.push(t);
        }
    }

    let summary = if prose_lines.is_empty() {
        if commands.is_empty() {
            trimmed.chars().take(600).collect()
        } else {
            "Review the suggested commands below.".to_owned()
        }
    } else {
        prose_lines.join(" ").chars().take(600).collect()
    };

    AiAssistantResponse {
        summary,
        done: commands.is_empty(),
        commands,
    }
}

fn try_parse_json_response(text: &str) -> Option<AiAssistantResponse> {
    #[derive(Deserialize)]
    struct WireCommand {
        command: String,
        #[serde(default)]
        explanation: String,
    }
    #[derive(Deserialize)]
    struct WireResponse {
        #[serde(default)]
        summary: String,
        #[serde(default)]
        done: bool,
        #[serde(default)]
        commands: Vec<WireCommand>,
    }

    // Try raw string first, then stripped markdown fence, then first `{ ... }` span.
    let candidates = [
        text.to_owned(),
        strip_markdown_fences(text),
        extract_outer_json_object(text).unwrap_or_default(),
    ];

    for candidate in candidates {
        let candidate = candidate.trim();
        if candidate.is_empty() {
            continue;
        }
        if let Ok(wire) = serde_json::from_str::<WireResponse>(candidate) {
            let commands = wire
                .commands
                .into_iter()
                .filter_map(|item| {
                    let cmd = item.command.trim().to_owned();
                    if cmd.is_empty() {
                        return None;
                    }
                    let explanation = item.explanation.trim().to_owned();
                    Some(RawCommandSuggestion {
                        command: cmd,
                        explanation: if explanation.is_empty() {
                            "Suggested by assistant".to_owned()
                        } else {
                            explanation
                        },
                    })
                })
                .take(MAX_SUGGESTED_COMMANDS)
                .collect::<Vec<_>>();
            let summary = if wire.summary.trim().is_empty() {
                if commands.is_empty() {
                    "No further commands suggested.".to_owned()
                } else {
                    "Review the suggested commands below.".to_owned()
                }
            } else {
                wire.summary.trim().to_owned()
            };
            return Some(AiAssistantResponse {
                summary,
                done: wire.done || commands.is_empty(),
                commands,
            });
        }
    }
    None
}

fn strip_markdown_fences(text: &str) -> String {
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        let after_lang = rest.find('\n').map_or(rest, |idx| &rest[idx + 1..]);
        if let Some(body) = after_lang.strip_suffix("```") {
            return body.trim().to_owned();
        }
    }
    String::new()
}

fn extract_outer_json_object(text: &str) -> Option<String> {
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    if end > start {
        Some(text[start..=end].to_owned())
    } else {
        None
    }
}

/// Run a provider invocation with bounded output, cancellation support, and timeout.
///
/// # Errors
///
/// Returns a user-facing error if spawning fails, the run is cancelled, it times
/// out, or the provider exits non-zero.
pub fn run_provider_invocation(
    invocation: &ProviderInvocation,
    timeout_secs: Option<u64>,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<String, String> {
    let mut command = Command::new(&invocation.program);
    command
        .args(&invocation.args)
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if invocation.stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });

    let mut child = command.spawn().map_err(|error| {
        if error.kind() == ErrorKind::NotFound {
            format!(
                "AI CLI '{}' was not found in PATH. Install it or configure a custom binary path in Settings → AI Terminal.",
                invocation.program
            )
        } else {
            format!("Failed to start '{}': {error}", invocation.program)
        }
    })?;

    if let Some(payload) = invocation.stdin_payload.clone()
        && let Some(mut stdin) = child.stdin.take()
    {
        // Write stdin on a background thread so a full pipe buffer cannot
        // deadlock before the cancel/timeout loop starts.
        std::thread::spawn(move || {
            let _ = stdin.write_all(payload.as_bytes());
            let _ = stdin.flush();
        });
    }

    let stdout_rx = child.stdout.take().map(|mut pipe| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut limited = pipe.by_ref().take(MAX_AI_STDOUT_BYTES);
            let mut buf = Vec::new();
            let _ = limited.read_to_end(&mut buf);
            let _ = tx.send(buf);
        });
        rx
    });
    let stderr_rx = child.stderr.take().map(|mut pipe| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut limited = pipe.by_ref().take(MAX_AI_STDERR_BYTES);
            let mut buf = Vec::new();
            let _ = limited.read_to_end(&mut buf);
            let _ = tx.send(buf);
        });
        rx
    });

    let deadline =
        Instant::now() + Duration::from_secs(timeout_secs.unwrap_or(DEFAULT_AI_TIMEOUT_SECS));
    loop {
        if let Some(flag) = &cancel
            && flag.load(Ordering::Relaxed)
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err("AI request cancelled".to_owned());
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = stdout_rx
                    .as_ref()
                    .and_then(|rx| rx.recv_timeout(Duration::from_millis(500)).ok())
                    .unwrap_or_default();
                let stderr = stderr_rx
                    .as_ref()
                    .and_then(|rx| rx.recv_timeout(Duration::from_millis(500)).ok())
                    .unwrap_or_default();
                if !status.success() {
                    let detail = String::from_utf8_lossy(&stderr)
                        .lines()
                        .map(str::trim)
                        .find(|line| !line.is_empty())
                        .unwrap_or("non-zero exit status")
                        .chars()
                        .take(240)
                        .collect::<String>();
                    return Err(format!(
                        "AI CLI '{}' exited with {status}: {detail}",
                        invocation.program
                    ));
                }
                return Ok(String::from_utf8_lossy(&stdout).into_owned());
            }
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "AI CLI '{}' timed out after {} seconds",
                    invocation.program,
                    timeout_secs.unwrap_or(DEFAULT_AI_TIMEOUT_SECS)
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(40)),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "Failed waiting for '{}': {error}",
                    invocation.program
                ));
            }
        }
    }
}

/// Truncate text to the trailing `max_lines` and `max_bytes` on a UTF-8 boundary.
fn truncate_tail_lines(input: &str, max_lines: usize, max_bytes: usize) -> String {
    let lines: Vec<&str> = input.lines().collect();
    let start_line = lines.len().saturating_sub(max_lines);
    let mut joined = lines[start_line..].join("\n");
    if joined.len() > max_bytes {
        let mut idx = joined.len() - max_bytes;
        while idx < joined.len() && !joined.is_char_boundary(idx) {
            idx += 1;
        }
        joined = joined[idx..].to_owned();
    }
    joined.trim().to_owned()
}

fn resolve_executable_path(binary: &str, provider: AiProviderKind) -> Option<PathBuf> {
    let candidate = Path::new(binary);
    if candidate.components().count() > 1 {
        return is_executable_file(candidate).then(|| candidate.to_path_buf());
    }

    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let full = dir.join(binary);
            if is_executable_file(&full) {
                return Some(full);
            }
            #[cfg(windows)]
            {
                for ext in ["exe", "cmd", "bat"] {
                    let with_ext = dir.join(format!("{binary}.{ext}"));
                    if is_executable_file(&with_ext) {
                        return Some(with_ext);
                    }
                }
            }
        }
    }

    // Check common user-local install paths (notably ~/.pi/agent/bin/pi).
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    let mut extra_dirs = vec![home.join(".local/bin"), home.join(".cargo/bin")];
    if provider == AiProviderKind::Pi {
        extra_dirs.insert(0, home.join(".pi/agent/bin"));
    }
    for dir in extra_dirs {
        let full = dir.join(binary);
        if is_executable_file(&full) {
            return Some(full);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn reject_symlink(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(format!(
            "refusing symlinked AI terminal settings file: {}",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

fn create_private_dir(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder
            .create(path)
            .map_err(|error| format!("{}: {error}", path.display()))
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path).map_err(|error| format!("{}: {error}", path.display()))
    }
}

fn open_private_new(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_read_only_allows_network_show_and_requires_approval_for_updates() {
        let mcp = McpSettings::default();
        let show = classify_ai_command(
            "show ip interface brief",
            AiExecutionPolicy::AutoReadOnlyStrict,
            DeviceProfile::CiscoArista,
            &mcp,
            false,
        );
        assert_eq!(show.verdict, CommandGuardVerdict::ReadOnly);
        assert!(show.auto_runnable);

        let huawei = classify_ai_command(
            "display interface brief",
            AiExecutionPolicy::AutoReadOnlyStrict,
            DeviceProfile::HuaweiH3c,
            &mcp,
            false,
        );
        assert_eq!(huawei.verdict, CommandGuardVerdict::ReadOnly);
        assert!(huawei.auto_runnable);

        let apt = classify_ai_command(
            "sudo apt update && sudo apt upgrade -y",
            AiExecutionPolicy::AutoReadOnlyStrict,
            DeviceProfile::Linux,
            &mcp,
            false,
        );
        assert_eq!(apt.verdict, CommandGuardVerdict::NeedsApproval);
        assert!(!apt.auto_runnable);
    }

    #[test]
    fn custom_deny_patterns_block_even_in_auto_approve_mode() {
        let mut mcp = McpSettings::default();
        mcp.custom_deny_patterns.push("reload".to_owned());
        let res = classify_ai_command(
            "reload in 5",
            AiExecutionPolicy::AutoApprove,
            DeviceProfile::CiscoArista,
            &mcp,
            false,
        );
        assert_eq!(res.verdict, CommandGuardVerdict::BlockedByDenyList);
        assert!(!res.auto_runnable);
    }

    #[test]
    fn config_mode_blocks_auto_run_even_for_show_commands() {
        let mcp = McpSettings::default();
        let res = classify_ai_command(
            "show running-config",
            AiExecutionPolicy::AutoReadOnlyStrict,
            DeviceProfile::CiscoArista,
            &mcp,
            true,
        );
        assert_eq!(res.verdict, CommandGuardVerdict::NeedsApproval);
        assert!(!res.auto_runnable);
    }

    #[test]
    fn suggest_only_never_auto_runs_read_only_commands() {
        let mcp = McpSettings::default();
        let res = classify_ai_command(
            "uname -a",
            AiExecutionPolicy::SuggestOnly,
            DeviceProfile::Linux,
            &mcp,
            false,
        );
        assert_eq!(res.verdict, CommandGuardVerdict::ReadOnly);
        assert!(!res.auto_runnable);
    }

    #[test]
    fn multiline_command_never_auto_runs() {
        let mcp = McpSettings::default();
        let res = classify_ai_command(
            "uname -a\nrm -rf /tmp/test",
            AiExecutionPolicy::AutoReadOnlyGeneral,
            DeviceProfile::Linux,
            &mcp,
            false,
        );
        assert_eq!(res.verdict, CommandGuardVerdict::NeedsApproval);
        assert!(!res.auto_runnable);
    }

    #[test]
    fn pi_invocation_disables_tools_and_mcp_and_uses_separator() {
        let inv = build_provider_invocation(
            AiProviderKind::Pi,
            Some("/usr/local/bin/pi"),
            Some("deepseek-v4.1-flash"),
            Some("high"),
            "system text",
            "update packages",
        )
        .expect("valid invocation");
        assert_eq!(inv.program, "/usr/local/bin/pi");
        assert!(inv.args.contains(&"--print".to_owned()));
        assert!(inv.args.contains(&"--no-tools".to_owned()));
        assert!(inv.args.contains(&"--no-mcp".to_owned()));
        let sep = inv.args.iter().position(|a| a == "--").expect("separator");
        assert_eq!(inv.args[sep + 1], "update packages");
    }

    #[test]
    fn rejects_flag_injection_in_model_and_binary_override() {
        assert!(
            build_provider_invocation(
                AiProviderKind::Pi,
                Some("--evil"),
                None,
                None,
                "sys",
                "user"
            )
            .is_err()
        );
        assert!(
            build_provider_invocation(
                AiProviderKind::Pi,
                Some("pi"),
                Some("-rf"),
                None,
                "sys",
                "user"
            )
            .is_err()
        );
    }

    #[test]
    fn parses_fenced_json_and_fallback_shell_blocks() {
        let fenced = "```json\n{\"summary\":\"Checking distro\",\"done\":false,\"commands\":[{\"command\":\"cat /etc/os-release\",\"explanation\":\"Detect package manager\"}]}\n```";
        let parsed = parse_ai_response(fenced);
        assert_eq!(parsed.summary, "Checking distro");
        assert!(!parsed.done);
        assert_eq!(parsed.commands.len(), 1);
        assert_eq!(parsed.commands[0].command, "cat /etc/os-release");

        let fallback = "Run this first:\n```bash\nuname -a\n# comment\ndf -h\n```";
        let parsed_fb = parse_ai_response(fallback);
        assert_eq!(parsed_fb.commands.len(), 2);
        assert_eq!(parsed_fb.commands[0].command, "uname -a");
        assert_eq!(parsed_fb.commands[1].command, "df -h");
    }

    #[test]
    fn redacted_user_prompt_scrubs_secrets_before_ai() {
        let prompt = build_redacted_user_prompt(
            "diagnose auth",
            Some(
                "Authorization: Bearer ghp_1234567890abcdefghijklmnopqrstuvwxyz\nSwitch# show version",
            ),
            &[],
        );
        assert!(!prompt.contains("ghp_1234567890abcdefghijklmnopqrstuvwxyz"));
        assert!(prompt.contains("show version"));
    }

    #[test]
    fn settings_round_trip_and_clamp_bounds() {
        let dir = std::env::temp_dir().join(format!("pylora-ai-test-{}", Uuid::new_v4().simple()));
        let path = dir.join("ai-terminal-settings.json");
        let host_id = Uuid::new_v4();
        let settings = AiTerminalSettings {
            provider: AiProviderKind::Pi,
            binary_override: Some(" /usr/bin/pi ".to_owned()),
            model: Some(" test-model ".to_owned()),
            thinking: Some("medium".to_owned()),
            default_policy: AiExecutionPolicy::AutoReadOnlyStrict,
            max_auto_steps: 99,
            include_terminal_context_by_default: true,
            per_host_overrides: BTreeMap::from([(
                host_id,
                HostAiTerminalOverride {
                    policy: Some(AiExecutionPolicy::SuggestOnly),
                    device_profile: DeviceProfile::HuaweiH3c,
                },
            )]),
        };
        settings.save_to_path(&path).expect("save");
        let loaded = AiTerminalSettings::load_from_path(&path).expect("load");
        assert_eq!(loaded.max_auto_steps, 15);
        assert_eq!(loaded.binary_override.as_deref(), Some("/usr/bin/pi"));
        assert_eq!(
            loaded.effective_for_host(Some(host_id)),
            (AiExecutionPolicy::SuggestOnly, DeviceProfile::HuaweiH3c)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
