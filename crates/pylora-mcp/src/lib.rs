//! Headless MCP (Model Context Protocol) connector for Pylora.
//!
//! Speaks newline-delimited JSON-RPC 2.0 over stdio and exposes Pylora's
//! vault/catalog, device discovery, SSH probing, SSH command execution, and
//! interactive PTY sessions to AI agents. All sensitive capabilities are
//! opt-in and guarded by [`McpPolicy`]; secret references are never resolved
//! into tool responses.

#![deny(unsafe_code)]

pub mod ai_terminal;
pub mod ai_terminal_session;
pub mod catalog;
pub mod guard;
mod keychain;
pub mod policy;
pub mod probe;
pub mod protocol;
pub mod settings;
pub mod ssh;

use std::collections::BTreeMap;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

use pylora_core::Uuid;
use pylora_core::{ExposeSecret, SecretString};

use pylora_core::{ConnectionEntry, CoreError, FolderEntry, VariableLayers};
use pylora_git::{GitError, GitRepo};
use pylora_logging::{LogFolderLayout, LoggingError, SessionLogStore};
use pylora_vault::crypto::{HybridKemKeypair, VaultMasterKey};
use pylora_vault::{
    ManifestSignatureStatus, OverlayStore, VaultCatalog, VaultError, VaultRegistry, VaultRepository,
};

pub use ai_terminal::{
    AiAssistantResponse, AiExecutionPolicy, AiProviderKind, AiProviderStatus, AiStepRecord,
    AiTerminalSettings, ClassifiedCommandSuggestion, CommandClassification, CommandGuardVerdict,
    DeviceProfile, HostAiTerminalOverride, ProviderInvocation, RawCommandSuggestion,
    ai_terminal_settings_path, build_provider_invocation, build_redacted_user_prompt,
    build_system_prompt, classify_ai_command, detect_ai_providers, load_ai_terminal_settings,
    parse_ai_response, run_provider_invocation, save_ai_terminal_settings,
};
pub use ai_terminal_session::{
    AiUpdateKind, InteractiveTerminalManager, OpenTerminalRequest, TerminalEvent,
    TerminalEventSink, TerminalSessionInfo, TerminalTargetKind,
};
pub use guard::{
    BuiltinFilterKind, BuiltinFilterRule, BuiltinFilterRuleView, NetworkFilterConfig,
    SshCommandGuard, SshMode, builtin_network_filters,
};
pub use policy::McpPolicy;
pub use settings::{
    McpSettings, load_mcp_settings, load_mcp_settings_from_path, mcp_settings_path,
    save_mcp_settings, save_mcp_settings_to_path,
};

/// Failure from an MCP protocol or tool operation.
#[derive(Debug)]
pub enum McpError {
    InvalidParams(String),
    PolicyDenied(String),
    Tool(String),
    Vault(VaultError),
    Core(CoreError),
    Git(GitError),
    Logging(LoggingError),
    Io(std::io::Error),
    Json(serde_json::Error),
}

impl std::fmt::Display for McpError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidParams(message) => write!(formatter, "invalid params: {message}"),
            Self::PolicyDenied(message) => write!(formatter, "policy denied: {message}"),
            Self::Tool(message) => message.fmt(formatter),
            Self::Vault(error) => write!(formatter, "vault error: {error}"),
            Self::Core(error) => write!(formatter, "core error: {error}"),
            Self::Git(error) => write!(formatter, "git error: {error}"),
            Self::Logging(error) => write!(formatter, "logging error: {error}"),
            Self::Io(error) => write!(formatter, "io error: {error}"),
            Self::Json(error) => write!(formatter, "json error: {error}"),
        }
    }
}

impl std::error::Error for McpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Vault(error) => Some(error),
            Self::Core(error) => Some(error),
            Self::Git(error) => Some(error),
            Self::Logging(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<VaultError> for McpError {
    fn from(error: VaultError) -> Self {
        Self::Vault(error)
    }
}

impl From<CoreError> for McpError {
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

impl From<GitError> for McpError {
    fn from(error: GitError) -> Self {
        Self::Git(error)
    }
}

impl From<LoggingError> for McpError {
    fn from(error: LoggingError) -> Self {
        Self::Logging(error)
    }
}

impl From<std::io::Error> for McpError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for McpError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

/// Configuration used to open one [`McpServer`].
#[derive(Default)]
pub struct McpConfig {
    /// Vault root directory (`None` uses the platform default vault root).
    pub vault: Option<PathBuf>,
    /// Optional hybrid PQC recipient secret key file.
    pub recipient_key: Option<PathBuf>,
    /// Optional vault password (from stdin/environment; never serialized).
    pub passphrase: Option<SecretString>,
    /// Optional local session-log root (`None` uses the platform state dir).
    pub log_dir: Option<PathBuf>,
    /// Permission and timeout policy.
    pub policy: McpPolicy,
}

impl std::fmt::Debug for McpConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("McpConfig")
            .field("vault", &self.vault)
            .field("recipient_key", &self.recipient_key)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("log_dir", &self.log_dir)
            .field("policy", &self.policy)
            .finish()
    }
}

/// One running MCP connector bound to a single opened vault.
pub struct McpServer {
    repository: VaultRepository,
    vmk: Option<VaultMasterKey>,
    root: PathBuf,
    vault_id: Uuid,
    policy: McpPolicy,
    log_store: SessionLogStore,
    sessions: ssh::SessionManager,
}

impl std::fmt::Debug for McpServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("McpServer")
            .field("root", &self.root)
            .field("vault_id", &self.vault_id)
            .field("policy", &self.policy)
            .field("sessions", &self.sessions.len())
            .finish()
    }
}

impl McpServer {
    /// Open and unlock the configured vault.
    ///
    /// # Errors
    ///
    /// Returns [`McpError`] when the vault is missing, encrypted-but-locked,
    /// or the key material is invalid.
    pub fn open(config: McpConfig) -> Result<Self, McpError> {
        let root = match config.vault.clone() {
            Some(path) => path,
            None => default_vault_root()?,
        };
        if !root.join("vault.json").is_file() {
            return Err(McpError::Tool(format!(
                "no vault at '{}' — create one in the Pylora app, or pass --vault <path>",
                root.display()
            )));
        }
        let mut repository = VaultRepository::open(&root)?;
        verify_mcp_vault_registry(&root, &repository)?;
        let vault_id = repository.manifest().vault_id;
        config.policy.check_vault_scope(vault_id)?;
        let vmk = if repository.manifest().encrypted {
            Some(unlock_encrypted(&mut repository, &config)?)
        } else {
            None
        };
        let log_store = match config.log_dir {
            Some(dir) => SessionLogStore::with_layout(dir, LogFolderLayout::Flat),
            None => SessionLogStore::with_layout(
                SessionLogStore::default_xdg()?.base_dir().to_path_buf(),
                LogFolderLayout::Flat,
            ),
        };
        Ok(Self {
            repository,
            vmk,
            root,
            vault_id,
            policy: config.policy,
            log_store,
            sessions: ssh::SessionManager::default(),
        })
    }

    /// Active permission policy.
    #[must_use]
    pub fn policy(&self) -> &McpPolicy {
        &self.policy
    }

    /// Vault root directory.
    #[must_use]
    pub fn vault_root(&self) -> &Path {
        &self.root
    }

    /// Active vault identifier.
    #[must_use]
    pub fn vault_id(&self) -> Uuid {
        self.vault_id
    }

    pub(crate) fn repository(&self) -> &VaultRepository {
        &self.repository
    }

    pub(crate) fn vmk(&self) -> Option<&VaultMasterKey> {
        self.vmk.as_ref()
    }

    pub(crate) fn log_store(&self) -> &SessionLogStore {
        &self.log_store
    }

    pub(crate) fn load_catalog(&self) -> Result<VaultCatalog, McpError> {
        Ok(self.repository.load_all(self.vmk.as_ref())?)
    }

    pub(crate) fn save_connection(&self, connection: &ConnectionEntry) -> Result<String, McpError> {
        Ok(self
            .repository
            .save_connection(connection, self.vmk.as_ref())?)
    }

    pub(crate) fn save_folder(&self, folder: &FolderEntry) -> Result<String, McpError> {
        Ok(self.repository.save_folder(folder, self.vmk.as_ref())?)
    }

    pub(crate) fn git_repo(&self) -> Result<GitRepo, McpError> {
        if self.root.join(".git").exists() {
            Ok(GitRepo::open(&self.root)?)
        } else {
            Ok(GitRepo::init(&self.root, Some("main"))?)
        }
    }

    pub(crate) fn commit_paths(&self, paths: &[String], message: &str) -> Result<(), McpError> {
        if paths.is_empty() {
            return Ok(());
        }
        let git = self.git_repo()?;
        commit_vault(&git, paths, message).map_err(|error| McpError::Tool(error.to_string()))
    }

    pub(crate) fn folder_name_for(
        &self,
        catalog: &VaultCatalog,
        connection: &ConnectionEntry,
    ) -> Option<String> {
        connection.folder_id.and_then(|folder_id| {
            catalog
                .folders
                .iter()
                .find(|folder| folder.id == folder_id)
                .map(|folder| folder.name.clone())
        })
    }

    pub(crate) fn layers_for(
        &self,
        catalog: &VaultCatalog,
        connection: &ConnectionEntry,
    ) -> Result<VariableLayers, McpError> {
        let mut folder_chain = Vec::new();
        let mut cursor = connection.folder_id;
        while let Some(folder_id) = cursor {
            if folder_chain.contains(&folder_id) {
                break;
            }
            let Some(folder) = catalog.folders.iter().find(|folder| folder.id == folder_id) else {
                break;
            };
            folder_chain.push(folder.id);
            cursor = folder.parent_id;
        }
        folder_chain.reverse();
        let mut shared_defaults = BTreeMap::new();
        for folder_id in &folder_chain {
            if let Some(folder) = catalog
                .folders
                .iter()
                .find(|folder| folder.id == *folder_id)
            {
                shared_defaults.extend(folder.defaults.clone());
            }
        }
        let overlay = match OverlayStore::default_xdg() {
            Ok(store) => store
                .load_for_vault(self.vault_id, &self.root)
                .ok()
                .flatten()
                .unwrap_or_default(),
            Err(_) => Default::default(),
        };
        Ok(overlay.to_variable_layers(
            shared_defaults,
            &folder_chain,
            &connection.tags,
            connection.id,
            BTreeMap::new(),
        ))
    }

    /// Execute one MCP tool by name. Returns the JSON-serializable result payload.
    ///
    /// # Errors
    ///
    /// Returns [`McpError::InvalidParams`] for unknown tools or malformed
    /// arguments, policy errors, and tool/vault failures.
    pub fn call_tool(
        &mut self,
        name: &str,
        arguments: &serde_json::Value,
    ) -> Result<serde_json::Value, McpError> {
        if !arguments.is_object() && !arguments.is_null() {
            return Err(McpError::InvalidParams(
                "tool arguments must be a JSON object".to_owned(),
            ));
        }
        if name != "mcp_help" {
            self.policy().check_vault_scope(self.vault_id())?;
        }
        match name {
            "mcp_help" => self.tool_help(arguments),
            "vault_list"
            | "vault_info"
            | "vault_status"
            | "vault_commit"
            | "folder_list"
            | "folder_create"
            | "folder_update"
            | "folder_delete"
            | "connection_list"
            | "connection_get"
            | "connection_add"
            | "connection_bulk_add"
            | "connection_update"
            | "connection_move"
            | "connection_delete"
            | "catalog_sort" => self.dispatch_catalog(name, arguments),
            "discover_ssh_config" | "discover_serial" | "ssh_probe" | "ssh_probe_bulk" => {
                self.dispatch_probe(name, arguments)
            }
            "ssh_exec" | "ssh_session_open" | "ssh_session_send" | "ssh_session_read"
            | "ssh_session_list" | "ssh_session_close" | "open_terminal" => {
                self.dispatch_ssh(name, arguments)
            }
            "net_ping" | "net_traceroute" | "net_tcp_port_check" | "net_dns_lookup" => {
                self.dispatch_net(name, arguments)
            }
            other => Err(McpError::InvalidParams(format!("unknown tool '{other}'"))),
        }
    }

    fn check_net_target_scope(&self, target: &str) -> Result<(), McpError> {
        if !self.policy().has_scope_allowlist() {
            return Ok(());
        }
        let catalog = self.load_catalog()?;
        let target_trimmed = target.trim();
        for connection in &catalog.connections {
            let folder_name = self.folder_name_for(&catalog, connection);
            if self
                .policy()
                .check_connection_scope(connection, folder_name.as_deref())
                .is_err()
            {
                continue;
            }
            if connection.host.eq_ignore_ascii_case(target_trimmed) {
                return Ok(());
            }
            if let Ok(layers) = self.layers_for(&catalog, connection)
                && let Ok(resolved) = pylora_core::resolve_template(&connection.host, &layers)
                && resolved.eq_ignore_ascii_case(target_trimmed)
            {
                return Ok(());
            }
        }
        Err(McpError::PolicyDenied(format!(
            "network target '{target_trimmed}' does not match any connection in the configured scope allowlist"
        )))
    }

    fn dispatch_net(
        &self,
        name: &str,
        arguments: &serde_json::Value,
    ) -> Result<serde_json::Value, McpError> {
        use pylora_launcher::netutil;
        match name {
            "net_ping" => {
                let target = arg_str(arguments, "target")?;
                self.check_net_target_scope(target)?;
                let count = arg_opt_u64(arguments, "count")?.unwrap_or(4);
                if !(1..=20).contains(&count) {
                    return Err(McpError::InvalidParams(
                        "argument 'count' must be between 1 and 20".to_owned(),
                    ));
                }
                let timeout_ms = arg_opt_u64(arguments, "timeout_ms")?.unwrap_or(2_000);
                if !(200..=10_000).contains(&timeout_ms) {
                    return Err(McpError::InvalidParams(
                        "argument 'timeout_ms' must be between 200 and 10000".to_owned(),
                    ));
                }
                let count = u32::try_from(count).map_err(|_| {
                    McpError::InvalidParams("argument 'count' is out of range".to_owned())
                })?;
                Ok(serde_json::to_value(netutil::ping_batch(
                    target, count, timeout_ms,
                )?)?)
            }
            "net_traceroute" => {
                let target = arg_str(arguments, "target")?;
                self.check_net_target_scope(target)?;
                let max_hops = arg_opt_u64(arguments, "max_hops")?.unwrap_or(15);
                if !(1..=30).contains(&max_hops) {
                    return Err(McpError::InvalidParams(
                        "argument 'max_hops' must be between 1 and 30".to_owned(),
                    ));
                }
                let timeout_ms = arg_opt_u64(arguments, "timeout_ms")?.unwrap_or(2_000);
                if !(200..=10_000).contains(&timeout_ms) {
                    return Err(McpError::InvalidParams(
                        "argument 'timeout_ms' must be between 200 and 10000".to_owned(),
                    ));
                }
                let max_hops = u8::try_from(max_hops).map_err(|_| {
                    McpError::InvalidParams("argument 'max_hops' is out of range".to_owned())
                })?;
                Ok(serde_json::to_value(netutil::traceroute(
                    target, max_hops, timeout_ms,
                )?)?)
            }
            "net_tcp_port_check" => {
                let host = arg_str(arguments, "host")?;
                self.check_net_target_scope(host)?;
                let port = arguments
                    .get("port")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or_else(|| {
                        McpError::InvalidParams("missing integer argument 'port'".to_owned())
                    })?;
                if !(1..=65_535).contains(&port) {
                    return Err(McpError::InvalidParams(
                        "argument 'port' must be between 1 and 65535".to_owned(),
                    ));
                }
                let timeout_ms = arg_opt_u64(arguments, "timeout_ms")?.unwrap_or(1_000);
                if !(100..=5_000).contains(&timeout_ms) {
                    return Err(McpError::InvalidParams(
                        "argument 'timeout_ms' must be between 100 and 5000".to_owned(),
                    ));
                }
                let port = u16::try_from(port).map_err(|_| {
                    McpError::InvalidParams("argument 'port' is out of range".to_owned())
                })?;
                Ok(serde_json::to_value(netutil::tcp_port_check(
                    host, port, timeout_ms,
                )?)?)
            }
            "net_dns_lookup" => {
                let host = arg_str(arguments, "host")?;
                self.check_net_target_scope(host)?;
                Ok(serde_json::to_value(netutil::dns_lookup(host)?)?)
            }
            other => Err(McpError::InvalidParams(format!("unknown tool '{other}'"))),
        }
    }

    fn tool_help(&self, _arguments: &serde_json::Value) -> Result<serde_json::Value, McpError> {
        let guide = serde_json::json!({
            "workflow": [
                "List connections with connection_list, or list folders with folder_list.",
                "Discover devices with discover_ssh_config / discover_serial, then add them with connection_add or connection_bulk_add.",
                "Probe SSH algorithm support with ssh_probe / ssh_probe_bulk (set persist=true to pin the winning profile and tag ssh-tier:<tier>).",
                "Sort the catalog with catalog_sort (use dry_run=true to preview; then apply).",
                "Run commands with ssh_exec or manage interactive sessions with ssh_session_*.",
                "Open a native terminal tab/window with open_terminal.",
                "Commit changes to Git with vault_commit."
            ],
            "policy": {
                "read_only": !self.policy.allow_write,
                "allow_write": self.policy.allow_write,
                "allow_ssh": self.policy.allow_ssh,
                "allowed_tags": self.policy.allowed_tags,
                "allowed_folders": self.policy.allowed_folders,
                "default_timeout_secs": self.policy.default_timeout_secs,
                "max_timeout_secs": self.policy.max_timeout_secs,
                "max_output_bytes": self.policy.max_output_bytes,
            },
            "notes": [
                "Secret references (op://, bw://, keychain://, ssh-agent://, var://, ...) are returned only as opaque URIs; values are never resolved into tool output.",
                "SSH output is VT100-cleaned, secret-redacted, locally logged at 0600, and capped at max_output_bytes.",
                "StrictHostKeyChecking is never disabled."
            ]
        });
        Ok(guide)
    }

    pub(crate) fn new_session_id(&self, name: &str, host: &str) -> String {
        let short: String = Uuid::new_v4()
            .simple()
            .to_string()
            .chars()
            .take(8)
            .collect();
        pylora_logging::format_session_id_now(
            pylora_logging::DEFAULT_FILENAME_TEMPLATE,
            name,
            host,
            &short,
        )
    }

    pub(crate) fn expected_log_path(&self, vault_id: Uuid, session_id: &str) -> PathBuf {
        self.log_store
            .base_dir()
            .join(vault_id.to_string())
            .join(format!("{session_id}.log"))
    }
}

/// Run the blocking newline-delimited JSON-RPC stdio loop.
///
/// Diagnostics go to stderr only; stdout carries JSON-RPC responses exclusively.
///
/// # Errors
///
/// Returns [`McpError`] when the vault cannot be opened or stdio fails.
pub fn run_stdio_server(config: McpConfig) -> Result<(), McpError> {
    let mut server = McpServer::open(config)?;
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    let reader = stdin.lock();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(response) = server.handle_line(&line) {
            writeln!(stdout, "{response}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

/// Open and unlock an encrypted vault using the configured key sources:
/// explicit recipient key, explicit passphrase (or env var), then OS keychain.
fn unlock_encrypted(
    repository: &mut VaultRepository,
    config: &McpConfig,
) -> Result<VaultMasterKey, McpError> {
    if let Some(path) = &config.recipient_key {
        let key = load_recipient_keypair(path)?;
        return repository
            .unlock_with_recipient(&key)
            .map_err(McpError::from);
    }
    if let Some(passphrase) = &config.passphrase {
        return repository
            .unlock_with_password(passphrase)
            .map_err(McpError::from);
    }
    if let Some(raw) = std::env::var_os("PYLORA_VAULT_PASSPHRASE") {
        let text = raw
            .into_string()
            .map_err(|_| McpError::Tool("PYLORA_VAULT_PASSPHRASE is not valid UTF-8".to_owned()))?;
        if !text.is_empty() {
            let passphrase = SecretString::from(text);
            return repository
                .unlock_with_password(&passphrase)
                .map_err(McpError::from);
        }
    }
    let vault_id = repository.manifest().vault_id;
    if let Some(vmk) = keychain::load_vault_vmk(vault_id).map_err(McpError::Tool)? {
        let copy = VaultMasterKey::from_bytes(*vmk.as_bytes());
        repository.unlock_with_vmk(vmk)?;
        return Ok(copy);
    }
    Err(McpError::Tool(format!(
        "vault '{}' at '{}' is encrypted and locked — pass --recipient-key <path> or --passphrase-stdin (or set PYLORA_VAULT_PASSPHRASE), or unlock/cache it in the Pylora desktop app",
        repository.manifest().name,
        repository.root().display()
    )))
}

fn load_recipient_keypair(path: &Path) -> Result<HybridKemKeypair, McpError> {
    use zeroize::Zeroizing;
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        McpError::Tool(format!(
            "cannot read recipient key file '{}': {error}",
            path.display()
        ))
    })?;
    if metadata.file_type().is_symlink() {
        return Err(McpError::Tool(format!(
            "refusing symlinked recipient key file '{}'",
            path.display()
        )));
    }
    if !metadata.is_file() {
        return Err(McpError::Tool(format!(
            "recipient key file '{}' is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(McpError::Tool(format!(
                "refusing recipient key file '{}' with group/world permissions; chmod 600 required",
                path.display()
            )));
        }
    }
    let raw = Zeroizing::new(std::fs::read_to_string(path).map_err(|error| {
        McpError::Tool(format!(
            "cannot read recipient key file '{}': {error}",
            path.display()
        ))
    })?);
    HybridKemKeypair::from_secret_key_json(raw.as_str()).map_err(|error| {
        McpError::Tool(format!(
            "invalid recipient key file '{}': {error}",
            path.display()
        ))
    })
}

fn default_vault_root() -> Result<PathBuf, McpError> {
    let data_dir = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local").join("share"))
        })
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
        .ok_or_else(|| {
            McpError::Tool(
                "cannot resolve the default vault location: XDG_DATA_HOME, HOME, and LOCALAPPDATA are unset"
                    .to_owned(),
            )
        })?;
    Ok(data_dir.join("pylora").join("vaults").join("default"))
}

/// Stage and commit only vault-owned paths, retrying once with a local Git
/// identity when the host repository has none configured.
pub(crate) fn commit_vault(git: &GitRepo, paths: &[String], message: &str) -> Result<(), McpError> {
    match stage_and_commit(git, paths, message) {
        Ok(()) => Ok(()),
        Err(error) if missing_git_identity(&error) => {
            git.config_local("user.name", "Pylora User")?;
            git.config_local("user.email", "pylora@local")?;
            stage_and_commit(git, paths, message)?;
            Ok(())
        }
        Err(error) => Err(McpError::Git(error)),
    }
}

fn stage_and_commit(git: &GitRepo, paths: &[String], message: &str) -> Result<(), GitError> {
    if paths.is_empty() {
        return Ok(());
    }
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

fn missing_git_identity(error: &GitError) -> bool {
    matches!(error, GitError::CommandFailed { stderr, .. } if stderr.contains("Please tell me who you are")
        || stderr.contains("unable to auto-detect email address")
        || stderr.contains("empty ident name"))
}

/// Whether a vault-relative Git path belongs to the tracked vault surface.
pub(crate) fn is_tracked_vault_path(path: &str) -> bool {
    const TRACKED: [&str; 6] = [
        "vault.json",
        "vault.key.json",
        "vault.manifest.sig",
        "folders",
        "connections",
        "identities",
    ];
    TRACKED.iter().any(|prefix| {
        path == *prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Active manifest signature status rendered for tool output.
pub(crate) fn signature_status_label(status: &ManifestSignatureStatus) -> String {
    match status {
        ManifestSignatureStatus::Unsigned => "unsigned".to_owned(),
        ManifestSignatureStatus::Verified { .. } => "verified".to_owned(),
        ManifestSignatureStatus::VerifiedUnpinned { .. } => "verified-unpinned".to_owned(),
    }
}

/// Read a required object field as a string.
pub(crate) fn arg_str<'a>(args: &'a serde_json::Value, key: &str) -> Result<&'a str, McpError> {
    args.get(key)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| McpError::InvalidParams(format!("missing string argument '{key}'")))
}

/// Read an optional string field; `null` and absent both yield `None`.
pub(crate) fn arg_opt_str<'a>(
    args: &'a serde_json::Value,
    key: &str,
) -> Result<Option<&'a str>, McpError> {
    match args.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(value)) => Ok(Some(value.as_str())),
        Some(_) => Err(McpError::InvalidParams(format!(
            "argument '{key}' must be a string"
        ))),
    }
}

/// Read an optional bool field.
pub(crate) fn arg_opt_bool(
    args: &serde_json::Value,
    key: &str,
    default: bool,
) -> Result<bool, McpError> {
    match args.get(key) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(serde_json::Value::Bool(value)) => Ok(*value),
        Some(_) => Err(McpError::InvalidParams(format!(
            "argument '{key}' must be a boolean"
        ))),
    }
}

/// Read an optional u64 field.
pub(crate) fn arg_opt_u64(args: &serde_json::Value, key: &str) -> Result<Option<u64>, McpError> {
    match args.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| McpError::InvalidParams(format!("argument '{key}' must be an integer"))),
    }
}

/// Read a string list accepting either a JSON array of strings or a
/// comma-separated string.
pub(crate) fn arg_string_list(
    args: &serde_json::Value,
    key: &str,
) -> Result<Option<Vec<String>>, McpError> {
    match args.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Array(items)) => {
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                let text = item.as_str().ok_or_else(|| {
                    McpError::InvalidParams(format!("argument '{key}' must contain strings"))
                })?;
                values.push(text.to_owned());
            }
            Ok(Some(values))
        }
        Some(serde_json::Value::String(raw)) => Ok(Some(
            raw.split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(str::to_owned)
                .collect(),
        )),
        Some(_) => Err(McpError::InvalidParams(format!(
            "argument '{key}' must be an array of strings or a comma-separated string"
        ))),
    }
}

/// Parse a protocol name.
pub(crate) fn parse_protocol(raw: &str) -> Result<pylora_core::ProtocolKind, McpError> {
    use pylora_core::ProtocolKind;
    match raw.trim().to_ascii_lowercase().as_str() {
        "ssh" => Ok(ProtocolKind::Ssh),
        "rdp" => Ok(ProtocolKind::Rdp),
        "vnc" => Ok(ProtocolKind::Vnc),
        "serial" => Ok(ProtocolKind::Serial),
        other if other.starts_with("custom:") => {
            Ok(ProtocolKind::Custom(other["custom:".len()..].to_owned()))
        }
        other => Err(McpError::InvalidParams(format!(
            "invalid protocol '{other}' (expected ssh, rdp, vnc, serial, or custom:<name>)"
        ))),
    }
}

/// Render a protocol kind as a lowercase wire label.
pub(crate) fn protocol_label(protocol: &pylora_core::ProtocolKind) -> String {
    use pylora_core::ProtocolKind;
    match protocol {
        ProtocolKind::Ssh => "ssh".to_owned(),
        ProtocolKind::Rdp => "rdp".to_owned(),
        ProtocolKind::Vnc => "vnc".to_owned(),
        ProtocolKind::Serial => "serial".to_owned(),
        ProtocolKind::Custom(name) => format!("custom:{name}"),
    }
}

/// Read stdin passphrase helper for the CLI (first line only).
pub fn read_passphrase_line() -> Result<SecretString, McpError> {
    let mut line = String::new();
    let mut stdin = std::io::stdin().lock();
    let read = stdin.read_line(&mut line)?;
    if read == 0 {
        return Err(McpError::Tool(
            "failed to read vault passphrase from stdin: empty input".to_owned(),
        ));
    }
    let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
    if trimmed.is_empty() {
        return Err(McpError::Tool(
            "vault passphrase from stdin is empty".to_owned(),
        ));
    }
    Ok(SecretString::from(trimmed))
}

/// Read an optional passphrase from `PYLORA_VAULT_PASSPHRASE` for the CLI.
pub fn env_passphrase() -> Result<Option<SecretString>, McpError> {
    let Some(raw) = std::env::var_os("PYLORA_VAULT_PASSPHRASE") else {
        return Ok(None);
    };
    let value = raw
        .into_string()
        .map_err(|_| McpError::Tool("PYLORA_VAULT_PASSPHRASE is not valid UTF-8".to_owned()))?;
    if value.is_empty() {
        return Ok(None);
    }
    Ok(Some(SecretString::from(value)))
}

// Keep the `Read` import used on platforms/tests that rely on `Read::read_line`.
#[allow(dead_code)]
fn _read_trait_marker<R: Read>() {}

// Expose `ExposeSecret` for downstream CLI config construction without
// requiring the CLI to depend on pylora-core directly for passphrase handling.
#[allow(dead_code)]
pub(crate) fn expose_secret(secret: &SecretString) -> &str {
    secret.expose_secret()
}

/// Platform default location of `vault-registry.json`, mirroring
/// `VaultRegistry::default_xdg()`.
fn default_vault_registry_path() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        let config_dir = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?;
        Some(config_dir.join("pylora").join("vault-registry.json"))
    }
    #[cfg(windows)]
    {
        let app_data = std::env::var_os("APPDATA")?;
        Some(
            PathBuf::from(app_data)
                .join("pylora")
                .join("vault-registry.json"),
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// Verify an opened [`VaultRepository`] against the per-user [`VaultRegistry`]
/// so MCP never silently opens an encrypted vault downgraded to plaintext or
/// a vault whose pinned manifest signer was tampered with or stripped.
fn verify_mcp_vault_registry(
    vault_root: &Path,
    repository: &VaultRepository,
) -> Result<(), McpError> {
    verify_mcp_vault_registry_at(
        vault_root,
        repository,
        default_vault_registry_path().as_deref(),
    )
}

/// Load the per-user vault registry fail-closed: a missing file yields an empty
/// registry (or `Ok(None)` when no config directory exists), while any corrupt,
/// symlinked, or inaccessible registry (`EACCES`, `ENOTDIR`, etc.) is a hard error.
pub(crate) fn load_mcp_vault_registry_at(
    registry_path: Option<&Path>,
) -> Result<Option<VaultRegistry>, McpError> {
    let Some(registry_path) = registry_path else {
        return Ok(None);
    };
    match VaultRegistry::load(registry_path) {
        Ok(registry) => Ok(Some(registry)),
        Err(error) => {
            if matches!(
                registry_path.symlink_metadata(),
                Err(ref meta_err) if meta_err.kind() == std::io::ErrorKind::NotFound
            ) {
                Ok(Some(VaultRegistry::new(registry_path)))
            } else {
                Err(McpError::Vault(error))
            }
        }
    }
}

pub(crate) fn load_mcp_vault_registry() -> Result<Option<VaultRegistry>, McpError> {
    load_mcp_vault_registry_at(default_vault_registry_path().as_deref())
}

fn verify_mcp_vault_registry_at(
    vault_root: &Path,
    repository: &VaultRepository,
    registry_path: Option<&Path>,
) -> Result<(), McpError> {
    let Some(mut registry) = load_mcp_vault_registry_at(registry_path)? else {
        return Ok(());
    };
    let manifest = repository.manifest();
    registry.verify_or_register(vault_root, manifest.vault_id, manifest.encrypted)?;
    if let Some(expected_signer) = registry
        .pin_for(vault_root)
        .and_then(|pin| pin.pinned_manifest_signer.as_deref())
    {
        repository.verify_manifest_signature_with_pin(Some(expected_signer))?;
    }
    Ok(())
}

#[cfg(test)]
mod registry_tests {
    use super::*;
    use pylora_vault::crypto::Argon2Params;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn mcp_registry_rejects_stripped_encrypted_to_plaintext_downgrade() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "pylora-mcp-downgrade-{}-{nanos}",
            std::process::id()
        ));
        let vault_root = base.join("vault");
        let registry_path = base.join("vault-registry.json");

        let pass = SecretString::from("strong-passphrase".to_owned());
        let (repo, _vmk) = VaultRepository::init_encrypted_password(
            &vault_root,
            "Prod Team",
            &pass,
            Argon2Params::default(),
        )
        .expect("init encrypted vault");
        verify_mcp_vault_registry_at(&vault_root, &repo, Some(&registry_path))
            .expect("initial registration succeeds");

        // Attacker strips vault.key.json and rewrites vault.json with encrypted: false.
        let _ = std::fs::remove_file(vault_root.join("vault.key.json"));
        let mut downgraded = repo.manifest().clone();
        downgraded.encrypted = false;
        std::fs::write(
            vault_root.join("vault.json"),
            serde_json::to_vec_pretty(&downgraded).expect("serialize downgraded manifest"),
        )
        .expect("write downgraded manifest");

        let reopened = VaultRepository::open(&vault_root).expect("disk open passes without .enc");
        let err = verify_mcp_vault_registry_at(&vault_root, &reopened, Some(&registry_path))
            .expect_err("registry pin must block encrypted-to-plaintext downgrade");
        assert!(
            matches!(err, McpError::Vault(VaultError::EncryptionDowngrade)),
            "expected EncryptionDowngrade, got {err:?}"
        );

        // Corrupt registry file must fail closed on load (used by both open and vault_list).
        std::fs::write(&registry_path, b"{not valid json").expect("corrupt registry");
        let load_err = load_mcp_vault_registry_at(Some(&registry_path))
            .expect_err("corrupt registry must fail closed");
        assert!(matches!(load_err, McpError::Vault(_)));

        let _ = std::fs::remove_dir_all(&base);
    }
}
