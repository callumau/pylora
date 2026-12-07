//! Headless application state for the Pylora desktop shell.
//!
//! The demo catalog, filtering, variable-layer resolution, launch-spec
//! building, lock state, provider summaries and session-log listings all live
//! here so they can be unit-tested without GPUI, a window, or a display. The
//! view layer only renders this state.

use std::collections::{BTreeMap, BTreeSet};

use pylora_core::{
    ConnectionEntry, CoreError, DeviceDiscovery, DiscoveredDevice, FolderEntry, LaunchSpec,
    ProtocolAdapter, ProtocolKind, SecretRef, TerminalAdapter, VariableLayers, resolve_template,
};
use pylora_launcher::{
    DEFAULT_RDP_PORT, DEFAULT_VNC_PORT, GhosttyAdapter, RdpProtocolAdapter, SshConfigDiscovery,
    SshProtocolAdapter, VncProtocolAdapter, spawn_launch_spec,
};
use pylora_logging::{SessionLogStore, SessionLogSummary};
use pylora_secrets::{OnePasswordProvider, ProviderStatus, SshAgentProvider};
use pylora_vault::LocalOverlay;
use uuid::Uuid;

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
}

impl StatusMessage {
    fn idle(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            tone: Tone::Idle,
        }
    }

    fn success(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            tone: Tone::Success,
        }
    }

    fn error(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            tone: Tone::Error,
        }
    }
}

/// A mounted vault in the navigator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSummary {
    pub id: Uuid,
    pub name: String,
    pub branch: String,
    pub active: bool,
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
    pub const ALL: [Self; 4] = [Self::All, Self::Ssh, Self::Rdp, Self::Vnc];

    /// Pill label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Ssh => "SSH",
            Self::Rdp => "RDP",
            Self::Vnc => "VNC",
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

/// Tabs in the right-hand inspector.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum InspectorTab {
    #[default]
    Details,
    LocalOverlay,
    Logs,
}

impl InspectorTab {
    /// Every inspector tab, left to right.
    pub const ALL: [Self; 3] = [Self::Details, Self::LocalOverlay, Self::Logs];

    /// Tab label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Details => "Details",
            Self::LocalOverlay => "Local Overlay",
            Self::Logs => "Logs",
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

/// Display label for a protocol badge or column.
#[must_use]
pub fn protocol_label(protocol: &ProtocolKind) -> &str {
    match protocol {
        ProtocolKind::Ssh => "SSH",
        ProtocolKind::Rdp => "RDP",
        ProtocolKind::Vnc => "VNC",
        ProtocolKind::Custom(name) => name.as_str(),
    }
}

/// Everything the GPUI view needs, produced headlessly.
#[derive(Debug, Clone)]
pub struct AppState {
    pub active_vault: VaultSummary,
    pub vaults: Vec<VaultSummary>,
    pub folders: Vec<FolderEntry>,
    pub connections: Vec<ConnectionEntry>,
    pub overlay: LocalOverlay,
    pub discovered: Vec<DiscoveredDevice>,
    pub discovery_error: Option<String>,
    pub protocol_filter: ProtocolFilter,
    pub folder_filter: Option<Uuid>,
    pub tag_filters: BTreeSet<String>,
    pub selected: Option<Uuid>,
    pub selected_discovered: Option<String>,
    pub inspector_tab: InspectorTab,
    pub locked: bool,
    pub status: StatusMessage,
    pub onepassword: ProviderStatus,
    pub ssh_agent: ProviderStatus,
    pub sessions: Vec<SessionLogSummary>,
    pub sessions_error: Option<String>,
}

impl AppState {
    /// Build the seeded demo vault and add live `~/.ssh/config` discoveries.
    #[must_use]
    pub fn demo() -> Self {
        let (discovered, discovery_error) = match SshConfigDiscovery::default().discover() {
            Ok(devices) => (devices, None),
            Err(error) => (Vec::new(), Some(error.to_string())),
        };
        Self::build(discovered, discovery_error)
    }

    /// Seed the demo catalog with an explicit discovery result.
    fn build(discovered: Vec<DiscoveredDevice>, discovery_error: Option<String>) -> Self {
        let vault_id = Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0001);
        let production = Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0010);
        let staging = Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0011);
        let lab = Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0012);
        let bastion = Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0101);
        let database = Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0102);

        let folders = vec![
            FolderEntry {
                id: production,
                name: "Production".to_owned(),
                parent_id: None,
                defaults: BTreeMap::from([("user".to_owned(), "deploy".to_owned())]),
            },
            FolderEntry {
                id: staging,
                name: "Staging".to_owned(),
                parent_id: None,
                defaults: BTreeMap::new(),
            },
            FolderEntry {
                id: lab,
                name: "Lab".to_owned(),
                parent_id: None,
                defaults: BTreeMap::new(),
            },
        ];

        let connections = vec![
            ConnectionEntry {
                id: bastion,
                name: "prod-bastion-1".to_owned(),
                folder_id: Some(production),
                protocol: ProtocolKind::Ssh,
                host: "bastion1.acme.internal".to_owned(),
                port: Some(22),
                username: Some("{{ user }}".to_owned()),
                secret_ref: Some(SecretRef::OnePassword(
                    "Acme Infra/prod-bastion/ssh".to_owned(),
                )),
                tags: vec!["prod".to_owned(), "bastion".to_owned()],
                logging_enabled: true,
                extra: BTreeMap::new(),
            },
            ConnectionEntry {
                id: database,
                name: "prod-db-primary".to_owned(),
                folder_id: Some(production),
                protocol: ProtocolKind::Ssh,
                host: "db1.prod.acme.internal".to_owned(),
                port: Some(22),
                username: Some("{{ user }}".to_owned()),
                secret_ref: Some(SecretRef::SshAgent("pylora/prod-db".to_owned())),
                tags: vec!["prod".to_owned(), "db".to_owned()],
                logging_enabled: true,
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
                    "Acme Infra/prod-win-jump/password".to_owned(),
                )),
                tags: vec!["prod".to_owned(), "windows".to_owned()],
                logging_enabled: false,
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
                tags: vec!["staging".to_owned()],
                logging_enabled: true,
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
                tags: vec!["staging".to_owned(), "windows".to_owned()],
                logging_enabled: false,
                extra: BTreeMap::new(),
            },
            ConnectionEntry {
                id: Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0106),
                name: "lab-serial-01".to_owned(),
                folder_id: Some(lab),
                protocol: ProtocolKind::Ssh,
                host: "10.0.9.14".to_owned(),
                port: Some(22),
                username: Some("{{ user }}".to_owned()),
                secret_ref: Some(SecretRef::SshAgent("pylora/lab-serial".to_owned())),
                tags: vec!["lab".to_owned(), "bastion".to_owned()],
                logging_enabled: true,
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
        };

        let active_vault = VaultSummary {
            id: vault_id,
            name: "acme-infra".to_owned(),
            branch: "main".to_owned(),
            active: true,
        };

        Self {
            vaults: vec![
                active_vault.clone(),
                VaultSummary {
                    id: Uuid::from_u128(0xace0_0000_0000_0000_0000_0000_0000_0002),
                    name: "personal".to_owned(),
                    branch: "main".to_owned(),
                    active: false,
                },
            ],
            active_vault,
            folders,
            connections,
            overlay,
            discovered,
            discovery_error,
            protocol_filter: ProtocolFilter::All,
            folder_filter: None,
            tag_filters: BTreeSet::new(),
            selected: Some(bastion),
            selected_discovered: None,
            inspector_tab: InspectorTab::Details,
            locked: false,
            status: StatusMessage::idle(
                "Ready — pick a connection and launch it into Ghostty / FreeRDP / TigerVNC",
            ),
            onepassword: ProviderStatus::Unavailable("not probed".to_owned()),
            ssh_agent: ProviderStatus::Unavailable("not probed".to_owned()),
            sessions: Vec::new(),
            sessions_error: None,
        }
    }

    /// Probe the external secret providers (called once at startup).
    pub fn refresh_providers(&mut self) {
        self.onepassword = OnePasswordProvider::default().status();
        self.ssh_agent = SshAgentProvider::default().status();
    }

    /// Load this vault's recorded sessions from the local log store.
    pub fn load_sessions(&mut self) {
        let result = SessionLogStore::default_xdg()
            .and_then(|store| store.list_sessions(self.active_vault.id));
        match result {
            Ok(sessions) => {
                self.sessions = sessions;
                self.sessions_error = None;
            }
            Err(error) => {
                self.sessions.clear();
                self.sessions_error = Some(error.to_string());
            }
        }
    }

    /// Connections matching every active filter, in catalog order.
    #[must_use]
    pub fn visible_connections(&self) -> Vec<&ConnectionEntry> {
        self.connections
            .iter()
            .filter(|conn| self.matches_filters(conn))
            .collect()
    }

    fn matches_filters(&self, conn: &ConnectionEntry) -> bool {
        let folder_matches = self
            .folder_filter
            .is_none_or(|folder_id| self.folder_chain(conn).contains(&folder_id));
        let tag_matches = self
            .tag_filters
            .iter()
            .all(|tag| conn.tags.iter().any(|candidate| candidate == tag));
        self.protocol_filter.matches(&conn.protocol) && folder_matches && tag_matches
    }

    /// Switch the protocol filter pill.
    pub fn set_protocol_filter(&mut self, filter: ProtocolFilter) {
        self.protocol_filter = filter;
    }

    /// Filter to one folder (or `None` for all connections).
    pub fn set_folder_filter(&mut self, folder_id: Option<Uuid>) {
        self.folder_filter = folder_id;
    }

    /// Add or remove a tag from the multi-select filter.
    pub fn toggle_tag_filter(&mut self, tag: &str) {
        if !self.tag_filters.remove(tag) {
            self.tag_filters.insert(tag.to_owned());
        }
    }

    /// Select a vault connection for the inspector.
    pub fn select_connection(&mut self, id: Uuid) {
        self.selected = Some(id);
        self.selected_discovered = None;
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

    /// Switch inspector tab.
    pub fn set_inspector_tab(&mut self, tab: InspectorTab) {
        self.inspector_tab = tab;
    }

    /// Lock or unlock the vault; locked fields are masked and launches refused.
    pub fn toggle_lock(&mut self) {
        self.locked = !self.locked;
        self.status = StatusMessage::idle(if self.locked {
            "Vault locked — host and user fields masked, launches blocked"
        } else {
            "Vault unlocked — ML-KEM-1024 + XChaCha20"
        });
    }

    /// Header pill text for the current lock state.
    #[must_use]
    pub fn vault_lock_label(&self) -> &'static str {
        if self.locked {
            "Locked"
        } else {
            "Unlocked · ML-KEM-1024 + XChaCha20"
        }
    }

    /// 1Password pill text.
    #[must_use]
    pub fn onepassword_label(&self) -> String {
        provider_label("1Password", &self.onepassword)
    }

    /// SSH agent pill text.
    #[must_use]
    pub fn ssh_agent_label(&self) -> String {
        provider_label("SSH Agent", &self.ssh_agent)
    }

    /// 1Password pill tone.
    #[must_use]
    pub fn onepassword_tone(&self) -> Tone {
        provider_tone(&self.onepassword)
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
    pub fn selected_discovered_device(&self) -> Option<&DiscoveredDevice> {
        self.selected_discovered
            .as_deref()
            .and_then(|id| self.discovered.iter().find(|device| device.id == id))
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

    /// Host shown in the table and inspector (`[locked]` when locked).
    #[must_use]
    pub fn display_host(&self, conn: &ConnectionEntry) -> String {
        if self.locked {
            return "[locked]".to_owned();
        }
        resolve_template(&conn.host, &self.variable_layers(conn))
            .unwrap_or_else(|_| conn.host.clone())
    }

    /// Username shown in the table and inspector (`[locked]` when locked).
    #[must_use]
    pub fn display_username(&self, conn: &ConnectionEntry) -> Option<String> {
        if self.locked {
            return conn.username.as_ref().map(|_| "[locked]".to_owned());
        }
        self.resolved_username(conn)
    }

    /// Resolve `username` through the four variable layers.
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
            ProtocolKind::Custom(_) => 0,
        })
    }

    /// Build the launch spec for a connection (SSH wrapped in Ghostty).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] when template resolution or validation fails, or
    /// when the connection's protocol has no adapter.
    pub fn build_launch_spec(&self, conn: &ConnectionEntry) -> Result<LaunchSpec, CoreError> {
        let layers = self.variable_layers(conn);
        match &conn.protocol {
            ProtocolKind::Ssh => SshProtocolAdapter
                .build_launch_spec(conn, &layers)
                .and_then(|inner| GhosttyAdapter.wrap_command(&inner, Some(&conn.name))),
            ProtocolKind::Rdp => RdpProtocolAdapter::default().build_launch_spec(conn, &layers),
            ProtocolKind::Vnc => VncProtocolAdapter::default().build_launch_spec(conn, &layers),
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

    /// Build the spec and spawn it, updating the status bar with the command.
    pub fn launch(&mut self, connection_id: Uuid) {
        if self.locked {
            self.status = StatusMessage::error(
                "Launch blocked: vault is locked — unlock it before launching a connection",
            );
            return;
        }

        let Some(conn) = self
            .connections
            .iter()
            .find(|conn| conn.id == connection_id)
            .cloned()
        else {
            self.status = StatusMessage::error("Launch failed: connection not found");
            return;
        };

        match self.build_launch_spec(&conn) {
            Ok(spec) => {
                let command = format_launch_command(&spec);
                match spawn_launch_spec(&spec) {
                    Ok(_child) => {
                        self.status = StatusMessage::success(format!("Launched: {command}"));
                    }
                    Err(error) => {
                        self.status = StatusMessage::error(format!("Launch failed: {error}"));
                    }
                }
            }
            Err(error) => {
                self.status = StatusMessage::error(format!("Launch failed: {error}"));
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
            BTreeMap::new(),
        )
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

fn provider_label(name: &str, status: &ProviderStatus) -> String {
    match status {
        ProviderStatus::Connected { .. } => format!("{name}: connected"),
        ProviderStatus::Locked => format!("{name}: locked"),
        ProviderStatus::CliMissing { binary } => format!("{name}: {binary} missing"),
        ProviderStatus::Unavailable(_) => format!("{name}: unavailable"),
    }
}

fn provider_tone(status: &ProviderStatus) -> Tone {
    match status {
        ProviderStatus::Connected { .. } => Tone::Success,
        ProviderStatus::Locked => Tone::Warning,
        ProviderStatus::CliMissing { .. } | ProviderStatus::Unavailable(_) => Tone::Error,
    }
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
    if argument.is_empty()
        || argument
            .chars()
            .any(|character| character.is_whitespace() || matches!(character, '"' | '\'' | '\\'))
    {
        format!(
            "\"{}\"",
            argument.replace('\\', "\\\\").replace('"', "\\\"")
        )
    } else {
        argument.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> AppState {
        AppState::build(Vec::new(), None)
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
        state.toggle_tag_filter("bastion");
        assert_eq!(names(&state), ["prod-bastion-1", "lab-serial-01"]);

        // Multiple tags are AND-combined.
        state.toggle_tag_filter("prod");
        assert_eq!(names(&state), ["prod-bastion-1"]);

        state.toggle_tag_filter("prod");
        assert_eq!(names(&state), ["prod-bastion-1", "lab-serial-01"]);

        state.toggle_tag_filter("bastion");
        assert_eq!(state.visible_connections().len(), 6);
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
    fn builds_rdp_and_vnc_launch_specs() {
        let state = state();
        let rdp = state
            .build_launch_spec(connection(&state, "prod-win-jump"))
            .expect("rdp spec");
        assert_eq!(rdp.program, "xfreerdp3");
        assert_eq!(
            rdp.args,
            [
                "/v:win1.prod.acme.internal:3389",
                "/u:alice",
                "/cert:tofu",
                "+dynamic-resolution",
            ]
            .map(str::to_owned)
        );

        let vnc = state
            .build_launch_spec(connection(&state, "staging-grafana"))
            .expect("vnc spec");
        assert_eq!(vnc.program, "vncviewer");
        assert_eq!(
            vnc.args,
            ["--", "grafana.staging.acme.internal:5900"].map(str::to_owned)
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
    fn lock_toggle_masks_fields_and_blocks_launches() {
        let mut state = state();
        let bastion = connection(&state, "prod-bastion-1").clone();
        assert!(!state.locked);
        assert_eq!(state.display_host(&bastion), "bastion1.acme.internal");

        state.toggle_lock();
        assert!(state.locked);
        assert_eq!(state.vault_lock_label(), "Locked");
        assert_eq!(state.display_host(&bastion), "[locked]");
        assert_eq!(
            state.display_username(&bastion).as_deref(),
            Some("[locked]")
        );
        assert!(state.launch_command_preview(&bastion).contains("[locked]"));
        assert!(
            state
                .local_bindings(&bastion)
                .iter()
                .all(|binding| binding.value == "[locked]")
        );

        state.launch(bastion.id);
        assert_eq!(state.status.tone, Tone::Error);
        assert!(state.status.text.contains("locked"));

        state.toggle_lock();
        assert!(!state.locked);
        assert_eq!(
            state.vault_lock_label(),
            "Unlocked · ML-KEM-1024 + XChaCha20"
        );
        assert_eq!(state.display_host(&bastion), "bastion1.acme.internal");
        assert_eq!(state.display_username(&bastion).as_deref(), Some("alice"));
    }
}
