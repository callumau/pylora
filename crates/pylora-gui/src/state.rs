//! Headless application state for the Pylora desktop shell.
//!
//! The demo catalog, filtering, variable-layer resolution, launch-spec
//! building, lock state, provider summaries and session-log listings all live
//! here so they can be unit-tested without GPUI, a window, or a display. The
//! view layer only renders this state.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use pylora_core::{
    ConnectionEntry, CoreError, DeviceDiscovery, DiscoveredDevice, FolderEntry, LaunchSpec,
    ProtocolAdapter, ProtocolKind, SecretRef, TerminalAdapter, VariableLayers, resolve_template,
};
use pylora_git::{CommitSummary, GitError, GitRepo, StatusEntry};
use pylora_launcher::{
    DEFAULT_RDP_PORT, DEFAULT_VNC_PORT, GhosttyAdapter, RdpProtocolAdapter, SshConfigDiscovery,
    SshProtocolAdapter, TerminalKind, VncProtocolAdapter, detect_available_terminals,
    launch_in_terminal, spawn_launch_spec,
};
use pylora_logging::{LogFolderLayout, SessionLogStore, SessionLogSummary};
use pylora_secrets::{OnePasswordProvider, ProviderStatus, SshAgentProvider};
use pylora_vault::crypto::VaultMasterKey;
use pylora_vault::{LocalOverlay, OverlayStore, VaultError, VaultRepository};
use uuid::Uuid;

use crate::dialogs::{ConnectionFormState, FormField, UnlockDialogState};
use crate::settings::AppSettings;

/// Vault files staged for the very first commit of a freshly created vault.
const SEED_PATHS: [&str; 4] = ["vault.json", ".gitignore", "folders", "connections"];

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

    fn warning(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            tone: Tone::Warning,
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
    Git,
    Logs,
}

impl InspectorTab {
    /// Every inspector tab, left to right.
    pub const ALL: [Self; 4] = [Self::Details, Self::LocalOverlay, Self::Git, Self::Logs];

    /// Tab label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Details => "Details",
            Self::LocalOverlay => "Local Overlay",
            Self::Git => "Git",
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
    /// Folders whose subtrees are folded shut in the navigator.
    pub collapsed_folders: BTreeSet<Uuid>,
    /// True while the virtual `Discovered (SSH)` folder is selected.
    pub show_discovered_folder: bool,
    /// Whether the navigator's vaults section is unfolded.
    pub vaults_expanded: bool,
    /// Whether the navigator's tag chips are unfolded.
    pub tags_expanded: bool,
    pub selected: Option<Uuid>,
    pub selected_discovered: Option<String>,
    pub inspector_tab: InspectorTab,
    pub locked: bool,
    /// Open add/edit connection modal, if any.
    pub connection_form: Option<ConnectionFormState>,
    /// Open vault-password modal, if any.
    pub unlock_dialog: Option<UnlockDialogState>,
    /// Unwrapped VMK held while an encrypted vault is unlocked.
    unlocked_key: Option<UnlockedKey>,
    pub status: StatusMessage,
    /// Connection whose SSH cipher probe is running off-thread, if any.
    pub probing_connection_id: Option<Uuid>,
    pub onepassword: ProviderStatus,
    pub ssh_agent: ProviderStatus,
    pub sessions: Vec<SessionLogSummary>,
    pub sessions_error: Option<String>,
    /// Root of the on-disk Git-backed vault this shell is bound to.
    pub vault_root: PathBuf,
    /// Owner-only (`0600`) overlay store, outside the shared working tree.
    pub overlay_store: Option<OverlayStore>,
    /// Newest-first commits from the vault repository.
    pub git_history: Vec<CommitSummary>,
    /// Working-tree status records from the vault repository.
    pub git_status: Vec<StatusEntry>,
    /// Persisted desktop preferences (terminal choice, log layout).
    pub settings: AppSettings,
    /// Where `settings` is written, when a config directory is resolvable.
    pub settings_path: Option<PathBuf>,
    /// Whether the center pane shows the Settings view.
    pub show_settings: bool,
    /// Terminal emulators detected in `PATH` at startup.
    pub available_terminals: Vec<TerminalKind>,
    /// Resolved `<log root>/<vault id>` directory shown in the UI.
    pub log_dir_display: String,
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
        match Self::open_or_initialize(&vault_root, &overlay_store) {
            Ok(state) => state,
            Err(error) => {
                let mut state = Self::build(Vec::new(), None);
                state.vault_root = vault_root;
                state.overlay_store = Some(overlay_store);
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

            commit_vault(&git, &SEED_PATHS, "vault: initialize default vault")?;
        }

        let repository = VaultRepository::open(vault_root)
            .map_err(|error| format!("cannot open vault: {error}"))?;
        let git = GitRepo::open(vault_root)
            .map_err(|error| format!("cannot open vault Git repository: {error}"))?;
        git.ensure_vault_gitignore()
            .map_err(|error| format!("cannot write vault .gitignore: {error}"))?;

        let (folders, connections, locked, note) = match repository.load_all(None) {
            Ok(catalog) => {
                let note = format!(
                    "Ready — {} connections in {}",
                    catalog.connections.len(),
                    vault_root.display()
                );
                (catalog.folders, catalog.connections, false, note)
            }
            Err(VaultError::VaultLocked) => {
                let (folder_ids, connection_ids) = repository
                    .list_entity_ids()
                    .map_err(|error| format!("cannot list locked vault entities: {error}"))?;
                (
                    Vec::new(),
                    Vec::new(),
                    true,
                    format!(
                        "Vault locked — {} folders and {} connections visible as structure only",
                        folder_ids.len(),
                        connection_ids.len()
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
            branch: "main".to_owned(),
            active: true,
        };
        let (settings, settings_path) = load_settings();
        let log_dir_display = log_dir_display(active_vault.id);

        Ok(Self {
            vaults: vec![active_vault.clone()],
            active_vault,
            folders,
            connections,
            overlay,
            discovered: Vec::new(),
            discovery_error: None,
            protocol_filter: ProtocolFilter::All,
            folder_filter: None,
            tag_filters: BTreeSet::new(),
            collapsed_folders: BTreeSet::new(),
            show_discovered_folder: false,
            vaults_expanded: true,
            tags_expanded: false,
            selected: None,
            selected_discovered: None,
            inspector_tab: InspectorTab::Details,
            locked,
            connection_form: None,
            unlock_dialog: None,
            unlocked_key: None,
            status: if locked {
                StatusMessage::warning(note)
            } else {
                StatusMessage::idle(note)
            },
            probing_connection_id: None,
            onepassword: ProviderStatus::Unavailable("not probed".to_owned()),
            ssh_agent: ProviderStatus::Unavailable("not probed".to_owned()),
            sessions: Vec::new(),
            sessions_error: None,
            vault_root: vault_root.to_path_buf(),
            overlay_store: Some(overlay_store.clone()),
            git_history: git.log(20).unwrap_or_default(),
            git_status: git.status().unwrap_or_default(),
            settings,
            settings_path,
            show_settings: false,
            available_terminals: detect_available_terminals(),
            log_dir_display,
        })
    }

    /// Seed the demo catalog with an explicit discovery result.
    fn build(discovered: Vec<DiscoveredDevice>, discovery_error: Option<String>) -> Self {
        let (folders, connections, overlay) = seed_vault();
        let active_vault = VaultSummary {
            id: overlay.vault_id,
            name: "acme-infra".to_owned(),
            branch: "main".to_owned(),
            active: true,
        };
        let selected = connections.first().map(|connection| connection.id);
        let (settings, settings_path) = load_settings();
        let log_dir_display = log_dir_display(active_vault.id);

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
            collapsed_folders: BTreeSet::new(),
            show_discovered_folder: false,
            vaults_expanded: true,
            tags_expanded: false,
            selected,
            selected_discovered: None,
            inspector_tab: InspectorTab::Details,
            locked: false,
            connection_form: None,
            unlock_dialog: None,
            unlocked_key: None,
            status: StatusMessage::idle(
                "Ready — pick a connection and launch it into Ghostty / FreeRDP / TigerVNC",
            ),
            probing_connection_id: None,
            onepassword: ProviderStatus::Unavailable("not probed".to_owned()),
            ssh_agent: ProviderStatus::Unavailable("not probed".to_owned()),
            sessions: Vec::new(),
            sessions_error: None,
            vault_root: PathBuf::new(),
            overlay_store: None,
            git_history: Vec::new(),
            git_status: Vec::new(),
            settings,
            settings_path,
            show_settings: false,
            available_terminals: detect_available_terminals(),
            log_dir_display,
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
        let folder_scope = self.folder_filter.map(|root| self.folder_subtree(root));
        self.connections
            .iter()
            .filter(|conn| self.matches_filters(conn, folder_scope.as_ref()))
            .collect()
    }

    fn matches_filters(
        &self,
        conn: &ConnectionEntry,
        folder_scope: Option<&BTreeSet<Uuid>>,
    ) -> bool {
        let folder_matches = folder_scope.is_none_or(|scope| {
            conn.folder_id
                .is_some_and(|folder_id| scope.contains(&folder_id))
        });
        let tag_matches = self
            .tag_filters
            .iter()
            .all(|tag| conn.tags.iter().any(|candidate| candidate == tag));
        self.protocol_filter.matches(&conn.protocol) && folder_matches && tag_matches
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
    /// depth-first with sibling folders sorted by name. `count` is recursive:
    /// connections in the folder plus every descendant folder.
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

        let by_name = |ids: &mut Vec<Uuid>| {
            ids.sort_by_key(|id| index.get(id).map(|folder| folder.name.to_lowercase()));
        };
        by_name(&mut roots);
        for ids in children.values_mut() {
            by_name(ids);
        }

        let mut nodes = Vec::new();
        let mut visited = BTreeSet::new();
        for root in roots {
            self.push_folder_branch(root, 0, &children, &index, &mut visited, &mut nodes);
        }
        nodes
    }

    /// Depth-first walk of one folder branch; returns its recursive count.
    fn push_folder_branch(
        &self,
        id: Uuid,
        depth: usize,
        children: &BTreeMap<Uuid, Vec<Uuid>>,
        index: &BTreeMap<Uuid, &FolderEntry>,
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
        let direct = self
            .connections
            .iter()
            .filter(|conn| conn.folder_id == Some(id))
            .count();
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
                total +=
                    self.push_folder_branch(*child, depth + 1, children, index, visited, nodes);
            }
        }
        if let Some(node) = nodes.get_mut(position) {
            node.count = total;
        }
        total
    }

    /// Switch the protocol filter pill.
    pub fn set_protocol_filter(&mut self, filter: ProtocolFilter) {
        self.protocol_filter = filter;
    }

    /// Filter to one folder (or `None` for all connections).
    pub fn set_folder_filter(&mut self, folder_id: Option<Uuid>) {
        self.folder_filter = folder_id;
    }

    /// Fold or unfold one folder's subtree in the navigator.
    pub fn toggle_folder_expanded(&mut self, id: Uuid) {
        if !self.collapsed_folders.remove(&id) {
            self.collapsed_folders.insert(id);
        }
    }

    /// Show every vault connection (leaving the discovered folder, if open).
    pub fn select_all_connections(&mut self) {
        self.set_folder_filter(None);
        self.show_discovered_folder = false;
        self.sync_selection();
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
    pub fn toggle_tags_section(&mut self) {
        self.tags_expanded = !self.tags_expanded;
    }

    /// Fold the vault list open or shut (unfolded by default).
    pub fn toggle_vaults_section(&mut self) {
        self.vaults_expanded = !self.vaults_expanded;
    }

    /// Show or hide the Settings view in the center pane.
    pub fn toggle_settings(&mut self) {
        self.show_settings = !self.show_settings;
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

    /// Open this vault's log directory in the OS file manager (non-blocking).
    ///
    /// The directory is created owner-only (`0700`) and, unless it already sits
    /// outside the vault working tree, refused: logs are never written inside a
    /// Git vault.
    pub fn open_logs_folder(&mut self) {
        let store = match SessionLogStore::default_xdg() {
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

        let dir = store.base_dir().join(self.active_vault.id.to_string());
        if let Err(error) = create_private_dir(&dir) {
            self.status = StatusMessage::error(format!("Cannot create {}: {error}", dir.display()));
            return;
        }
        self.log_dir_display = dir.display().to_string();

        match Command::new(FILE_MANAGER)
            .arg(&dir)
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
    pub fn select_next(&mut self) {
        self.step_selection(true);
    }

    /// Move the table selection one row up (`k` / `Up`).
    pub fn select_prev(&mut self) {
        self.step_selection(false);
    }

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
    fn sync_selection(&mut self) {
        let visible = self.visible_connections();
        let next = self
            .selected
            .filter(|id| visible.iter().any(|conn| conn.id == *id))
            .or_else(|| visible.first().map(|conn| conn.id));
        self.selected = next;
        self.selected_discovered = None;
    }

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
            return;
        }

        let only_this = self.tag_filters.len() == 1 && self.tag_filters.contains(tag);
        self.tag_filters.clear();
        if !only_this {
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
            tags: vec!["ssh".to_owned(), "imported".to_owned()],
            logging_enabled: false,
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
        self.status = StatusMessage::idle(format!("Probing SSH ciphers for {host}…"));
        Some((connection.id, host, connection.port))
    }

    /// Apply a completed SSH probe, persist the winning profile, and commit it.
    pub fn finish_ssh_probe(
        &mut self,
        connection_id: Uuid,
        result: Result<pylora_launcher::SshProbeResult, CoreError>,
    ) {
        self.probing_connection_id = None;

        let probe_result = match result {
            Ok(probe_result) => probe_result,
            Err(error) => {
                self.status = StatusMessage::error(format!("SSH probe failed: {error}"));
                return;
            }
        };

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

    /// Delete the selected connection from the vault and commit the removal.
    pub fn delete_selected_connection(&mut self) {
        let Some(connection) = self.selected_connection().cloned() else {
            self.status = StatusMessage::error("Delete failed: no vault connection selected");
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

    /// Switch inspector tab.
    pub fn set_inspector_tab(&mut self, tab: InspectorTab) {
        self.inspector_tab = tab;
    }

    /// True while a modal dialog owns the keyboard.
    #[must_use]
    pub fn dialog_open(&self) -> bool {
        self.connection_form.is_some() || self.unlock_dialog.is_some()
    }

    /// Open the add-connection modal, pre-scoped to the selected folder.
    pub fn open_add_connection(&mut self) {
        if self.locked {
            self.open_unlock_dialog();
            self.status = StatusMessage::error(
                "Add blocked: vault is locked — unlock it before adding a connection",
            );
            return;
        }
        self.connection_form = Some(ConnectionFormState::new_add(self.folder_filter));
        self.status =
            StatusMessage::idle("New connection — Enter saves, Esc cancels, Tab moves focus");
    }

    /// Open the edit modal for the selected connection.
    pub fn open_edit_connection(&mut self) {
        let Some(connection) = self.selected_connection().cloned() else {
            self.status = StatusMessage::error("Edit failed: no vault connection selected");
            return;
        };
        self.connection_form = Some(ConnectionFormState::new_edit(&connection));
        self.status = StatusMessage::idle(format!(
            "Editing '{}' — Enter saves, Esc cancels",
            connection.name
        ));
    }

    /// Close the add/edit modal without writing anything.
    pub fn cancel_connection_form(&mut self) {
        self.connection_form = None;
        self.status = StatusMessage::idle("Connection edit cancelled");
    }

    /// Focus one form field (click or programmatic focus).
    pub fn focus_form_field(&mut self, field: FormField) {
        if let Some(form) = self.connection_form.as_mut() {
            form.active_field = field;
        }
    }

    /// Choose the form protocol, which follows its default port.
    pub fn set_form_protocol(&mut self, protocol: ProtocolKind) {
        if let Some(form) = self.connection_form.as_mut() {
            form.active_field = FormField::Protocol;
            form.error = None;
            form.set_protocol(protocol);
        }
    }

    /// Cycle the form folder through Root and every vault folder.
    pub fn cycle_form_folder(&mut self, forward: bool) {
        let folders = self
            .folders
            .iter()
            .map(|folder| folder.id)
            .collect::<Vec<_>>();
        if let Some(form) = self.connection_form.as_mut() {
            form.active_field = FormField::Folder;
            form.cycle_folder(forward, &folders);
        }
    }

    /// Invert the form's session-logging switch.
    pub fn toggle_form_logging(&mut self) {
        if let Some(form) = self.connection_form.as_mut() {
            form.active_field = FormField::Logging;
            form.logging_enabled = !form.logging_enabled;
        }
    }

    /// Validate the open form, write it through the vault repository, commit
    /// it to Git, then select the saved connection and close the modal.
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
                self.selected = Some(connection.id);
                self.selected_discovered = None;
                self.show_discovered_folder = false;
                self.inspector_tab = InspectorTab::Details;
                self.status = StatusMessage::success(format!(
                    "Saved '{}' to the vault and committed it to Git",
                    connection.name
                ));
            }
            Err(error) => self.form_error(error),
        }
    }

    fn form_error(&mut self, error: String) {
        if let Some(form) = self.connection_form.as_mut() {
            form.error = Some(error.clone());
        }
        self.status = StatusMessage::error(format!("Save failed: {error}"));
    }

    /// Open the vault-password modal while the vault is locked.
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
                    "this vault has no password wrap block — unlock it with a recipient key"
                        .to_owned(),
                );
                return;
            }
            Err(error) => {
                self.unlock_error(format!("wrong password or tampered keyring ({error})"));
                return;
            }
        };

        self.unlocked_key = Some(UnlockedKey::new(key));
        match self.reload_catalog() {
            Ok(()) => {
                self.locked = false;
                self.unlock_dialog = None;
                self.refresh_git();
                self.sync_selection();
                self.load_sessions();
                self.status = StatusMessage::success(format!(
                    "Vault unlocked — {} connection(s) decrypted with ML-KEM-1024 + XChaCha20",
                    self.connections.len()
                ));
            }
            Err(error) => {
                self.unlocked_key = None;
                self.unlock_error(format!("cannot read the vault: {error}"));
            }
        }
    }

    fn unlock_error(&mut self, error: String) {
        if let Some(dialog) = self.unlock_dialog.as_mut() {
            dialog.error = Some(error.clone());
        }
        self.status = StatusMessage::error(format!("Unlock failed: {error}"));
    }

    /// Route one keystroke to the open modal.
    pub fn dialog_key(&mut self, key: &str, typed: Option<&str>, shift: bool) {
        if self.connection_form.is_some() {
            self.form_key(key, typed, shift);
        } else if self.unlock_dialog.is_some() {
            self.unlock_key(key, typed);
        }
    }

    fn form_key(&mut self, key: &str, typed: Option<&str>, shift: bool) {
        match key {
            "escape" => {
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
            "left" => form.adjust(false, &folders),
            "right" => form.adjust(true, &folders),
            "space" => {
                if form.active_field == FormField::Logging {
                    form.logging_enabled = !form.logging_enabled;
                } else if let Some(text) = typed {
                    form.insert_str(text);
                }
            }
            _ => {
                if let Some(text) = typed {
                    form.insert_str(text);
                }
            }
        }
    }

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

    /// Lock the vault, wiping the unwrapped VMK from memory.
    pub fn lock_vault(&mut self) {
        self.locked = true;
        self.unlocked_key = None;
        self.unlock_dialog = None;
        self.status =
            StatusMessage::idle("Vault locked — host and user fields masked, launches blocked");
    }

    /// Lock or unlock the vault; locked fields are masked and launches refused.
    pub fn toggle_lock(&mut self) {
        if self.locked {
            self.locked = false;
        } else {
            self.lock_vault();
            return;
        }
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

    /// Vault repository handle for the bound root.
    fn repository(&self) -> Result<VaultRepository, String> {
        VaultRepository::open(&self.vault_root)
            .map_err(|error| format!("vault unavailable: {error}"))
    }

    /// Git working-tree handle for the bound vault.
    fn git_repo(&self) -> Result<GitRepo, String> {
        GitRepo::open(&self.vault_root).map_err(|error| format!("Git unavailable: {error}"))
    }

    /// Reload folders and connections from the vault on disk.
    fn reload_catalog(&mut self) -> Result<(), String> {
        let repository = self.repository()?;
        let catalog = repository
            .load_all(self.unlocked_key.as_ref().map(UnlockedKey::key))
            .map_err(|error| format!("cannot reload vault: {error}"))?;
        self.folders = catalog.folders;
        self.connections = catalog.connections;
        Ok(())
    }

    /// Refresh commit history and working-tree status from Git.
    fn refresh_git(&mut self) {
        let Ok(git) = self.git_repo() else {
            self.git_history.clear();
            self.git_status.clear();
            return;
        };
        self.git_history = git.log(20).unwrap_or_default();
        self.git_status = git.status().unwrap_or_default();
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

    /// Build the spec and spawn it, updating the status bar with the outcome.
    ///
    /// SSH goes through [`launch_in_terminal`], which opens a new tab in the
    /// user's installed terminal (auto-detected across Linux, macOS, and
    /// Windows) and wraps the command in `pylora exec --hold-on-error` so a
    /// failed login stays on screen for copying.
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

        if matches!(conn.protocol, ProtocolKind::Ssh) {
            let preferred = self.preferred_terminal();
            let launched = SshProtocolAdapter
                .build_launch_spec(&conn, &self.variable_layers(&conn))
                .and_then(|inner| launch_in_terminal(&inner, Some(&conn.name), preferred));
            self.status = match launched {
                Ok(outcome) => StatusMessage::success(format!("{outcome}: {}", conn.name)),
                Err(error) => StatusMessage::error(format!("Launch failed: {error}")),
            };
            return;
        }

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
            tags: Vec::new(),
            logging_enabled: false,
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
            defaults: BTreeMap::from([("user".to_owned(), "deploy".to_owned())]),
        },
        FolderEntry {
            id: bastions,
            name: "Bastions".to_owned(),
            parent_id: Some(production),
            defaults: BTreeMap::new(),
        },
        FolderEntry {
            id: databases,
            name: "Databases".to_owned(),
            parent_id: Some(production),
            defaults: BTreeMap::new(),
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
        FolderEntry {
            id: switches,
            name: "Switches".to_owned(),
            parent_id: Some(lab),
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
            tags: vec!["prod".to_owned(), "bastion".to_owned()],
            logging_enabled: true,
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
                "acme-infra/prod-win-jump/password".to_owned(),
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
            folder_id: Some(switches),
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

/// Load persisted preferences and the path they are written back to.
fn load_settings() -> (AppSettings, Option<PathBuf>) {
    let path = AppSettings::default_path();
    let settings = path.as_deref().map_or_else(AppSettings::default, |path| {
        AppSettings::load_from_path(path).unwrap_or_default()
    });
    (settings, path)
}

/// Resolved `<log root>/<vault id>` directory shown in the Settings and Logs UI.
fn log_dir_display(vault_id: Uuid) -> String {
    SessionLogStore::default_xdg().map_or_else(
        |error| format!("unavailable: {error}"),
        |store| {
            store
                .base_dir()
                .join(vault_id.to_string())
                .display()
                .to_string()
        },
    )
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

/// Split a discovered `[user@]host[:port]` endpoint.
fn split_endpoint(endpoint: &str) -> (Option<String>, String, Option<u16>) {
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

/// Stage `paths` and commit them, retrying once with a repository-local
/// identity when `git` has no `user.name` / `user.email` configured.
fn commit_vault(git: &GitRepo, paths: &[&str], message: &str) -> Result<(), String> {
    let paths = paths
        .iter()
        .map(|path| (*path).to_owned())
        .collect::<Vec<_>>();
    match git.add(&paths).and_then(|()| git.commit(message)) {
        Ok(_) => Ok(()),
        Err(error) if missing_git_identity(&error) => {
            git.config_local("user.name", "Pylora User")
                .map_err(|error| format!("cannot configure Git user.name: {error}"))?;
            git.config_local("user.email", "pylora@local")
                .map_err(|error| format!("cannot configure Git user.email: {error}"))?;
            git.add(&paths)
                .and_then(|()| git.commit(message))
                .map(|_| ())
                .map_err(|error| format!("Git commit failed: {error}"))
        }
        Err(error) => Err(format!("Git commit failed: {error}")),
    }
}

/// True when `git commit` failed only because no author identity is configured.
fn missing_git_identity(error: &GitError) -> bool {
    matches!(error, GitError::CommandFailed { stderr, .. } if stderr.contains("Please tell me who you are")
        || stderr.contains("unable to auto-detect email address")
        || stderr.contains("empty ident name"))
}

#[cfg(unix)]
fn default_vault_root() -> PathBuf {
    let data_dir = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local").join("share"))
        })
        .unwrap_or_else(std::env::temp_dir);
    data_dir.join("pylora").join("vaults").join("default")
}

#[cfg(windows)]
fn default_vault_root() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("pylora")
        .join("vaults")
        .join("default")
}

#[cfg(not(any(unix, windows)))]
fn default_vault_root() -> PathBuf {
    std::env::temp_dir()
        .join("pylora")
        .join("vaults")
        .join("default")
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
    use pylora_launcher::ssh_probe::security_profiles;
    use pylora_launcher::{SshProbeResult, SshSecurityTier};
    use pylora_vault::crypto::Argon2Params;
    use secrecy::{ExposeSecret, SecretString};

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
        state.delete_selected_connection();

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

        assert!(!state.settings.logging.enable_cast);
        state.toggle_log_cast();
        assert!(state.settings.logging.enable_cast);
        assert!(
            AppSettings::load_from_path(&path)
                .expect("persisted settings")
                .logging
                .enable_cast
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
            tags: vec!["team".to_owned()],
            logging_enabled: true,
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
        assert!(state.connections.is_empty());
        assert!(state.unlock_dialog.is_none());
        assert_eq!(state.vault_lock_label(), "Locked");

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
        assert_eq!(
            state.vault_lock_label(),
            "Unlocked · ML-KEM-1024 + XChaCha20"
        );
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

        // Locking drops the key, so the sealed file can no longer be read.
        state.lock_vault();
        assert!(state.locked);
        assert!(state.unlocked_key.is_none());
    }
}
