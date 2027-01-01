//! Opt-in permission and scope policy for MCP tool calls.
//!
//! The connector is read-only and SSH-free by default. Every mutating or SSH
//! tool must pass the checks below before touching a vault or spawning a
//! client, and optional tag/folder allowlists restrict which connections SSH
//! tools may target.

use std::collections::BTreeSet;

use pylora_core::ConnectionEntry;
use pylora_core::Uuid;

use crate::McpError;
use crate::guard::{NetworkFilterConfig, SshCommandGuard, SshMode};

/// Runtime permission policy for one MCP server instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpPolicy {
    /// Permit mutating vault, catalog, and Git tools.
    pub allow_write: bool,
    /// Permit SSH probing, command execution, PTY sessions, and terminal launches.
    pub allow_ssh: bool,
    /// Optional tag allowlist for SSH/launch targets (empty = no tag restriction).
    pub allowed_tags: BTreeSet<String>,
    /// Optional folder allowlist (folder id or name, empty = no folder restriction).
    pub allowed_folders: BTreeSet<String>,
    /// Optional vault UUID allowlist (empty = no vault restriction).
    pub allowed_vaults: BTreeSet<Uuid>,
    /// Optional individual connection UUID allowlist (empty = no restriction).
    pub allowed_connections: BTreeSet<Uuid>,
    /// SSH command guard mode.
    pub ssh_mode: SshMode,
    /// Layered network-filter overrides for `NetworkReadOnly` mode.
    pub network_filters: NetworkFilterConfig,
    /// Always-enforced custom deny patterns for SSH commands.
    pub custom_deny_patterns: Vec<String>,
    /// Default command timeout in seconds.
    pub default_timeout_secs: u64,
    /// Maximum accepted command timeout in seconds.
    pub max_timeout_secs: u64,
    /// Maximum output bytes returned by any single tool call.
    pub max_output_bytes: usize,
}

impl Default for McpPolicy {
    fn default() -> Self {
        Self {
            allow_write: false,
            allow_ssh: false,
            allowed_tags: BTreeSet::new(),
            allowed_folders: BTreeSet::new(),
            allowed_vaults: BTreeSet::new(),
            allowed_connections: BTreeSet::new(),
            ssh_mode: SshMode::NetworkReadOnly,
            network_filters: NetworkFilterConfig::default(),
            custom_deny_patterns: Vec::new(),
            default_timeout_secs: 30,
            max_timeout_secs: 300,
            max_output_bytes: 65_536,
        }
    }
}

impl McpPolicy {
    /// Create the default read-only, SSH-disabled policy.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reject a mutating tool unless `--allow-write` was enabled.
    ///
    /// # Errors
    ///
    /// Returns [`McpError::PolicyDenied`] when writes are disabled.
    pub fn require_write(&self) -> Result<(), McpError> {
        if self.allow_write {
            Ok(())
        } else {
            Err(McpError::PolicyDenied(
                "mutating tools require --allow-write".to_owned(),
            ))
        }
    }

    /// Reject an SSH/launch tool unless `--allow-ssh` was enabled.
    ///
    /// # Errors
    ///
    /// Returns [`McpError::PolicyDenied`] when SSH is disabled.
    pub fn require_ssh(&self) -> Result<(), McpError> {
        if self.allow_ssh {
            Ok(())
        } else {
            Err(McpError::PolicyDenied(
                "SSH and launch tools require --allow-ssh".to_owned(),
            ))
        }
    }

    /// Whether any connection scope allowlist is configured.
    #[must_use]
    pub fn has_scope_allowlist(&self) -> bool {
        !self.allowed_tags.is_empty()
            || !self.allowed_folders.is_empty()
            || !self.allowed_connections.is_empty()
    }

    /// Build the SSH command guard configured by this policy.
    #[must_use]
    pub fn ssh_guard(&self) -> SshCommandGuard {
        SshCommandGuard::with_network_config(
            self.ssh_mode,
            self.custom_deny_patterns.clone(),
            self.network_filters.clone(),
        )
    }

    /// Check that `vault_id` is permitted by the vault allowlist.
    ///
    /// # Errors
    ///
    /// Returns [`McpError::PolicyDenied`] when a vault allowlist exists and does
    /// not contain `vault_id`.
    pub fn check_vault_scope(&self, vault_id: Uuid) -> Result<(), McpError> {
        if self.allowed_vaults.is_empty() || self.allowed_vaults.contains(&vault_id) {
            Ok(())
        } else {
            Err(McpError::PolicyDenied(format!(
                "vault {vault_id} is outside the configured --allow-vault scope"
            )))
        }
    }

    /// Check that `conn` matches the configured tag/folder/connection allowlists.
    ///
    /// When all connection allowlists are empty every connection is in scope.
    /// When at least one is configured, a connection must match an allowed
    /// tag, an allowed folder (by UUID string or folder name), or an allowed
    /// connection UUID.
    ///
    /// # Errors
    ///
    /// Returns [`McpError::PolicyDenied`] when the connection is out of scope.
    pub fn check_connection_scope(
        &self,
        conn: &ConnectionEntry,
        folder_name: Option<&str>,
    ) -> Result<(), McpError> {
        if !self.has_scope_allowlist() {
            return Ok(());
        }
        let tag_match = conn.tags.iter().any(|tag| {
            self.allowed_tags
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(tag))
        });
        let folder_id = conn.folder_id.map(|id| id.to_string());
        let folder_match = |allowed: &String| {
            folder_id
                .as_deref()
                .is_some_and(|id| allowed.eq_ignore_ascii_case(id))
                || folder_name.is_some_and(|name| allowed.eq_ignore_ascii_case(name))
        };
        let folder_allowed = self.allowed_folders.iter().any(folder_match);
        let connection_allowed = self.allowed_connections.contains(&conn.id);
        if tag_match || folder_allowed || connection_allowed {
            Ok(())
        } else {
            Err(McpError::PolicyDenied(format!(
                "connection '{}' is outside the configured --allow-tag/--allow-folder/--allow-connection scope",
                conn.name
            )))
        }
    }
}
