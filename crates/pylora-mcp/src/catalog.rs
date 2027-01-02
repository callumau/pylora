//! Vault, folder, connection catalog, and sorting tools.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::PathBuf;

use pylora_core::Uuid;
use serde_json::{Value, json};

use pylora_core::{
    AuthMethod, ConnectionEntry, FolderEntry, ProtocolKind, RdpClientKind, SecretRef, SerialConfig,
    validate_hostname, validate_identity_file, validate_jump_host, validate_serial_config,
    validate_serial_device, validate_username,
};
use pylora_vault::{OverlayStore, VaultCatalog, VaultRepository};

use crate::{McpError, McpServer, arg_opt_bool, arg_opt_str, arg_str, arg_string_list};

impl McpServer {
    pub(crate) fn dispatch_catalog(&mut self, name: &str, args: &Value) -> Result<Value, McpError> {
        match name {
            "vault_list" => self.tool_vault_list(),
            "vault_info" => self.tool_vault_info(),
            "vault_status" => self.tool_vault_status(),
            "vault_commit" => self.tool_vault_commit(args),
            "folder_list" => self.tool_folder_list(),
            "folder_create" => self.tool_folder_create(args),
            "folder_update" => self.tool_folder_update(args),
            "folder_delete" => self.tool_folder_delete(args),
            "connection_list" => self.tool_connection_list(args),
            "connection_get" => self.tool_connection_get(args),
            "connection_add" => self.tool_connection_add(args),
            "connection_bulk_add" => self.tool_connection_bulk_add(args),
            "connection_update" => self.tool_connection_update(args),
            "connection_move" => self.tool_connection_move(args),
            "connection_delete" => self.tool_connection_delete(args),
            "catalog_sort" => self.tool_catalog_sort(args),
            other => Err(McpError::InvalidParams(format!("unknown tool '{other}'"))),
        }
    }

    fn require_connection_scope(
        &self,
        catalog: &VaultCatalog,
        connection: &ConnectionEntry,
    ) -> Result<(), McpError> {
        let folder_name = self.folder_name_for(catalog, connection);
        self.policy()
            .check_connection_scope(connection, folder_name.as_deref())
    }

    fn require_new_connection_scope(
        &self,
        catalog: &VaultCatalog,
        connection: &ConnectionEntry,
    ) -> Result<(), McpError> {
        if !self.policy().allowed_connections.is_empty() {
            return Err(McpError::PolicyDenied(
                "new connections are not allowed while an explicit connection allowlist is configured"
                    .to_owned(),
            ));
        }
        self.require_connection_scope(catalog, connection)
    }

    fn tool_vault_list(&self) -> Result<Value, McpError> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(default_root) = crate::default_vault_root() {
            if let Some(base) = default_root.parent()
                && let Ok(entries) = std::fs::read_dir(base)
            {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() && path.join("vault.json").is_file() {
                        candidates.push(path);
                    }
                }
            }
            candidates.push(default_root);
        }
        candidates.push(self.vault_root().to_path_buf());

        let registry = pylora_vault::VaultRegistry::default_xdg().ok();
        let mut vaults = Vec::new();
        let mut seen = BTreeSet::new();
        for root in candidates {
            let Ok(repository) = VaultRepository::open(&root) else {
                continue;
            };
            let manifest = repository.manifest();
            if let Some(pin) = registry.as_ref().and_then(|reg| reg.pin_for(&root)) {
                if pin.vault_id != manifest.vault_id || (pin.encrypted && !manifest.encrypted) {
                    continue;
                }
                if let Some(expected_signer) = pin.pinned_manifest_signer.as_deref()
                    && repository
                        .verify_manifest_signature_with_pin(Some(expected_signer))
                        .is_err()
                {
                    continue;
                }
            }
            if !self.policy().allowed_vaults.is_empty()
                && !self.policy().allowed_vaults.contains(&manifest.vault_id)
            {
                continue;
            }
            if !seen.insert(manifest.vault_id) {
                continue;
            }
            vaults.push(json!({
                "vault_id": manifest.vault_id,
                "name": manifest.name,
                "path": root,
                "schema_version": manifest.schema_version,
                "encrypted": manifest.encrypted,
                "active": root == self.vault_root(),
            }));
        }
        vaults.sort_by(|left, right| {
            let left_name = left.get("name").and_then(Value::as_str).unwrap_or_default();
            let right_name = right
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            left_name.cmp(right_name)
        });
        Ok(json!({
            "active_vault_id": self.vault_id(),
            "vaults": vaults
        }))
    }

    fn tool_vault_info(&self) -> Result<Value, McpError> {
        let catalog = self.load_catalog()?;
        let manifest = &catalog.manifest;
        Ok(json!({
            "vault_id": manifest.vault_id,
            "name": manifest.name,
            "root": self.vault_root(),
            "schema_version": manifest.schema_version,
            "encrypted": manifest.encrypted,
            "unlocked": !manifest.encrypted || self.vmk().is_some(),
            "git_sync_mode": manifest.git_sync_mode.id(),
            "git_auto_pull_mins": manifest.git_auto_pull_mins,
            "manifest_signature_status": crate::signature_status_label(self.repository().manifest_signature_status()),
            "counts": {
                "folders": catalog.folders.len(),
                "connections": catalog.connections.len(),
                "identities": catalog.identities.len(),
            }
        }))
    }

    fn tool_vault_status(&self) -> Result<Value, McpError> {
        let catalog = self.load_catalog()?;
        let manifest = &catalog.manifest;
        let git_status = match pylora_git::GitRepo::open(self.vault_root()) {
            Ok(git) => {
                let branch = git.current_branch().ok();
                let entries = git.status().unwrap_or_default();
                let dirty: Vec<Value> = entries
                    .into_iter()
                    .map(|entry| {
                        json!({
                            "path": entry.path,
                            "index_status": entry.index_status.to_string(),
                            "worktree_status": entry.worktree_status.to_string(),
                        })
                    })
                    .collect();
                json!({
                    "is_git_repo": true,
                    "branch": branch,
                    "clean": dirty.is_empty(),
                    "changes": dirty,
                })
            }
            Err(_) => json!({
                "is_git_repo": false,
                "branch": null,
                "clean": true,
                "changes": [],
            }),
        };
        Ok(json!({
            "vault_id": manifest.vault_id,
            "name": manifest.name,
            "root": self.vault_root(),
            "encrypted": manifest.encrypted,
            "unlocked": !manifest.encrypted || self.vmk().is_some(),
            "manifest_signature_status": crate::signature_status_label(self.repository().manifest_signature_status()),
            "git": git_status
        }))
    }

    fn tool_vault_commit(&self, args: &Value) -> Result<Value, McpError> {
        self.policy().require_write()?;
        let message = arg_opt_str(args, "message")?
            .map(str::trim)
            .filter(|message| !message.is_empty())
            .unwrap_or("vault: mcp commit");
        let git = self.git_repo()?;
        let status = git.status()?;
        let paths: Vec<String> = status
            .into_iter()
            .filter(|entry| crate::is_tracked_vault_path(&entry.path))
            .map(|entry| entry.path)
            .collect();
        let committed = !paths.is_empty();
        if committed {
            crate::commit_vault(&git, &paths, message)?;
        }
        Ok(json!({
            "committed": committed,
            "message": message,
            "paths": paths,
            "count": paths.len()
        }))
    }

    fn folder_in_scope(&self, folder: &FolderEntry) -> bool {
        if !self.policy().has_scope_allowlist() {
            return true;
        }
        let id_str = folder.id.to_string();
        self.policy().allowed_folders.iter().any(|allowed| {
            allowed.eq_ignore_ascii_case(&id_str) || allowed.eq_ignore_ascii_case(&folder.name)
        })
    }

    fn require_folder_write_scope(&self, folder: Option<&FolderEntry>) -> Result<(), McpError> {
        if !self.policy().has_scope_allowlist() {
            return Ok(());
        }
        if !self.policy().allowed_connections.is_empty() || !self.policy().allowed_tags.is_empty() {
            return Err(McpError::PolicyDenied(
                "folder mutations are not allowed while tag or connection scope allowlists are configured"
                    .to_owned(),
            ));
        }
        match folder {
            Some(folder) if self.folder_in_scope(folder) => Ok(()),
            Some(folder) => Err(McpError::PolicyDenied(format!(
                "folder '{}' is outside the configured --allow-folder scope",
                folder.name
            ))),
            None => Err(McpError::PolicyDenied(
                "creating new folders is not allowed while a scope allowlist is configured"
                    .to_owned(),
            )),
        }
    }

    fn tool_folder_list(&self) -> Result<Value, McpError> {
        let catalog = self.load_catalog()?;
        let mut folders = Vec::with_capacity(catalog.folders.len());
        for folder in &catalog.folders {
            let folder_directly_in_scope =
                !self.policy().has_scope_allowlist() || self.folder_in_scope(folder);
            if !folder_directly_in_scope {
                let has_scoped_connection = catalog.connections.iter().any(|connection| {
                    connection.folder_id == Some(folder.id)
                        && self
                            .policy()
                            .check_connection_scope(connection, Some(folder.name.as_str()))
                            .is_ok()
                });
                if !has_scoped_connection {
                    continue;
                }
            }
            let connection_count = catalog
                .connections
                .iter()
                .filter(|connection| {
                    connection.folder_id == Some(folder.id)
                        && (!self.policy().has_scope_allowlist()
                            || self
                                .policy()
                                .check_connection_scope(connection, Some(folder.name.as_str()))
                                .is_ok())
                })
                .count();
            let mut value = serde_json::to_value(folder)?;
            if let Some(object) = value.as_object_mut() {
                if !folder_directly_in_scope {
                    object.remove("defaults");
                }
                object.insert(
                    "path".to_owned(),
                    json!(folder_path(&catalog.folders, folder.id)),
                );
                object.insert("connection_count".to_owned(), json!(connection_count));
            }
            folders.push(value);
        }
        Ok(json!({ "folders": folders, "count": folders.len() }))
    }

    fn tool_folder_create(&self, args: &Value) -> Result<Value, McpError> {
        self.policy().require_write()?;
        self.require_folder_write_scope(None)?;
        let catalog = self.load_catalog()?;
        let name = normalize_folder_name(arg_str(args, "name")?, &catalog.folders, None)?;
        let parent_id = match args.get("parent_id").or_else(|| args.get("parent")) {
            None | Some(Value::Null) => None,
            Some(Value::String(raw)) if raw.trim().is_empty() => None,
            Some(Value::String(raw)) => Some(resolve_folder_id(&catalog, raw)?),
            Some(_) => {
                return Err(McpError::InvalidParams(
                    "argument 'parent_id' must be a folder UUID/name or null".to_owned(),
                ));
            }
        };
        let defaults = parse_defaults(args.get("defaults"))?;
        let sort_order = args
            .get("sort_order")
            .and_then(Value::as_i64)
            .map_or(0, |value| i32::try_from(value).unwrap_or(i32::MAX));
        let folder = FolderEntry {
            id: Uuid::new_v4(),
            name: name.clone(),
            parent_id,
            sort_order,
            defaults,
        };
        let path = self.save_folder(&folder)?;
        self.commit_paths(&[path], &format!("vault: add folder {name}"))?;
        Ok(serde_json::to_value(&folder)?)
    }

    fn tool_folder_update(&self, args: &Value) -> Result<Value, McpError> {
        self.policy().require_write()?;
        let catalog = self.load_catalog()?;
        let id = resolve_id_arg(args, &["id", "folder_id"])?;
        let existing = catalog
            .folders
            .iter()
            .find(|folder| folder.id == id)
            .cloned()
            .ok_or_else(|| McpError::Tool(format!("folder not found: {id}")))?;
        self.require_folder_write_scope(Some(&existing))?;
        let mut updated = existing.clone();
        if let Some(raw) = arg_opt_str(args, "name")?.or(match args.get("new_name") {
            Some(Value::String(value)) => Some(value.as_str()),
            _ => None,
        }) {
            updated.name = normalize_folder_name(raw, &catalog.folders, Some(id))?;
        }
        if args.get("parent_id").is_some_and(|value| !value.is_null())
            || args.get("parent").is_some_and(|value| !value.is_null())
        {
            let raw = args
                .get("parent_id")
                .or_else(|| args.get("parent"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            updated.parent_id = if raw.trim().is_empty() {
                None
            } else {
                Some(resolve_folder_id(&catalog, raw)?)
            };
        }
        if args.get("parent_id").is_some_and(Value::is_null) {
            updated.parent_id = None;
        }
        if let Some(defaults) = args.get("defaults").filter(|value| !value.is_null()) {
            updated.defaults = parse_defaults(Some(defaults))?;
        }
        if let Some(value) = args.get("sort_order").and_then(Value::as_i64) {
            updated.sort_order = i32::try_from(value).unwrap_or(i32::MAX);
        }
        // Reject parent cycles.
        let mut cursor = updated.parent_id;
        while let Some(parent_id) = cursor {
            if parent_id == updated.id {
                return Err(McpError::Tool(
                    "folder cannot be its own ancestor".to_owned(),
                ));
            }
            cursor = catalog
                .folders
                .iter()
                .find(|folder| folder.id == parent_id)
                .and_then(|folder| folder.parent_id);
        }
        self.require_folder_write_scope(Some(&updated))?;
        let path = self.save_folder(&updated)?;
        self.commit_paths(&[path], &format!("vault: update folder {}", updated.name))?;
        Ok(serde_json::to_value(&updated)?)
    }

    fn tool_folder_delete(&self, args: &Value) -> Result<Value, McpError> {
        self.policy().require_write()?;
        let catalog = self.load_catalog()?;
        let id = resolve_id_arg(args, &["id", "folder_id"])?;
        let folder = catalog
            .folders
            .iter()
            .find(|folder| folder.id == id)
            .cloned()
            .ok_or_else(|| McpError::Tool(format!("folder not found: {id}")))?;
        self.require_folder_write_scope(Some(&folder))?;
        if catalog
            .folders
            .iter()
            .any(|other| other.parent_id == Some(id))
        {
            return Err(McpError::Tool(
                "folder has child folders; move or delete them first".to_owned(),
            ));
        }
        if catalog
            .connections
            .iter()
            .any(|connection| connection.folder_id == Some(id))
        {
            return Err(McpError::Tool(
                "folder still contains connections; move or delete them first".to_owned(),
            ));
        }
        let deleted_path = self.repository().delete_folder(id)?;
        if let Some(path) = deleted_path {
            self.commit_paths(&[path], &format!("vault: remove folder {}", folder.name))?;
        }
        Ok(json!({ "deleted": true, "id": id, "name": folder.name }))
    }

    fn tool_connection_list(&self, args: &Value) -> Result<Value, McpError> {
        let catalog = self.load_catalog()?;
        let folder_filter = match args.get("folder_id").or_else(|| args.get("folder")) {
            None | Some(Value::Null) => None,
            Some(Value::String(raw)) if raw.trim().is_empty() => None,
            Some(Value::String(raw)) => Some(resolve_folder_id(&catalog, raw)?),
            Some(_) => {
                return Err(McpError::InvalidParams(
                    "argument 'folder_id' must be a folder UUID/name".to_owned(),
                ));
            }
        };
        let tag_filter = arg_opt_str(args, "tag")?.map(str::to_ascii_lowercase);
        let protocol_filter = arg_opt_str(args, "protocol")?.map(parse_protocol_for_filter);
        let host_contains = arg_opt_str(args, "host_contains")?.map(str::to_ascii_lowercase);
        let tier_filter = arg_opt_str(args, "security_tier")?.map(str::to_ascii_lowercase);
        let query = arg_opt_str(args, "query")?.map(str::to_ascii_lowercase);

        let mut connections = Vec::new();
        for connection in &catalog.connections {
            let folder_name = self.folder_name_for(&catalog, connection);
            if self
                .policy()
                .check_connection_scope(connection, folder_name.as_deref())
                .is_err()
            {
                continue;
            }
            if let Some(folder_id) = folder_filter
                && connection.folder_id != Some(folder_id)
            {
                continue;
            }
            if let Some(tag) = &tag_filter
                && !connection
                    .tags
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(tag))
            {
                continue;
            }
            if let Some(protocol) = &protocol_filter
                && &crate::protocol_label(&connection.protocol) != protocol
            {
                continue;
            }
            if let Some(host) = &host_contains
                && !connection.host.to_ascii_lowercase().contains(host)
            {
                continue;
            }
            if let Some(tier) = &tier_filter
                && connection
                    .extra
                    .get("ssh_security_tier")
                    .and_then(Value::as_str)
                    .is_none_or(|candidate| !candidate.eq_ignore_ascii_case(tier))
            {
                continue;
            }
            if let Some(query) = &query {
                let haystack = format!(
                    "{} {} {} {} {}",
                    connection.id,
                    connection.name,
                    connection.host,
                    connection.username.as_deref().unwrap_or_default(),
                    connection.tags.join(" ")
                )
                .to_ascii_lowercase();
                if !haystack.contains(query) {
                    continue;
                }
            }
            connections.push(connection_to_json(self, &catalog, connection)?);
        }
        Ok(json!({ "connections": connections, "count": connections.len() }))
    }

    fn tool_connection_get(&self, args: &Value) -> Result<Value, McpError> {
        let catalog = self.load_catalog()?;
        let connection = resolve_connection_arg(&catalog, args)?;
        self.require_connection_scope(&catalog, connection)?;
        connection_to_json(self, &catalog, connection)
    }

    fn tool_connection_add(&self, args: &Value) -> Result<Value, McpError> {
        self.policy().require_write()?;
        let catalog = self.load_catalog()?;
        let connection = parse_connection_input(self, &catalog, args, None)?;
        self.require_new_connection_scope(&catalog, &connection)?;
        let name = connection.name.clone();
        let path = self.save_connection(&connection)?;
        self.commit_paths(&[path], &format!("vault: add {name}"))?;
        connection_to_json(self, &catalog, &connection)
    }

    fn tool_connection_bulk_add(&self, args: &Value) -> Result<Value, McpError> {
        self.policy().require_write()?;
        if !self.policy().allowed_connections.is_empty() {
            return Err(McpError::PolicyDenied(
                "new connections are not allowed while an explicit connection allowlist is configured"
                    .to_owned(),
            ));
        }
        let catalog = self.load_catalog()?;
        let items = args
            .get("connections")
            .or_else(|| args.get("items"))
            .and_then(Value::as_array)
            .ok_or_else(|| {
                McpError::InvalidParams("missing array argument 'connections'".to_owned())
            })?;
        let mut results = Vec::with_capacity(items.len());
        let mut paths = Vec::new();
        let mut created = 0_usize;
        let mut failed = 0_usize;
        for (index, item) in items.iter().enumerate() {
            let name_hint = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            match parse_connection_input(self, &catalog, item, None).and_then(|connection| {
                self.require_new_connection_scope(&catalog, &connection)?;
                Ok(connection)
            }) {
                Ok(connection) => match self.save_connection(&connection) {
                    Ok(path) => {
                        paths.push(path);
                        created += 1;
                        results.push(json!({
                            "index": index,
                            "name": connection.name,
                            "status": "created",
                            "id": connection.id,
                        }));
                    }
                    Err(error) => {
                        failed += 1;
                        results.push(json!({
                            "index": index,
                            "name": name_hint,
                            "status": "error",
                            "error": error.to_string(),
                        }));
                    }
                },
                Err(error) => {
                    failed += 1;
                    results.push(json!({
                        "index": index,
                        "name": name_hint,
                        "status": "error",
                        "error": error.to_string(),
                    }));
                }
            }
        }
        if !paths.is_empty() {
            self.commit_paths(&paths, &format!("vault: add {created} connection(s)"))?;
        }
        Ok(json!({
            "created": created,
            "failed": failed,
            "results": results
        }))
    }

    fn tool_connection_update(&self, args: &Value) -> Result<Value, McpError> {
        self.policy().require_write()?;
        let catalog = self.load_catalog()?;
        let id = resolve_id_arg(args, &["id", "connection_id"])?;
        let existing = catalog
            .connections
            .iter()
            .find(|connection| connection.id == id)
            .cloned()
            .ok_or_else(|| McpError::Tool(format!("connection not found: {id}")))?;
        self.require_connection_scope(&catalog, &existing)?;
        let updated = parse_connection_input(self, &catalog, args, Some(existing))?;
        self.require_connection_scope(&catalog, &updated)?;
        let name = updated.name.clone();
        let path = self.save_connection(&updated)?;
        self.commit_paths(&[path], &format!("vault: update {name}"))?;
        connection_to_json(self, &catalog, &updated)
    }

    fn tool_connection_move(&self, args: &Value) -> Result<Value, McpError> {
        self.policy().require_write()?;
        let catalog = self.load_catalog()?;
        let ids = parse_id_list(args, &catalog)?;
        if ids.is_empty() {
            return Err(McpError::InvalidParams(
                "missing connection id(s) to move".to_owned(),
            ));
        }
        let folder_id = if args.get("folder_id").is_some() || args.get("folder").is_some() {
            let raw_value = args.get("folder_id").or_else(|| args.get("folder"));
            match raw_value {
                Some(Value::Null) => None,
                Some(Value::String(raw)) if raw.trim().is_empty() => None,
                Some(Value::String(raw)) => Some(resolve_folder_id(&catalog, raw)?),
                _ => {
                    return Err(McpError::InvalidParams(
                        "argument 'folder_id' must be a folder UUID/name, empty string, or null"
                            .to_owned(),
                    ));
                }
            }
        } else {
            return Err(McpError::InvalidParams(
                "missing 'folder_id' (use null for vault root)".to_owned(),
            ));
        };
        let mut updated_connections = Vec::with_capacity(ids.len());
        for id in &ids {
            let connection = catalog
                .connections
                .iter()
                .find(|connection| connection.id == *id)
                .ok_or_else(|| McpError::Tool(format!("connection not found: {id}")))?;
            self.require_connection_scope(&catalog, connection)?;
            let mut updated = connection.clone();
            updated.folder_id = folder_id;
            self.require_connection_scope(&catalog, &updated)?;
            updated_connections.push(updated);
        }
        let mut paths = Vec::with_capacity(updated_connections.len());
        let mut moved = Vec::with_capacity(updated_connections.len());
        for updated in updated_connections {
            paths.push(self.save_connection(&updated)?);
            moved.push(updated.id);
        }
        self.commit_paths(
            &paths,
            &format!("vault: move {} connection(s)", moved.len()),
        )?;
        Ok(json!({ "moved": moved.len(), "ids": moved, "folder_id": folder_id }))
    }

    fn tool_connection_delete(&self, args: &Value) -> Result<Value, McpError> {
        self.policy().require_write()?;
        let catalog = self.load_catalog()?;
        let ids = parse_id_list(args, &catalog)?;
        if ids.is_empty() {
            return Err(McpError::InvalidParams(
                "missing connection id(s) to delete".to_owned(),
            ));
        }
        let mut targets = Vec::with_capacity(ids.len());
        for id in &ids {
            let connection = catalog
                .connections
                .iter()
                .find(|connection| connection.id == *id)
                .ok_or_else(|| McpError::Tool(format!("connection not found: {id}")))?;
            self.require_connection_scope(&catalog, connection)?;
            targets.push(connection.id);
        }
        let mut paths = Vec::new();
        let mut deleted = Vec::new();
        for id in targets {
            if let Some(path) = self.repository().delete_connection(id)? {
                paths.push(path);
            }
            deleted.push(id);
        }
        self.remove_overlay_connection_overrides(&deleted);
        if !paths.is_empty() {
            self.commit_paths(
                &paths,
                &format!("vault: remove {} connection(s)", deleted.len()),
            )?;
        }
        Ok(json!({ "deleted": deleted.len(), "ids": deleted }))
    }

    fn remove_overlay_connection_overrides(&self, ids: &[Uuid]) {
        let Ok(store) = OverlayStore::default_xdg() else {
            return;
        };
        let Ok(Some(mut overlay)) = store.load_for_vault(self.vault_id(), self.vault_root()) else {
            return;
        };
        let mut changed = false;
        for id in ids {
            changed |= overlay.connection_overrides.remove(id).is_some();
        }
        if changed {
            let _ = store.save(self.vault_root(), &overlay);
        }
    }

    fn tool_catalog_sort(&self, args: &Value) -> Result<Value, McpError> {
        let strategy = arg_str(args, "strategy")?.trim().to_ascii_lowercase();
        if !matches!(
            strategy.as_str(),
            "by_tier" | "by_protocol" | "by_subnet_24" | "by_tag" | "by_domain"
        ) {
            return Err(McpError::InvalidParams(format!(
                "invalid strategy '{strategy}' (expected by_tier, by_protocol, by_subnet_24, by_tag, or by_domain)"
            )));
        }
        let dry_run = arg_opt_bool(args, "dry_run", false)?;
        if !dry_run {
            self.policy().require_write()?;
        }
        let catalog = self.load_catalog()?;
        let mut connections: Vec<&ConnectionEntry> = catalog
            .connections
            .iter()
            .filter(|connection| {
                let folder_name = self.folder_name_for(&catalog, connection);
                self.policy()
                    .check_connection_scope(connection, folder_name.as_deref())
                    .is_ok()
            })
            .collect();
        connections.sort_by(|left, right| {
            sort_key(left, &strategy)
                .cmp(&sort_key(right, &strategy))
                .then_with(|| {
                    left.name
                        .to_ascii_lowercase()
                        .cmp(&right.name.to_ascii_lowercase())
                })
                .then_with(|| left.id.cmp(&right.id))
        });
        let order: Vec<Value> = connections
            .iter()
            .enumerate()
            .map(|(index, connection)| {
                json!({
                    "sort_order": index,
                    "id": connection.id,
                    "name": connection.name,
                    "protocol": crate::protocol_label(&connection.protocol),
                    "host": connection.host,
                    "tags": connection.tags,
                })
            })
            .collect();
        let mut committed = false;
        let mut updated = 0_usize;
        if !dry_run {
            let mut paths = Vec::new();
            for (index, connection) in connections.iter().enumerate() {
                let current = connection.extra.get("sort_order").and_then(Value::as_i64);
                if current == Some(index as i64) {
                    continue;
                }
                let mut next = (*connection).clone();
                next.extra
                    .insert("sort_order".to_owned(), json!(index as i64));
                paths.push(self.save_connection(&next)?);
                updated += 1;
            }
            if !paths.is_empty() {
                self.commit_paths(&paths, &format!("vault: sort connections by {strategy}"))?;
                committed = true;
            }
        }
        Ok(json!({
            "strategy": strategy,
            "dry_run": dry_run,
            "updated": updated,
            "committed": committed,
            "count": order.len(),
            "order": order
        }))
    }
}

fn parse_protocol_for_filter(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn connection_to_json(
    server: &McpServer,
    catalog: &VaultCatalog,
    connection: &ConnectionEntry,
) -> Result<Value, McpError> {
    let mut value = serde_json::to_value(connection)?;
    if let Some(object) = value.as_object_mut() {
        object.insert(
            "folder_name".to_owned(),
            match server.folder_name_for(catalog, connection) {
                Some(name) => json!(name),
                None => Value::Null,
            },
        );
        object.insert(
            "resolved_host".to_owned(),
            match server.layers_for(catalog, connection) {
                Ok(layers) => pylora_core::resolve_template(&connection.host, &layers)
                    .map_or(Value::Null, |host| json!(host)),
                Err(_) => Value::Null,
            },
        );
    }
    Ok(value)
}

pub(crate) fn resolve_connection_arg<'a>(
    catalog: &'a VaultCatalog,
    args: &Value,
) -> Result<&'a ConnectionEntry, McpError> {
    let raw = ["connection_id", "id", "query", "name"]
        .iter()
        .find_map(|key| args.get(*key).and_then(Value::as_str))
        .ok_or_else(|| {
            McpError::InvalidParams(
                "missing connection selector (connection_id, id, query, or name)".to_owned(),
            )
        })?;
    resolve_connection_query(catalog, raw)
}

pub(crate) fn resolve_connection_query<'a>(
    catalog: &'a VaultCatalog,
    query: &str,
) -> Result<&'a ConnectionEntry, McpError> {
    let query = query.trim();
    if let Ok(id) = Uuid::parse_str(query) {
        return catalog
            .connections
            .iter()
            .find(|connection| connection.id == id)
            .ok_or_else(|| McpError::Tool(format!("no connection with id '{query}'")));
    }
    if let Some(connection) = catalog
        .connections
        .iter()
        .find(|connection| connection.name.eq_ignore_ascii_case(query))
    {
        return Ok(connection);
    }
    let hosts: Vec<&ConnectionEntry> = catalog
        .connections
        .iter()
        .filter(|connection| connection.host.eq_ignore_ascii_case(query))
        .collect();
    match hosts.as_slice() {
        [only] => Ok(*only),
        [] => Err(McpError::Tool(format!(
            "no connection matches '{query}' (expected a UUID, name, or host)"
        ))),
        many => {
            let names: Vec<&str> = many
                .iter()
                .map(|connection| connection.name.as_str())
                .collect();
            Err(McpError::Tool(format!(
                "'{query}' matches {} connections: {}",
                many.len(),
                names.join(", ")
            )))
        }
    }
}

pub(crate) fn resolve_folder_id(catalog: &VaultCatalog, raw: &str) -> Result<Uuid, McpError> {
    let raw = raw.trim();
    if let Ok(id) = Uuid::parse_str(raw) {
        if catalog.folders.iter().any(|folder| folder.id == id) {
            return Ok(id);
        }
        return Err(McpError::Tool(format!("folder not found: {raw}")));
    }
    let matches: Vec<&FolderEntry> = catalog
        .folders
        .iter()
        .filter(|folder| folder.name.eq_ignore_ascii_case(raw))
        .collect();
    match matches.as_slice() {
        [folder] => Ok(folder.id),
        [] => Err(McpError::Tool(format!("folder not found: '{raw}'"))),
        many => Err(McpError::Tool(format!(
            "'{raw}' matches {} folders; use a folder UUID",
            many.len()
        ))),
    }
}

fn resolve_id_arg(args: &Value, keys: &[&str]) -> Result<Uuid, McpError> {
    let raw = keys
        .iter()
        .find_map(|key| args.get(*key).and_then(Value::as_str))
        .ok_or_else(|| {
            McpError::InvalidParams(format!("missing required argument '{}'", keys[0]))
        })?;
    Uuid::parse_str(raw.trim())
        .map_err(|_| McpError::InvalidParams(format!("invalid UUID '{raw}'")))
}

fn parse_id_list(args: &Value, catalog: &VaultCatalog) -> Result<Vec<Uuid>, McpError> {
    let mut ids = Vec::new();
    if let Some(items) = args
        .get("ids")
        .or_else(|| args.get("connection_ids"))
        .and_then(Value::as_array)
    {
        for item in items {
            let raw = item.as_str().ok_or_else(|| {
                McpError::InvalidParams("id list must contain strings".to_owned())
            })?;
            let connection = resolve_connection_query(catalog, raw)?;
            ids.push(connection.id);
        }
    } else if let Some(raw) = args
        .get("id")
        .or_else(|| args.get("connection_id"))
        .and_then(Value::as_str)
    {
        let connection = resolve_connection_query(catalog, raw)?;
        ids.push(connection.id);
    }
    if let Some(raw_list) = arg_string_list(args, "connections")? {
        for raw in raw_list {
            let connection = resolve_connection_query(catalog, &raw)?;
            ids.push(connection.id);
        }
    }
    let mut seen = BTreeSet::new();
    ids.retain(|id| seen.insert(*id));
    Ok(ids)
}

fn normalize_folder_name(
    raw: &str,
    folders: &[FolderEntry],
    ignore_id: Option<Uuid>,
) -> Result<String, McpError> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(McpError::Tool("Folder name must not be empty".to_owned()));
    }
    if name.chars().any(char::is_control) {
        return Err(McpError::Tool(
            "Folder name must not contain control characters".to_owned(),
        ));
    }
    if folders
        .iter()
        .any(|folder| Some(folder.id) != ignore_id && folder.name.eq_ignore_ascii_case(name))
    {
        return Err(McpError::Tool(format!(
            "a folder named '{name}' already exists"
        )));
    }
    Ok(name.to_owned())
}

fn parse_defaults(value: Option<&Value>) -> Result<BTreeMap<String, String>, McpError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(BTreeMap::new());
    };
    let object = value.as_object().ok_or_else(|| {
        McpError::InvalidParams("argument 'defaults' must be an object of strings".to_owned())
    })?;
    let mut defaults = BTreeMap::new();
    for (key, value) in object {
        let text = value.as_str().ok_or_else(|| {
            McpError::InvalidParams("folder defaults must map strings to strings".to_owned())
        })?;
        if key.trim().is_empty() || key.chars().any(char::is_control) || text.contains('\0') {
            return Err(McpError::InvalidParams(
                "invalid folder default variable".to_owned(),
            ));
        }
        // Zero plaintext secrets in Git: reject secret-bearing variable names
        // unless their value is a valid secret reference URI.
        if pylora_core::SecretRef::parse(text).is_err() {
            pylora_core::validate_identity_custom_field(
                key,
                &pylora_core::FieldValue::Text(text.to_owned()),
            )
            .map_err(|error| McpError::Tool(format!("Invalid folder default '{key}': {error}")))?;
        }
        defaults.insert(key.clone(), text.to_owned());
    }
    Ok(defaults)
}

fn folder_path(folders: &[FolderEntry], folder_id: Uuid) -> String {
    let mut parts = Vec::new();
    let mut cursor = Some(folder_id);
    let mut seen = BTreeSet::new();
    while let Some(id) = cursor {
        if !seen.insert(id) {
            break;
        }
        let Some(folder) = folders.iter().find(|folder| folder.id == id) else {
            break;
        };
        parts.push(folder.name.clone());
        cursor = folder.parent_id;
    }
    parts.reverse();
    parts.join("/")
}

fn parse_connection_input(
    server: &McpServer,
    catalog: &VaultCatalog,
    spec: &Value,
    existing: Option<ConnectionEntry>,
) -> Result<ConnectionEntry, McpError> {
    let object = spec
        .as_object()
        .ok_or_else(|| McpError::InvalidParams("connection spec must be an object".to_owned()))?;
    let is_create = existing.is_none();
    let mut connection = existing.unwrap_or_else(|| ConnectionEntry {
        id: Uuid::new_v4(),
        name: String::new(),
        folder_id: None,
        protocol: ProtocolKind::Ssh,
        host: String::new(),
        port: None,
        username: None,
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
    });

    if is_create {
        connection.name = arg_str(spec, "name")?.trim().to_owned();
        let protocol_raw = arg_str(spec, "protocol")?;
        connection.protocol = crate::parse_protocol(protocol_raw)?;
        connection.host = arg_str(spec, "host")?.trim().to_owned();
        if let Some(port) = parse_port_field(object.get("port"))? {
            connection.port = Some(port);
        }
    } else {
        if let Some(value) = object.get("name") {
            connection.name = value
                .as_str()
                .ok_or_else(|| McpError::InvalidParams("name must be a string".to_owned()))?
                .trim()
                .to_owned();
        }
        if let Some(value) = object.get("protocol") {
            let raw = value
                .as_str()
                .ok_or_else(|| McpError::InvalidParams("protocol must be a string".to_owned()))?;
            connection.protocol = crate::parse_protocol(raw)?;
        }
        if let Some(value) = object.get("host") {
            connection.host = value
                .as_str()
                .ok_or_else(|| McpError::InvalidParams("host must be a string".to_owned()))?
                .trim()
                .to_owned();
        }
        if object.contains_key("port") {
            connection.port = parse_port_field(object.get("port"))?;
        }
    }

    if let Some(value) = object.get("username") {
        connection.username = parse_optional_trimmed_string(value, "username")?;
    }
    if object.contains_key("folder_id") || object.contains_key("folder") {
        let value = object.get("folder_id").or_else(|| object.get("folder"));
        connection.folder_id = match value {
            None | Some(Value::Null) => None,
            Some(Value::String(raw)) if raw.trim().is_empty() => None,
            Some(Value::String(raw)) => Some(resolve_folder_id(catalog, raw)?),
            Some(_) => {
                return Err(McpError::InvalidParams(
                    "folder_id must be a folder UUID/name or null".to_owned(),
                ));
            }
        };
    }
    if object.contains_key("secret_ref") {
        connection.secret_ref = match object.get("secret_ref") {
            None | Some(Value::Null) => None,
            Some(Value::String(raw)) if raw.trim().is_empty() => None,
            Some(Value::String(raw)) => {
                Some(SecretRef::parse(raw.trim()).map_err(|error| {
                    McpError::Tool(format!("Invalid secret reference: {error}"))
                })?)
            }
            Some(_) => {
                return Err(McpError::InvalidParams(
                    "secret_ref must be a secret reference URI string or null".to_owned(),
                ));
            }
        };
    }
    if let Some(value) = object.get("jump_host") {
        connection.jump_host = parse_optional_trimmed_string(value, "jump_host")?;
    }
    if let Some(value) = object.get("identity_file") {
        connection.identity_file = parse_optional_trimmed_string(value, "identity_file")?;
    }
    if let Some(value) = object.get("auth_method") {
        connection.auth_method = match value {
            Value::Null => None,
            Value::String(raw) if raw.trim().is_empty() => None,
            Value::String(raw) => Some(parse_auth_method(raw)?),
            _ => {
                return Err(McpError::InvalidParams(
                    "auth_method must be a string or null".to_owned(),
                ));
            }
        };
    }
    if let Some(value) = object.get("identity_id") {
        connection.identity_id = match value {
            Value::Null => None,
            Value::String(raw) if raw.trim().is_empty() => None,
            Value::String(raw) => Some(Uuid::parse_str(raw.trim()).map_err(|_| {
                McpError::InvalidParams(format!("invalid identity_id UUID '{raw}'"))
            })?),
            _ => {
                return Err(McpError::InvalidParams(
                    "identity_id must be a UUID string or null".to_owned(),
                ));
            }
        };
    }
    if object.contains_key("tags") {
        let tags = arg_string_list(spec, "tags")?.unwrap_or_default();
        connection.tags = normalize_tags(&tags);
    }
    if let Some(value) = object.get("logging_enabled") {
        connection.logging_enabled = value.as_bool().ok_or_else(|| {
            McpError::InvalidParams("logging_enabled must be a boolean".to_owned())
        })?;
    }
    if object.contains_key("serial") {
        connection.serial = match object.get("serial") {
            None | Some(Value::Null) => None,
            Some(value) => Some(
                serde_json::from_value::<SerialConfig>(value.clone()).map_err(|error| {
                    McpError::InvalidParams(format!("invalid serial config: {error}"))
                })?,
            ),
        };
    }
    if let Some(value) = object.get("rdp_client") {
        connection.rdp_client = match value {
            Value::Null => None,
            Value::String(raw) if raw.trim().is_empty() => None,
            Value::String(raw) => Some(parse_rdp_client(raw)?),
            _ => {
                return Err(McpError::InvalidParams(
                    "rdp_client must be a string or null".to_owned(),
                ));
            }
        };
    }
    if let Some(value) = object.get("proxy_command") {
        connection.proxy_command = parse_optional_trimmed_string(value, "proxy_command")?;
    }
    if let Some(value) = object.get("init_script") {
        connection.init_script = parse_optional_trimmed_string(value, "init_script")?;
    }
    if object.contains_key("custom_command") {
        connection.custom_command = match object.get("custom_command") {
            None | Some(Value::Null) => None,
            Some(Value::Array(items)) => {
                let mut argv = Vec::with_capacity(items.len());
                for item in items {
                    let arg = item.as_str().ok_or_else(|| {
                        McpError::InvalidParams(
                            "custom_command must be an array of strings".to_owned(),
                        )
                    })?;
                    if arg.contains('\0') {
                        return Err(McpError::InvalidParams(
                            "custom_command must not contain NUL bytes".to_owned(),
                        ));
                    }
                    argv.push(arg.to_owned());
                }
                Some(argv)
            }
            Some(_) => {
                return Err(McpError::InvalidParams(
                    "custom_command must be an array of strings or null".to_owned(),
                ));
            }
        };
    }
    if let Some(value) = object.get("extra") {
        let extra = value
            .as_object()
            .ok_or_else(|| McpError::InvalidParams("extra must be an object".to_owned()))?;
        for (key, value) in extra {
            if let Some(text) = value.as_str()
                && pylora_core::SecretRef::parse(text).is_err()
            {
                pylora_core::validate_identity_custom_field(
                    key,
                    &pylora_core::FieldValue::Text(text.to_owned()),
                )
                .map_err(|error| {
                    McpError::Tool(format!("Invalid connection extra field '{key}': {error}"))
                })?;
            }
            connection.extra.insert(key.clone(), value.clone());
        }
    }

    validate_connection(server, catalog, &connection)?;
    Ok(connection)
}

fn parse_port_field(value: Option<&Value>) -> Result<Option<u16>, McpError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => {
            let port = number.as_u64().ok_or_else(|| {
                McpError::InvalidParams("port must be an integer in 1..=65535".to_owned())
            })?;
            let port = u16::try_from(port)
                .map_err(|_| McpError::InvalidParams("port must be in 1..=65535".to_owned()))?;
            Ok(Some(port))
        }
        Some(Value::String(raw)) => {
            let raw = raw.trim();
            if raw.is_empty() {
                return Ok(None);
            }
            let port = raw.parse::<u16>().map_err(|_| {
                McpError::InvalidParams(format!("port '{raw}' is not a valid TCP port"))
            })?;
            Ok(Some(port))
        }
        Some(_) => Err(McpError::InvalidParams(
            "port must be an integer, numeric string, or null".to_owned(),
        )),
    }
}

fn parse_optional_trimmed_string(value: &Value, field: &str) -> Result<Option<String>, McpError> {
    match value {
        Value::Null => Ok(None),
        Value::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                if trimmed.chars().any(char::is_control) {
                    return Err(McpError::Tool(format!(
                        "{field} must not contain control characters"
                    )));
                }
                Ok(Some(trimmed.to_owned()))
            }
        }
        _ => Err(McpError::InvalidParams(format!(
            "{field} must be a string or null"
        ))),
    }
}

fn parse_auth_method(raw: &str) -> Result<AuthMethod, McpError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ssh-agent" | "ssh_agent" | "agent" => Ok(AuthMethod::SshAgent),
        "ssh-key" | "ssh_key" | "key" => Ok(AuthMethod::SshKey),
        "password" => Ok(AuthMethod::Password),
        "shared-identity" | "shared_identity" | "identity" => Ok(AuthMethod::SharedIdentity),
        other => Err(McpError::InvalidParams(format!(
            "invalid auth_method '{other}' (expected ssh-agent, ssh-key, password, or shared-identity)"
        ))),
    }
}

fn parse_rdp_client(raw: &str) -> Result<RdpClientKind, McpError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(RdpClientKind::Auto),
        "freerdp" | "free-rdp" => Ok(RdpClientKind::FreeRdp),
        "mstsc" => Ok(RdpClientKind::Mstsc),
        "remmina" => Ok(RdpClientKind::Remmina),
        "windowsapp" | "windows-app" => Ok(RdpClientKind::WindowsApp),
        other => Err(McpError::InvalidParams(format!(
            "invalid rdp_client '{other}' (expected auto, freerdp, mstsc, remmina, or windowsapp)"
        ))),
    }
}

fn normalize_tags(tags: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::new();
    for tag in tags {
        let tag = tag.trim();
        if tag.is_empty() || tag.chars().any(char::is_control) {
            continue;
        }
        if seen.insert(tag.to_ascii_lowercase()) {
            normalized.push(tag.to_owned());
        }
    }
    normalized.sort();
    normalized
}

fn validate_connection(
    _server: &McpServer,
    catalog: &VaultCatalog,
    connection: &ConnectionEntry,
) -> Result<(), McpError> {
    if connection.name.is_empty() {
        return Err(McpError::Tool("Name must not be empty".to_owned()));
    }
    if connection.name.chars().any(char::is_control) {
        return Err(McpError::Tool(
            "Name must not contain control characters".to_owned(),
        ));
    }
    if connection.host.is_empty() {
        return Err(McpError::Tool("Host must not be empty".to_owned()));
    }
    if connection.protocol != ProtocolKind::Serial && !connection.host.contains("{{") {
        validate_hostname(&connection.host)
            .map_err(|error| McpError::Tool(format!("Invalid host: {error}")))?;
    }
    if let Some(port) = connection.port
        && port == 0
        && connection.protocol != ProtocolKind::Serial
    {
        return Err(McpError::Tool(
            "Port must be between 1 and 65535".to_owned(),
        ));
    }
    if let Some(username) = &connection.username
        && !username.contains("{{")
    {
        validate_username(username)
            .map_err(|error| McpError::Tool(format!("Invalid username: {error}")))?;
    }
    if let Some(jump) = &connection.jump_host
        && !jump.contains("{{")
    {
        validate_jump_host(jump)
            .map_err(|error| McpError::Tool(format!("Invalid jump host: {error}")))?;
    }
    if let Some(identity_file) = &connection.identity_file {
        validate_identity_file(identity_file)
            .map_err(|error| McpError::Tool(format!("Invalid identity file: {error}")))?;
    }
    if connection.auth_method == Some(AuthMethod::SharedIdentity)
        && connection.identity_id.is_none()
    {
        return Err(McpError::Tool(
            "Shared-identity connections require identity_id".to_owned(),
        ));
    }
    if let Some(folder_id) = connection.folder_id
        && !catalog.folders.iter().any(|folder| folder.id == folder_id)
    {
        return Err(McpError::Tool("folder not found".to_owned()));
    }
    if let Some(identity_id) = connection.identity_id
        && !catalog
            .identities
            .iter()
            .any(|identity| identity.id == identity_id)
    {
        return Err(McpError::Tool(format!("identity not found: {identity_id}")));
    }
    match connection.protocol {
        ProtocolKind::Serial => {
            let serial = connection.serial.as_ref().ok_or_else(|| {
                McpError::Tool("Serial connections require serial settings".to_owned())
            })?;
            validate_serial_config(serial)
                .map_err(|error| McpError::Tool(format!("Invalid serial config: {error}")))?;
            validate_serial_device(&serial.device)
                .map_err(|error| McpError::Tool(format!("Invalid serial device: {error}")))?;
        }
        ProtocolKind::Custom(_) => {
            let Some(argv) = connection.custom_command.as_ref() else {
                return Err(McpError::Tool(
                    "Custom protocol connections require custom_command argv".to_owned(),
                ));
            };
            if argv.is_empty() || argv.first().is_none_or(String::is_empty) {
                return Err(McpError::Tool(
                    "custom_command argv must start with a non-empty program".to_owned(),
                ));
            }
        }
        _ => {
            if let Some(serial) = &connection.serial {
                validate_serial_config(serial)
                    .map_err(|error| McpError::Tool(format!("Invalid serial config: {error}")))?;
            }
        }
    }
    Ok(())
}

fn sort_key(connection: &ConnectionEntry, strategy: &str) -> (String, String) {
    match strategy {
        "by_tier" => {
            let tier = connection
                .extra
                .get("ssh_security_tier")
                .and_then(Value::as_str)
                .unwrap_or("Unknown");
            let rank = match tier.to_ascii_lowercase().as_str() {
                "postquantum" => "0",
                "modern" => "1",
                "compat" => "2",
                "legacy" => "3",
                "ancientlegacy" => "4",
                _ => "5",
            };
            (rank.to_owned(), String::new())
        }
        "by_protocol" => (
            crate::protocol_label(&connection.protocol),
            connection.host.to_ascii_lowercase(),
        ),
        "by_subnet_24" => {
            let host = connection.host.as_str();
            if let Ok(ip) = host.parse::<Ipv4Addr>() {
                let octets = ip.octets();
                (
                    "0".to_owned(),
                    format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2]),
                )
            } else {
                ("1".to_owned(), host.to_ascii_lowercase())
            }
        }
        "by_tag" => (
            connection
                .tags
                .iter()
                .map(|tag| tag.to_ascii_lowercase())
                .min()
                .unwrap_or_default(),
            connection.host.to_ascii_lowercase(),
        ),
        "by_domain" => {
            let host = connection.host.to_ascii_lowercase();
            let labels: Vec<&str> = host.split('.').filter(|label| !label.is_empty()).collect();
            let domain = match labels.len() {
                0 => String::new(),
                1 => labels[0].to_owned(),
                count => format!("{}.{}", labels[count - 2], labels[count - 1]),
            };
            (domain, host)
        }
        _ => (String::new(), String::new()),
    }
}
