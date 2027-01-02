//! SSH config / serial discovery and SSH algorithm probing tools.

use pylora_core::Uuid;
use serde_json::{Value, json};

use pylora_core::{ConnectionEntry, DeviceDiscovery, ProtocolKind, resolve_template};
use pylora_launcher::{SshConfigDiscovery, discover_serial_ports, probe_ssh_algorithms};

use crate::catalog::{resolve_connection_arg, resolve_connection_query, resolve_folder_id};
use crate::{McpError, McpServer, arg_opt_bool, arg_opt_str, arg_opt_u64};
use pylora_launcher::ssh_probe::apply_profile_to_extra;

impl McpServer {
    pub(crate) fn dispatch_probe(&mut self, name: &str, args: &Value) -> Result<Value, McpError> {
        match name {
            "discover_ssh_config" => self.tool_discover_ssh_config(args),
            "discover_serial" => self.tool_discover_serial(args),
            "ssh_probe" => self.tool_ssh_probe(args),
            "ssh_probe_bulk" => self.tool_ssh_probe_bulk(args),
            other => Err(McpError::InvalidParams(format!("unknown tool '{other}'"))),
        }
    }

    fn tool_discover_ssh_config(&self, args: &Value) -> Result<Value, McpError> {
        let devices = match arg_opt_str(args, "path")? {
            Some(path) if !path.trim().is_empty() => {
                let candidate = validate_ssh_config_path(std::path::Path::new(path.trim()))?;
                SshConfigDiscovery::discover_from_path(&candidate)?
            }
            _ => SshConfigDiscovery::default().discover()?,
        };
        let entries: Vec<Value> = devices
            .into_iter()
            .map(|device| {
                json!({
                    "id": device.id,
                    "label": device.label,
                    "protocol": crate::protocol_label(&device.protocol),
                    "endpoint": device.endpoint,
                    "source": device.source,
                })
            })
            .collect();
        Ok(json!({ "count": entries.len(), "devices": entries }))
    }

    fn tool_discover_serial(&self, args: &Value) -> Result<Value, McpError> {
        let include_inactive = arg_opt_bool(args, "include_inactive", false)?;
        let ports = discover_serial_ports(include_inactive);
        let entries: Vec<Value> = ports
            .into_iter()
            .map(|port| serde_json::to_value(port).unwrap_or(Value::Null))
            .collect();
        Ok(json!({ "count": entries.len(), "ports": entries }))
    }

    fn tool_ssh_probe(&mut self, args: &Value) -> Result<Value, McpError> {
        self.policy().require_ssh()?;
        let persist = arg_opt_bool(args, "persist", false)?;
        if persist {
            self.policy().require_write()?;
        }
        let (host, port, connection) = if let Some(host) = arg_opt_str(args, "host")?
            && !host.trim().is_empty()
        {
            if self.policy().has_scope_allowlist() {
                return Err(McpError::PolicyDenied(
                    "raw host probes are not allowed while --allow-tag/--allow-folder scope allowlists are configured"
                        .to_owned(),
                ));
            }
            let port = arg_opt_u64(args, "port")?
                .map(|value| {
                    u16::try_from(value).map_err(|_| {
                        McpError::InvalidParams("port must be in 1..=65535".to_owned())
                    })
                })
                .transpose()?;
            (host.trim().to_owned(), port, None)
        } else {
            let catalog = self.load_catalog()?;
            let connection = resolve_connection_arg(&catalog, args)?.clone();
            if connection.protocol != ProtocolKind::Ssh {
                return Err(McpError::Tool(format!(
                    "connection '{}' is not an SSH connection",
                    connection.name
                )));
            }
            let folder_name = self.folder_name_for(&catalog, &connection);
            self.policy()
                .check_connection_scope(&connection, folder_name.as_deref())?;
            let layers = self.layers_for(&catalog, &connection)?;
            let resolved_host = resolve_template(&connection.host, &layers)
                .map_err(|error| McpError::Tool(format!("cannot resolve host: {error}")))?;
            let port = match connection.port {
                Some(0) => {
                    return Err(McpError::Tool(
                        "SSH connection port must be between 1 and 65535".to_owned(),
                    ));
                }
                other => other,
            };
            (resolved_host, port, Some(connection))
        };

        let probe = probe_ssh_algorithms(&host, port)?;
        let mut persisted = false;
        let mut connection_id = None;
        if persist {
            let mut connection = connection.ok_or_else(|| {
                McpError::InvalidParams(
                    "persist=true requires probing a vault connection, not a raw host".to_owned(),
                )
            })?;
            apply_profile_to_extra(&mut connection.extra, &probe.profile);
            let tier_tag = format!("ssh-tier:{}", probe.profile.tier.as_str());
            connection
                .tags
                .retain(|tag| !tag.to_ascii_lowercase().starts_with("ssh-tier:"));
            connection.tags.push(tier_tag);
            connection.tags.sort();
            connection.tags.dedup();
            let path = self.save_connection(&connection)?;
            self.commit_paths(
                &[path],
                &format!("vault: probe ssh ciphers for {}", connection.name),
            )?;
            persisted = true;
            connection_id = Some(connection.id);
        }

        Ok(json!({
            "host": probe.host,
            "port": probe.port,
            "tier": probe.profile.tier.as_str(),
            "profile": profile_json(&probe.profile),
            "warnings": probe.warnings,
            "persisted": persisted,
            "connection_id": connection_id,
        }))
    }

    fn tool_ssh_probe_bulk(&mut self, args: &Value) -> Result<Value, McpError> {
        self.policy().require_ssh()?;
        let persist = arg_opt_bool(args, "persist", false)?;
        if persist {
            self.policy().require_write()?;
        }
        let sort_by_tier = arg_opt_bool(args, "sort_by_tier", false)?;
        let catalog = self.load_catalog()?;

        let explicit_ids = parse_explicit_ids(args, &catalog)?;
        let folder_filter = match args.get("folder_id").or_else(|| args.get("folder")) {
            None | Some(Value::Null) => None,
            Some(Value::String(raw)) if raw.trim().is_empty() => None,
            Some(Value::String(raw)) => Some(resolve_folder_id(&catalog, raw)?),
            Some(_) => {
                return Err(McpError::InvalidParams(
                    "folder_id must be a folder UUID/name".to_owned(),
                ));
            }
        };

        let candidates: Vec<ConnectionEntry> = if !explicit_ids.is_empty() {
            let mut list = Vec::new();
            for id in &explicit_ids {
                let connection = catalog
                    .connections
                    .iter()
                    .find(|connection| connection.id == *id)
                    .cloned()
                    .ok_or_else(|| McpError::Tool(format!("connection not found: {id}")))?;
                list.push(connection);
            }
            list
        } else {
            catalog
                .connections
                .iter()
                .filter(|connection| {
                    connection.protocol == ProtocolKind::Ssh
                        && folder_filter.is_none_or(|folder| connection.folder_id == Some(folder))
                })
                .cloned()
                .collect()
        };

        let mut results = Vec::new();
        let mut paths = Vec::new();
        let mut probed = 0_usize;
        let mut failed = 0_usize;
        let mut persisted_count = 0_usize;

        for connection in candidates {
            let folder_name = self.folder_name_for(&catalog, &connection);
            if let Err(error) = self
                .policy()
                .check_connection_scope(&connection, folder_name.as_deref())
            {
                if !explicit_ids.is_empty() {
                    failed += 1;
                    results.push(json!({
                        "connection_id": connection.id,
                        "name": connection.name,
                        "status": "error",
                        "error": error.to_string(),
                    }));
                }
                continue;
            }
            if connection.protocol != ProtocolKind::Ssh {
                if !explicit_ids.is_empty() {
                    failed += 1;
                    results.push(json!({
                        "connection_id": connection.id,
                        "name": connection.name,
                        "status": "error",
                        "error": "connection is not SSH"
                    }));
                }
                continue;
            }
            let layers = match self.layers_for(&catalog, &connection) {
                Ok(layers) => layers,
                Err(error) => {
                    failed += 1;
                    results.push(json!({
                        "connection_id": connection.id,
                        "name": connection.name,
                        "status": "error",
                        "error": error.to_string(),
                    }));
                    continue;
                }
            };
            let host = match resolve_template(&connection.host, &layers) {
                Ok(host) => host,
                Err(error) => {
                    failed += 1;
                    results.push(json!({
                        "connection_id": connection.id,
                        "name": connection.name,
                        "status": "error",
                        "error": format!("cannot resolve host: {error}"),
                    }));
                    continue;
                }
            };
            let port = match connection.port {
                Some(0) => {
                    failed += 1;
                    results.push(json!({
                        "connection_id": connection.id,
                        "name": connection.name,
                        "status": "error",
                        "error": "SSH port must be between 1 and 65535",
                    }));
                    continue;
                }
                other => other,
            };
            match probe_ssh_algorithms(&host, port) {
                Ok(probe) => {
                    let mut persisted = false;
                    if persist {
                        let mut updated = connection.clone();
                        apply_profile_to_extra(&mut updated.extra, &probe.profile);
                        let tier_tag = format!("ssh-tier:{}", probe.profile.tier.as_str());
                        updated
                            .tags
                            .retain(|tag| !tag.to_ascii_lowercase().starts_with("ssh-tier:"));
                        updated.tags.push(tier_tag);
                        updated.tags.sort();
                        updated.tags.dedup();
                        match self.save_connection(&updated) {
                            Ok(path) => {
                                paths.push(path);
                                persisted = true;
                                persisted_count += 1;
                            }
                            Err(error) => {
                                failed += 1;
                                results.push(json!({
                                    "connection_id": connection.id,
                                    "name": connection.name,
                                    "status": "error",
                                    "host": probe.host,
                                    "port": probe.port,
                                    "tier": probe.profile.tier.as_str(),
                                    "error": error.to_string(),
                                }));
                                continue;
                            }
                        }
                    }
                    probed += 1;
                    results.push(json!({
                        "connection_id": connection.id,
                        "name": connection.name,
                        "status": "ok",
                        "host": probe.host,
                        "port": probe.port,
                        "tier": probe.profile.tier.as_str(),
                        "profile": profile_json(&probe.profile),
                        "warnings": probe.warnings,
                        "persisted": persisted,
                    }));
                }
                Err(error) => {
                    failed += 1;
                    results.push(json!({
                        "connection_id": connection.id,
                        "name": connection.name,
                        "status": "error",
                        "host": host,
                        "port": port,
                        "error": error.to_string(),
                    }));
                }
            }
        }

        if !paths.is_empty() {
            self.commit_paths(
                &paths,
                &format!(
                    "vault: apply ssh cipher probes ({} connections)",
                    paths.len()
                ),
            )?;
        }

        if sort_by_tier {
            results.sort_by(|left, right| {
                let left_rank = tier_rank(left.get("tier").and_then(Value::as_str));
                let right_rank = tier_rank(right.get("tier").and_then(Value::as_str));
                left_rank.cmp(&right_rank).then_with(|| {
                    let left_name = left.get("name").and_then(Value::as_str).unwrap_or_default();
                    let right_name = right
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    left_name
                        .to_ascii_lowercase()
                        .cmp(&right_name.to_ascii_lowercase())
                })
            });
        }

        Ok(json!({
            "probed": probed,
            "failed": failed,
            "persisted": persisted_count,
            "results": results,
        }))
    }
}

fn parse_explicit_ids(
    args: &Value,
    catalog: &pylora_vault::VaultCatalog,
) -> Result<Vec<Uuid>, McpError> {
    let mut ids = Vec::new();
    for key in ["ids", "connection_ids"] {
        if let Some(items) = args.get(key).and_then(Value::as_array) {
            for item in items {
                let raw = item.as_str().ok_or_else(|| {
                    McpError::InvalidParams(format!("{key} must contain strings"))
                })?;
                ids.push(resolve_connection_query(catalog, raw)?.id);
            }
        }
    }
    if let Some(raw) = args
        .get("connection_id")
        .or_else(|| args.get("id"))
        .and_then(Value::as_str)
    {
        ids.push(resolve_connection_query(catalog, raw)?.id);
    }
    let mut seen = std::collections::BTreeSet::new();
    ids.retain(|id| seen.insert(*id));
    Ok(ids)
}

fn profile_json(profile: &pylora_launcher::SshCryptoProfile) -> Value {
    json!({
        "tier": profile.tier.as_str(),
        "kex_algorithms": profile.kex_algorithms,
        "ciphers": profile.ciphers,
        "host_key_algorithms": profile.host_key_algorithms,
        "pubkey_accepted_algorithms": profile.pubkey_accepted_algorithms,
        "warning": profile.warning,
    })
}

fn validate_ssh_config_path(raw: &std::path::Path) -> Result<std::path::PathBuf, McpError> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(std::path::PathBuf::from)
        .ok_or_else(|| {
            McpError::PolicyDenied("cannot resolve user home directory for ~/.ssh".to_owned())
        })?;
    let ssh_dir = std::fs::canonicalize(home.join(".ssh")).map_err(|_| {
        McpError::PolicyDenied(
            "refusing SSH config path outside ~/.ssh (no existing ~/.ssh directory)".to_owned(),
        )
    })?;
    let canonical = std::fs::canonicalize(raw).map_err(|error| {
        McpError::Tool(format!(
            "cannot resolve SSH config path '{}': {error}",
            raw.display()
        ))
    })?;
    if !canonical.starts_with(&ssh_dir) {
        return Err(McpError::PolicyDenied(format!(
            "refusing SSH config path outside ~/.ssh: '{}'",
            raw.display()
        )));
    }
    Ok(canonical)
}

fn tier_rank(tier: Option<&str>) -> u8 {
    match tier.unwrap_or_default().to_ascii_lowercase().as_str() {
        "postquantum" => 0,
        "modern" => 1,
        "compat" => 2,
        "legacy" => 3,
        "ancientlegacy" => 4,
        _ => 5,
    }
}
