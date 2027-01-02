//! Zero-secret JSON and CSV export/import of vault structure.
//!
//! Exports are deliberately lossy: only structural connection and folder
//! metadata leaves the vault. Secret references (`secret_ref`), shared
//! identity links (`identity_id`, `auth_method`), free-form `extra` values,
//! folder defaults, and local overlay bindings are never serialized, so an
//! exported bundle can be committed or shared without leaking vault topology
//! secrets or credential locations.
//!
//! JSON bundles use the canonical pretty-printed format (sorted keys, two
//! spaces, LF, one trailing newline) so exports stay reviewable in Git.
//!
//! CSV uses RFC 4180 quoting with LF records and the header
//! `name,protocol,host,port,username,folder,tags,jump_host,identity_file,logging_enabled`.
//! A folder row is a record with an empty `protocol` and `host`; its `folder`
//! cell names the parent folder. `tags` are semicolon-separated inside the
//! cell. Because spreadsheets treat cells beginning with `=`, `+`, `-`, `@`,
//! tab, or a line break as formulas, the writer prefixes such cells with a
//! single quote. The reader reverses that escape losslessly: a leading `'`
//! before a formula character is stripped, while a cell that literally starts
//! with `'` is doubled on export so ordinary values always round-trip.
//!
//! Imports treat the file as untrusted input: every connection is validated
//! with the same injection guards used before launching a client, and an
//! invalid row aborts the whole import with its row number.

use std::collections::{BTreeMap, BTreeSet};

use pylora_core::Uuid;
use pylora_core::{
    ConnectionEntry, FolderEntry, ProtocolKind, validate_hostname, validate_identity_file,
    validate_jump_host, validate_username,
};
use serde::{Deserialize, Serialize};

use crate::crypto::VaultMasterKey;
use crate::repo::VaultRepository;
use crate::{VaultError, to_canonical_json};

/// Export/import schema version understood by this module.
pub const SCHEMA_VERSION: u32 = 1;

/// Maximum size of one imported JSON or CSV transfer bundle (64 MiB).
pub const MAX_IMPORT_BYTES: usize = 64 * 1024 * 1024;

/// Column order of the CSV format.
const CSV_HEADER: [&str; 10] = [
    "name",
    "protocol",
    "host",
    "port",
    "username",
    "folder",
    "tags",
    "jump_host",
    "identity_file",
    "logging_enabled",
];

/// Columns every CSV file must provide; a folder row leaves the last two empty.
const CSV_REQUIRED_COLUMNS: [&str; 3] = ["name", "protocol", "host"];

/// Characters that make a spreadsheet treat a cell as a formula.
const FORMULA_LEADING: [char; 7] = ['=', '+', '-', '@', '\t', '\r', '\n'];

/// A complete zero-secret export of a vault's folders and connections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportBundle {
    /// Format version; [`SCHEMA_VERSION`] is the only supported value.
    pub schema_version: u32,
    /// Folders, in export order.
    #[serde(default)]
    pub folders: Vec<ExportFolder>,
    /// Connections, in export order.
    #[serde(default)]
    pub connections: Vec<ExportConnection>,
}

/// One exported folder: its name and the name of its parent, if any.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportFolder {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
}

/// One exported connection: structural metadata only.
///
/// There is deliberately no `secret_ref`, `auth_method`, `identity_id`, or
/// `extra` field. Unknown fields in an imported bundle (including any secret
/// material) are ignored and never written to the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportConnection {
    pub name: String,
    pub protocol: ProtocolKind,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    #[serde(default)]
    pub logging_enabled: bool,
}

/// Outcome of [`import_into_vault`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportReport {
    /// Folders that did not exist before the import.
    pub folders_created: usize,
    /// Connections saved by the import.
    pub connections_imported: usize,
    /// Connections skipped because the vault already had an equivalent one.
    pub connections_skipped: usize,
}

/// Export folders and connections as canonical, zero-secret JSON.
///
/// # Errors
///
/// Returns [`VaultError::Serialize`] when the bundle cannot be represented as
/// JSON.
pub fn export_to_json(
    folders: &[FolderEntry],
    connections: &[ConnectionEntry],
) -> Result<String, VaultError> {
    to_canonical_json(&export_bundle(folders, connections))
}

/// Export folders and connections as RFC 4180 CSV without any secret material.
#[must_use]
pub fn export_to_csv(folders: &[FolderEntry], connections: &[ConnectionEntry]) -> String {
    let bundle = export_bundle(folders, connections);
    let mut output = String::new();
    write_csv_record(&mut output, &CSV_HEADER);

    for folder in &bundle.folders {
        write_csv_record(
            &mut output,
            &[
                &folder.name,
                "",
                "",
                "",
                "",
                folder.parent.as_deref().unwrap_or(""),
                "",
                "",
                "",
                "",
            ],
        );
    }

    for connection in &bundle.connections {
        let port = connection
            .port
            .map(|port| port.to_string())
            .unwrap_or_default();
        let tags = connection.tags.join(";");
        write_csv_record(
            &mut output,
            &[
                &connection.name,
                protocol_wire(&connection.protocol),
                &connection.host,
                &port,
                connection.username.as_deref().unwrap_or(""),
                connection.folder.as_deref().unwrap_or(""),
                &tags,
                connection.jump_host.as_deref().unwrap_or(""),
                connection.identity_file.as_deref().unwrap_or(""),
                if connection.logging_enabled {
                    "true"
                } else {
                    "false"
                },
            ],
        );
    }

    output
}

/// Parse a canonical JSON export bundle.
///
/// Unknown fields are ignored, so a bundle that (incorrectly) carries secrets
/// is accepted but its secret fields are never read or stored. Connection
/// validation happens in [`import_into_vault`].
///
/// # Errors
///
/// Returns [`VaultError::Serialize`] for malformed JSON and
/// [`VaultError::Transfer`] for an unsupported `schema_version`.
pub fn parse_import_json(raw: &str) -> Result<ExportBundle, VaultError> {
    if raw.len() > MAX_IMPORT_BYTES {
        return Err(VaultError::Transfer(format!(
            "JSON import exceeds maximum size of {MAX_IMPORT_BYTES} bytes"
        )));
    }
    let bundle: ExportBundle = serde_json::from_str(raw)?;
    validate_schema_version(bundle.schema_version)?;
    Ok(bundle)
}

/// Parse an RFC 4180 CSV export bundle.
///
/// Handles quoted commas, `""` escapes, CRLF or LF records, and blank lines.
/// The header must contain `name`, `protocol`, and `host`; missing optional
/// columns default to empty. A folder row has empty `protocol` and `host`
/// cells, with `folder` naming its parent.
///
/// # Errors
///
/// Returns [`VaultError::Transfer`] with a row number for a malformed record,
/// an invalid header, a missing required cell, or a connection that fails
/// injection validation.
pub fn parse_import_csv(raw: &str) -> Result<ExportBundle, VaultError> {
    if raw.len() > MAX_IMPORT_BYTES {
        return Err(VaultError::Transfer(format!(
            "CSV import exceeds maximum size of {MAX_IMPORT_BYTES} bytes"
        )));
    }
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let mut records = parse_csv_records(raw)?;

    if records.is_empty() {
        return Err(VaultError::Transfer(
            "CSV import has no header row".to_owned(),
        ));
    }
    let header = records.remove(0);
    let columns = parse_csv_header(&header)?;

    let mut bundle = ExportBundle {
        schema_version: SCHEMA_VERSION,
        folders: Vec::new(),
        connections: Vec::new(),
    };

    for (offset, record) in records.iter().enumerate() {
        let row = offset + 2;
        if record.len() != header.len() {
            return Err(row_error(
                row,
                &format!(
                    "expected {} fields but found {}",
                    header.len(),
                    record.len()
                ),
            ));
        }

        let name = cell(record, &columns, "name").unwrap_or_default();
        if name.is_empty() {
            return Err(row_error(row, "name must not be empty"));
        }
        let protocol = cell(record, &columns, "protocol").unwrap_or_default();
        let host = cell(record, &columns, "host").unwrap_or_default();
        let folder = cell(record, &columns, "folder").filter(|value| !value.is_empty());

        // A row without a protocol and host describes a folder (and its parent).
        if protocol.is_empty() && host.is_empty() {
            bundle.folders.push(ExportFolder {
                name,
                parent: folder,
            });
            continue;
        }
        if protocol.is_empty() {
            return Err(row_error(row, "missing protocol"));
        }
        if host.is_empty() {
            return Err(row_error(row, "missing host"));
        }

        let port = match cell(record, &columns, "port").filter(|value| !value.is_empty()) {
            Some(raw_port) => Some(
                raw_port
                    .parse::<u16>()
                    .map_err(|_| row_error(row, "port must be a number between 1 and 65535"))?,
            ),
            None => None,
        };
        let tags = cell(record, &columns, "tags")
            .map(|raw_tags| {
                raw_tags
                    .split(';')
                    .map(str::trim)
                    .filter(|tag| !tag.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let logging_enabled = match cell(record, &columns, "logging_enabled") {
            None => false,
            Some(raw_enabled) => {
                let raw_enabled = raw_enabled.trim();
                if raw_enabled.is_empty() || raw_enabled.eq_ignore_ascii_case("false") {
                    false
                } else if raw_enabled.eq_ignore_ascii_case("true") {
                    true
                } else {
                    return Err(row_error(
                        row,
                        &format!("logging_enabled must be 'true' or 'false', got '{raw_enabled}'"),
                    ));
                }
            }
        };

        let connection = ExportConnection {
            name,
            protocol: parse_protocol(&protocol),
            host,
            port,
            username: cell(record, &columns, "username").filter(|value| !value.is_empty()),
            folder,
            tags,
            jump_host: cell(record, &columns, "jump_host").filter(|value| !value.is_empty()),
            identity_file: cell(record, &columns, "identity_file")
                .filter(|value| !value.is_empty()),
            logging_enabled,
        };
        validate_import_connection(&connection, &format!("row {row}"))?;
        bundle.connections.push(connection);
    }

    Ok(bundle)
}

/// Import a bundle into a vault, creating missing folders and new connections.
///
/// Every connection is validated before anything is written, so an invalid
/// bundle never leaves a partial import. Folders are created in dependency
/// order and deduplicated case-insensitively against each other and against
/// the vault. A connection that already exists with the same case-insensitive
/// `(name, host, protocol)` is skipped; imports always get fresh UUIDs and
/// never carry secret references, identity links, or extra fields.
///
/// # Errors
///
/// Returns [`VaultError::VaultLocked`] when the vault is encrypted and no VMK
/// is supplied, [`VaultError::Transfer`] for an unsupported schema version, an
/// invalid connection, a folder without a resolvable parent, or a connection
/// naming a folder that does not exist, and [`VaultError`] on filesystem,
/// serialization, or encryption failure.
pub fn import_into_vault(
    repo: &VaultRepository,
    key: Option<&VaultMasterKey>,
    bundle: &ExportBundle,
) -> Result<ImportReport, VaultError> {
    validate_schema_version(bundle.schema_version)?;

    // Validate everything before mutating the vault: an unsafe row aborts the
    // import without creating folders or a partial set of connections.
    for (index, connection) in bundle.connections.iter().enumerate() {
        validate_import_connection(
            connection,
            &format!("connection {} ('{}')", index + 1, connection.name),
        )?;
    }

    let catalog = repo.load_all(key)?;

    let mut folder_ids: BTreeMap<String, Uuid> = BTreeMap::new();
    for folder in &catalog.folders {
        folder_ids
            .entry(folder.name.to_lowercase())
            .or_insert(folder.id);
    }

    let mut folders_created = 0;
    // Deduplicate case-insensitively first, keeping the first occurrence, so a
    // deferred parent never lets a later duplicate spelling win.
    let mut unique_folders: BTreeMap<String, &ExportFolder> = BTreeMap::new();
    for folder in &bundle.folders {
        if folder.name.is_empty() {
            return Err(VaultError::Transfer(
                "folder name must not be empty".to_owned(),
            ));
        }
        unique_folders
            .entry(folder.name.to_lowercase())
            .or_insert(folder);
    }

    // Pre-validate every folder parent and every connection folder
    // reference before the first save_folder() call, so a rejected bundle
    // never leaves partial folders written on disk.
    let mut known_folders: BTreeSet<String> = folder_ids.keys().cloned().collect();
    known_folders.extend(unique_folders.keys().cloned());
    for folder in unique_folders.values() {
        if let Some(parent) = &folder.parent
            && !known_folders.contains(&parent.to_lowercase())
        {
            return Err(VaultError::Transfer(format!(
                "folders reference a missing or cyclic parent: {}",
                folder.name
            )));
        }
    }
    // Simulate folder resolution in dependency order without writing:
    // anything still unresolved after a pass with no progress is a cycle.
    let mut resolved: BTreeSet<String> = folder_ids.keys().cloned().collect();
    let mut unresolved: Vec<&ExportFolder> = unique_folders
        .values()
        .copied()
        .filter(|folder| !resolved.contains(&folder.name.to_lowercase()))
        .collect();
    while !unresolved.is_empty() {
        let mut deferred = Vec::new();
        let mut progressed = false;
        for folder in unresolved {
            let can_resolve = match &folder.parent {
                None => true,
                Some(parent) => resolved.contains(&parent.to_lowercase()),
            };
            if can_resolve {
                resolved.insert(folder.name.to_lowercase());
                progressed = true;
            } else {
                deferred.push(folder);
            }
        }
        if deferred.is_empty() {
            break;
        }
        if !progressed {
            let names: Vec<&str> = deferred.iter().map(|folder| folder.name.as_str()).collect();
            return Err(VaultError::Transfer(format!(
                "folders reference a missing or cyclic parent: {}",
                names.join(", ")
            )));
        }
        unresolved = deferred;
    }
    for connection in &bundle.connections {
        if let Some(folder) = &connection.folder
            && !known_folders.contains(&folder.to_lowercase())
        {
            return Err(VaultError::Transfer(format!(
                "connection '{}' references unknown folder '{folder}'",
                connection.name
            )));
        }
    }

    // Track every entity file created below so a failure part-way through
    // the import can be rolled back best-effort instead of leaving a
    // partial import behind.
    let mut created_paths: Vec<String> = Vec::new();
    let rollback_created = |created_paths: &[String]| {
        for rel in created_paths {
            let _ = std::fs::remove_file(repo.root().join(rel));
        }
    };

    let mut pending: Vec<&ExportFolder> = unique_folders.into_values().collect();
    while !pending.is_empty() {
        let mut deferred = Vec::new();
        let mut progressed = false;

        for folder in pending {
            let normalized = folder.name.to_lowercase();
            if folder_ids.contains_key(&normalized) {
                continue;
            }
            let parent_id = match &folder.parent {
                None => None,
                Some(parent) => match folder_ids.get(&parent.to_lowercase()) {
                    Some(parent_id) => Some(*parent_id),
                    None => {
                        deferred.push(folder);
                        continue;
                    }
                },
            };

            let entry = FolderEntry {
                id: Uuid::new_v4(),
                name: folder.name.clone(),
                parent_id,
                sort_order: 0,
                defaults: BTreeMap::new(),
            };
            match repo.save_folder(&entry, key) {
                Ok(rel) => created_paths.push(rel),
                Err(error) => {
                    rollback_created(&created_paths);
                    return Err(error);
                }
            }
            folder_ids.insert(normalized, entry.id);
            folders_created += 1;
            progressed = true;
        }

        if deferred.is_empty() {
            break;
        }
        if !progressed {
            rollback_created(&created_paths);
            let names: Vec<&str> = deferred.iter().map(|folder| folder.name.as_str()).collect();
            return Err(VaultError::Transfer(format!(
                "folders reference a missing or cyclic parent: {}",
                names.join(", ")
            )));
        }
        pending = deferred;
    }

    let mut existing: BTreeSet<(String, String, String)> =
        catalog.connections.iter().map(connection_key).collect();
    let mut report = ImportReport {
        folders_created,
        connections_imported: 0,
        connections_skipped: 0,
    };

    for connection in &bundle.connections {
        let duplicate_key = export_connection_key(connection);
        if existing.contains(&duplicate_key) {
            report.connections_skipped += 1;
            continue;
        }

        let folder_id = match &connection.folder {
            Some(folder) => match folder_ids.get(&folder.to_lowercase()) {
                Some(folder_id) => Some(*folder_id),
                None => {
                    rollback_created(&created_paths);
                    return Err(VaultError::Transfer(format!(
                        "connection '{}' references unknown folder '{folder}'",
                        connection.name
                    )));
                }
            },
            None => None,
        };

        let entry = ConnectionEntry {
            id: Uuid::new_v4(),
            name: connection.name.clone(),
            folder_id,
            protocol: connection.protocol.clone(),
            host: connection.host.clone(),
            port: connection.port,
            username: connection.username.clone(),
            secret_ref: None,
            jump_host: connection.jump_host.clone(),
            identity_file: connection.identity_file.clone(),
            auth_method: None,
            identity_id: None,
            tags: connection.tags.clone(),
            logging_enabled: connection.logging_enabled,
            serial: None,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            ssh_tunnels: Vec::new(),
            extra: BTreeMap::new(),
        };
        match repo.save_connection(&entry, key) {
            Ok(rel) => created_paths.push(rel),
            Err(error) => {
                rollback_created(&created_paths);
                return Err(error);
            }
        }
        existing.insert(duplicate_key);
        report.connections_imported += 1;
    }

    Ok(report)
}

/// Build the zero-secret bundle shared by the JSON and CSV exporters.
///
/// Folders and connections are sorted case-insensitively by name so equal
/// vaults always export byte-identical files. A parent or folder reference to
/// an entity outside the given slices is dropped rather than inventing a name.
fn export_bundle(folders: &[FolderEntry], connections: &[ConnectionEntry]) -> ExportBundle {
    let folder_names: BTreeMap<Uuid, &str> = folders
        .iter()
        .map(|folder| (folder.id, folder.name.as_str()))
        .collect();

    let mut exported_folders: Vec<ExportFolder> = folders
        .iter()
        .map(|folder| ExportFolder {
            name: folder.name.clone(),
            parent: folder
                .parent_id
                .and_then(|id| folder_names.get(&id))
                .map(|name| (*name).to_owned()),
        })
        .collect();
    exported_folders.sort_by(|left, right| compare_names(&left.name, &right.name));

    let mut exported_connections: Vec<ExportConnection> = connections
        .iter()
        .map(|connection| ExportConnection {
            name: connection.name.clone(),
            protocol: connection.protocol.clone(),
            host: connection.host.clone(),
            port: connection.port,
            username: connection.username.clone(),
            folder: connection
                .folder_id
                .and_then(|id| folder_names.get(&id))
                .map(|name| (*name).to_owned()),
            tags: connection.tags.clone(),
            jump_host: connection.jump_host.clone(),
            identity_file: connection.identity_file.clone(),
            logging_enabled: connection.logging_enabled,
        })
        .collect();
    exported_connections.sort_by(|left, right| {
        compare_names(&left.name, &right.name).then_with(|| compare_names(&left.host, &right.host))
    });

    ExportBundle {
        schema_version: SCHEMA_VERSION,
        folders: exported_folders,
        connections: exported_connections,
    }
}

/// Case-insensitive sort with an exact-name tiebreak for determinism.
fn compare_names(left: &str, right: &str) -> std::cmp::Ordering {
    left.to_lowercase()
        .cmp(&right.to_lowercase())
        .then_with(|| left.cmp(right))
}

fn validate_schema_version(version: u32) -> Result<(), VaultError> {
    if version == SCHEMA_VERSION {
        return Ok(());
    }
    Err(VaultError::Transfer(format!(
        "unsupported schema_version {version} (expected {SCHEMA_VERSION})"
    )))
}

/// Reject any connection value that could inject an option or shell syntax.
///
/// Template usernames (`{{ var.user }}`) stay unresolved until launch time, so
/// they are exempt from username validation; every other field is validated
/// exactly as it would be before spawning a client.
fn validate_import_connection(
    connection: &ExportConnection,
    location: &str,
) -> Result<(), VaultError> {
    if connection.name.is_empty() {
        return Err(transfer_error(location, "name must not be empty"));
    }
    validate_hostname(&connection.host)
        .map_err(|error| transfer_error(location, &error.to_string()))?;
    if connection.port == Some(0) {
        return Err(transfer_error(location, "port must be between 1 and 65535"));
    }
    if let Some(username) = &connection.username
        && !is_variable_template(username)
    {
        validate_username(username)
            .map_err(|error| transfer_error(location, &error.to_string()))?;
    }
    if let Some(jump_host) = &connection.jump_host {
        validate_jump_host(jump_host)
            .map_err(|error| transfer_error(location, &error.to_string()))?;
    }
    if let Some(identity_file) = &connection.identity_file {
        validate_identity_file(identity_file)
            .map_err(|error| transfer_error(location, &error.to_string()))?;
    }
    Ok(())
}

/// Whether a value is a complete `{{ ... }}` variable placeholder.
///
/// The entire trimmed string must be exactly one strict placeholder:
/// `{{ var.<ident> }}` or `{{ <ident> }}`, with no leading `-`, no control
/// characters, and no surrounding untrusted text.
fn is_variable_template(value: &str) -> bool {
    if value.chars().any(char::is_control) || value.trim_start().starts_with('-') {
        return false;
    }
    let trimmed = value.trim();
    let Some(inner) = trimmed
        .strip_prefix("{{")
        .and_then(|rest| rest.strip_suffix("}}"))
    else {
        return false;
    };
    let inner = inner.trim();
    let ident = inner.strip_prefix("var.").unwrap_or(inner);
    is_template_ident(ident)
}

/// Whether `value` is one strict identifier: `[A-Za-z_][A-Za-z0-9_]*`.
fn is_template_ident(value: &str) -> bool {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn transfer_error(location: &str, message: &str) -> VaultError {
    VaultError::Transfer(format!("{location}: {message}"))
}

fn row_error(row: usize, message: &str) -> VaultError {
    transfer_error(&format!("row {row}"), message)
}

fn protocol_wire(protocol: &ProtocolKind) -> &str {
    match protocol {
        ProtocolKind::Ssh => "ssh",
        ProtocolKind::Rdp => "rdp",
        ProtocolKind::Vnc => "vnc",
        ProtocolKind::Serial => "serial",
        ProtocolKind::Custom(name) => name,
    }
}

fn parse_protocol(raw: &str) -> ProtocolKind {
    match raw.to_ascii_lowercase().as_str() {
        "ssh" => ProtocolKind::Ssh,
        "rdp" => ProtocolKind::Rdp,
        "vnc" => ProtocolKind::Vnc,
        "serial" => ProtocolKind::Serial,
        _ => ProtocolKind::Custom(raw.to_owned()),
    }
}

fn connection_key(connection: &ConnectionEntry) -> (String, String, String) {
    (
        connection.name.to_lowercase(),
        connection.host.to_lowercase(),
        protocol_wire(&connection.protocol).to_lowercase(),
    )
}

fn export_connection_key(connection: &ExportConnection) -> (String, String, String) {
    (
        connection.name.to_lowercase(),
        connection.host.to_lowercase(),
        protocol_wire(&connection.protocol).to_lowercase(),
    )
}

/// Parse the CSV header into a column-name to index map.
fn parse_csv_header(header: &[String]) -> Result<BTreeMap<String, usize>, VaultError> {
    let mut columns = BTreeMap::new();
    for (index, raw_name) in header.iter().enumerate() {
        let name = raw_name.trim().to_ascii_lowercase();
        if name.is_empty() {
            return Err(VaultError::Transfer(
                "CSV header contains an empty column name".to_owned(),
            ));
        }
        if !CSV_HEADER.contains(&name.as_str()) {
            return Err(VaultError::Transfer(format!(
                "CSV header contains unknown column '{name}'"
            )));
        }
        if columns.insert(name.clone(), index).is_some() {
            return Err(VaultError::Transfer(format!(
                "CSV header contains duplicate column '{name}'"
            )));
        }
    }
    for required in CSV_REQUIRED_COLUMNS {
        if !columns.contains_key(required) {
            return Err(VaultError::Transfer(format!(
                "CSV header is missing required column '{required}'"
            )));
        }
    }
    Ok(columns)
}

/// Read one optional cell, undoing the CSV formula-injection escape.
fn cell(record: &[String], columns: &BTreeMap<String, usize>, column: &str) -> Option<String> {
    let index = *columns.get(column)?;
    record.get(index).map(|value| unescape_formula(value))
}

/// Split RFC 4180 CSV into records, skipping blank lines.
fn parse_csv_records(raw: &str) -> Result<Vec<Vec<String>>, VaultError> {
    let mut records = Vec::new();
    let mut record: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut field_quoted = false;
    let mut after_quote = false;
    let mut in_quotes = false;
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            match ch {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    field.push('"');
                }
                '"' => {
                    in_quotes = false;
                    after_quote = true;
                }
                other => field.push(other),
            }
            continue;
        }

        match ch {
            '"' => {
                if !field.is_empty() || after_quote {
                    return Err(row_error(
                        records.len() + 1,
                        "unexpected '\"' inside an unquoted field",
                    ));
                }
                in_quotes = true;
                field_quoted = true;
            }
            ',' => {
                record.push(std::mem::take(&mut field));
                field_quoted = false;
                after_quote = false;
            }
            '\r' | '\n' => {
                if ch == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                record.push(std::mem::take(&mut field));
                field_quoted = false;
                after_quote = false;
                push_csv_record(&mut records, std::mem::take(&mut record));
            }
            other => {
                if after_quote {
                    return Err(row_error(
                        records.len() + 1,
                        "unexpected character after a closing quote",
                    ));
                }
                field.push(other);
            }
        }
    }

    if in_quotes {
        return Err(row_error(records.len() + 1, "unterminated quoted field"));
    }
    if field_quoted || !field.is_empty() || !record.is_empty() {
        record.push(field);
        push_csv_record(&mut records, record);
    }
    Ok(records)
}

/// Keep a record unless it is a blank line (a single empty, unquoted field).
fn push_csv_record(records: &mut Vec<Vec<String>>, record: Vec<String>) {
    if record.len() == 1 && record[0].is_empty() {
        return;
    }
    records.push(record);
}

/// Quote and neutralize one CSV cell, then append it.
fn write_csv_cell(output: &mut String, cell: &str) {
    let neutralized = neutralize_formula(cell);
    let needs_quotes = neutralized
        .chars()
        .any(|ch| matches!(ch, ',' | '"' | '\n' | '\r'));

    if !needs_quotes {
        output.push_str(&neutralized);
        return;
    }

    output.push('"');
    for ch in neutralized.chars() {
        if ch == '"' {
            output.push('"');
        }
        output.push(ch);
    }
    output.push('"');
}

fn write_csv_record(output: &mut String, fields: &[&str]) {
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        write_csv_cell(output, field);
    }
    output.push('\n');
}

/// Escape a leading formula character (and a literal leading `'`) for CSV.
fn neutralize_formula(cell: &str) -> String {
    match cell.chars().next() {
        Some('\'') => format!("'{cell}"),
        Some(first) if FORMULA_LEADING.contains(&first) => format!("'{cell}"),
        _ => cell.to_owned(),
    }
}

/// Reverse [`neutralize_formula`], preserving ordinary values exactly.
fn unescape_formula(cell: &str) -> String {
    let mut chars = cell.chars();
    let escaped = match (chars.next(), chars.next()) {
        (Some('\''), Some('\'')) => true,
        (Some('\''), Some(next)) => FORMULA_LEADING.contains(&next),
        _ => false,
    };
    if escaped {
        // The leading quote is always one ASCII byte.
        return cell[1..].to_owned();
    }
    cell.to_owned()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use pylora_core::SecretString;
    use pylora_core::{AuthMethod, SecretRef};

    use super::*;
    use crate::crypto::Argon2Params;

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    /// Minimal RAII temporary directory (no extra crates).
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "pylora-transfer-{label}-{}-{nanos}-{}",
                std::process::id(),
                TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn folder(id: Uuid, name: &str, parent_id: Option<Uuid>) -> FolderEntry {
        FolderEntry {
            id,
            name: name.to_owned(),
            parent_id,
            sort_order: 0,
            defaults: BTreeMap::new(),
        }
    }

    fn connection(name: &str, host: &str) -> ConnectionEntry {
        ConnectionEntry {
            id: Uuid::new_v4(),
            name: name.to_owned(),
            folder_id: None,
            protocol: ProtocolKind::Ssh,
            host: host.to_owned(),
            port: Some(22),
            username: Some("alice".to_owned()),
            secret_ref: Some(SecretRef::OnePassword("Team/Prod/password".to_owned())),
            jump_host: None,
            identity_file: None,
            auth_method: None,
            identity_id: None,
            tags: vec!["prod".to_owned()],
            logging_enabled: true,
            serial: None,
            rdp_client: None,
            proxy_command: None,
            init_script: None,
            custom_command: None,
            command_signature: None,
            ssh_tunnels: Vec::new(),
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn json_export_excludes_secrets_and_round_trips_structure() {
        let prod_id = Uuid::new_v4();
        let nested_id = Uuid::new_v4();
        let folders = vec![
            folder(prod_id, "prod", None),
            folder(nested_id, "web", Some(prod_id)),
        ];

        let mut conn = connection("prod-web", "web.example.com");
        conn.folder_id = Some(nested_id);
        conn.tags = vec!["prod".to_owned(), "edge".to_owned()];
        conn.jump_host = Some("ops@bastion.example.com:2222".to_owned());
        conn.identity_file = Some("~/.ssh/id_ed25519".to_owned());
        conn.auth_method = Some(AuthMethod::Password);
        conn.identity_id = Some(Uuid::new_v4());
        conn.extra = BTreeMap::from([(
            "password".to_owned(),
            serde_json::json!("hunter2-plaintext"),
        )]);

        let json = export_to_json(&folders, &[conn.clone()]).expect("export json");
        for forbidden in [
            "secret_ref",
            "op://",
            "hunter2-plaintext",
            "identity_id",
            "auth_method",
            "\"extra\"",
        ] {
            assert!(!json.contains(forbidden), "{forbidden} leaked into {json}");
        }
        assert!(json.ends_with("}\n"));

        let parsed = parse_import_json(&json).expect("parse json");
        assert_eq!(parsed.schema_version, SCHEMA_VERSION);
        assert_eq!(
            parsed.folders,
            vec![
                ExportFolder {
                    name: "prod".to_owned(),
                    parent: None,
                },
                ExportFolder {
                    name: "web".to_owned(),
                    parent: Some("prod".to_owned()),
                },
            ]
        );
        assert_eq!(
            parsed.connections,
            vec![ExportConnection {
                name: "prod-web".to_owned(),
                protocol: ProtocolKind::Ssh,
                host: "web.example.com".to_owned(),
                port: Some(22),
                username: Some("alice".to_owned()),
                folder: Some("web".to_owned()),
                tags: vec!["prod".to_owned(), "edge".to_owned()],
                jump_host: Some("ops@bastion.example.com:2222".to_owned()),
                identity_file: Some("~/.ssh/id_ed25519".to_owned()),
                logging_enabled: true,
            }]
        );
        assert_eq!(parsed, export_bundle(&folders, &[conn]));
    }

    #[test]
    fn csv_export_quotes_and_round_trips_nested_structure() {
        let prod_id = Uuid::new_v4();
        let folders = vec![
            folder(prod_id, "prod, \"east\"", None),
            folder(Uuid::new_v4(), "nested", Some(prod_id)),
        ];

        let mut conn = connection("web, \"primary\"", "web.example.com");
        conn.folder_id = Some(prod_id);
        conn.tags = vec!["edge,eu".to_owned(), "prod".to_owned()];
        conn.username = Some("alice".to_owned());
        conn.jump_host = Some("ops@bastion.example.com".to_owned());
        conn.identity_file = Some("~/.ssh/id_ed25519".to_owned());

        let csv = export_to_csv(&folders, &[conn.clone()]);
        assert!(csv.starts_with(
            "name,protocol,host,port,username,folder,tags,jump_host,identity_file,logging_enabled\n"
        ));
        assert!(csv.contains("\"prod, \"\"east\"\"\""));
        assert!(csv.contains("\"web, \"\"primary\"\"\""));
        assert!(!csv.contains("op://"));
        assert!(!csv.contains("secret"));

        let parsed = parse_import_csv(&csv).expect("parse csv");
        assert_eq!(parsed, export_bundle(&folders, &[conn]));

        // CRLF records parse to the same bundle, and blank lines are ignored.
        let crlf = format!("\n{}\n", csv.replace('\n', "\r\n"));
        assert_eq!(parse_import_csv(&crlf).expect("parse crlf"), parsed);
    }

    #[test]
    fn csv_import_accepts_missing_optional_columns() {
        let bundle = parse_import_csv("name,protocol,host\nweb,ssh,example.com\nprod,,\n")
            .expect("parse minimal csv");

        assert_eq!(
            bundle.folders,
            vec![ExportFolder {
                name: "prod".to_owned(),
                parent: None,
            }]
        );
        assert_eq!(
            bundle.connections,
            vec![ExportConnection {
                name: "web".to_owned(),
                protocol: ProtocolKind::Ssh,
                host: "example.com".to_owned(),
                port: None,
                username: None,
                folder: None,
                tags: Vec::new(),
                jump_host: None,
                identity_file: None,
                logging_enabled: false,
            }]
        );
    }

    #[test]
    fn csv_neutralizes_formula_cells_without_corrupting_round_trip() {
        let mut conn = connection("=cmd", "example.com");
        conn.username = Some("+alice".to_owned());
        conn.tags = vec!["@sum".to_owned(), "'=literal".to_owned()];

        let csv = export_to_csv(&[], &[conn.clone()]);
        assert!(csv.contains("'=cmd"), "{csv}");
        assert!(csv.contains("'+alice"), "{csv}");
        assert!(csv.contains("'@sum;'=literal"), "{csv}");

        let parsed = parse_import_csv(&csv).expect("parse neutralized csv");
        assert_eq!(parsed, export_bundle(&[], &[conn]));

        // Formula-looking cells inside quoted fields are still neutralized.
        let mut quoted = connection("@quoted", "example.com");
        quoted.tags.clear();
        let csv = export_to_csv(&[], &[quoted.clone()]);
        assert!(csv.contains("'@quoted"), "{csv}");
        assert_eq!(
            parse_import_csv(&csv).expect("parse quoted").connections[0].name,
            "@quoted"
        );

        // A literal leading quote survives a full round trip.
        let mut literal = connection("'=already", "example.com");
        literal.tags.clear();
        let csv = export_to_csv(&[], &[literal.clone()]);
        assert!(csv.contains("''=already"), "{csv}");
        assert_eq!(
            parse_import_csv(&csv).expect("parse literal").connections[0].name,
            "'=already"
        );
    }

    #[test]
    fn csv_rejects_invalid_headers_and_records_with_row_numbers() {
        for (raw, expected) in [
            ("", "no header row"),
            ("name,protocol\nweb,ssh\n", "missing required column 'host'"),
            (
                "name,protocol,host,colour\nweb,ssh,h,x\n",
                "unknown column 'colour'",
            ),
            (
                "name,protocol,host,name\nweb,ssh,h,x\n",
                "duplicate column 'name'",
            ),
            (
                "name,protocol,host\nweb,ssh\n",
                "row 2: expected 3 fields but found 2",
            ),
            (
                "name,protocol,host\n,ssh,example.com\n",
                "row 2: name must not be empty",
            ),
            (
                "name,protocol,host,port\nweb,ssh,example.com,notaport\n",
                "row 2: port must be a number",
            ),
            (
                "name,protocol,host,logging_enabled\nweb,ssh,example.com,maybe\n",
                "row 2: logging_enabled must be",
            ),
            (
                "name,protocol,host\nweb,\"unterminated\n",
                "unterminated quoted field",
            ),
        ] {
            let error = parse_import_csv(raw).expect_err("invalid csv");
            assert!(
                error.to_string().contains(expected),
                "expected '{expected}' in '{error}'"
            );
        }
    }

    #[test]
    fn import_rejects_injection_payloads_with_row_numbers() {
        for (raw, expected) in [
            (
                "name,protocol,host\nhostile,ssh,-oProxyCommand=id\n",
                "row 2: host must not start with '-'",
            ),
            (
                "name,protocol,host,jump_host\njump,ssh,example.com,a;rm -rf /\n",
                "row 2: jump_host must not contain shell metacharacter ';'",
            ),
            (
                "name,protocol,host,port\nzero,ssh,example.com,0\n",
                "row 2: port must be between 1 and 65535",
            ),
            (
                "name,protocol,host,username\nuser,ssh,example.com,-oProxyCommand=id\n",
                "row 2: username must not start with '-'",
            ),
            (
                "name,protocol,host,identity_file\nkey,ssh,example.com,-oFoo\n",
                "row 2: identity_file must not start with '-'",
            ),
        ] {
            let error = parse_import_csv(raw).expect_err("unsafe row");
            let message = error.to_string();
            assert!(message.contains(expected), "{message}");
        }

        // A templated username stays unvalidated until launch time.
        let bundle =
            parse_import_csv("name,protocol,host,username\nprod,ssh,example.com,{{ var.user }}\n")
                .expect("template username");
        assert_eq!(
            bundle.connections[0].username.as_deref(),
            Some("{{ var.user }}")
        );

        let direct = ExportBundle {
            schema_version: SCHEMA_VERSION,
            folders: Vec::new(),
            connections: vec![ExportConnection {
                name: "hostile".to_owned(),
                protocol: ProtocolKind::Ssh,
                host: "-oProxyCommand=id".to_owned(),
                port: Some(22),
                username: None,
                folder: None,
                tags: Vec::new(),
                jump_host: None,
                identity_file: None,
                logging_enabled: false,
            }],
        };
        let temp = TempDir::new("unsafe-direct");
        let root = temp.path().join("vault");
        let repository = VaultRepository::init_plaintext(&root, "Personal").expect("init");
        let error =
            import_into_vault(&repository, None, &direct).expect_err("unsafe bundle must fail");
        assert!(error.to_string().contains("host must not start with '-'"));
        assert!(
            repository
                .load_all(None)
                .expect("load empty vault")
                .connections
                .is_empty(),
            "a rejected bundle must never write connections"
        );
    }

    #[test]
    fn import_creates_folders_in_parent_order_and_skips_duplicates() {
        let temp = TempDir::new("plaintext-import");
        let root = temp.path().join("vault");
        let repository = VaultRepository::init_plaintext(&root, "Personal").expect("init");

        // The child sorts before its parent, so import must resolve hierarchy
        // in dependency order rather than input order.
        let bundle = parse_import_json(
            r#"{
                "schema_version": 1,
                "folders": [
                    {"name": "app", "parent": "zprod"},
                    {"name": "zprod"},
                    {"name": "APP"}
                ],
                "connections": [
                    {"name": "prod-web", "protocol": "ssh", "host": "web.example.com",
                     "port": 22, "username": "alice", "folder": "app",
                     "tags": ["prod"], "jump_host": "bastion.example.com",
                     "identity_file": "~/.ssh/id_ed25519", "logging_enabled": true}
                ]
            }"#,
        )
        .expect("parse bundle");

        let report = import_into_vault(&repository, None, &bundle).expect("import");
        assert_eq!(
            report,
            ImportReport {
                folders_created: 2,
                connections_imported: 1,
                connections_skipped: 0,
            }
        );

        let catalog = repository.load_all(None).expect("load");
        assert_eq!(catalog.folders.len(), 2);
        let app = catalog
            .folders
            .iter()
            .find(|folder| folder.name == "app")
            .expect("app folder");
        let zprod = catalog
            .folders
            .iter()
            .find(|folder| folder.name == "zprod")
            .expect("zprod folder");
        assert_eq!(app.parent_id, Some(zprod.id));

        let stored = &catalog.connections[0];
        assert_eq!(stored.folder_id, Some(app.id));
        assert_eq!(stored.secret_ref, None);
        assert_eq!(stored.auth_method, None);
        assert_eq!(stored.identity_id, None);
        assert!(stored.extra.is_empty());

        // A second import of the same bundle changes nothing.
        let report = import_into_vault(&repository, None, &bundle).expect("re-import");
        assert_eq!(
            report,
            ImportReport {
                folders_created: 0,
                connections_imported: 0,
                connections_skipped: 1,
            }
        );
        assert_eq!(
            repository.load_all(None).expect("reload").connections,
            vec![stored.clone()]
        );
    }

    #[test]
    fn import_rejects_unknown_and_cyclic_folder_parents() {
        let temp = TempDir::new("folder-errors");
        let root = temp.path().join("vault");
        let repository = VaultRepository::init_plaintext(&root, "Personal").expect("init");

        let unknown = ExportBundle {
            schema_version: SCHEMA_VERSION,
            folders: vec![ExportFolder {
                name: "app".to_owned(),
                parent: Some("missing".to_owned()),
            }],
            connections: Vec::new(),
        };
        let error = import_into_vault(&repository, None, &unknown).expect_err("unknown parent");
        assert!(
            error.to_string().contains("missing or cyclic parent"),
            "{error}"
        );

        let cyclic = ExportBundle {
            schema_version: SCHEMA_VERSION,
            folders: vec![
                ExportFolder {
                    name: "a".to_owned(),
                    parent: Some("b".to_owned()),
                },
                ExportFolder {
                    name: "b".to_owned(),
                    parent: Some("a".to_owned()),
                },
            ],
            connections: Vec::new(),
        };
        let error = import_into_vault(&repository, None, &cyclic).expect_err("cyclic parents");
        assert!(
            error.to_string().contains("missing or cyclic parent"),
            "{error}"
        );
    }

    #[test]
    fn import_with_unknown_connection_folder_writes_no_folders() {
        let temp = TempDir::new("unknown-connection-folder");
        let root = temp.path().join("vault");
        let repository = VaultRepository::init_plaintext(&root, "Personal").expect("init");

        let bundle = ExportBundle {
            schema_version: SCHEMA_VERSION,
            folders: vec![ExportFolder {
                name: "new-folder".to_owned(),
                parent: None,
            }],
            connections: vec![ExportConnection {
                name: "web".to_owned(),
                protocol: ProtocolKind::Ssh,
                host: "web.example.com".to_owned(),
                port: Some(22),
                username: Some("alice".to_owned()),
                folder: Some("ghost-folder".to_owned()),
                tags: Vec::new(),
                jump_host: None,
                identity_file: None,
                logging_enabled: false,
            }],
        };

        let error = import_into_vault(&repository, None, &bundle)
            .expect_err("connection referencing a missing folder must be rejected");
        assert!(
            error
                .to_string()
                .contains("references unknown folder 'ghost-folder'"),
            "{error}"
        );

        let catalog = repository.load_all(None).expect("load vault");
        assert!(
            catalog.folders.is_empty(),
            "a rejected bundle must write zero folders, found {:?}",
            catalog.folders
        );
        assert!(catalog.connections.is_empty());
    }

    #[test]
    fn import_into_encrypted_vault_seals_entities_and_skips_duplicates() {
        let temp = TempDir::new("encrypted-import");
        let root = temp.path().join("vault");
        let (repository, vmk) = VaultRepository::init_encrypted_password(
            &root,
            "Team",
            &SecretString::from("vault password".to_owned()),
            Argon2Params::default(),
        )
        .expect("init encrypted");

        let bundle = export_bundle(
            &[folder(Uuid::new_v4(), "prod", None)],
            &[connection("prod-web", "secret.example.internal")],
        );

        // Without the VMK the import refuses to write and touches nothing.
        assert!(matches!(
            import_into_vault(&repository, None, &bundle),
            Err(VaultError::VaultLocked)
        ));

        let report = import_into_vault(&repository, Some(&vmk), &bundle).expect("import");
        assert_eq!(
            report,
            ImportReport {
                folders_created: 1,
                connections_imported: 1,
                connections_skipped: 0,
            }
        );

        let catalog = repository.load_all(Some(&vmk)).expect("load sealed vault");
        assert_eq!(catalog.folders.len(), 1);
        assert_eq!(catalog.connections.len(), 1);
        assert_eq!(
            catalog.connections[0].host, "secret.example.internal",
            "the sealed vault must hold the plaintext value only in memory"
        );

        // Every imported entity is sealed on disk.
        for entry in fs::read_dir(root.join("connections")).expect("connections dir") {
            let path = entry.expect("entry").path();
            assert_eq!(
                path.extension().and_then(|ext| ext.to_str()),
                Some("enc"),
                "unsealed entity: {}",
                path.display()
            );
            let on_disk = fs::read_to_string(&path).expect("read sealed entity");
            assert!(!on_disk.contains("secret.example.internal"), "{on_disk}");
        }
        for entry in fs::read_dir(root.join("folders")).expect("folders dir") {
            let path = entry.expect("entry").path();
            assert_eq!(
                path.extension().and_then(|ext| ext.to_str()),
                Some("enc"),
                "unsealed folder: {}",
                path.display()
            );
        }

        // Importing the same bundle again skips the existing connection.
        let report = import_into_vault(&repository, Some(&vmk), &bundle).expect("re-import");
        assert_eq!(
            report,
            ImportReport {
                folders_created: 0,
                connections_imported: 0,
                connections_skipped: 1,
            }
        );
        assert_eq!(
            repository
                .load_all(Some(&vmk))
                .expect("reload")
                .connections
                .len(),
            1
        );
    }
}
