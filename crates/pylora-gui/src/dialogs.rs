//! Modal dialog state for the Pylora desktop shell.
//!
//! Both modals are pure state: this module owns the typing buffers, field
//! focus, and validation, while [`crate::state::AppState`] owns every action
//! that touches the vault or Git. That keeps a dialog unit-testable without a
//! window, and secret material stays inside zeroizing wrappers.

use std::collections::BTreeMap;

use secrecy::SecretString;
use uuid::Uuid;
use zeroize::Zeroizing;

use pylora_core::{
    ConnectionEntry, FolderEntry, ProtocolKind, SecretRef, validate_identity_file,
    validate_jump_host,
};

use crate::state::protocol_label;

/// Focusable rows of the add/edit connection form, in `Tab` order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormField {
    Name,
    Protocol,
    Host,
    Port,
    Username,
    Folder,
    SecretRef,
    JumpHost,
    IdentityFile,
    Tags,
    Logging,
    Save,
    Cancel,
}

impl FormField {
    /// Every field, in `Tab` order.
    pub const ALL: [Self; 13] = [
        Self::Name,
        Self::Protocol,
        Self::Host,
        Self::Port,
        Self::Username,
        Self::Folder,
        Self::SecretRef,
        Self::JumpHost,
        Self::IdentityFile,
        Self::Tags,
        Self::Logging,
        Self::Save,
        Self::Cancel,
    ];

    /// Row label shown in the modal.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Protocol => "Protocol",
            Self::Host => "Host",
            Self::Port => "Port",
            Self::Username => "Username",
            Self::Folder => "Folder",
            Self::SecretRef => "Secret ref",
            Self::JumpHost => "Jump host",
            Self::IdentityFile => "Identity file",
            Self::Tags => "Tags",
            Self::Logging => "Logging",
            Self::Save => "Save",
            Self::Cancel => "Cancel",
        }
    }

    /// Stable index used for GPUI element ids.
    #[must_use]
    pub fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|field| *field == self)
            .unwrap_or_default()
    }
}

/// Typed state of the add (`editing_id: None`) or edit connection modal.
#[derive(Debug, Clone)]
pub struct ConnectionFormState {
    /// Connection being edited, or `None` when adding a new one.
    pub editing_id: Option<Uuid>,
    pub name: String,
    pub host: String,
    /// Port as typed, parsed and range-checked on save.
    pub port: String,
    pub username: String,
    pub protocol: ProtocolKind,
    pub folder_id: Option<Uuid>,
    pub secret_ref: String,
    /// OpenSSH `ProxyJump` target (`-J user@bastion:2222`), SSH only.
    pub jump_host: String,
    /// SSH identity file (`-i`), SSH only.
    pub identity_file: String,
    /// Comma-separated tags, split on save.
    pub tags: String,
    pub logging_enabled: bool,
    /// Row that receives typed characters.
    pub active_field: FormField,
    /// Validation or persistence failure shown inside the modal.
    pub error: Option<String>,
}

impl ConnectionFormState {
    /// Default port for a protocol.
    #[must_use]
    pub fn default_port(protocol: &ProtocolKind) -> &'static str {
        match protocol {
            ProtocolKind::Rdp => "3389",
            ProtocolKind::Vnc => "5900",
            _ => "22",
        }
    }

    /// Empty form for a new SSH connection, scoped to `folder_id`.
    #[must_use]
    pub fn new_add(folder_id: Option<Uuid>) -> Self {
        Self {
            editing_id: None,
            name: String::new(),
            host: String::new(),
            port: Self::default_port(&ProtocolKind::Ssh).to_owned(),
            username: String::new(),
            protocol: ProtocolKind::Ssh,
            folder_id,
            secret_ref: String::new(),
            jump_host: String::new(),
            identity_file: String::new(),
            tags: String::new(),
            logging_enabled: true,
            active_field: FormField::Name,
            error: None,
        }
    }

    /// Form prefilled from an existing vault connection.
    #[must_use]
    pub fn new_edit(connection: &ConnectionEntry) -> Self {
        Self {
            editing_id: Some(connection.id),
            name: connection.name.clone(),
            host: connection.host.clone(),
            port: connection.port.map_or_else(
                || Self::default_port(&connection.protocol).to_owned(),
                |port| port.to_string(),
            ),
            username: connection.username.clone().unwrap_or_default(),
            protocol: connection.protocol.clone(),
            folder_id: connection.folder_id,
            secret_ref: connection
                .secret_ref
                .as_ref()
                .map(SecretRef::as_uri)
                .unwrap_or_default(),
            jump_host: connection.jump_host.clone().unwrap_or_default(),
            identity_file: connection.identity_file.clone().unwrap_or_default(),
            tags: connection.tags.join(", "),
            logging_enabled: connection.logging_enabled,
            active_field: FormField::Name,
            error: None,
        }
    }

    /// True when the modal updates an existing connection.
    #[must_use]
    pub fn is_edit(&self) -> bool {
        self.editing_id.is_some()
    }

    /// Modal heading.
    #[must_use]
    pub fn title(&self) -> &'static str {
        if self.is_edit() {
            "Edit Connection"
        } else {
            "New Connection"
        }
    }

    /// Choose the protocol, following its default port while the port still
    /// holds the previous protocol's default.
    pub fn set_protocol(&mut self, protocol: ProtocolKind) {
        let previous_default = Self::default_port(&self.protocol);
        if self.port.trim().is_empty() || self.port.trim() == previous_default {
            self.port = Self::default_port(&protocol).to_owned();
        }
        self.protocol = protocol;
    }

    /// Step through SSH → RDP → VNC (or back).
    pub fn cycle_protocol(&mut self, forward: bool) {
        let next = match (&self.protocol, forward) {
            (ProtocolKind::Ssh, true) => ProtocolKind::Rdp,
            (ProtocolKind::Rdp, true) => ProtocolKind::Vnc,
            (ProtocolKind::Vnc, true) => ProtocolKind::Ssh,
            (ProtocolKind::Ssh, false) => ProtocolKind::Vnc,
            (ProtocolKind::Rdp, false) => ProtocolKind::Ssh,
            (ProtocolKind::Vnc, false) | (ProtocolKind::Custom(_), _) => ProtocolKind::Rdp,
        };
        self.set_protocol(next);
    }

    /// Step through Root and every vault folder.
    pub fn cycle_folder(&mut self, forward: bool, folders: &[Uuid]) {
        let current = self
            .folder_id
            .and_then(|id| folders.iter().position(|candidate| *candidate == id));
        let next = match (current, forward) {
            (None, true) => folders.first().copied(),
            (None, false) => folders.last().copied(),
            (Some(index), true) => folders.get(index + 1).copied(),
            (Some(index), false) => index.checked_sub(1).map(|previous| folders[previous]),
        };
        self.folder_id = next;
    }

    /// Move focus to the next field, wrapping at the end.
    pub fn focus_next(&mut self) {
        let index = self.active_field.index();
        self.active_field = FormField::ALL[(index + 1) % FormField::ALL.len()];
    }

    /// Move focus to the previous field, wrapping at the start.
    pub fn focus_prev(&mut self) {
        let index = self.active_field.index();
        self.active_field =
            FormField::ALL[(index + FormField::ALL.len() - 1) % FormField::ALL.len()];
    }

    /// Append typed characters to the focused text field.
    pub fn insert_str(&mut self, text: &str) {
        match self.active_field {
            FormField::Name => self.name.push_str(text),
            FormField::Host => self.host.push_str(text),
            FormField::Port => self.port.push_str(text),
            FormField::Username => self.username.push_str(text),
            FormField::SecretRef => self.secret_ref.push_str(text),
            FormField::JumpHost => self.jump_host.push_str(text),
            FormField::IdentityFile => self.identity_file.push_str(text),
            FormField::Tags => self.tags.push_str(text),
            FormField::Protocol | FormField::Folder | FormField::Logging => {}
            FormField::Save | FormField::Cancel => {}
        }
    }

    /// Delete the last typed character of the focused text field.
    pub fn backspace(&mut self) {
        match self.active_field {
            FormField::Name => {
                self.name.pop();
            }
            FormField::Host => {
                self.host.pop();
            }
            FormField::Port => {
                self.port.pop();
            }
            FormField::Username => {
                self.username.pop();
            }
            FormField::SecretRef => {
                self.secret_ref.pop();
            }
            FormField::JumpHost => {
                self.jump_host.pop();
            }
            FormField::IdentityFile => {
                self.identity_file.pop();
            }
            FormField::Tags => {
                self.tags.pop();
            }
            FormField::Protocol | FormField::Folder | FormField::Logging => {}
            FormField::Save | FormField::Cancel => {}
        }
        self.error = None;
    }

    /// Left/right arrows on non-text rows: cycle protocol, folder, or logging.
    pub fn adjust(&mut self, forward: bool, folders: &[Uuid]) {
        match self.active_field {
            FormField::Protocol => self.cycle_protocol(forward),
            FormField::Folder => self.cycle_folder(forward, folders),
            FormField::Logging => self.logging_enabled = !self.logging_enabled,
            _ => {}
        }
    }

    /// Render value of one row.
    #[must_use]
    pub fn value_label(&self, field: FormField, folders: &[FolderEntry]) -> String {
        match field {
            FormField::Name => self.name.clone(),
            FormField::Protocol => protocol_label(&self.protocol).to_owned(),
            FormField::Host => self.host.clone(),
            FormField::Port => self.port.clone(),
            FormField::Username => optional(&self.username),
            FormField::Folder => self.folder_id.map_or_else(
                || "Root (no folder)".to_owned(),
                |id| {
                    folders
                        .iter()
                        .find(|folder| folder.id == id)
                        .map_or_else(|| "missing folder".to_owned(), |folder| folder.name.clone())
                },
            ),
            FormField::SecretRef => optional(&self.secret_ref),
            FormField::JumpHost => hint_or(&self.jump_host, "user@bastion:2222 (optional)"),
            FormField::IdentityFile => hint_or(&self.identity_file, "~/.ssh/id_ed25519 (optional)"),
            FormField::Tags => optional(&self.tags),
            FormField::Logging => {
                if self.logging_enabled {
                    "On — .raw + clean .log".to_owned()
                } else {
                    "Off — no session transcript".to_owned()
                }
            }
            FormField::Save => "Save".to_owned(),
            FormField::Cancel => "Cancel".to_owned(),
        }
    }

    /// Split the comma-separated tag field into sorted, unique tags.
    #[must_use]
    pub fn parsed_tags(&self) -> Vec<String> {
        let mut tags = self
            .tags
            .split(',')
            .map(str::trim)
            .filter(|tag| !tag.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        tags.sort();
        tags.dedup();
        tags
    }

    /// Reject empty required fields, out-of-range ports and unsafe SSH
    /// transport options.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message for an empty name or host, a port that
    /// is not an integer in `1..=65535`, or a jump host / identity file that
    /// could smuggle an option or shell syntax into `ssh`.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("Name must not be empty".to_owned());
        }
        if self.host.trim().is_empty() {
            return Err("Host must not be empty".to_owned());
        }
        let jump_host = self.jump_host.trim();
        if !jump_host.is_empty()
            && let Err(error) = validate_jump_host(jump_host)
        {
            return Err(format!("Invalid jump host: {error}"));
        }
        let identity_file = self.identity_file.trim();
        if !identity_file.is_empty()
            && let Err(error) = validate_identity_file(identity_file)
        {
            return Err(format!("Invalid identity file: {error}"));
        }
        let port = self.port.trim();
        match port.parse::<u16>() {
            Ok(0) => Err("Port must be between 1 and 65535".to_owned()),
            Ok(_) => Ok(()),
            Err(_) => Err(format!("Port '{port}' is not a valid TCP port")),
        }
    }

    /// Validate the form and materialise it as a vault connection.
    ///
    /// On edit, the id and any vault-managed `extra` fields (for example a
    /// probed SSH cipher profile) are carried over from `existing`.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when [`Self::validate`] fails or the
    /// secret reference is not a vetted `scheme://path` URI.
    pub fn to_connection(
        &self,
        existing: Option<&ConnectionEntry>,
    ) -> Result<ConnectionEntry, String> {
        self.validate()?;
        let port = self
            .port
            .trim()
            .parse::<u16>()
            .map_err(|_| format!("Port '{}' is not a valid TCP port", self.port.trim()))?;
        let secret_ref = match self.secret_ref.trim() {
            "" => None,
            raw => Some(
                SecretRef::parse(raw)
                    .map_err(|error| format!("Invalid secret reference: {error}"))?,
            ),
        };

        Ok(ConnectionEntry {
            id: existing.map_or_else(Uuid::new_v4, |connection| connection.id),
            name: self.name.trim().to_owned(),
            folder_id: self.folder_id,
            protocol: self.protocol.clone(),
            host: self.host.trim().to_owned(),
            port: Some(port),
            username: non_empty(self.username.trim()),
            secret_ref,
            // SSH-only transport options; blank clears them.
            jump_host: non_empty(self.jump_host.trim()),
            identity_file: non_empty(self.identity_file.trim()),
            tags: self.parsed_tags(),
            logging_enabled: self.logging_enabled,
            extra: existing.map_or_else(BTreeMap::new, |connection| connection.extra.clone()),
        })
    }
}

/// Password prompt for an encrypted vault.
///
/// The buffer is a [`Zeroizing`] string so partial input is wiped on drop; the
/// typed password is handed to the vault as a [`SecretString`] that zeroizes
/// itself immediately after the key derivation.
#[derive(Clone)]
pub struct UnlockDialogState {
    password: Zeroizing<String>,
    /// Wrong-password or keyring failure shown inside the modal.
    pub error: Option<String>,
}

impl UnlockDialogState {
    /// Empty password prompt.
    #[must_use]
    pub fn new() -> Self {
        Self {
            password: Zeroizing::new(String::new()),
            error: None,
        }
    }

    /// Append typed characters, clearing any previous error.
    pub fn push_str(&mut self, text: &str) {
        self.password.push_str(text);
        self.error = None;
    }

    /// Delete the last typed character.
    pub fn backspace(&mut self) {
        self.password.pop();
    }

    /// True when nothing has been typed yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.password.is_empty()
    }

    /// Masked rendering of the typed password (`••••`).
    #[must_use]
    pub fn masked(&self) -> String {
        "•".repeat(self.password.chars().count())
    }

    /// Take the typed password, leaving the buffer empty.
    ///
    /// The returned [`SecretString`] owns the moved buffer, so it is zeroized
    /// once the caller drops it.
    #[must_use]
    pub fn take_password(&mut self) -> Option<SecretString> {
        if self.is_empty() {
            return None;
        }
        let password = std::mem::take(&mut *self.password);
        Some(SecretString::from(password))
    }

    /// Typed characters, exposed only to build tests.
    #[cfg(test)]
    fn secret(&self) -> &str {
        self.password.as_str()
    }
}

impl std::fmt::Debug for UnlockDialogState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UnlockDialogState")
            .field("password", &"[REDACTED]")
            .field("error", &self.error)
            .finish()
    }
}

impl Default for UnlockDialogState {
    fn default() -> Self {
        Self::new()
    }
}

/// `Some` for non-blank text, `None` for an optional field left empty.
fn non_empty(text: &str) -> Option<String> {
    if text.is_empty() {
        None
    } else {
        Some(text.to_owned())
    }
}

/// Typed text, or a placeholder hint that names the expected shape.
fn hint_or(text: &str, hint: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        hint.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Optional text field rendering: em dash placeholder when empty.
fn optional(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        "— (optional)".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use secrecy::ExposeSecret;

    use super::*;

    fn connection() -> ConnectionEntry {
        ConnectionEntry {
            id: Uuid::new_v4(),
            name: "prod-bastion-1".to_owned(),
            folder_id: None,
            protocol: ProtocolKind::Ssh,
            host: "bastion1.acme.internal".to_owned(),
            port: Some(2222),
            username: Some("alice".to_owned()),
            secret_ref: SecretRef::parse("op://infra/bastion").ok(),
            jump_host: None,
            identity_file: None,
            tags: vec!["prod".to_owned(), "bastion".to_owned()],
            logging_enabled: false,
            extra: BTreeMap::new(),
        }
    }

    fn filled_form() -> ConnectionFormState {
        let mut form = ConnectionFormState::new_add(None);
        form.name = "lab-nas".to_owned();
        form.host = "nas.lab.example.com".to_owned();
        form.username = "ops".to_owned();
        form.tags = " lab , nas ,, lab ".to_owned();
        form
    }

    #[test]
    fn new_add_uses_protocol_default_port_and_logging() {
        let form = ConnectionFormState::new_add(None);
        assert_eq!(form.port, "22");
        assert!(form.logging_enabled);
        assert!(!form.is_edit());
        assert_eq!(form.title(), "New Connection");

        let mut form = form;
        form.set_protocol(ProtocolKind::Rdp);
        assert_eq!(form.port, "3389");
        form.set_protocol(ProtocolKind::Vnc);
        assert_eq!(form.port, "5900");
        form.set_protocol(ProtocolKind::Ssh);
        assert_eq!(form.port, "22");

        // A hand-typed port is never overwritten by a protocol change.
        form.port = "2222".to_owned();
        form.set_protocol(ProtocolKind::Rdp);
        assert_eq!(form.port, "2222");
    }

    #[test]
    fn cycle_protocol_walks_ssh_rdp_vnc_both_ways() {
        let mut form = ConnectionFormState::new_add(None);
        form.cycle_protocol(true);
        assert_eq!(form.protocol, ProtocolKind::Rdp);
        form.cycle_protocol(true);
        assert_eq!(form.protocol, ProtocolKind::Vnc);
        form.cycle_protocol(true);
        assert_eq!(form.protocol, ProtocolKind::Ssh);
        form.cycle_protocol(false);
        assert_eq!(form.protocol, ProtocolKind::Vnc);
        form.cycle_protocol(false);
        assert_eq!(form.protocol, ProtocolKind::Rdp);
    }

    #[test]
    fn cycle_folder_walks_root_and_every_folder() {
        let folders = [Uuid::from_u128(1), Uuid::from_u128(2)];
        let mut form = ConnectionFormState::new_add(None);

        form.cycle_folder(true, &folders);
        assert_eq!(form.folder_id, Some(folders[0]));
        form.cycle_folder(true, &folders);
        assert_eq!(form.folder_id, Some(folders[1]));
        form.cycle_folder(true, &folders);
        assert_eq!(form.folder_id, None);
        form.cycle_folder(false, &folders);
        assert_eq!(form.folder_id, Some(folders[1]));
        form.cycle_folder(false, &folders);
        assert_eq!(form.folder_id, Some(folders[0]));
        form.cycle_folder(false, &folders);
        assert_eq!(form.folder_id, None);
    }

    #[test]
    fn tab_focus_wraps_and_backspace_edits_the_focused_field() {
        let mut form = ConnectionFormState::new_add(None);
        assert_eq!(form.active_field, FormField::Name);
        form.insert_str("ab");
        form.backspace();
        assert_eq!(form.name, "a");

        form.focus_prev();
        assert_eq!(form.active_field, FormField::Cancel);
        form.focus_next();
        assert_eq!(form.active_field, FormField::Name);

        form.active_field = FormField::Port;
        form.insert_str("2");
        assert_eq!(form.port, "222");
    }

    #[test]
    fn edit_form_prefills_every_field() {
        let connection = connection();
        let form = ConnectionFormState::new_edit(&connection);

        assert!(form.is_edit());
        assert_eq!(form.title(), "Edit Connection");
        assert_eq!(form.editing_id, Some(connection.id));
        assert_eq!(form.name, connection.name);
        assert_eq!(form.host, connection.host);
        assert_eq!(form.port, "2222");
        assert_eq!(form.username.as_str(), "alice");
        assert_eq!(form.secret_ref, "op://infra/bastion");
        assert_eq!(form.tags, "prod, bastion");
        assert!(!form.logging_enabled);
    }

    #[test]
    fn validation_rejects_empty_required_fields_and_bad_ports() {
        let mut form = ConnectionFormState::new_add(None);
        assert_eq!(form.validate(), Err("Name must not be empty".to_owned()));

        form.name = "lab-nas".to_owned();
        assert_eq!(form.validate(), Err("Host must not be empty".to_owned()));

        form.host = "nas.lab.example.com".to_owned();
        for port in ["", "ssh", "70000", "0", "22.5"] {
            form.port = port.to_owned();
            assert!(form.validate().is_err(), "port '{port}' must be rejected");
            assert!(form.to_connection(None).is_err());
        }

        form.port = " 2222 ".to_owned();
        assert!(form.validate().is_ok());
    }

    #[test]
    fn to_connection_builds_vault_entry_and_preserves_edit_extras() {
        let form = filled_form();
        let connection = form.to_connection(None).expect("connection");
        assert_eq!(connection.name, "lab-nas");
        assert_eq!(connection.host, "nas.lab.example.com");
        assert_eq!(connection.port, Some(22));
        assert_eq!(connection.username.as_deref(), Some("ops"));
        assert_eq!(connection.tags, ["lab", "nas"]);
        assert!(connection.secret_ref.is_none());
        assert!(connection.logging_enabled);

        let mut existing = connection.clone();
        existing.extra.insert(
            "ssh_security_tier".to_owned(),
            serde_json::Value::String("strict".to_owned()),
        );
        existing.jump_host = Some("ops@bastion.example.com:2222".to_owned());
        existing.identity_file = Some("~/.ssh/id_ed25519".to_owned());
        let mut edit = ConnectionFormState::new_edit(&existing);
        edit.protocol = ProtocolKind::Rdp;
        edit.port = "3389".to_owned();
        let updated = edit.to_connection(Some(&existing)).expect("updated");
        assert_eq!(updated.id, existing.id);
        assert_eq!(updated.protocol, ProtocolKind::Rdp);
        assert_eq!(
            updated.extra.get("ssh_security_tier"),
            existing.extra.get("ssh_security_tier")
        );
        // SSH transport options prefilled from the vault survive an edit.
        assert_eq!(updated.jump_host, existing.jump_host);
        assert_eq!(updated.identity_file, existing.identity_file);

        edit.secret_ref = "plaintext-password".to_owned();
        assert!(
            edit.to_connection(Some(&existing))
                .expect_err("invalid secret")
                .contains("Invalid secret reference")
        );
    }

    #[test]
    fn jump_host_and_identity_file_round_trip_and_are_validated() {
        let mut form = filled_form();
        form.jump_host = " ops@bastion.example.com:2222 ".to_owned();
        form.identity_file = "~/.ssh/id_ed25519".to_owned();
        let connection = form.to_connection(None).expect("connection");
        assert_eq!(
            connection.jump_host.as_deref(),
            Some("ops@bastion.example.com:2222")
        );
        assert_eq!(
            connection.identity_file.as_deref(),
            Some("~/.ssh/id_ed25519")
        );

        // Editing prefills both fields, and clearing them drops the option.
        let mut edit = ConnectionFormState::new_edit(&connection);
        assert_eq!(edit.jump_host, "ops@bastion.example.com:2222");
        assert_eq!(edit.identity_file, "~/.ssh/id_ed25519");
        edit.jump_host = "   ".to_owned();
        edit.identity_file = String::new();
        let cleared = edit.to_connection(Some(&connection)).expect("cleared");
        assert!(cleared.jump_host.is_none());
        assert!(cleared.identity_file.is_none());

        // Option and shell injection never reach `ssh` argv.
        for jump in ["-oProxyCommand=id", "bastion;rm -rf /", "user@host:0"] {
            edit.jump_host = jump.to_owned();
            let error = edit
                .to_connection(Some(&connection))
                .expect_err("invalid jump host");
            assert!(error.contains("Invalid jump host"), "{jump}: {error}");
        }
        edit.jump_host.clear();
        for identity in ["-oBad", "key\0name"] {
            edit.identity_file = identity.to_owned();
            let error = edit
                .to_connection(Some(&connection))
                .expect_err("invalid identity file");
            assert!(
                error.contains("Invalid identity file"),
                "{identity:?}: {error}"
            );
        }

        // Empty rows render the expected shape instead of a blank line.
        let blank = ConnectionFormState::new_add(None);
        assert_eq!(
            blank.value_label(FormField::JumpHost, &[]),
            "user@bastion:2222 (optional)"
        );
        assert_eq!(
            blank.value_label(FormField::IdentityFile, &[]),
            "~/.ssh/id_ed25519 (optional)"
        );
    }

    #[test]
    fn unlock_dialog_masks_and_zeroizes_the_password_buffer() {
        let mut dialog = UnlockDialogState::new();
        assert!(dialog.is_empty());
        assert!(dialog.take_password().is_none());

        dialog.push_str("hunter");
        dialog.push_str("2");
        dialog.backspace();
        assert_eq!(dialog.masked(), "••••••");
        assert_eq!(dialog.secret(), "hunter");
        assert!(!format!("{dialog:?}").contains("hunter"));

        let password = dialog.take_password().expect("password");
        assert_eq!(password.expose_secret(), "hunter");
        assert!(dialog.is_empty());
        assert!(dialog.take_password().is_none());
    }
}
