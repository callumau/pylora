//! Modal dialog state for the Pylora desktop shell.
//!
//! Both modals are pure state: this module owns the typing buffers, field
//! focus, and validation, while [`crate::state::AppState`] owns every action
//! that touches the vault or Git. That keeps a dialog unit-testable without a
//! window, and secret material stays inside zeroizing wrappers.

use std::collections::BTreeMap;

use pylora_core::SecretString;
use pylora_core::Uuid;
use zeroize::{Zeroize, Zeroizing};

use pylora_core::{
    AuthMethod, ConnectionEntry, FieldValue, FolderEntry, IdentityAuthMethod, IdentityEntry,
    ProtocolKind, SecretRef, validate_hostname, validate_identity_file, validate_jump_host,
    validate_username,
};

use crate::settings::PasswordManagerChoice;
use crate::state::{folder_path, protocol_label};
use crate::text_input::{
    backspace_at, delete_at, delete_word_back, insert_str_at, move_home, move_left, move_right,
};

/// Destructive action awaiting one explicit confirmation.
///
/// Every right-click menu, inspector button and Git history row routes its
/// destructive action through the same modal, so a stray click can never
/// remove a vault entity or rewrite Git history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmAction {
    #[cfg_attr(not(test), allow(dead_code))]
    DeleteConnection {
        id: Uuid,
        name: String,
    },
    #[cfg_attr(not(test), allow(dead_code))]
    DeleteFolder {
        id: Uuid,
        name: String,
        affected_connections: usize,
    },
    #[cfg_attr(not(test), allow(dead_code))]
    DeleteVaultIdentity {
        id: Uuid,
        name: String,
    },
    #[cfg_attr(not(test), allow(dead_code))]
    DeletePersonalIdentity {
        id: Uuid,
        name: String,
    },
    RevertCommit {
        hash: String,
        subject: String,
    },
}

impl ConfirmAction {
    /// Modal heading.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn title(&self) -> &'static str {
        match self {
            Self::DeleteConnection { .. } => "Delete Connection",
            Self::DeleteFolder { .. } => "Delete Folder",
            Self::DeleteVaultIdentity { .. } | Self::DeletePersonalIdentity { .. } => {
                "Delete Identity"
            }
            Self::RevertCommit { .. } => "Revert Commit",
        }
    }

    /// Body copy that spells out exactly what will happen.
    #[must_use]
    #[allow(dead_code)]
    pub fn message(&self) -> String {
        match self {
            Self::DeleteConnection { name, .. } => format!(
                "Remove '{name}' from the vault? Its file is deleted and the removal is \
                 committed to Git, so the history keeps a recoverable trail."
            ),
            Self::DeleteFolder {
                name,
                affected_connections,
                ..
            } => {
                let connections = match affected_connections {
                    0 => "No connections are affected.".to_owned(),
                    1 => "1 connection moves up one level.".to_owned(),
                    count => format!("{count} connections move up one level."),
                };
                format!(
                    "Delete folder '{name}'? Its subfolders and connections are reparented, \
                     never deleted. {connections} The folder removal is committed to Git."
                )
            }
            Self::DeleteVaultIdentity { name, .. } => format!(
                "Remove identity '{name}' from the vault? Its file is deleted, this user's \
                 local bindings are dropped, and the removal is committed to Git."
            ),
            Self::DeletePersonalIdentity { name, .. } => format!(
                "Remove personal identity '{name}'? Only your local 0600 file changes — \
                 no vault file and nothing in Git is touched."
            ),
            Self::RevertCommit { hash, subject } => {
                let short: String = hash.chars().take(8).collect();
                format!(
                    "Revert '{subject}' ({short})? The vault is restored as a new commit; \
                     existing history is never rewritten."
                )
            }
        }
    }

    /// Label of the confirming button.
    #[must_use]
    #[allow(dead_code)]
    pub fn confirm_label(&self) -> &'static str {
        match self {
            Self::DeleteConnection { .. } => "Delete Connection",
            Self::DeleteFolder { .. } => "Delete Folder",
            Self::DeleteVaultIdentity { .. } | Self::DeletePersonalIdentity { .. } => {
                "Delete Identity"
            }
            Self::RevertCommit { .. } => "Revert Commit",
        }
    }
}

/// Open confirmation modal; owning it makes the dialog own `Enter`/`Escape`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmDialogState {
    pub action: ConfirmAction,
}

impl ConfirmDialogState {
    /// Modal asking to confirm `action`.
    #[must_use]
    pub fn new(action: ConfirmAction) -> Self {
        Self { action }
    }

    /// Modal heading.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn title(&self) -> &'static str {
        self.action.title()
    }

    /// Body copy that spells out exactly what will happen.
    #[must_use]
    #[allow(dead_code)]
    pub fn message(&self) -> String {
        self.action.message()
    }

    /// Label of the confirming button.
    #[must_use]
    #[allow(dead_code)]
    pub fn confirm_label(&self) -> &'static str {
        self.action.confirm_label()
    }
}

/// Focusable rows of the add/edit connection form, in `Tab` order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormField {
    Name,
    #[cfg_attr(not(test), allow(dead_code))]
    Protocol,
    #[cfg_attr(not(test), allow(dead_code))]
    Host,
    #[cfg_attr(not(test), allow(dead_code))]
    Port,
    #[cfg_attr(not(test), allow(dead_code))]
    Username,
    #[cfg_attr(not(test), allow(dead_code))]
    AuthMethod,
    #[cfg_attr(not(test), allow(dead_code))]
    Identity,
    #[cfg_attr(not(test), allow(dead_code))]
    Folder,
    #[cfg_attr(not(test), allow(dead_code))]
    SecretRef,
    #[cfg_attr(not(test), allow(dead_code))]
    JumpHost,
    #[cfg_attr(not(test), allow(dead_code))]
    IdentityFile,
    #[cfg_attr(not(test), allow(dead_code))]
    Tags,
    #[cfg_attr(not(test), allow(dead_code))]
    Logging,
    #[cfg_attr(not(test), allow(dead_code))]
    Save,
    #[cfg_attr(not(test), allow(dead_code))]
    Cancel,
}

impl FormField {
    /// Every field, in `Tab` order.
    #[cfg_attr(not(test), allow(dead_code))]
    pub const ALL: [Self; 15] = [
        Self::Name,
        Self::Protocol,
        Self::Host,
        Self::Port,
        Self::Username,
        Self::AuthMethod,
        Self::Identity,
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
    #[allow(dead_code)]
    pub fn label(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Protocol => "Protocol",
            Self::Host => "Host",
            Self::Port => "Port",
            Self::Username => "Username",
            Self::AuthMethod => "Auth method",
            Self::Identity => "Shared identity",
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
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|field| *field == self)
            .unwrap_or_default()
    }

    /// True for rows edited as single-line text.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_text_field(self) -> bool {
        matches!(
            self,
            Self::Name
                | Self::Host
                | Self::Port
                | Self::Username
                | Self::SecretRef
                | Self::JumpHost
                | Self::IdentityFile
                | Self::Tags
        )
    }
}

/// Human label of a connection auth-method pill.
#[must_use]
pub fn auth_method_label(method: AuthMethod) -> &'static str {
    match method {
        AuthMethod::SshAgent => "SSH Agent",
        AuthMethod::SshKey => "SSH Key",
        AuthMethod::Password => "Password",
        AuthMethod::SharedIdentity => "Shared Identity",
    }
}

/// Human label of a shared identity's auth-method badge.
#[must_use]
pub fn identity_auth_label(method: IdentityAuthMethod) -> &'static str {
    match method {
        IdentityAuthMethod::SshKey => "SSH Key",
        IdentityAuthMethod::Password => "Password",
        IdentityAuthMethod::SshAgent => "SSH Agent",
    }
}

/// Secret-reference schemes offered as provider pills in the picker.
pub const SECRET_SCHEMES: [&str; 12] = [
    "op",
    "bw",
    "keychain",
    "keepassxc",
    "pass",
    "ssh-agent",
    "keeper",
    "protonpass",
    "dashlane",
    "doppler",
    "infisical",
    "var",
];

/// Human label of a secret-reference scheme pill.
#[must_use]
#[allow(dead_code)]
pub fn secret_scheme_label(scheme: &str) -> &'static str {
    match scheme {
        "op" => "1Password",
        "bw" => "Bitwarden",
        "keychain" => "OS Keychain",
        "keepassxc" => "KeePassXC",
        "pass" => "pass",
        "ssh-agent" => "SSH Agent",
        "keeper" => "Keeper",
        "protonpass" => "Proton Pass",
        "dashlane" => "Dashlane",
        "doppler" => "Doppler",
        "infisical" => "Infisical",
        "var" => "Variable",
        _ => "Custom",
    }
}

/// Input row that receives typing inside the secret picker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretPickerInput {
    VaultOrGroup,
    ItemName,
    #[cfg_attr(not(test), allow(dead_code))]
    CustomAttribute,
}

impl SecretPickerInput {
    /// Stable index used for GPUI element ids.
    #[must_use]
    #[allow(dead_code)]
    pub fn index(self) -> usize {
        match self {
            Self::VaultOrGroup => 0,
            Self::ItemName => 1,
            Self::CustomAttribute => 2,
        }
    }
}

/// Attribute of the selected secret item written into the reference URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretAttributeKind {
    Password,
    #[cfg_attr(not(test), allow(dead_code))]
    Username,
    #[cfg_attr(not(test), allow(dead_code))]
    Notes,
    #[cfg_attr(not(test), allow(dead_code))]
    PrivateKey,
    #[cfg_attr(not(test), allow(dead_code))]
    Custom,
}

impl SecretAttributeKind {
    /// Every attribute pill, left to right.
    #[allow(dead_code)]
    pub const ALL: [Self; 5] = [
        Self::Password,
        Self::Username,
        Self::Notes,
        Self::PrivateKey,
        Self::Custom,
    ];

    /// Pill label shown in the picker.
    #[must_use]
    #[allow(dead_code)]
    pub fn label(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Username => "username",
            Self::Notes => "notes",
            Self::PrivateKey => "private key",
            Self::Custom => "Custom field",
        }
    }

    /// Stable index used for GPUI element ids.
    #[must_use]
    #[allow(dead_code)]
    pub fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|kind| *kind == self)
            .unwrap_or_default()
    }

    /// Split a URI attribute segment back into a pill and its custom text.
    #[cfg_attr(not(test), allow(dead_code))]
    fn from_uri_segment(segment: &str) -> (Self, String) {
        match segment {
            "password" | "" => (Self::Password, String::new()),
            "username" => (Self::Username, String::new()),
            "notes" | "notesPlain" => (Self::Notes, String::new()),
            "private_key" | "private key" => (Self::PrivateKey, String::new()),
            other => (Self::Custom, other.to_owned()),
        }
    }

    /// URI attribute segment for `scheme`, `None` when it is incomplete.
    ///
    /// Providers name the same concept differently: 1Password uses
    /// `notesPlain` / `private key`, while Bitwarden uses `notes` /
    /// `private_key`.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn as_segment(&self, scheme: &str, custom: &str) -> Option<String> {
        let segment = match (scheme, self) {
            ("bw", Self::Password) | ("op", Self::Password) => "password".to_owned(),
            ("bw", Self::Username) | ("op", Self::Username) => "username".to_owned(),
            ("bw", Self::Notes) => "notes".to_owned(),
            ("op", Self::Notes) => "notesPlain".to_owned(),
            ("bw", Self::PrivateKey) => "private_key".to_owned(),
            ("op", Self::PrivateKey) => "private key".to_owned(),
            ("keeper" | "protonpass" | "dashlane", Self::Password) => "password".to_owned(),
            ("keeper" | "protonpass" | "dashlane", Self::Username) => "username".to_owned(),
            ("keeper" | "protonpass" | "dashlane", Self::Notes) => "notes".to_owned(),
            (_, Self::Custom) => secret_segment(custom),
            _ => return None,
        };
        (!segment.is_empty()).then_some(segment)
    }
}

/// One discovered secret item offered by the picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretPickerItem {
    pub scheme: String,
    pub vault: Option<String>,
    pub name: String,
    pub reference_base: String,
}

impl SecretPickerItem {
    /// Discover an item from a reference already stored in the vault.
    ///
    /// Live provider catalogs are mapped by the GUI state layer; this keeps
    /// stored references available even when no provider CLI answers.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn from_reference(reference: &SecretRef) -> Option<Self> {
        let scheme = reference.scheme().to_owned();
        let path = reference.path();
        if path.is_empty() {
            return None;
        }
        let (vault, name) = match scheme.as_str() {
            "op" => {
                // `op://vault/item[/attribute]`; the bare `op://item` form has
                // no vault segment.
                let mut parts = path.splitn(3, '/');
                let first = parts.next().unwrap_or_default();
                parts.next().map_or((None, first.to_owned()), |item| {
                    (Some(first.to_owned()), item.to_owned())
                })
            }
            "keychain" => path.split_once('/').map_or_else(
                || (None, path.to_owned()),
                |(service, account)| (Some(service.to_owned()), account.to_owned()),
            ),
            "keepassxc" => path.split_once('#').map_or_else(
                || (None, path.to_owned()),
                |(database, entry)| (Some(database.to_owned()), entry.to_owned()),
            ),
            "bw" => {
                // `bw://item[/attribute]`; the stored reference often carries
                // the attribute, which is not part of the item name.
                let item = path.split_once('/').map_or(path, |(item, _)| item);
                (None, item.to_owned())
            }
            "pass" => {
                // Entries inside a folder keep their full path as the name and
                // report the folder as the vault, matching `list_items`.
                path.rsplit_once('/').map_or_else(
                    || (None, path.to_owned()),
                    |(folder, _)| (Some(folder.to_owned()), path.to_owned()),
                )
            }
            "keeper" => {
                // `keeper://<record>[/<field>]`; a known trailing field (or a
                // two-segment uid/custom reference) is not part of the name.
                let segments: Vec<&str> = path.split('/').collect();
                let last = segments.last().copied().unwrap_or_default();
                let known = matches!(last, "password" | "login" | "username" | "notes");
                let record = if segments.len() > 1 && (known || segments.len() == 2) {
                    segments[..segments.len() - 1].join("/")
                } else {
                    path.to_owned()
                };
                (None, record)
            }
            "protonpass" => {
                // `protonpass://<vault>/<item>[/<field>]`.
                let mut segments = path.splitn(3, '/');
                let first = segments.next().unwrap_or_default();
                match (segments.next(), segments.next()) {
                    (Some(item), _) => (Some(first.to_owned()), item.to_owned()),
                    _ => (None, first.to_owned()),
                }
            }
            "dashlane" => {
                // `dashlane://<item>[/<field>]`.
                let item = path.split_once('/').map_or(path, |(item, _)| item);
                (None, item.to_owned())
            }
            "doppler" => {
                // `doppler://<project>/<config>/<secret>`; the first two
                // segments ride in the picker's vault field.
                let segments: Vec<&str> = path.split('/').collect();
                if segments.len() >= 3 {
                    (
                        Some(segments[..segments.len() - 1].join("/")),
                        segments[segments.len() - 1].to_owned(),
                    )
                } else if segments.len() == 2 {
                    (Some(segments[0].to_owned()), segments[1].to_owned())
                } else {
                    (None, path.to_owned())
                }
            }
            "infisical" => {
                // `infisical://<project>/<env>[/<path>]/<secret>`; everything
                // before the secret name rides in the vault field.
                let segments: Vec<&str> = path.split('/').collect();
                if segments.len() >= 2 {
                    (
                        Some(segments[..segments.len() - 1].join("/")),
                        segments[segments.len() - 1].to_owned(),
                    )
                } else {
                    (None, path.to_owned())
                }
            }
            _ => (None, path.to_owned()),
        };
        Some(Self {
            scheme,
            vault,
            name,
            reference_base: reference.as_uri(),
        })
    }
}

/// Inline secret-reference picker state, owned by the connection form.
#[derive(Debug, Clone)]
pub struct SecretPickerState {
    /// True while the picker panel is expanded inside the connection modal.
    #[cfg_attr(not(test), allow(dead_code))]
    pub open: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    pub provider_scheme: String,
    #[cfg_attr(not(test), allow(dead_code))]
    pub vault_or_group: String,
    #[cfg_attr(not(test), allow(dead_code))]
    pub item_name: String,
    #[cfg_attr(not(test), allow(dead_code))]
    pub attribute_kind: SecretAttributeKind,
    #[cfg_attr(not(test), allow(dead_code))]
    pub custom_attribute: String,
    #[cfg_attr(not(test), allow(dead_code))]
    pub active_input: SecretPickerInput,
    /// Byte cursor inside the active picker input.
    #[cfg_attr(not(test), allow(dead_code))]
    pub cursor: usize,
    #[cfg_attr(not(test), allow(dead_code))]
    pub items: Vec<SecretPickerItem>,
    /// Non-fatal explanation of an empty or incomplete item list, e.g. a
    /// locked or missing provider CLI. Manual entry always stays available.
    #[cfg_attr(not(test), allow(dead_code))]
    pub status_note: Option<String>,
    /// True while the live provider catalog loads on a background thread.
    #[cfg_attr(not(test), allow(dead_code))]
    pub loading: bool,
    /// Monotonic id of the in-flight live load; stale results are discarded.
    #[cfg_attr(not(test), allow(dead_code))]
    pub load_generation: u64,
}

impl SecretPickerState {
    /// Closed picker for `provider_scheme`, falling back to `op`.
    #[must_use]
    pub fn new(provider_scheme: &str) -> Self {
        let provider_scheme = normalize_scheme(provider_scheme);
        let active_input = if matches!(
            provider_scheme.as_str(),
            "op" | "keychain" | "keepassxc" | "protonpass" | "doppler" | "infisical"
        ) {
            SecretPickerInput::VaultOrGroup
        } else {
            SecretPickerInput::ItemName
        };
        Self {
            open: false,
            provider_scheme,
            vault_or_group: String::new(),
            item_name: String::new(),
            attribute_kind: SecretAttributeKind::Password,
            custom_attribute: String::new(),
            active_input,
            cursor: 0,
            items: Vec::new(),
            status_note: None,
            loading: false,
            load_generation: 0,
        }
    }

    /// Scheme seeded from the user's preferred password manager.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn scheme_for(choice: PasswordManagerChoice) -> &'static str {
        match choice {
            PasswordManagerChoice::Auto | PasswordManagerChoice::OnePassword => "op",
            PasswordManagerChoice::Keychain => "keychain",
            PasswordManagerChoice::Bitwarden => "bw",
            PasswordManagerChoice::KeePassXc => "keepassxc",
            PasswordManagerChoice::Pass => "pass",
            PasswordManagerChoice::Keeper => "keeper",
            PasswordManagerChoice::ProtonPass => "protonpass",
            PasswordManagerChoice::Dashlane => "dashlane",
            PasswordManagerChoice::Doppler => "doppler",
            PasswordManagerChoice::Infisical => "infisical",
        }
    }

    /// Picker prefilled from an existing reference, keeping `provider_scheme`
    /// when the field is blank or cannot be parsed.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn from_secret_ref(provider_scheme: &str, raw: &str) -> Self {
        let mut picker = Self::new(provider_scheme);
        if let Ok(reference) = SecretRef::parse(raw) {
            picker.provider_scheme = reference.scheme().to_owned();
            picker.fill_from_path(reference.path());
        }
        picker
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn fill_from_path(&mut self, path: &str) {
        match self.provider_scheme.as_str() {
            "op" => {
                let mut parts = path.splitn(3, '/');
                let vault = parts.next().unwrap_or_default();
                match parts.next() {
                    Some(item) => {
                        self.vault_or_group = vault.to_owned();
                        self.item_name = item.to_owned();
                        if let Some(attribute) = parts.next() {
                            self.set_attribute(attribute);
                        }
                    }
                    None => self.item_name = vault.to_owned(),
                }
            }
            "bw" => {
                if let Some((item, attribute)) = path.split_once('/') {
                    self.item_name = item.to_owned();
                    self.set_attribute(attribute);
                } else {
                    self.item_name = path.to_owned();
                }
            }
            "keychain" => {
                if let Some((service, account)) = path.split_once('/') {
                    self.vault_or_group = service.to_owned();
                    self.item_name = account.to_owned();
                } else {
                    self.vault_or_group = path.to_owned();
                }
            }
            "keepassxc" => {
                if let Some((database, entry)) = path.split_once('#') {
                    self.vault_or_group = database.to_owned();
                    self.item_name = entry.to_owned();
                } else {
                    self.vault_or_group = path.to_owned();
                }
            }
            "keeper" => {
                let segments: Vec<&str> = path.split('/').collect();
                let last = segments.last().copied().unwrap_or_default();
                let known = matches!(last, "password" | "login" | "username" | "notes");
                if segments.len() > 1 && (known || segments.len() == 2) {
                    self.item_name = segments[..segments.len() - 1].join("/");
                    self.set_attribute(last);
                } else {
                    self.item_name = path.to_owned();
                }
            }
            "protonpass" => {
                let mut parts = path.splitn(3, '/');
                let vault = parts.next().unwrap_or_default();
                match parts.next() {
                    Some(item) => {
                        self.vault_or_group = vault.to_owned();
                        self.item_name = item.to_owned();
                        if let Some(attribute) = parts.next() {
                            self.set_attribute(attribute);
                        }
                    }
                    None => self.item_name = vault.to_owned(),
                }
            }
            "dashlane" => {
                if let Some((item, attribute)) = path.split_once('/') {
                    self.item_name = item.to_owned();
                    self.set_attribute(attribute);
                } else {
                    self.item_name = path.to_owned();
                }
            }
            "doppler" | "infisical" => {
                // Everything before the final secret-name segment rides in
                // the vault field (`project/config`, resp. `project/env/path`).
                let segments: Vec<&str> = path.split('/').collect();
                if segments.len() >= 2 {
                    self.vault_or_group = segments[..segments.len() - 1].join("/");
                    self.item_name = segments[segments.len() - 1].to_owned();
                } else {
                    self.item_name = path.to_owned();
                }
            }
            _ => self.item_name = path.to_owned(),
        }
        self.active_input = self.default_input();
        self.cursor = self.active_len();
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn set_attribute(&mut self, attribute: &str) {
        let (kind, custom) = SecretAttributeKind::from_uri_segment(attribute);
        self.attribute_kind = kind;
        self.custom_attribute = custom;
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn default_input(&self) -> SecretPickerInput {
        if self.vault_visible() {
            SecretPickerInput::VaultOrGroup
        } else {
            SecretPickerInput::ItemName
        }
    }

    /// Whether this scheme groups items under a vault/service/database.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn vault_visible(&self) -> bool {
        matches!(
            self.provider_scheme.as_str(),
            "op" | "keychain" | "keepassxc" | "protonpass" | "doppler" | "infisical"
        )
    }

    /// Whether this scheme addresses a field inside the item.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn attribute_visible(&self) -> bool {
        matches!(
            self.provider_scheme.as_str(),
            "op" | "bw" | "keeper" | "protonpass" | "dashlane"
        )
    }

    /// Label of the vault/service/database input for the current scheme.
    #[must_use]
    #[allow(dead_code)]
    pub fn vault_label(&self) -> &'static str {
        match self.provider_scheme.as_str() {
            "keychain" => "Service",
            "keepassxc" => "Database path",
            "doppler" => "Project / config",
            "infisical" => "Project / env / path",
            _ => "Vault",
        }
    }

    /// Placeholder of the vault/service/database input.
    #[must_use]
    #[allow(dead_code)]
    pub fn vault_placeholder(&self) -> &'static str {
        match self.provider_scheme.as_str() {
            "keychain" => "pylora",
            "keepassxc" => "~/vaults/infra.kdbx",
            "doppler" => "acme-infra/prod",
            "infisical" => "project-id/prod",
            _ => "acme-infra",
        }
    }

    /// Label of the item/entry input for the current scheme.
    #[must_use]
    #[allow(dead_code)]
    pub fn item_label(&self) -> &'static str {
        match self.provider_scheme.as_str() {
            "keychain" => "Account",
            "keepassxc" => "Entry",
            "pass" => "Entry",
            "ssh-agent" => "Key",
            "var" => "Variable",
            "keeper" => "Record",
            "doppler" | "infisical" => "Secret",
            _ => "Item",
        }
    }

    /// Placeholder of the item/entry input.
    #[must_use]
    #[allow(dead_code)]
    pub fn item_placeholder(&self) -> &'static str {
        match self.provider_scheme.as_str() {
            "op" | "bw" => "prod-bastion-1",
            "keychain" => "alice@bastion1",
            "keepassxc" => "Bastions/prod-bastion-1",
            "ssh-agent" => "pylora/prod-bastion",
            "var" => "prod_ssh_password",
            "keeper" => "record-uid",
            "protonpass" | "dashlane" => "prod-bastion-1",
            "doppler" | "infisical" => "DATABASE_URL",
            _ => "infra/bastions/prod",
        }
    }

    /// Switch provider pill, keeping typed values that still apply.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_scheme(&mut self, scheme: &str) {
        self.provider_scheme = normalize_scheme(scheme);
        self.status_note = None;
        if !self.attribute_visible() {
            self.attribute_kind = SecretAttributeKind::Password;
            self.custom_attribute.clear();
        }
        self.active_input = self.default_input();
        self.cursor = self.active_len();
    }

    /// Step focus through the visible picker inputs.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn cycle_input(&mut self, forward: bool) {
        let inputs = self.visible_inputs();
        let current = inputs
            .iter()
            .position(|input| *input == self.active_input)
            .unwrap_or(0);
        let next = if forward {
            (current + 1) % inputs.len()
        } else {
            (current + inputs.len() - 1) % inputs.len()
        };
        self.active_input = inputs[next];
        self.cursor = self.active_len();
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn visible_inputs(&self) -> Vec<SecretPickerInput> {
        let mut inputs = Vec::new();
        if self.vault_visible() {
            inputs.push(SecretPickerInput::VaultOrGroup);
        }
        inputs.push(SecretPickerInput::ItemName);
        if self.attribute_visible() && self.attribute_kind == SecretAttributeKind::Custom {
            inputs.push(SecretPickerInput::CustomAttribute);
        }
        inputs
    }

    /// Focus one picker input (click or programmatic focus).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn focus_input(&mut self, input: SecretPickerInput) {
        self.active_input = input;
        self.cursor = self.active_len();
    }

    /// Byte length of the focused picker input.
    #[cfg_attr(not(test), allow(dead_code))]
    fn active_len(&self) -> usize {
        self.buffer().len()
    }

    /// Insert typed characters into the focused picker input at the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn insert_str(&mut self, text: &str) {
        let text = text
            .chars()
            .filter(|ch| !ch.is_control())
            .collect::<String>();
        if text.is_empty() {
            return;
        }
        let mut cursor = self.cursor;
        insert_str_at(self.buffer_mut(), &mut cursor, &text);
        self.cursor = cursor;
    }

    /// Delete the character before the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn backspace(&mut self) {
        let mut cursor = self.cursor;
        backspace_at(self.buffer_mut(), &mut cursor);
        self.cursor = cursor;
    }

    /// Delete the character after the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn delete(&mut self) {
        let mut cursor = self.cursor;
        delete_at(self.buffer_mut(), &mut cursor);
        self.cursor = cursor;
    }

    /// Delete the word before the cursor (`Ctrl+Backspace`).
    #[allow(dead_code)]
    pub fn delete_word_back(&mut self) {
        let mut cursor = self.cursor;
        delete_word_back(self.buffer_mut(), &mut cursor);
        self.cursor = cursor;
    }

    /// Move the cursor one character left inside the focused input.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_left(&mut self) {
        let mut cursor = self.cursor;
        move_left(self.buffer(), &mut cursor);
        self.cursor = cursor;
    }

    /// Move the cursor one character right inside the focused input.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_right(&mut self) {
        let mut cursor = self.cursor;
        move_right(self.buffer(), &mut cursor);
        self.cursor = cursor;
    }

    /// Move the cursor to the start of the focused input.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_home(&mut self) {
        move_home(&mut self.cursor);
    }

    /// Move the cursor to the end of the focused input.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_end(&mut self) {
        self.cursor = self.active_len();
    }

    /// Clear the focused picker input.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn clear_active(&mut self) {
        self.buffer_mut().clear();
        self.cursor = 0;
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn buffer(&self) -> &String {
        match self.active_input {
            SecretPickerInput::VaultOrGroup => &self.vault_or_group,
            SecretPickerInput::ItemName => &self.item_name,
            SecretPickerInput::CustomAttribute => &self.custom_attribute,
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn buffer_mut(&mut self) -> &mut String {
        match self.active_input {
            SecretPickerInput::VaultOrGroup => &mut self.vault_or_group,
            SecretPickerInput::ItemName => &mut self.item_name,
            SecretPickerInput::CustomAttribute => &mut self.custom_attribute,
        }
    }

    /// Fill the vault and item fields from one discovered item.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn apply_item(&mut self, item: &SecretPickerItem) {
        self.provider_scheme = normalize_scheme(&item.scheme);
        // Assign unconditionally: switching from a vaulted provider to `bw` /
        // `pass` must not leave the previous vault text behind.
        self.vault_or_group = item.vault.clone().unwrap_or_default();
        self.item_name = item.name.clone();
        self.active_input = SecretPickerInput::ItemName;
        self.cursor = self.item_name.len();
    }

    /// Items of the active scheme matching the typed item name / filter.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn filtered_items(&self) -> Vec<&SecretPickerItem> {
        let query = self.item_name.trim().to_lowercase();
        self.items
            .iter()
            .filter(|item| item.scheme == self.provider_scheme)
            .filter(|item| {
                query.is_empty()
                    || item.name.to_lowercase().contains(&query)
                    || item.reference_base.to_lowercase().contains(&query)
            })
            .collect()
    }

    /// Build the `scheme://path` URI for the current picker values.
    ///
    /// Returns `None` while the selection is incomplete, and only ever returns
    /// a URI that [`SecretRef::parse`] accepts.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn build_uri(&self) -> Option<String> {
        let item = secret_segment(&self.item_name);
        if item.is_empty() {
            return None;
        }
        let vault = secret_segment(&self.vault_or_group);
        let uri = match self.provider_scheme.as_str() {
            "op" => {
                if vault.is_empty() {
                    return None;
                }
                format!(
                    "op://{vault}/{item}/{}",
                    self.attribute_kind
                        .as_segment(&self.provider_scheme, &self.custom_attribute)?
                )
            }
            "bw" => format!(
                "bw://{item}/{}",
                self.attribute_kind
                    .as_segment(&self.provider_scheme, &self.custom_attribute)?
            ),
            "keychain" => {
                if vault.is_empty() {
                    return None;
                }
                format!("keychain://{vault}/{item}")
            }
            "keepassxc" => {
                if vault.is_empty() {
                    return None;
                }
                format!("keepassxc://{vault}#{item}")
            }
            "keeper" => format!(
                "keeper://{item}/{}",
                self.attribute_kind
                    .as_segment(&self.provider_scheme, &self.custom_attribute)?
            ),
            "protonpass" => {
                if vault.is_empty() {
                    return None;
                }
                format!(
                    "protonpass://{vault}/{item}/{}",
                    self.attribute_kind
                        .as_segment(&self.provider_scheme, &self.custom_attribute)?
                )
            }
            "dashlane" => format!(
                "dashlane://{item}/{}",
                self.attribute_kind
                    .as_segment(&self.provider_scheme, &self.custom_attribute)?
            ),
            "doppler" | "infisical" => {
                if vault.is_empty() {
                    return None;
                }
                format!("{}://{vault}/{item}", self.provider_scheme)
            }
            "pass" => format!("pass://{item}"),
            "ssh-agent" => format!("ssh-agent://{item}"),
            "var" => format!("var://{item}"),
            _ => return None,
        };
        SecretRef::parse(&uri).ok().map(|_| uri)
    }
}

/// Normalise a provider scheme, falling back to `op` for unknown input.
fn normalize_scheme(scheme: &str) -> String {
    let trimmed = scheme.trim().trim_end_matches("://");
    if SECRET_SCHEMES.contains(&trimmed) {
        trimmed.to_owned()
    } else {
        "op".to_owned()
    }
}

/// Trim a URI segment and drop whitespace the URI grammar forbids, keeping the
/// internal ASCII spaces real password-manager item names contain.
#[cfg_attr(not(test), allow(dead_code))]
fn secret_segment(text: &str) -> String {
    text.trim()
        .chars()
        .filter(|ch| !(ch.is_control() || (ch.is_whitespace() && *ch != ' ')))
        .collect()
}

/// Typed state of the add (`editing_id: None`) or edit connection modal.
#[derive(Debug, Clone)]
pub struct ConnectionFormState {
    /// Connection being edited, or `None` when adding a new one.
    #[cfg_attr(not(test), allow(dead_code))]
    pub editing_id: Option<Uuid>,
    pub name: String,
    pub host: String,
    /// Port as typed, parsed and range-checked on save.
    pub port: String,
    pub username: String,
    /// Explicit auth method, `None` while the form leaves it to detection.
    pub auth_method: Option<AuthMethod>,
    /// Shared identity bound to the connection (`AuthMethod::SharedIdentity`).
    pub identity_id: Option<Uuid>,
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
    #[cfg_attr(not(test), allow(dead_code))]
    pub active_field: FormField,
    /// Byte cursor inside the active text row (always on a char boundary).
    #[cfg_attr(not(test), allow(dead_code))]
    pub cursor: usize,
    /// Inline secret-reference picker, closed by default.
    #[cfg_attr(not(test), allow(dead_code))]
    pub secret_picker: SecretPickerState,
    /// Validation or persistence failure shown inside the modal.
    #[cfg_attr(not(test), allow(dead_code))]
    pub error: Option<String>,
}

impl ConnectionFormState {
    /// Default port for a protocol.
    #[must_use]
    pub fn default_port(protocol: &ProtocolKind) -> &'static str {
        match protocol {
            ProtocolKind::Rdp => "3389",
            ProtocolKind::Vnc => "5900",
            ProtocolKind::Serial => "0",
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
            auth_method: None,
            identity_id: None,
            protocol: ProtocolKind::Ssh,
            folder_id,
            secret_ref: String::new(),
            jump_host: String::new(),
            identity_file: String::new(),
            tags: String::new(),
            logging_enabled: true,
            active_field: FormField::Name,
            cursor: 0,
            secret_picker: SecretPickerState::new("op"),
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
            auth_method: connection.auth_method,
            identity_id: connection.identity_id,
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
            cursor: connection.name.len(),
            secret_picker: SecretPickerState::new("op"),
            error: None,
        }
    }

    /// True when the modal updates an existing connection.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_edit(&self) -> bool {
        self.editing_id.is_some()
    }

    /// Modal heading.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn title(&self) -> &'static str {
        if self.is_edit() {
            "Edit Connection"
        } else {
            "New Connection"
        }
    }

    /// Choose the protocol, following its default port while the port still
    /// holds the previous protocol's default.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_protocol(&mut self, protocol: ProtocolKind) {
        let previous_default = Self::default_port(&self.protocol);
        if self.port.trim().is_empty() || self.port.trim() == previous_default {
            self.port = Self::default_port(&protocol).to_owned();
        }
        self.protocol = protocol;
    }

    /// Step through SSH → RDP → VNC (or back).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn cycle_protocol(&mut self, forward: bool) {
        let next = match (&self.protocol, forward) {
            (ProtocolKind::Ssh, true) => ProtocolKind::Rdp,
            (ProtocolKind::Rdp, true) => ProtocolKind::Vnc,
            (ProtocolKind::Vnc, true) => ProtocolKind::Ssh,
            (ProtocolKind::Ssh, false) => ProtocolKind::Vnc,
            (ProtocolKind::Rdp, false) => ProtocolKind::Ssh,
            (ProtocolKind::Vnc, false)
            | (ProtocolKind::Serial, _)
            | (ProtocolKind::Custom(_), _) => ProtocolKind::Rdp,
        };
        self.set_protocol(next);
    }

    /// Step through Root and every vault folder.
    #[cfg_attr(not(test), allow(dead_code))]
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
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn focus_next(&mut self) {
        let index = self.active_field.index();
        self.active_field = FormField::ALL[(index + 1) % FormField::ALL.len()];
        self.cursor = self.active_field_len();
    }

    /// Move focus to the previous field, wrapping at the start.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn focus_prev(&mut self) {
        let index = self.active_field.index();
        self.active_field =
            FormField::ALL[(index + FormField::ALL.len() - 1) % FormField::ALL.len()];
        self.cursor = self.active_field_len();
    }

    /// Focus one row and put the cursor at the end of its text.
    #[allow(dead_code)]
    pub fn focus_field(&mut self, field: FormField) {
        self.active_field = field;
        self.cursor = self.active_field_len();
    }

    /// Byte length of the active text row (`0` for pill and action rows).
    #[cfg_attr(not(test), allow(dead_code))]
    fn active_field_len(&self) -> usize {
        self.field_text(self.active_field).map_or(0, String::len)
    }

    /// Append typed characters to the focused text field.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn insert_str(&mut self, text: &str) {
        let text = text
            .chars()
            .filter(|ch| !ch.is_control())
            .collect::<String>();
        if text.is_empty() {
            return;
        }
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.field_text_mut(field) {
            insert_str_at(buffer, &mut cursor, &text);
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Insert pasted text into the focused text field without line breaks.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn paste(&mut self, text: &str) {
        let cleaned = text
            .chars()
            .filter(|ch| !matches!(ch, '\r' | '\n'))
            .collect::<String>();
        if cleaned.is_empty() {
            return;
        }
        self.insert_str(&cleaned);
    }

    /// Delete the character before the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn backspace(&mut self) {
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.field_text_mut(field) {
            backspace_at(buffer, &mut cursor);
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Delete the character after the cursor (`Delete`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn delete(&mut self) {
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.field_text_mut(field) {
            delete_at(buffer, &mut cursor);
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Delete the word before the cursor (`Ctrl+Backspace`).
    #[allow(dead_code)]
    pub fn delete_word_back(&mut self) {
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.field_text_mut(field) {
            delete_word_back(buffer, &mut cursor);
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Move the cursor one character left inside the active text row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_left(&mut self) {
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.field_text(field) {
            move_left(buffer, &mut cursor);
        }
        self.cursor = cursor;
    }

    /// Move the cursor one character right inside the active text row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_right(&mut self) {
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.field_text(field) {
            move_right(buffer, &mut cursor);
        }
        self.cursor = cursor;
    }

    /// Move the cursor to the start of the active text row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_home(&mut self) {
        move_home(&mut self.cursor);
    }

    /// Move the cursor to the end of the active text row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_end(&mut self) {
        self.cursor = self.active_field_len();
    }

    /// Clear the focused text field.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn clear_active_field(&mut self) {
        let field = self.active_field;
        if let Some(buffer) = self.field_text_mut(field) {
            buffer.clear();
        }
        self.cursor = 0;
        self.error = None;
    }

    /// Raw typed text of a text row; `None` for protocol, folder and action
    /// rows, which render their own controls.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn raw_text(&self, field: FormField) -> Option<&str> {
        self.field_text(field).map(String::as_str)
    }

    /// Hint rendered in dim text while a text row is still empty.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn placeholder(field: FormField) -> &'static str {
        match field {
            FormField::Name => "e.g. prod-bastion-1",
            FormField::Host => "e.g. bastion1.acme.internal",
            FormField::Port => "e.g. 22",
            FormField::Username => "e.g. alice",
            FormField::SecretRef => "e.g. op://Vault/Item/password",
            FormField::JumpHost => "e.g. user@bastion:2222",
            FormField::IdentityFile => "e.g. ~/.ssh/id_ed25519",
            FormField::Tags => "e.g. prod, eu-west",
            FormField::Protocol | FormField::Folder | FormField::Logging => "",
            FormField::AuthMethod | FormField::Identity => "",
            FormField::Save | FormField::Cancel => "",
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn field_text(&self, field: FormField) -> Option<&String> {
        match field {
            FormField::Name => Some(&self.name),
            FormField::Host => Some(&self.host),
            FormField::Port => Some(&self.port),
            FormField::Username => Some(&self.username),
            FormField::SecretRef => Some(&self.secret_ref),
            FormField::JumpHost => Some(&self.jump_host),
            FormField::IdentityFile => Some(&self.identity_file),
            FormField::Tags => Some(&self.tags),
            FormField::Protocol | FormField::Folder | FormField::Logging => None,
            FormField::AuthMethod | FormField::Identity => None,
            FormField::Save | FormField::Cancel => None,
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn field_text_mut(&mut self, field: FormField) -> Option<&mut String> {
        match field {
            FormField::Name => Some(&mut self.name),
            FormField::Host => Some(&mut self.host),
            FormField::Port => Some(&mut self.port),
            FormField::Username => Some(&mut self.username),
            FormField::SecretRef => Some(&mut self.secret_ref),
            FormField::JumpHost => Some(&mut self.jump_host),
            FormField::IdentityFile => Some(&mut self.identity_file),
            FormField::Tags => Some(&mut self.tags),
            FormField::Protocol | FormField::Folder | FormField::Logging => None,
            FormField::AuthMethod | FormField::Identity => None,
            FormField::Save | FormField::Cancel => None,
        }
    }

    /// Choose the auth method; leaving shared identity clears the binding.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_auth_method(&mut self, method: Option<AuthMethod>) {
        self.auth_method = method;
        if method != Some(AuthMethod::SharedIdentity) {
            self.identity_id = None;
        }
    }

    /// Bind one shared identity, which implies the shared-identity method.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_identity(&mut self, identity_id: Uuid) {
        self.identity_id = Some(identity_id);
        self.auth_method = Some(AuthMethod::SharedIdentity);
    }

    /// Step through the auth methods (and back to "Default").
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn cycle_auth_method(&mut self, forward: bool) {
        let order = [
            None,
            Some(AuthMethod::SshAgent),
            Some(AuthMethod::SshKey),
            Some(AuthMethod::Password),
            Some(AuthMethod::SharedIdentity),
        ];
        let current = order
            .iter()
            .position(|method| *method == self.auth_method)
            .unwrap_or_default();
        let next = if forward {
            (current + 1) % order.len()
        } else {
            (current + order.len() - 1) % order.len()
        };
        self.set_auth_method(order[next]);
    }

    /// Step through the shared identities bound to the form.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn cycle_identity(&mut self, forward: bool, identities: &[Uuid]) {
        let current = self
            .identity_id
            .and_then(|id| identities.iter().position(|candidate| *candidate == id));
        let next = match (current, forward) {
            (None, true) => identities.first().copied(),
            (None, false) => identities.last().copied(),
            (Some(index), true) => identities.get(index + 1).copied(),
            (Some(index), false) => index.checked_sub(1).map(|previous| identities[previous]),
        };
        match next {
            Some(id) => self.set_identity(id),
            None => self.identity_id = None,
        }
    }

    /// Left/right arrows on non-text rows: cycle protocol, folder, or logging.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn adjust(&mut self, forward: bool, folders: &[Uuid]) {
        match self.active_field {
            FormField::Protocol => self.cycle_protocol(forward),
            FormField::Folder => self.cycle_folder(forward, folders),
            FormField::Logging => self.logging_enabled = !self.logging_enabled,
            FormField::AuthMethod => self.cycle_auth_method(forward),
            _ => {}
        }
    }

    /// Render value of one row.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn value_label(&self, field: FormField, folders: &[FolderEntry]) -> String {
        match field {
            FormField::Name => self.name.clone(),
            FormField::Protocol => protocol_label(&self.protocol).to_owned(),
            FormField::Host => self.host.clone(),
            FormField::Port => self.port.clone(),
            FormField::Username => optional(&self.username),
            FormField::AuthMethod => self.auth_method.map_or_else(
                || "Default (inferred from the fields below)".to_owned(),
                |method| auth_method_label(method).to_owned(),
            ),
            FormField::Identity => self.identity_id.map_or_else(
                || "— (pick a shared identity)".to_owned(),
                |id| id.to_string(),
            ),
            FormField::Folder => self.folder_id.map_or_else(
                || "Root (no folder)".to_owned(),
                |id| folder_path(folders, id),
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
        let host = self.host.trim();
        if host.is_empty() {
            return Err("Host must not be empty".to_owned());
        }
        // Vault templates (`{{ var.host }}`) are resolved at launch time, so
        // only literal values can be checked against the injection rules here.
        if !host.contains("{{")
            && let Err(error) = validate_hostname(host)
        {
            return Err(format!("Invalid host: {error}"));
        }
        let username = self.username.trim();
        if !username.is_empty()
            && !username.contains("{{")
            && let Err(error) = validate_username(username)
        {
            return Err(format!("Invalid username: {error}"));
        }
        if self.auth_method == Some(AuthMethod::SharedIdentity) && self.identity_id.is_none() {
            return Err("Pick a shared identity or choose another auth method".to_owned());
        }
        let jump_host = self.jump_host.trim();
        // Vault templates (`{{ var.bastion }}`) are resolved at launch time,
        // matching host/username handling; only literal hops are checked here.
        if !jump_host.is_empty()
            && !jump_host.contains("{{")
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
            Ok(0) if self.protocol == ProtocolKind::Serial => Ok(()),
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
            auth_method: self.auth_method,
            identity_id: self.identity_id,
            tags: self.parsed_tags(),
            logging_enabled: self.logging_enabled,
            serial: existing.and_then(|connection| connection.serial.clone()),
            rdp_client: existing.and_then(|connection| connection.rdp_client),
            proxy_command: existing.and_then(|connection| connection.proxy_command.clone()),
            init_script: existing.and_then(|connection| connection.init_script.clone()),
            custom_command: existing.and_then(|connection| connection.custom_command.clone()),
            command_signature: existing.and_then(|connection| connection.command_signature.clone()),
            ssh_tunnels: existing
                .map_or_else(Vec::new, |connection| connection.ssh_tunnels.clone()),
            extra: existing.map_or_else(BTreeMap::new, |connection| connection.extra.clone()),
        })
    }
}

/// Parse one identity form field into a [`FieldValue`].
///
/// Anything carrying a `scheme://` prefix must be a vetted secret reference;
/// everything else is stored as plain (non-secret) text.
fn field_value(raw: &str) -> Result<Option<FieldValue>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.contains("://") {
        let reference = SecretRef::parse(trimmed)
            .map_err(|error| format!("Invalid secret reference: {error}"))?;
        return Ok(Some(FieldValue::SecretRef(reference)));
    }
    Ok(Some(FieldValue::Text(trimmed.to_owned())))
}

/// Render one identity field back into editable text.
#[cfg_attr(not(test), allow(dead_code))]
fn field_value_text(value: &FieldValue) -> String {
    match value {
        FieldValue::Text(text) => text.clone(),
        FieldValue::SecretRef(reference) => reference.as_uri(),
    }
}

/// Focusable rows of the shared-identity editor, in `Tab` order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityFormField {
    Name,
    #[cfg_attr(not(test), allow(dead_code))]
    AuthMethod,
    #[cfg_attr(not(test), allow(dead_code))]
    Share,
    #[cfg_attr(not(test), allow(dead_code))]
    Username,
    #[cfg_attr(not(test), allow(dead_code))]
    SecretRef,
    #[cfg_attr(not(test), allow(dead_code))]
    IdentityFile,
    #[cfg_attr(not(test), allow(dead_code))]
    Save,
    #[cfg_attr(not(test), allow(dead_code))]
    Cancel,
}

impl IdentityFormField {
    /// Every field, in `Tab` order.
    #[cfg_attr(not(test), allow(dead_code))]
    pub const ALL: [Self; 8] = [
        Self::Name,
        Self::AuthMethod,
        Self::Share,
        Self::Username,
        Self::SecretRef,
        Self::IdentityFile,
        Self::Save,
        Self::Cancel,
    ];

    /// Inline editor rows for a local identity override.
    #[cfg_attr(not(test), allow(dead_code))]
    pub const OVERRIDE: [Self; 5] = [
        Self::Username,
        Self::SecretRef,
        Self::IdentityFile,
        Self::Save,
        Self::Cancel,
    ];

    /// Editor rows for a personal identity (no Git-share switch).
    #[cfg_attr(not(test), allow(dead_code))]
    pub const PERSONAL: [Self; 5] = [
        Self::Name,
        Self::AuthMethod,
        Self::Username,
        Self::SecretRef,
        Self::IdentityFile,
    ];

    /// Row label shown in the editor.
    #[must_use]
    #[allow(dead_code)]
    pub fn label(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::AuthMethod => "Auth method",
            Self::Share => "Share",
            Self::Username => "Username",
            Self::SecretRef => "Secret ref",
            Self::IdentityFile => "Identity file",
            Self::Save => "Save",
            Self::Cancel => "Cancel",
        }
    }

    /// Stable index used for GPUI element ids.
    #[must_use]
    #[allow(dead_code)]
    pub fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|field| *field == self)
            .unwrap_or_default()
    }

    /// True for rows edited as single-line text.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_text_field(self) -> bool {
        matches!(
            self,
            Self::Name | Self::Username | Self::SecretRef | Self::IdentityFile
        )
    }

    /// Placeholder shown while a text row is still empty.
    #[must_use]
    #[allow(dead_code)]
    pub fn placeholder(self) -> &'static str {
        match self {
            Self::Name => "e.g. team-admin",
            Self::Username => "text or op://, bw://, keychain://, pass://",
            Self::SecretRef => "e.g. op://Team/Identity/password",
            Self::IdentityFile => "e.g. op://Team/Identity/private key",
            Self::AuthMethod | Self::Share | Self::Save | Self::Cancel => "",
        }
    }
}

/// Typed state of the inline shared-identity editor.
#[derive(Debug, Clone)]
pub struct IdentityFormState {
    /// Identity being edited, or `None` when creating one.
    pub editing_id: Option<Uuid>,
    pub name: String,
    pub auth_method: IdentityAuthMethod,
    /// `true` keeps the bindings in Git; `false` keeps them local-only.
    pub share_bindings: bool,
    pub username: String,
    pub secret_ref: String,
    pub identity_file: String,
    /// Extra vault-managed fields carried over untouched by the editor.
    pub custom_fields: BTreeMap<String, FieldValue>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub active_field: IdentityFormField,
    /// Byte cursor inside the active text row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub cursor: usize,
    /// Validation or persistence failure shown inside the editor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub error: Option<String>,
}

impl IdentityFormState {
    /// Empty editor for a new identity shared through Git.
    #[must_use]
    pub fn new_add() -> Self {
        Self {
            editing_id: None,
            name: String::new(),
            auth_method: IdentityAuthMethod::SshKey,
            share_bindings: true,
            username: String::new(),
            secret_ref: String::new(),
            identity_file: String::new(),
            custom_fields: BTreeMap::new(),
            active_field: IdentityFormField::Name,
            cursor: 0,
            error: None,
        }
    }

    /// Editor prefilled from an identity's resolved bindings.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new_edit(
        identity: &IdentityEntry,
        username: Option<&FieldValue>,
        secret_ref: Option<&SecretRef>,
        identity_file: Option<&FieldValue>,
        custom_fields: BTreeMap<String, FieldValue>,
    ) -> Self {
        Self {
            editing_id: Some(identity.id),
            name: identity.name.clone(),
            auth_method: identity.auth_method,
            share_bindings: identity.share_bindings,
            username: username.map(field_value_text).unwrap_or_default(),
            secret_ref: secret_ref.map(SecretRef::as_uri).unwrap_or_default(),
            identity_file: identity_file.map(field_value_text).unwrap_or_default(),
            custom_fields,
            active_field: IdentityFormField::Name,
            cursor: identity.name.len(),
            error: None,
        }
    }

    /// True when the editor updates an existing identity.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_edit(&self) -> bool {
        self.editing_id.is_some()
    }

    /// Editor heading.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn title(&self) -> &'static str {
        if self.is_edit() {
            "Edit Identity"
        } else {
            "New Identity"
        }
    }

    /// Move focus to the next row, wrapping at the end.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn focus_next(&mut self) {
        self.focus_next_in(&IdentityFormField::ALL);
    }

    /// Move focus to the next row in `rows`, wrapping at the end.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn focus_next_in(&mut self, rows: &[IdentityFormField]) {
        if rows.is_empty() {
            return;
        }
        let index = rows
            .iter()
            .position(|field| *field == self.active_field)
            .unwrap_or_default();
        self.active_field = rows[(index + 1) % rows.len()];
        self.cursor = self.active_len();
    }

    /// Move focus to the previous row, wrapping at the start.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn focus_prev(&mut self) {
        self.focus_prev_in(&IdentityFormField::ALL);
    }

    /// Move focus to the previous row in `rows`, wrapping at the start.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn focus_prev_in(&mut self, rows: &[IdentityFormField]) {
        if rows.is_empty() {
            return;
        }
        let index = rows
            .iter()
            .position(|field| *field == self.active_field)
            .unwrap_or_default();
        self.active_field = rows[(index + rows.len() - 1) % rows.len()];
        self.cursor = self.active_len();
    }

    /// Focus one row and put the cursor at the end of its text.
    #[allow(dead_code)]
    pub fn focus_field(&mut self, field: IdentityFormField) {
        self.active_field = field;
        self.cursor = self.active_len();
    }

    /// Byte length of the active text row (`0` for pill and action rows).
    #[cfg_attr(not(test), allow(dead_code))]
    fn active_len(&self) -> usize {
        self.field_text(self.active_field).map_or(0, String::len)
    }

    /// Insert typed characters into the focused text row at the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn insert_str(&mut self, text: &str) {
        let cleaned = text
            .chars()
            .filter(|ch| !ch.is_control())
            .collect::<String>();
        if cleaned.is_empty() {
            return;
        }
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.field_text_mut(field) {
            insert_str_at(buffer, &mut cursor, &cleaned);
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Delete the character before the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn backspace(&mut self) {
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.field_text_mut(field) {
            backspace_at(buffer, &mut cursor);
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Delete the character after the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn delete(&mut self) {
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.field_text_mut(field) {
            delete_at(buffer, &mut cursor);
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Delete the word before the cursor (`Ctrl+Backspace`).
    #[allow(dead_code)]
    pub fn delete_word_back(&mut self) {
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.field_text_mut(field) {
            delete_word_back(buffer, &mut cursor);
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Move the cursor one character left inside the active text row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_left(&mut self) {
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.field_text(field) {
            move_left(buffer, &mut cursor);
        }
        self.cursor = cursor;
    }

    /// Move the cursor one character right inside the active text row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_right(&mut self) {
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.field_text(field) {
            move_right(buffer, &mut cursor);
        }
        self.cursor = cursor;
    }

    /// Move the cursor to the start of the active text row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_home(&mut self) {
        move_home(&mut self.cursor);
    }

    /// Move the cursor to the end of the active text row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_end(&mut self) {
        self.cursor = self.active_len();
    }

    /// Clear the focused text row (`Ctrl+U`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn clear_active_field(&mut self) {
        let field = self.active_field;
        if let Some(buffer) = self.field_text_mut(field) {
            buffer.clear();
        }
        self.cursor = 0;
        self.error = None;
    }

    /// Raw typed text of a text row; `None` for pill and action rows.
    #[must_use]
    #[allow(dead_code)]
    pub fn raw_text(&self, field: IdentityFormField) -> Option<&str> {
        self.field_text(field).map(String::as_str)
    }

    /// Left/right arrows: pill rows cycle their value.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn adjust(&mut self, forward: bool) {
        match self.active_field {
            IdentityFormField::AuthMethod => {
                self.auth_method = match (self.auth_method, forward) {
                    (IdentityAuthMethod::SshKey, true) => IdentityAuthMethod::Password,
                    (IdentityAuthMethod::Password, true) => IdentityAuthMethod::SshAgent,
                    (IdentityAuthMethod::SshAgent, true) => IdentityAuthMethod::SshKey,
                    (IdentityAuthMethod::SshKey, false) => IdentityAuthMethod::SshAgent,
                    (IdentityAuthMethod::Password, false) => IdentityAuthMethod::SshKey,
                    (IdentityAuthMethod::SshAgent, false) => IdentityAuthMethod::Password,
                };
            }
            IdentityFormField::Share => self.share_bindings = !self.share_bindings,
            _ => {}
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn field_text(&self, field: IdentityFormField) -> Option<&String> {
        match field {
            IdentityFormField::Name => Some(&self.name),
            IdentityFormField::Username => Some(&self.username),
            IdentityFormField::SecretRef => Some(&self.secret_ref),
            IdentityFormField::IdentityFile => Some(&self.identity_file),
            IdentityFormField::AuthMethod
            | IdentityFormField::Share
            | IdentityFormField::Save
            | IdentityFormField::Cancel => None,
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn field_text_mut(&mut self, field: IdentityFormField) -> Option<&mut String> {
        match field {
            IdentityFormField::Name => Some(&mut self.name),
            IdentityFormField::Username => Some(&mut self.username),
            IdentityFormField::SecretRef => Some(&mut self.secret_ref),
            IdentityFormField::IdentityFile => Some(&mut self.identity_file),
            IdentityFormField::AuthMethod
            | IdentityFormField::Share
            | IdentityFormField::Save
            | IdentityFormField::Cancel => None,
        }
    }

    /// Validate and materialise the editor as a vault identity.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message for an empty name, an unparsable secret
    /// reference, or an unsafe identity-file path.
    pub fn to_identity(&self, existing: Option<&IdentityEntry>) -> Result<IdentityEntry, String> {
        if self.name.trim().is_empty() {
            return Err("Name must not be empty".to_owned());
        }
        let identity_file = field_value(&self.identity_file)?;
        if let Some(FieldValue::Text(path)) = &identity_file
            && let Err(error) = validate_identity_file(path)
        {
            return Err(format!("Invalid identity file: {error}"));
        }
        let secret_ref = match self.secret_ref.trim() {
            "" => None,
            raw => Some(
                SecretRef::parse(raw)
                    .map_err(|error| format!("Invalid secret reference: {error}"))?,
            ),
        };

        Ok(IdentityEntry {
            id: existing.map_or_else(Uuid::new_v4, |identity| identity.id),
            name: self.name.trim().to_owned(),
            auth_method: self.auth_method,
            share_bindings: self.share_bindings,
            username: field_value(&self.username)?,
            secret_ref,
            identity_file,
            custom_fields: self.custom_fields.clone(),
        })
    }
}

/// The personal bindings one local identity override can set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub struct IdentityBindings {
    pub username: Option<FieldValue>,
    pub secret_ref: Option<SecretRef>,
    pub identity_file: Option<FieldValue>,
}

/// Typed state of the inline local-override editor for one identity.
#[derive(Debug, Clone)]
pub struct IdentityOverrideState {
    /// Identity these private bindings belong to.
    pub identity_id: Uuid,
    /// Identity name, shown as the editor heading.
    #[cfg_attr(not(test), allow(dead_code))]
    pub name: String,
    #[cfg_attr(not(test), allow(dead_code))]
    pub username: String,
    #[cfg_attr(not(test), allow(dead_code))]
    pub secret_ref: String,
    #[cfg_attr(not(test), allow(dead_code))]
    pub identity_file: String,
    #[cfg_attr(not(test), allow(dead_code))]
    pub active_field: IdentityFormField,
    /// Byte cursor inside the active text row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub cursor: usize,
    /// Validation or persistence failure shown inside the editor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub error: Option<String>,
}

impl IdentityOverrideState {
    /// Editor prefilled from this user's already-resolved bindings.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new(
        identity_id: Uuid,
        name: String,
        username: Option<&FieldValue>,
        secret_ref: Option<&SecretRef>,
        identity_file: Option<&FieldValue>,
    ) -> Self {
        Self {
            identity_id,
            name,
            username: username.map(field_value_text).unwrap_or_default(),
            secret_ref: secret_ref.map(SecretRef::as_uri).unwrap_or_default(),
            identity_file: identity_file.map(field_value_text).unwrap_or_default(),
            active_field: IdentityFormField::Username,
            cursor: username.map(field_value_text).unwrap_or_default().len(),
            error: None,
        }
    }

    /// Move focus to the next override row, wrapping at the end.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn focus_next(&mut self) {
        let rows = IdentityFormField::OVERRIDE;
        let index = rows
            .iter()
            .position(|field| *field == self.active_field)
            .unwrap_or_default();
        self.active_field = rows[(index + 1) % rows.len()];
        self.cursor = self.active_len();
    }

    /// Move focus to the previous override row, wrapping at the start.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn focus_prev(&mut self) {
        let rows = IdentityFormField::OVERRIDE;
        let index = rows
            .iter()
            .position(|field| *field == self.active_field)
            .unwrap_or_default();
        self.active_field = rows[(index + rows.len() - 1) % rows.len()];
        self.cursor = self.active_len();
    }

    /// Focus one row and put the cursor at the end of its text.
    #[allow(dead_code)]
    pub fn focus_field(&mut self, field: IdentityFormField) {
        self.active_field = field;
        self.cursor = self.active_len();
    }

    /// Byte length of the active text row (`0` for the action rows).
    #[cfg_attr(not(test), allow(dead_code))]
    fn active_len(&self) -> usize {
        self.raw_text(self.active_field).map_or(0, str::len)
    }

    /// Insert typed characters into the focused row at the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn insert_str(&mut self, text: &str) {
        let cleaned = text
            .chars()
            .filter(|ch| !ch.is_control())
            .collect::<String>();
        if cleaned.is_empty() {
            return;
        }
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.field_text_mut(field) {
            insert_str_at(buffer, &mut cursor, &cleaned);
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Delete the character before the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn backspace(&mut self) {
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.field_text_mut(field) {
            backspace_at(buffer, &mut cursor);
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Delete the character after the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn delete(&mut self) {
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.field_text_mut(field) {
            delete_at(buffer, &mut cursor);
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Delete the word before the cursor (`Ctrl+Backspace`).
    #[allow(dead_code)]
    pub fn delete_word_back(&mut self) {
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.field_text_mut(field) {
            delete_word_back(buffer, &mut cursor);
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Move the cursor one character left inside the active row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_left(&mut self) {
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.raw_text(field) {
            move_left(buffer, &mut cursor);
        }
        self.cursor = cursor;
    }

    /// Move the cursor one character right inside the active row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_right(&mut self) {
        let field = self.active_field;
        let mut cursor = self.cursor;
        if let Some(buffer) = self.raw_text(field) {
            move_right(buffer, &mut cursor);
        }
        self.cursor = cursor;
    }

    /// Move the cursor to the start of the active row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_home(&mut self) {
        move_home(&mut self.cursor);
    }

    /// Move the cursor to the end of the active row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_end(&mut self) {
        self.cursor = self.active_len();
    }

    /// Clear the focused row (`Ctrl+U`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn clear_active_field(&mut self) {
        let field = self.active_field;
        if let Some(buffer) = self.field_text_mut(field) {
            buffer.clear();
        }
        self.cursor = 0;
        self.error = None;
    }

    /// Raw typed text of a row; `None` for the action rows.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn raw_text(&self, field: IdentityFormField) -> Option<&str> {
        match field {
            IdentityFormField::Username => Some(&self.username),
            IdentityFormField::SecretRef => Some(&self.secret_ref),
            IdentityFormField::IdentityFile => Some(&self.identity_file),
            _ => None,
        }
    }

    /// Validate and materialise the private bindings.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message for an unparsable secret reference or an
    /// unsafe identity-file path.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn to_bindings(&self) -> Result<IdentityBindings, String> {
        let identity_file = field_value(&self.identity_file)?;
        if let Some(FieldValue::Text(path)) = &identity_file
            && let Err(error) = validate_identity_file(path)
        {
            return Err(format!("Invalid identity file: {error}"));
        }
        let secret_ref = match self.secret_ref.trim() {
            "" => None,
            raw => Some(
                SecretRef::parse(raw)
                    .map_err(|error| format!("Invalid secret reference: {error}"))?,
            ),
        };
        Ok(IdentityBindings {
            username: field_value(&self.username)?,
            secret_ref,
            identity_file,
        })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn field_text_mut(&mut self, field: IdentityFormField) -> Option<&mut String> {
        match field {
            IdentityFormField::Username => Some(&mut self.username),
            IdentityFormField::SecretRef => Some(&mut self.secret_ref),
            IdentityFormField::IdentityFile => Some(&mut self.identity_file),
            _ => None,
        }
    }
}

/// Focused input of the "Enable Password Encryption" card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionField {
    Password,
    Confirm,
}

/// Zeroizing buffers of the vault password-encryption card.
///
/// Both buffers are [`Zeroizing`] strings, and `Debug` prints only their length
/// so the typed password can never reach a log line.
#[derive(Clone, Default)]
pub struct VaultEncryptionState {
    password: Zeroizing<String>,
    confirm: Zeroizing<String>,
    /// Byte cursor inside the focused masked input.
    cursor: usize,
    /// Input that currently owns typing, `None` when the card is idle.
    pub active: Option<EncryptionField>,
    /// Validation or persistence failure shown inside the card.
    pub error: Option<String>,
}

impl VaultEncryptionState {
    /// Shortest vault password the card accepts.
    pub const MIN_PASSWORD_LEN: usize = 10;

    /// Empty, idle card.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Focus one masked input.
    pub fn focus(&mut self, field: EncryptionField) {
        self.active = Some(field);
        self.cursor = self.buffer(field).len();
        self.error = None;
    }

    /// True while one input owns typing.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_active(&self) -> bool {
        self.active.is_some()
    }

    /// True while one input still has to be typed into.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_empty(&self, field: EncryptionField) -> bool {
        self.buffer(field).is_empty()
    }

    /// Masked rendering of one input (`••••`), or its hint while empty.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn masked(&self, field: EncryptionField) -> String {
        let buffer = self.buffer(field);
        if buffer.is_empty() {
            return match field {
                EncryptionField::Password => format!(
                    "New vault password (min {} characters)",
                    Self::MIN_PASSWORD_LEN
                ),
                EncryptionField::Confirm => "Confirm password".to_owned(),
            };
        }
        "•".repeat(buffer.chars().count())
    }

    /// Append typed characters to the focused input at the cursor.
    pub fn insert_str(&mut self, text: &str) {
        let Some(field) = self.active else {
            return;
        };
        let cleaned = text
            .chars()
            .filter(|ch| !ch.is_control())
            .collect::<String>();
        if cleaned.is_empty() {
            return;
        }
        let mut cursor = self.cursor;
        insert_str_at(self.buffer_mut(field), &mut cursor, &cleaned);
        self.cursor = cursor;
        self.error = None;
    }

    /// Delete the character before the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn backspace(&mut self) {
        let Some(field) = self.active else {
            return;
        };
        let mut cursor = self.cursor;
        backspace_at(self.buffer_mut(field), &mut cursor);
        self.cursor = cursor;
        self.error = None;
    }

    /// Delete the character after the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn delete(&mut self) {
        let Some(field) = self.active else {
            return;
        };
        let mut cursor = self.cursor;
        delete_at(self.buffer_mut(field), &mut cursor);
        self.cursor = cursor;
        self.error = None;
    }

    /// Delete the word before the cursor (`Ctrl+Backspace`).
    #[allow(dead_code)]
    pub fn delete_word_back(&mut self) {
        let Some(field) = self.active else {
            return;
        };
        let mut cursor = self.cursor;
        delete_word_back(self.buffer_mut(field), &mut cursor);
        self.cursor = cursor;
        self.error = None;
    }

    /// Move the cursor one character left inside the focused input.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_left(&mut self) {
        let Some(field) = self.active else {
            return;
        };
        let mut cursor = self.cursor;
        move_left(self.buffer(field), &mut cursor);
        self.cursor = cursor;
    }

    /// Move the cursor one character right inside the focused input.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_right(&mut self) {
        let Some(field) = self.active else {
            return;
        };
        let mut cursor = self.cursor;
        move_right(self.buffer(field), &mut cursor);
        self.cursor = cursor;
    }

    /// Move the cursor to the start of the focused input.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_home(&mut self) {
        move_home(&mut self.cursor);
    }

    /// Move the cursor to the end of the focused input.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_end(&mut self) {
        if let Some(field) = self.active {
            self.cursor = self.buffer(field).len();
        }
    }

    /// Clear both buffers and leave the card idle.
    ///
    /// `String::clear` only resets the length, leaving the typed password in
    /// the heap; `Zeroize` overwrites those bytes first.
    pub fn reset(&mut self) {
        Zeroize::zeroize(&mut *self.password);
        Zeroize::zeroize(&mut *self.confirm);
        self.cursor = 0;
        self.active = None;
        self.error = None;
    }

    /// Validate the pair and hand the password to the vault, wiping the buffers.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the password is shorter than
    /// [`Self::MIN_PASSWORD_LEN`] or the two inputs do not match.
    pub fn take_password(&mut self) -> Result<SecretString, String> {
        if self.password.chars().count() < Self::MIN_PASSWORD_LEN {
            let message = format!(
                "Vault password must be at least {} characters",
                Self::MIN_PASSWORD_LEN
            );
            self.error = Some(message.clone());
            return Err(message);
        }
        if *self.password != *self.confirm {
            let message = "Passwords do not match".to_owned();
            self.error = Some(message.clone());
            return Err(message);
        }
        let password = std::mem::take(&mut *self.password);
        Zeroize::zeroize(&mut *self.confirm);
        self.cursor = 0;
        self.active = None;
        self.error = None;
        Ok(SecretString::from(password))
    }

    fn buffer(&self, field: EncryptionField) -> &Zeroizing<String> {
        match field {
            EncryptionField::Password => &self.password,
            EncryptionField::Confirm => &self.confirm,
        }
    }

    fn buffer_mut(&mut self, field: EncryptionField) -> &mut Zeroizing<String> {
        match field {
            EncryptionField::Password => &mut self.password,
            EncryptionField::Confirm => &mut self.confirm,
        }
    }
}

impl std::fmt::Debug for VaultEncryptionState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultEncryptionState")
            .field("password", &"[REDACTED]")
            .field("confirm", &"[REDACTED]")
            .field("active", &self.active)
            .field("error", &self.error)
            .finish()
    }
}

/// Focusable rows of the `+ New Vault` modal, in `Tab` order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultCreateField {
    Name,
    #[cfg_attr(not(test), allow(dead_code))]
    Encrypt,
    #[cfg_attr(not(test), allow(dead_code))]
    Password,
    #[cfg_attr(not(test), allow(dead_code))]
    Confirm,
    #[cfg_attr(not(test), allow(dead_code))]
    RemoteUrl,
}

impl VaultCreateField {
    /// Every field, in `Tab` order.
    #[cfg_attr(not(test), allow(dead_code))]
    pub const ALL: [Self; 5] = [
        Self::Name,
        Self::Encrypt,
        Self::Password,
        Self::Confirm,
        Self::RemoteUrl,
    ];

    /// Row label shown in the modal.
    #[must_use]
    #[allow(dead_code)]
    pub fn label(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Encrypt => "Encryption",
            Self::Password => "Password",
            Self::Confirm => "Confirm",
            Self::RemoteUrl => "Git remote",
        }
    }

    /// Stable index used for GPUI element ids.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|field| *field == self)
            .unwrap_or_default()
    }

    /// Placeholder shown while a text row is still empty.
    #[must_use]
    #[allow(dead_code)]
    pub fn placeholder(self) -> &'static str {
        match self {
            Self::Name => "e.g. Team Infra",
            Self::Password => "Vault password (min 10 characters)",
            Self::Confirm => "Repeat the vault password",
            Self::RemoteUrl => "optional: git@github.com:org/vault.git",
            Self::Encrypt => "",
        }
    }
}

/// Zeroizing buffers of the `+ New Vault` modal.
///
/// Encryption is on by default: every new vault is sealed unless the user
/// explicitly turns it off. `Debug` prints only lengths, never the password.
#[derive(Clone)]
pub struct VaultCreateState {
    pub name: String,
    /// Whether the vault is sealed with a password (default `true`).
    pub encrypt: bool,
    pub password: Zeroizing<String>,
    pub confirm: Zeroizing<String>,
    /// Optional `origin` remote configured right after `git init`.
    pub remote_url: String,
    pub active_field: VaultCreateField,
    /// Byte cursor inside the active text row.
    pub cursor: usize,
    pub error: Option<String>,
}

impl VaultCreateState {
    /// Shortest vault password the modal accepts.
    pub const MIN_PASSWORD_LEN: usize = 10;

    /// Empty modal with encryption switched on.
    #[must_use]
    pub fn new() -> Self {
        Self {
            name: String::new(),
            encrypt: true,
            password: Zeroizing::new(String::new()),
            confirm: Zeroizing::new(String::new()),
            remote_url: String::new(),
            active_field: VaultCreateField::Name,
            cursor: 0,
            error: None,
        }
    }

    /// Focus one row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn focus(&mut self, field: VaultCreateField) {
        self.active_field = field;
        self.cursor = self.active_len();
        self.error = None;
    }

    /// Move focus to the next row, wrapping at the end.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn focus_next(&mut self) {
        let index = self
            .active_field
            .index()
            .min(VaultCreateField::ALL.len() - 1);
        self.active_field = VaultCreateField::ALL[(index + 1) % VaultCreateField::ALL.len()];
        self.cursor = self.active_len();
        self.error = None;
    }

    /// Byte length of the active text row (`0` while the switch is focused).
    #[cfg_attr(not(test), allow(dead_code))]
    fn active_len(&self) -> usize {
        self.buffer(self.active_field).map_or(0, String::len)
    }

    /// True while the row has no typed text (text rows only).
    #[must_use]
    #[allow(dead_code)]
    pub fn is_empty(&self, field: VaultCreateField) -> bool {
        self.buffer(field).is_none_or(String::is_empty)
    }

    /// Masked rendering of one password input, or its hint while empty.
    #[must_use]
    #[allow(dead_code)]
    pub fn masked(&self, field: VaultCreateField) -> String {
        let buffer = self.buffer(field).map(String::as_str).unwrap_or_default();
        if buffer.is_empty() {
            return field.placeholder().to_owned();
        }
        "•".repeat(buffer.chars().count())
    }

    /// Insert typed characters into the focused text row at the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn insert_str(&mut self, text: &str) {
        let Some(field) = self.text_field() else {
            return;
        };
        let cleaned = text
            .chars()
            .filter(|ch| !ch.is_control())
            .collect::<String>();
        if cleaned.is_empty() {
            return;
        }
        let mut cursor = self.cursor;
        if let Some(buffer) = self.buffer_mut(field) {
            insert_str_at(buffer, &mut cursor, &cleaned);
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Delete the character before the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn backspace(&mut self) {
        let Some(field) = self.text_field() else {
            return;
        };
        let mut cursor = self.cursor;
        if let Some(buffer) = self.buffer_mut(field) {
            backspace_at(buffer, &mut cursor);
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Delete the character after the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn delete(&mut self) {
        let Some(field) = self.text_field() else {
            return;
        };
        let mut cursor = self.cursor;
        if let Some(buffer) = self.buffer_mut(field) {
            delete_at(buffer, &mut cursor);
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Delete the word before the cursor (`Ctrl+Backspace`).
    #[allow(dead_code)]
    pub fn delete_word_back(&mut self) {
        let Some(field) = self.text_field() else {
            return;
        };
        let mut cursor = self.cursor;
        if let Some(buffer) = self.buffer_mut(field) {
            delete_word_back(buffer, &mut cursor);
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Move the cursor one character left inside the focused text row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_left(&mut self) {
        let Some(field) = self.text_field() else {
            return;
        };
        let mut cursor = self.cursor;
        if let Some(buffer) = self.buffer(field) {
            move_left(buffer, &mut cursor);
        }
        self.cursor = cursor;
    }

    /// Move the cursor one character right inside the focused text row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_right(&mut self) {
        let Some(field) = self.text_field() else {
            return;
        };
        let mut cursor = self.cursor;
        if let Some(buffer) = self.buffer(field) {
            move_right(buffer, &mut cursor);
        }
        self.cursor = cursor;
    }

    /// Move the cursor to the start of the focused text row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_home(&mut self) {
        move_home(&mut self.cursor);
    }

    /// Move the cursor to the end of the focused text row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_end(&mut self) {
        self.cursor = self.active_len();
    }

    /// Clear the focused text row (`Ctrl+U`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn clear_active_field(&mut self) {
        let Some(field) = self.text_field() else {
            return;
        };
        match field {
            VaultCreateField::Password => Zeroize::zeroize(&mut *self.password),
            VaultCreateField::Confirm => Zeroize::zeroize(&mut *self.confirm),
            VaultCreateField::Name => self.name.clear(),
            VaultCreateField::RemoteUrl => self.remote_url.clear(),
            VaultCreateField::Encrypt => {}
        }
        self.cursor = 0;
        self.error = None;
    }

    /// Validate and hand the password over, wiping every buffer.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the password is too short or the
    /// confirmation does not match.
    pub fn take_password(&mut self) -> Result<SecretString, String> {
        if self.password.chars().count() < Self::MIN_PASSWORD_LEN {
            let message = format!(
                "Vault password must be at least {} characters",
                Self::MIN_PASSWORD_LEN
            );
            self.error = Some(message.clone());
            return Err(message);
        }
        if *self.password != *self.confirm {
            let message = "Passwords do not match".to_owned();
            self.error = Some(message.clone());
            return Err(message);
        }
        let password = std::mem::take(&mut *self.password);
        Zeroize::zeroize(&mut *self.confirm);
        self.error = None;
        Ok(SecretString::from(password))
    }

    /// Zeroize the password buffers and leave the modal idle.
    pub fn reset(&mut self) {
        Zeroize::zeroize(&mut *self.password);
        Zeroize::zeroize(&mut *self.confirm);
        self.active_field = VaultCreateField::Name;
        self.cursor = 0;
        self.error = None;
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn text_field(&self) -> Option<VaultCreateField> {
        match self.active_field {
            VaultCreateField::Encrypt => None,
            field => Some(field),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn buffer(&self, field: VaultCreateField) -> Option<&String> {
        match field {
            VaultCreateField::Name => Some(&self.name),
            VaultCreateField::Password => Some(&*self.password),
            VaultCreateField::Confirm => Some(&*self.confirm),
            VaultCreateField::RemoteUrl => Some(&self.remote_url),
            VaultCreateField::Encrypt => None,
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn buffer_mut(&mut self, field: VaultCreateField) -> Option<&mut String> {
        match field {
            VaultCreateField::Name => Some(&mut self.name),
            VaultCreateField::Password => Some(&mut *self.password),
            VaultCreateField::Confirm => Some(&mut *self.confirm),
            VaultCreateField::RemoteUrl => Some(&mut self.remote_url),
            VaultCreateField::Encrypt => None,
        }
    }
}

impl std::fmt::Debug for VaultCreateState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultCreateState")
            .field("name", &self.name)
            .field("encrypt", &self.encrypt)
            .field("password", &"[REDACTED]")
            .field("confirm", &"[REDACTED]")
            .field("remote_url", &"[REDACTED]")
            .field("active_field", &self.active_field)
            .field("error", &self.error)
            .finish()
    }
}

impl Default for VaultCreateState {
    fn default() -> Self {
        Self::new()
    }
}

/// Focusable rows of the `+ Clone Git Vault` modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VaultCloneField {
    #[default]
    Url,
    #[cfg_attr(not(test), allow(dead_code))]
    Name,
}

impl VaultCloneField {
    /// Every field, in `Tab` order.
    #[allow(dead_code)]
    pub const ALL: [Self; 2] = [Self::Url, Self::Name];

    /// Row label shown in the modal.
    #[must_use]
    #[allow(dead_code)]
    pub fn label(self) -> &'static str {
        match self {
            Self::Url => "Repository URL",
            Self::Name => "Vault name",
        }
    }

    /// Placeholder shown while the row is empty.
    #[must_use]
    #[allow(dead_code)]
    pub fn placeholder(self) -> &'static str {
        match self {
            Self::Url => "e.g. git@github.com:org/team-vault.git",
            Self::Name => "derived from the repository name",
        }
    }
}

/// Typed state of the `+ Clone Git Vault` modal.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct VaultCloneState {
    pub url: String,
    /// Directory name; blank derives it from the URL's repository basename.
    pub name: String,
    /// True while `git clone` runs on the background executor.
    pub cloning: bool,
    pub error: Option<String>,
    pub active_field: VaultCloneField,
    /// Byte cursor inside the active text row.
    pub cursor: usize,
}

impl std::fmt::Debug for VaultCloneState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultCloneState")
            .field("url", &"[REDACTED]")
            .field("name", &self.name)
            .field("cloning", &self.cloning)
            .field("error", &self.error)
            .field("active_field", &self.active_field)
            .finish()
    }
}

impl VaultCloneState {
    /// Focus one row.
    #[allow(dead_code)]
    pub fn focus(&mut self, field: VaultCloneField) {
        self.active_field = field;
        self.cursor = self.text(field).len();
        self.error = None;
    }

    /// Move focus to the next row, wrapping at the end.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn focus_next(&mut self) {
        self.active_field = match self.active_field {
            VaultCloneField::Url => VaultCloneField::Name,
            VaultCloneField::Name => VaultCloneField::Url,
        };
        self.cursor = self.text(self.active_field).len();
        self.error = None;
    }

    /// Insert typed characters into the focused row at the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn insert_str(&mut self, text: &str) {
        let cleaned = text
            .chars()
            .filter(|ch| !ch.is_control())
            .collect::<String>();
        if cleaned.is_empty() || self.cloning {
            return;
        }
        let mut cursor = self.cursor;
        let field = self.active_field;
        match field {
            VaultCloneField::Url => insert_str_at(&mut self.url, &mut cursor, &cleaned),
            VaultCloneField::Name => insert_str_at(&mut self.name, &mut cursor, &cleaned),
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Delete the character before the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn backspace(&mut self) {
        if self.cloning {
            return;
        }
        let mut cursor = self.cursor;
        match self.active_field {
            VaultCloneField::Url => backspace_at(&mut self.url, &mut cursor),
            VaultCloneField::Name => backspace_at(&mut self.name, &mut cursor),
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Delete the character after the cursor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn delete(&mut self) {
        if self.cloning {
            return;
        }
        let mut cursor = self.cursor;
        match self.active_field {
            VaultCloneField::Url => delete_at(&mut self.url, &mut cursor),
            VaultCloneField::Name => delete_at(&mut self.name, &mut cursor),
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Delete the word before the cursor (`Ctrl+Backspace`).
    #[allow(dead_code)]
    pub fn delete_word_back(&mut self) {
        if self.cloning {
            return;
        }
        let mut cursor = self.cursor;
        match self.active_field {
            VaultCloneField::Url => delete_word_back(&mut self.url, &mut cursor),
            VaultCloneField::Name => delete_word_back(&mut self.name, &mut cursor),
        }
        self.cursor = cursor;
        self.error = None;
    }

    /// Move the cursor one character left inside the focused row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_left(&mut self) {
        let mut cursor = self.cursor;
        move_left(self.text(self.active_field), &mut cursor);
        self.cursor = cursor;
    }

    /// Move the cursor one character right inside the focused row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_right(&mut self) {
        let mut cursor = self.cursor;
        move_right(self.text(self.active_field), &mut cursor);
        self.cursor = cursor;
    }

    /// Move the cursor to the start of the focused row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_home(&mut self) {
        move_home(&mut self.cursor);
    }

    /// Move the cursor to the end of the focused row.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn move_cursor_end(&mut self) {
        self.cursor = self.text(self.active_field).len();
    }

    /// Clear the focused row (`Ctrl+U`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn clear_active_field(&mut self) {
        if self.cloning {
            return;
        }
        match self.active_field {
            VaultCloneField::Url => self.url.clear(),
            VaultCloneField::Name => self.name.clear(),
        }
        self.cursor = 0;
        self.error = None;
    }

    /// Raw text of one row.
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn text(&self, field: VaultCloneField) -> &str {
        match field {
            VaultCloneField::Url => &self.url,
            VaultCloneField::Name => &self.name,
        }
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
        self.password
            .extend(text.chars().filter(|ch| !ch.is_control()));
        self.error = None;
    }

    /// Delete the last typed character.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn backspace(&mut self) {
        self.password.pop();
    }

    /// Clear the typed password buffer (Ctrl+U).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn clear(&mut self) {
        Zeroize::zeroize(&mut *self.password);
        self.error = None;
    }

    /// True when nothing has been typed yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.password.is_empty()
    }

    /// Masked rendering of the typed password (`••••`).
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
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
#[cfg_attr(not(test), allow(dead_code))]
fn hint_or(text: &str, hint: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        hint.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Optional text field rendering: em dash placeholder when empty.
#[cfg_attr(not(test), allow(dead_code))]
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

    use pylora_core::ExposeSecret;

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
            auth_method: None,
            identity_id: None,
            tags: vec!["prod".to_owned(), "bastion".to_owned()],
            logging_enabled: false,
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
    fn templated_jump_host_is_accepted_while_literal_targets_are_validated() {
        let mut form = filled_form();
        form.jump_host = "{{ var.bastion }}".to_owned();
        let connection = form.to_connection(None).expect("templated jump host");
        assert_eq!(connection.jump_host.as_deref(), Some("{{ var.bastion }}"));

        form.jump_host = "ops@bastion.example.com:{{ var.port }}".to_owned();
        assert!(form.to_connection(None).is_ok());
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

    #[test]
    fn raw_text_placeholders_and_paste_cover_every_text_row() {
        let mut form = filled_form();
        assert_eq!(form.raw_text(FormField::Name), Some("lab-nas"));
        assert_eq!(form.raw_text(FormField::Port), Some("22"));
        assert_eq!(form.raw_text(FormField::Protocol), None);
        assert_eq!(form.raw_text(FormField::Save), None);
        assert_eq!(
            ConnectionFormState::placeholder(FormField::SecretRef),
            "e.g. op://Vault/Item/password"
        );
        assert_eq!(ConnectionFormState::placeholder(FormField::Protocol), "");

        form.active_field = FormField::Host;
        form.clear_active_field();
        assert_eq!(form.raw_text(FormField::Host), Some(""));
        form.paste("nas.lab\r\n.example.com");
        assert_eq!(form.host, "nas.lab.example.com");
    }

    #[test]
    fn secret_picker_builds_every_provider_uri() {
        let mut picker = SecretPickerState::new("op");
        assert!(picker.build_uri().is_none());
        picker.vault_or_group = "infra".to_owned();
        picker.item_name = "bastion".to_owned();
        assert_eq!(
            picker.build_uri().as_deref(),
            Some("op://infra/bastion/password")
        );

        // 1Password needs a vault so the URI always has three segments.
        picker.vault_or_group.clear();
        assert!(picker.build_uri().is_none());
        picker.vault_or_group = "infra".to_owned();

        picker.set_scheme("bw");
        assert_eq!(picker.build_uri().as_deref(), Some("bw://bastion/password"));
        picker.attribute_kind = SecretAttributeKind::Username;
        assert_eq!(picker.build_uri().as_deref(), Some("bw://bastion/username"));
        picker.attribute_kind = SecretAttributeKind::Notes;
        assert_eq!(picker.build_uri().as_deref(), Some("bw://bastion/notes"));
        picker.attribute_kind = SecretAttributeKind::PrivateKey;
        assert_eq!(
            picker.build_uri().as_deref(),
            Some("bw://bastion/private_key")
        );

        picker.set_scheme("op");
        picker.attribute_kind = SecretAttributeKind::Notes;
        assert_eq!(
            picker.build_uri().as_deref(),
            Some("op://infra/bastion/notesPlain")
        );
        picker.attribute_kind = SecretAttributeKind::PrivateKey;
        assert_eq!(
            picker.build_uri().as_deref(),
            Some("op://infra/bastion/private key")
        );

        picker.set_scheme("keychain");
        assert_eq!(
            picker.build_uri().as_deref(),
            Some("keychain://infra/bastion")
        );

        picker.set_scheme("keepassxc");
        picker.vault_or_group = "~/vaults/infra.kdbx".to_owned();
        assert_eq!(
            picker.build_uri().as_deref(),
            Some("keepassxc://~/vaults/infra.kdbx#bastion")
        );
        picker.vault_or_group.clear();
        assert!(picker.build_uri().is_none());

        for scheme in ["pass", "ssh-agent", "var"] {
            picker.set_scheme(scheme);
            assert_eq!(picker.build_uri(), Some(format!("{scheme}://bastion")));
        }

        picker.set_scheme("op");
        picker.vault_or_group.clear();
        picker.attribute_kind = SecretAttributeKind::Custom;
        picker.custom_attribute = "sudo password".to_owned();
        assert!(picker.build_uri().is_none());
        picker.vault_or_group = "Team Infra".to_owned();
        picker.item_name = "Prod Server".to_owned();
        assert_eq!(
            picker.build_uri().as_deref(),
            Some("op://Team Infra/Prod Server/sudo password")
        );
        picker.custom_attribute.clear();
        assert!(picker.build_uri().is_none());
    }

    #[test]
    fn secret_picker_round_trips_every_scheme() {
        struct Case {
            scheme: &'static str,
            vault: &'static str,
            item: &'static str,
            attribute: SecretAttributeKind,
            custom: &'static str,
            uri: &'static str,
        }
        let cases = [
            Case {
                scheme: "op",
                vault: "Team Infra",
                item: "Prod Server",
                attribute: SecretAttributeKind::Password,
                custom: "",
                uri: "op://Team Infra/Prod Server/password",
            },
            Case {
                scheme: "op",
                vault: "Team Infra",
                item: "Prod Server",
                attribute: SecretAttributeKind::Notes,
                custom: "",
                uri: "op://Team Infra/Prod Server/notesPlain",
            },
            Case {
                scheme: "op",
                vault: "Team Infra",
                item: "Prod Server",
                attribute: SecretAttributeKind::PrivateKey,
                custom: "",
                uri: "op://Team Infra/Prod Server/private key",
            },
            Case {
                scheme: "op",
                vault: "Team Infra",
                item: "Prod Server",
                attribute: SecretAttributeKind::Custom,
                custom: "sudo password",
                uri: "op://Team Infra/Prod Server/sudo password",
            },
            Case {
                scheme: "bw",
                vault: "",
                item: "Prod Server",
                attribute: SecretAttributeKind::Password,
                custom: "",
                uri: "bw://Prod Server/password",
            },
            Case {
                scheme: "bw",
                vault: "",
                item: "Prod Server",
                attribute: SecretAttributeKind::Username,
                custom: "",
                uri: "bw://Prod Server/username",
            },
            Case {
                scheme: "bw",
                vault: "",
                item: "Prod Server",
                attribute: SecretAttributeKind::PrivateKey,
                custom: "",
                uri: "bw://Prod Server/private_key",
            },
            Case {
                scheme: "bw",
                vault: "",
                item: "Prod Server",
                attribute: SecretAttributeKind::Custom,
                custom: "sudo password",
                uri: "bw://Prod Server/sudo password",
            },
            Case {
                scheme: "keychain",
                vault: "pylora",
                item: "alice@bastion1",
                attribute: SecretAttributeKind::Password,
                custom: "",
                uri: "keychain://pylora/alice@bastion1",
            },
            Case {
                scheme: "keepassxc",
                vault: "~/vaults/infra.kdbx",
                item: "Bastions/prod bastion",
                attribute: SecretAttributeKind::Password,
                custom: "",
                uri: "keepassxc://~/vaults/infra.kdbx#Bastions/prod bastion",
            },
            Case {
                scheme: "pass",
                vault: "",
                item: "work/prod ssh",
                attribute: SecretAttributeKind::Password,
                custom: "",
                uri: "pass://work/prod ssh",
            },
            Case {
                scheme: "ssh-agent",
                vault: "",
                item: "pylora/prod bastion",
                attribute: SecretAttributeKind::Password,
                custom: "",
                uri: "ssh-agent://pylora/prod bastion",
            },
            Case {
                scheme: "var",
                vault: "",
                item: "prod ssh password",
                attribute: SecretAttributeKind::Password,
                custom: "",
                uri: "var://prod ssh password",
            },
            Case {
                scheme: "keeper",
                vault: "",
                item: "record-uid",
                attribute: SecretAttributeKind::Password,
                custom: "",
                uri: "keeper://record-uid/password",
            },
            Case {
                scheme: "keeper",
                vault: "",
                item: "record-uid",
                attribute: SecretAttributeKind::Username,
                custom: "",
                uri: "keeper://record-uid/username",
            },
            Case {
                scheme: "keeper",
                vault: "",
                item: "record-uid",
                attribute: SecretAttributeKind::Custom,
                custom: "sudo_pass",
                uri: "keeper://record-uid/sudo_pass",
            },
            Case {
                scheme: "protonpass",
                vault: "Private",
                item: "Prod DB",
                attribute: SecretAttributeKind::Password,
                custom: "",
                uri: "protonpass://Private/Prod DB/password",
            },
            Case {
                scheme: "dashlane",
                vault: "",
                item: "Prod DB",
                attribute: SecretAttributeKind::Password,
                custom: "",
                uri: "dashlane://Prod DB/password",
            },
            Case {
                scheme: "dashlane",
                vault: "",
                item: "Prod DB",
                attribute: SecretAttributeKind::Notes,
                custom: "",
                uri: "dashlane://Prod DB/notes",
            },
            Case {
                scheme: "doppler",
                vault: "acme-infra/prod",
                item: "DATABASE_URL",
                attribute: SecretAttributeKind::Password,
                custom: "",
                uri: "doppler://acme-infra/prod/DATABASE_URL",
            },
            Case {
                scheme: "infisical",
                vault: "proj-1/prod",
                item: "API_KEY",
                attribute: SecretAttributeKind::Password,
                custom: "",
                uri: "infisical://proj-1/prod/API_KEY",
            },
            Case {
                scheme: "infisical",
                vault: "proj-1/prod/services/db",
                item: "DATABASE_URL",
                attribute: SecretAttributeKind::Password,
                custom: "",
                uri: "infisical://proj-1/prod/services/db/DATABASE_URL",
            },
        ];

        for case in cases {
            let mut picker = SecretPickerState::new(case.scheme);
            picker.vault_or_group = case.vault.to_owned();
            picker.item_name = case.item.to_owned();
            picker.attribute_kind = case.attribute;
            picker.custom_attribute = case.custom.to_owned();
            assert_eq!(
                picker.build_uri().as_deref(),
                Some(case.uri),
                "{}",
                case.uri
            );

            let parsed = SecretRef::parse(case.uri).expect("built URI must parse");
            assert_eq!(parsed.scheme(), case.scheme);
            let reparsed = SecretPickerState::from_secret_ref(case.scheme, &parsed.as_uri());
            assert_eq!(
                reparsed.build_uri().as_deref(),
                Some(case.uri),
                "{}",
                case.uri
            );
        }
    }

    #[test]
    fn stored_bitwarden_reference_click_does_not_double_the_attribute() {
        let reference = SecretRef::parse("bw://prod-db/password").expect("parse ref");
        let item = SecretPickerItem::from_reference(&reference).expect("picker item");
        assert_eq!(item.scheme, "bw");
        assert!(item.vault.is_none());
        assert_eq!(item.name, "prod-db");

        let mut picker = SecretPickerState::new("bw");
        picker.vault_or_group = "left-over-vault".to_owned();
        picker.apply_item(&item);
        assert!(picker.vault_or_group.is_empty());
        assert_eq!(picker.build_uri().as_deref(), Some("bw://prod-db/password"));
    }

    #[test]
    fn stored_pass_entry_keeps_full_path_and_folder() {
        let reference = SecretRef::parse("pass://work/sub/prod-ssh").expect("parse ref");
        let item = SecretPickerItem::from_reference(&reference).expect("picker item");
        assert_eq!(item.scheme, "pass");
        assert_eq!(item.vault.as_deref(), Some("work/sub"));
        assert_eq!(item.name, "work/sub/prod-ssh");
    }

    #[test]
    fn secret_picker_parses_existing_references_and_filters_items() {
        let picker = SecretPickerState::from_secret_ref("bw", "op://acme-infra/prod-bastion/ssh");
        assert_eq!(picker.provider_scheme, "op");
        assert_eq!(picker.vault_or_group, "acme-infra");
        assert_eq!(picker.item_name, "prod-bastion");
        assert_eq!(picker.attribute_kind, SecretAttributeKind::Custom);
        assert_eq!(picker.custom_attribute, "ssh");
        assert!(!picker.open);

        let picker = SecretPickerState::from_secret_ref("op", "keychain://pylora/alice@bastion1");
        assert_eq!(picker.provider_scheme, "keychain");
        assert_eq!(picker.vault_or_group, "pylora");
        assert_eq!(picker.item_name, "alice@bastion1");

        let picker = SecretPickerState::from_secret_ref("keychain", "not a reference");
        assert_eq!(picker.provider_scheme, "keychain");
        assert!(picker.item_name.is_empty());

        let mut picker = SecretPickerState::new("op");
        picker.items = vec![
            SecretPickerItem {
                scheme: "op".to_owned(),
                vault: Some("acme-infra".to_owned()),
                name: "prod-bastion".to_owned(),
                reference_base: "op://acme-infra/prod-bastion/ssh".to_owned(),
            },
            SecretPickerItem {
                scheme: "bw".to_owned(),
                vault: None,
                name: "prod-db".to_owned(),
                reference_base: "bw://prod-db/password".to_owned(),
            },
        ];
        assert_eq!(picker.filtered_items().len(), 1);
        picker.item_name = "bastion".to_owned();
        assert_eq!(picker.filtered_items().len(), 1);
        picker.item_name.clear();
        picker.set_scheme("bw");
        assert_eq!(picker.filtered_items().len(), 1);
        picker.apply_item(&picker.items[0].clone());
        assert_eq!(picker.provider_scheme, "op");
        assert_eq!(picker.vault_or_group, "acme-infra");
        assert_eq!(picker.item_name, "prod-bastion");

        // Switching to a vault-less provider must clear the stale vault text.
        picker.apply_item(&picker.items[1].clone());
        assert_eq!(picker.provider_scheme, "bw");
        assert!(picker.vault_or_group.is_empty());
        assert_eq!(picker.item_name, "prod-db");
    }

    #[test]
    fn secret_picker_cycles_only_visible_inputs() {
        let mut picker = SecretPickerState::new("keychain");
        assert_eq!(picker.active_input, SecretPickerInput::VaultOrGroup);
        picker.cycle_input(true);
        assert_eq!(picker.active_input, SecretPickerInput::ItemName);
        picker.cycle_input(true);
        assert_eq!(picker.active_input, SecretPickerInput::VaultOrGroup);

        picker.set_scheme("op");
        picker.attribute_kind = SecretAttributeKind::Custom;
        picker.cycle_input(true);
        assert_eq!(picker.active_input, SecretPickerInput::ItemName);
        picker.cycle_input(true);
        assert_eq!(picker.active_input, SecretPickerInput::CustomAttribute);
        picker.cycle_input(true);
        assert_eq!(picker.active_input, SecretPickerInput::VaultOrGroup);
        picker.insert_str("infra");
        assert_eq!(picker.vault_or_group, "infra");
        picker.backspace();
        assert_eq!(picker.vault_or_group, "infr");
        picker.clear_active();
        assert!(picker.vault_or_group.is_empty());

        picker.set_scheme("pass");
        assert_eq!(picker.active_input, SecretPickerInput::ItemName);
    }

    #[test]
    fn auth_method_pills_bind_a_shared_identity() {
        let mut form = ConnectionFormState::new_add(None);
        assert_eq!(form.auth_method, None);
        form.focus_next();
        form.focus_next();
        form.focus_next();
        form.focus_next();
        form.focus_next();
        assert_eq!(form.active_field, FormField::AuthMethod);

        form.cycle_auth_method(true);
        assert_eq!(form.auth_method, Some(AuthMethod::SshAgent));
        form.cycle_auth_method(true);
        assert_eq!(form.auth_method, Some(AuthMethod::SshKey));
        form.cycle_auth_method(true);
        assert_eq!(form.auth_method, Some(AuthMethod::Password));
        form.cycle_auth_method(true);
        assert_eq!(form.auth_method, Some(AuthMethod::SharedIdentity));
        form.cycle_auth_method(true);
        assert_eq!(form.auth_method, None);

        let identity = Uuid::new_v4();
        form.set_identity(identity);
        assert_eq!(form.auth_method, Some(AuthMethod::SharedIdentity));
        assert_eq!(form.identity_id, Some(identity));
        form.set_auth_method(Some(AuthMethod::Password));
        assert_eq!(form.identity_id, None, "leaving shared identity clears it");

        // A shared identity without a binding never saves.
        form.set_auth_method(Some(AuthMethod::SharedIdentity));
        form.name = "prod-nas".to_owned();
        form.host = "nas.example.com".to_owned();
        assert_eq!(
            form.validate(),
            Err("Pick a shared identity or choose another auth method".to_owned())
        );
        form.set_identity(identity);
        assert!(form.validate().is_ok());

        let connection = form.to_connection(None).expect("connection");
        assert_eq!(connection.auth_method, Some(AuthMethod::SharedIdentity));
        assert_eq!(connection.identity_id, Some(identity));
        // Cycling the identity row walks every vault identity.
        form.active_field = FormField::Identity;
        let identities = [identity, Uuid::new_v4()];
        form.cycle_identity(true, &identities);
        assert_eq!(form.identity_id, Some(identities[1]));
        form.cycle_identity(true, &identities);
        assert_eq!(form.identity_id, None);
        form.cycle_identity(false, &identities);
        assert_eq!(form.identity_id, Some(identities[1]));
    }

    #[test]
    fn validation_rejects_injection_and_allows_vault_templates() {
        let mut form = filled_form();
        form.username = "ops".to_owned();
        assert!(form.validate().is_ok());

        for host in ["-oProxyCommand=id", "nas;rm -rf /", "nas lab", "host\0name"] {
            form.host = host.to_owned();
            let error = form.validate().expect_err("unsafe host");
            assert!(error.starts_with("Invalid host:"), "{host:?}: {error}");
        }
        form.host = "nas.lab.example.com".to_owned();
        for username in ["-oProxyCommand=id", "ops user", "root$(id)"] {
            form.username = username.to_owned();
            let error = form.validate().expect_err("unsafe username");
            assert!(
                error.starts_with("Invalid username:"),
                "{username:?}: {error}"
            );
        }

        // Vault templates resolve at launch, so they stay valid as typed.
        form.username = "{{ user }}".to_owned();
        form.host = "{{ ip }}".to_owned();
        assert!(form.validate().is_ok());
    }

    #[test]
    fn unlock_dialog_strips_control_characters() {
        let mut dialog = UnlockDialogState::new();
        dialog.push_str("hunt\u{7}er\t2\r\n");
        assert_eq!(dialog.masked(), "•••••••");
        assert_eq!(dialog.secret(), "hunter2");
    }

    #[test]
    fn vault_encryption_state_enforces_length_and_match_then_wipes() {
        let mut state = VaultEncryptionState::new();
        assert!(state.take_password().is_err());
        assert_eq!(
            state.error.as_deref(),
            Some("Vault password must be at least 10 characters")
        );
        assert!(state.is_empty(EncryptionField::Password));

        state.focus(EncryptionField::Password);
        state.insert_str("correct horse battery");
        assert_eq!(state.masked(EncryptionField::Password), "•".repeat(21));
        assert!(
            state
                .masked(EncryptionField::Confirm)
                .contains("Confirm password"),
            "empty input keeps its hint"
        );
        state.focus(EncryptionField::Confirm);
        state.insert_str("wrong");
        assert_eq!(
            state.take_password().err(),
            Some("Passwords do not match".to_owned())
        );
        // The typed password is kept so the user only has to fix the confirm.
        assert!(!state.is_empty(EncryptionField::Password));
        assert!(!format!("{state:?}").contains("correct horse"));

        state.reset();
        state.focus(EncryptionField::Password);
        state.insert_str("correct horse battery");
        state.focus(EncryptionField::Confirm);
        state.insert_str("correct horse battery");
        let password = state.take_password().expect("password");
        assert_eq!(password.expose_secret(), "correct horse battery");
        assert!(state.is_empty(EncryptionField::Password));
        assert!(state.is_empty(EncryptionField::Confirm));
        assert!(!state.is_active());
        assert!(state.error.is_none());
    }

    #[test]
    fn identity_form_round_trips_shared_and_personal_bindings() {
        let mut form = IdentityFormState::new_add();
        assert_eq!(form.title(), "New Identity");
        assert!(form.share_bindings, "new identities are shared by default");
        assert_eq!(
            form.to_identity(None),
            Err("Name must not be empty".to_owned())
        );

        form.name = "team-admin".to_owned();
        form.auth_method = IdentityAuthMethod::SshKey;
        form.username = "op://Team/Admin/username".to_owned();
        form.secret_ref = "op://Team/Admin/password".to_owned();
        form.identity_file = "op://Team/Admin/private key".to_owned();
        let shared = form.to_identity(None).expect("shared identity");
        assert!(shared.share_bindings);
        assert_eq!(
            shared.username,
            Some(FieldValue::SecretRef(
                SecretRef::parse("op://Team/Admin/username").expect("parse")
            ))
        );
        assert_eq!(
            shared.secret_ref.as_ref().map(SecretRef::as_uri).as_deref(),
            Some("op://Team/Admin/password")
        );

        // Personal identities keep plain bindings and round-trip through the editor.
        form.share_bindings = false;
        form.username = "alice".to_owned();
        form.secret_ref = "keepassxc://~/vaults/infra.kdbx#alice".to_owned();
        form.identity_file = "~/.ssh/id_alice".to_owned();
        let personal = form.to_identity(None).expect("personal identity");
        assert!(!personal.share_bindings);
        assert_eq!(
            personal.username,
            Some(FieldValue::Text("alice".to_owned()))
        );
        let reopened = IdentityFormState::new_edit(
            &personal,
            personal.username.as_ref(),
            personal.secret_ref.as_ref(),
            personal.identity_file.as_ref(),
            personal.custom_fields.clone(),
        );
        assert_eq!(reopened.title(), "Edit Identity");
        assert_eq!(reopened.username, "alice");
        assert_eq!(reopened.secret_ref, "keepassxc://~/vaults/infra.kdbx#alice");
        assert_eq!(reopened.identity_file, "~/.ssh/id_alice");
        assert!(!reopened.share_bindings);

        // Unsafe references and key paths never reach the vault.
        form.secret_ref = "plaintext password".to_owned();
        assert!(
            form.to_identity(None)
                .expect_err("invalid secret")
                .contains("Invalid secret reference")
        );
        form.secret_ref.clear();
        form.identity_file = "-oBad".to_owned();
        assert!(
            form.to_identity(None)
                .expect_err("invalid key")
                .contains("Invalid identity file")
        );

        // The auth-method pill row cycles and the share row flips.
        form.active_field = IdentityFormField::AuthMethod;
        form.adjust(true);
        assert_eq!(form.auth_method, IdentityAuthMethod::Password);
        form.adjust(true);
        assert_eq!(form.auth_method, IdentityAuthMethod::SshAgent);
        form.adjust(false);
        assert_eq!(form.auth_method, IdentityAuthMethod::Password);
        form.active_field = IdentityFormField::Share;
        form.adjust(true);
        assert!(form.share_bindings);
    }

    #[test]
    fn identity_override_editor_parses_private_bindings() {
        let mut editor = IdentityOverrideState::new(
            Uuid::new_v4(),
            "team-admin".to_owned(),
            Some(&FieldValue::Text("shared-user".to_owned())),
            Some(&SecretRef::parse("op://Team/Admin/password").expect("parse")),
            Some(&FieldValue::Text("~/.ssh/id_shared".to_owned())),
        );
        assert_eq!(editor.username, "shared-user");
        assert_eq!(editor.secret_ref, "op://Team/Admin/password");
        assert_eq!(editor.identity_file, "~/.ssh/id_shared");
        assert_eq!(editor.active_field, IdentityFormField::Username);

        editor.focus_next();
        assert_eq!(editor.active_field, IdentityFormField::SecretRef);
        editor.clear_active_field();
        editor.insert_str("keepassxc://~/vaults/infra.kdbx#alice");
        let bindings = editor.to_bindings().expect("bindings");
        assert_eq!(
            bindings.username,
            Some(FieldValue::Text("shared-user".to_owned()))
        );
        assert_eq!(
            bindings
                .secret_ref
                .as_ref()
                .map(SecretRef::as_uri)
                .as_deref(),
            Some("keepassxc://~/vaults/infra.kdbx#alice")
        );
        assert_eq!(
            bindings.identity_file,
            Some(FieldValue::Text("~/.ssh/id_shared".to_owned()))
        );

        editor.secret_ref = "not a reference".to_owned();
        assert!(
            editor
                .to_bindings()
                .expect_err("invalid reference")
                .contains("Invalid secret reference")
        );
        editor.secret_ref.clear();
        editor.identity_file = "-oBad".to_owned();
        assert!(
            editor
                .to_bindings()
                .expect_err("invalid key")
                .contains("Invalid identity file")
        );
    }
}
