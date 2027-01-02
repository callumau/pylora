//! Keeper provider backed by the Keeper Commander CLI (`keeper`).
//!
//! References are `keeper://<record-uid-or-path>` (password) or
//! `keeper://<record>[/<field>]`. The record is always passed after `--`, the
//! secret only ever travels over the stdout pipe into a zeroizing
//! [`SecretString`], and JSON field extraction copies only the
//! requested field out of a zeroizing buffer. `argv`, `Debug` and error
//! messages never carry a secret.

use std::io::ErrorKind;
use std::process::{Command, Output};

use pylora_core::SecretString;
use pylora_core::{CoreError, SecretProvider, SecretRef};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{
    COMMAND_TIMEOUT, ProviderStatus, STATUS_TIMEOUT, SecretCatalogItem, run_with_timeout,
    secret_from_stdout, split_validated_path,
};

const DEFAULT_BINARY: &str = "keeper";

/// One `keeper get --format=json` record, reduced to the fields we extract.
///
/// Unknown members (including any other secret value) are skipped by serde
/// without being copied into a `String`; the values we do keep are
/// [`Zeroizing`] so no copy survives on the heap after the lookup.
#[derive(Deserialize)]
struct KeeperRecord {
    #[serde(default)]
    username: Option<Zeroizing<String>>,
    #[serde(default)]
    login: Option<Zeroizing<String>>,
    #[serde(default)]
    notes: Option<Zeroizing<String>>,
    #[serde(default)]
    fields: Vec<KeeperField>,
    #[serde(default, rename = "custom_fields", alias = "customFields")]
    custom_fields: Vec<KeeperField>,
}

/// One named field inside a Keeper record JSON payload.
#[derive(Deserialize)]
struct KeeperField {
    #[serde(default, alias = "label", alias = "title", alias = "field_name")]
    name: Option<String>,
    #[serde(default, alias = "field_type", alias = "type")]
    kind: Option<String>,
    #[serde(default, alias = "field_value")]
    value: Option<Zeroizing<String>>,
}

/// `keeper get --format=json` may answer with one record object or with a
/// bare list of fields; both collapse to the same extraction below.
///
/// Deserialised with a streaming [`serde::de::Visitor`] rather than
/// `#[serde(untagged)]` so Serde never buffers the full unmasked record into
/// its non-zeroized internal `Content` enum: unknown secret keys are skipped
/// directly via [`serde::de::IgnoredAny`].
enum KeeperPayload {
    Record(KeeperRecord),
    Fields(Vec<KeeperField>),
}

impl<'de> Deserialize<'de> for KeeperPayload {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct KeeperPayloadVisitor;

        impl<'de> serde::de::Visitor<'de> for KeeperPayloadVisitor {
            type Value = KeeperPayload;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a Keeper record object or an array of Keeper fields")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut record = KeeperRecord {
                    username: None,
                    login: None,
                    notes: None,
                    fields: Vec::new(),
                    custom_fields: Vec::new(),
                };
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "username" => record.username = map.next_value()?,
                        "login" => record.login = map.next_value()?,
                        "notes" => record.notes = map.next_value()?,
                        "fields" => {
                            record.fields = map
                                .next_value::<Option<Vec<KeeperField>>>()?
                                .unwrap_or_default();
                        }
                        "custom_fields" | "customFields" => {
                            record.custom_fields = map
                                .next_value::<Option<Vec<KeeperField>>>()?
                                .unwrap_or_default();
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(KeeperPayload::Record(record))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut fields = Vec::new();
                while let Some(field) = seq.next_element::<KeeperField>()? {
                    fields.push(field);
                }
                Ok(KeeperPayload::Fields(fields))
            }
        }

        deserializer.deserialize_any(KeeperPayloadVisitor)
    }
}

/// One `keeper tree --records` node, reduced to catalog metadata.
#[derive(Deserialize, Default)]
struct KeeperCatalogEntry {
    #[serde(default)]
    uid: Option<String>,
    #[serde(default, alias = "record_uid", alias = "recordUid")]
    record_uid: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    records: Vec<KeeperCatalogEntry>,
    #[serde(default)]
    children: Vec<KeeperCatalogEntry>,
}

/// Top-level shape of `keeper tree --records --format json`.
///
/// Deserialised with a streaming [`serde::de::Visitor`] rather than
/// `#[serde(untagged)]` so any unexpected secret fields returned by `keeper`
/// are skipped via [`serde::de::IgnoredAny`] instead of buffered into Serde's
/// non-zeroized internal `Content` enum.
enum KeeperTree {
    List(Vec<KeeperCatalogEntry>),
    Wrapped { records: Vec<KeeperCatalogEntry> },
}

impl<'de> Deserialize<'de> for KeeperTree {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct KeeperTreeVisitor;

        impl<'de> serde::de::Visitor<'de> for KeeperTreeVisitor {
            type Value = KeeperTree;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a Keeper tree array or object containing records")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut entries = Vec::new();
                while let Some(entry) = seq.next_element::<KeeperCatalogEntry>()? {
                    entries.push(entry);
                }
                Ok(KeeperTree::List(entries))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut records = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    if key == "records" {
                        records = map
                            .next_value::<Option<Vec<KeeperCatalogEntry>>>()?
                            .unwrap_or_default();
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(KeeperTree::Wrapped { records })
            }
        }

        deserializer.deserialize_any(KeeperTreeVisitor)
    }
}

/// Keeper Commander (`keeper`) secret provider.
#[derive(Debug, Clone)]
pub struct KeeperProvider {
    binary: String,
}

impl Default for KeeperProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl KeeperProvider {
    /// Use the `keeper` binary found on `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            binary: DEFAULT_BINARY.to_owned(),
        }
    }

    /// Use a specific `keeper` binary path (tests, or a non-`PATH` install).
    #[must_use]
    pub fn with_binary(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
        }
    }

    /// Binary this provider invokes.
    #[must_use]
    pub fn binary(&self) -> &str {
        &self.binary
    }

    /// Probe the CLI: missing binary, signed out, or connected.
    ///
    /// Runs `keeper login-status` bounded by a timeout; a provider waiting on
    /// an interactive sign-in prompt therefore reports [`ProviderStatus::Locked`]
    /// instead of hanging. `Not logged in` is checked before `Logged in`
    /// because the former contains the latter as a substring.
    #[must_use]
    pub fn status(&self) -> ProviderStatus {
        let mut cmd = Command::new(&self.binary);
        cmd.arg("login-status");
        let output = match run_with_timeout(&mut cmd, STATUS_TIMEOUT) {
            Ok(output) => output,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return ProviderStatus::CliMissing {
                    binary: self.binary.clone(),
                };
            }
            Err(error) if error.kind() == ErrorKind::TimedOut => {
                return ProviderStatus::Locked;
            }
            Err(error) => {
                return ProviderStatus::Unavailable(format!(
                    "failed to run '{}': {error}",
                    self.binary
                ));
            }
        };

        let stdout = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
        let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
        let text = format!("{stdout}\n{stderr}");
        // "Not logged in" also contains "logged in", and a signed-in banner
        // may mention authentication, so the negative check comes first and
        // positive evidence (or a clean exit) wins over generic auth hints.
        if text.contains("not logged in") {
            return ProviderStatus::Locked;
        }
        if stdout.contains("logged in") || output.status.success() {
            ProviderStatus::Connected {
                detail: "Keeper signed in".to_owned(),
            }
        } else if text.contains("login required")
            || text.contains("not connected")
            || text.contains("please log in")
            || text.contains("auth")
        {
            ProviderStatus::Locked
        } else {
            ProviderStatus::Unavailable(format!(
                "'{}' login-status exited with {}",
                self.binary, output.status
            ))
        }
    }

    /// List record metadata (uid, title, path) without any secret value.
    ///
    /// Runs `keeper tree --records --format json -v`; only `uid`/`title`/
    /// `path` members are deserialized and everything else is skipped.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the CLI is missing, exits non-zero,
    /// or reports something other than a JSON record tree.
    pub fn list_items(&self) -> Result<Vec<SecretCatalogItem>, CoreError> {
        let output = self.run(&["tree", "--records", "--format", "json", "-v"])?;
        if !output.status.success() {
            return Err(CoreError::Adapter(format!(
                "'{}' tree exited with {}",
                self.binary, output.status
            )));
        }

        let payload = Zeroizing::new(output.stdout);
        let tree: KeeperTree = serde_json::from_slice(&payload).map_err(|_| {
            CoreError::Adapter("'keeper' returned an unexpected record list".to_owned())
        })?;
        let roots = match tree {
            KeeperTree::List(entries) => entries,
            KeeperTree::Wrapped { records } => records,
        };

        let mut catalog = Vec::new();
        for entry in &roots {
            collect_catalog_entry(entry, &mut catalog);
        }
        Ok(catalog)
    }

    /// Run `keeper` with an argv array, detached stdin and a timeout.
    fn run(&self, args: &[&str]) -> Result<Output, CoreError> {
        let mut cmd = Command::new(&self.binary);
        cmd.args(args);
        run_with_timeout(&mut cmd, COMMAND_TIMEOUT).map_err(|error| match error.kind() {
            ErrorKind::NotFound => {
                CoreError::Adapter(format!("'{}' CLI is not installed", self.binary))
            }
            _ => CoreError::Adapter(format!("failed to run '{}': {error}", self.binary)),
        })
    }
}

impl SecretProvider for KeeperProvider {
    fn scheme(&self) -> &'static str {
        "keeper"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        let (record, field) = keeper_target(secret_ref)?;
        match field.as_deref() {
            None | Some("password") => {
                let output = self.run(&["get", "--format=password", "--", &record])?;
                if !output.status.success() {
                    return Err(CoreError::SecretNotFound {
                        reference: secret_ref.as_uri(),
                    });
                }
                secret_from_stdout(output.stdout)
            }
            Some(field) => {
                let output = self.run(&["get", "--format=json", "--unmask", "--", &record])?;
                if !output.status.success() {
                    return Err(CoreError::SecretNotFound {
                        reference: secret_ref.as_uri(),
                    });
                }
                keeper_field_value(output.stdout, field, &secret_ref.as_uri())
            }
        }
    }
}

/// Split `keeper://<record>[/<field>]` into record and optional field.
///
/// A trailing known field (`password`, `login`, `username`, `notes`) is
/// always the field, so `keeper://Folder/Item/username` keeps the folder
/// path. A two-segment `keeper://<uid>/<custom-field>` reference treats the
/// second segment as a custom field; deeper paths whose last segment is not
/// a known field are taken whole as the record path (append `/password` or a
/// known field explicitly to address a field of a foldered record).
fn keeper_target(secret_ref: &SecretRef) -> Result<(String, Option<String>), CoreError> {
    let SecretRef::Keeper(path) = secret_ref else {
        return Err(CoreError::Adapter(format!(
            "Keeper provider cannot resolve '{}' references (expected 'keeper://<record>[/<field>]')",
            secret_ref.scheme()
        )));
    };
    let segments = split_validated_path(path)?;
    let last = *segments.last().expect("validated path is non-empty");
    let known_field = matches!(last, "password" | "login" | "username" | "notes");
    if segments.len() == 1 {
        Ok((last.to_owned(), None))
    } else if known_field || segments.len() == 2 {
        Ok((
            segments[..segments.len() - 1].join("/"),
            Some(last.to_owned()),
        ))
    } else {
        Ok((path.clone(), None))
    }
}

/// Extract only `field` from `keeper get --format=json` stdout.
///
/// The raw buffer is held in [`Zeroizing`] while serde skips every other
/// value; `login`/`username` read the record's login members, `notes` reads
/// its notes member, and any other name reads a named custom field.
fn keeper_field_value(
    stdout: Vec<u8>,
    field: &str,
    reference: &str,
) -> Result<SecretString, CoreError> {
    let payload = Zeroizing::new(stdout);
    let parsed: KeeperPayload = serde_json::from_slice(&payload)
        .map_err(|_| CoreError::Adapter("'keeper' returned an unexpected record".to_owned()))?;
    let value = match &parsed {
        KeeperPayload::Record(record) => record_field_value(record, field),
        KeeperPayload::Fields(fields) => field_in_list(fields, field),
    };
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Err(CoreError::SecretNotFound {
            reference: reference.to_owned(),
        });
    };
    Ok(SecretString::from(value.to_owned()))
}

/// The requested field of one parsed Keeper record.
fn record_field_value<'a>(record: &'a KeeperRecord, field: &str) -> Option<&'a str> {
    match field {
        "login" | "username" => record
            .username
            .as_deref()
            .map(String::as_str)
            .or_else(|| record.login.as_deref().map(String::as_str))
            .or_else(|| field_in_list(&record.fields, field))
            .or_else(|| field_in_list(&record.custom_fields, field)),
        "notes" => record
            .notes
            .as_deref()
            .map(String::as_str)
            .or_else(|| field_in_list(&record.fields, field))
            .or_else(|| field_in_list(&record.custom_fields, field)),
        _ => field_in_list(&record.fields, field)
            .or_else(|| field_in_list(&record.custom_fields, field)),
    }
}

/// First non-empty field value whose name/label/field-type matches `field`.
fn field_in_list<'a>(fields: &'a [KeeperField], field: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|entry| entry.name.as_deref() == Some(field) || entry.kind.as_deref() == Some(field))
        .and_then(|entry| entry.value.as_deref())
        .map(String::as_str)
        .filter(|value| !value.is_empty())
}

/// Flatten one catalog node (and its nested records/children) into items.
fn collect_catalog_entry(entry: &KeeperCatalogEntry, catalog: &mut Vec<SecretCatalogItem>) {
    let uid = entry
        .uid
        .as_deref()
        .or(entry.record_uid.as_deref())
        .or(entry.id.as_deref())
        .unwrap_or_default();
    if !uid.is_empty() && !uid.starts_with('-') {
        let title = entry
            .title
            .as_deref()
            .or(entry.name.as_deref())
            .unwrap_or_default();
        let name = if title.is_empty() { uid } else { title };
        let vault = entry.path.as_deref().and_then(|path| {
            let path = path.trim_matches('/');
            let stripped = path
                .strip_suffix(&format!("/{name}"))
                .or_else(|| (path == name).then_some(""));
            match stripped {
                Some(folder) if !folder.is_empty() => Some(folder.to_owned()),
                _ => (!path.is_empty() && path != name).then(|| path.to_owned()),
            }
        });
        catalog.push(SecretCatalogItem {
            scheme: "keeper",
            vault,
            name: name.to_owned(),
            reference_base: format!("keeper://{uid}"),
        });
    }
    for child in entry.records.iter().chain(&entry.children) {
        collect_catalog_entry(child, catalog);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use pylora_core::ExposeSecret;
    use pylora_core::ValidationError;

    use super::*;
    use crate::test_support::{TempDir, as_str, mock_cli};

    #[test]
    fn missing_binary_reports_cli_missing() {
        let provider = KeeperProvider::with_binary("pylora-keeper-does-not-exist");
        assert_eq!(
            provider.status(),
            ProviderStatus::CliMissing {
                binary: "pylora-keeper-does-not-exist".to_owned()
            }
        );
        assert_eq!(provider.binary(), "pylora-keeper-does-not-exist");
        assert_eq!(KeeperProvider::default().binary(), "keeper");
        assert_eq!(KeeperProvider::new().binary(), "keeper");
    }

    #[test]
    fn status_maps_logged_in_not_logged_in_and_failures() {
        let temp = TempDir::new("keeper-status");
        let in_script = mock_cli(
            temp.path(),
            "keeper-in",
            "echo 'Authenticated — Logged in as alice'\n",
        );
        assert!(matches!(
            KeeperProvider::with_binary(as_str(&in_script)).status(),
            ProviderStatus::Connected { .. }
        ));

        // "Not logged in" contains "logged in": it must still report Locked.
        let out_script = mock_cli(
            temp.path(),
            "keeper-out",
            "echo 'Not logged in' >&2\nexit 1\n",
        );
        assert_eq!(
            KeeperProvider::with_binary(as_str(&out_script)).status(),
            ProviderStatus::Locked
        );

        let broken = mock_cli(temp.path(), "keeper-broken", "echo 'boom' >&2\nexit 3\n");
        assert!(matches!(
            KeeperProvider::with_binary(as_str(&broken)).status(),
            ProviderStatus::Unavailable(_)
        ));
    }

    #[test]
    fn resolves_password_with_exact_argv() {
        let temp = TempDir::new("keeper-resolve");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "keeper-get",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s\\n' 'hunter2'\n",
                args_file.display()
            ),
        );
        let provider = KeeperProvider::with_binary(as_str(&script));

        let reference = SecretRef::parse("keeper://record-uid").expect("parse ref");
        let resolved = provider.resolve(&reference).expect("resolve");
        assert_eq!(resolved.expose_secret(), "hunter2");
        assert!(!format!("{resolved:?}").contains("hunter2"));
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "get\n--format=password\n--\nrecord-uid\n"
        );
    }

    #[test]
    fn resolves_username_and_custom_fields_from_json_without_leaking_others() {
        let temp = TempDir::new("keeper-json");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "keeper-get-json",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s' '{{\"username\":\"alice\",\"password\":\"login-pass\",\"notes\":\"top secret notes\",\"custom_fields\":[{{\"label\":\"sudo_pass\",\"value\":\"hunter2\"}}]}}'\n",
                args_file.display()
            ),
        );
        let provider = KeeperProvider::with_binary(as_str(&script));

        let reference = SecretRef::parse("keeper://record-uid/username").expect("parse ref");
        let resolved = provider.resolve(&reference).expect("resolve username");
        assert_eq!(resolved.expose_secret(), "alice");
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "get\n--format=json\n--unmask\n--\nrecord-uid\n"
        );

        let reference = SecretRef::parse("keeper://record-uid/sudo_pass").expect("parse ref");
        let resolved = provider.resolve(&reference).expect("resolve custom field");
        assert_eq!(resolved.expose_secret(), "hunter2");
        assert!(!format!("{resolved:?}").contains("hunter2"));

        let missing = SecretRef::parse("keeper://record-uid/no_such_field").expect("parse ref");
        let error = provider
            .resolve(&missing)
            .expect_err("field must be missing");
        assert!(matches!(error, CoreError::SecretNotFound { .. }));
        assert!(!error.to_string().contains("hunter2"));
        assert!(!error.to_string().contains("login-pass"));
        assert!(!error.to_string().contains("top secret notes"));
    }

    #[test]
    fn lists_record_metadata_without_secret_values() {
        let temp = TempDir::new("keeper-catalog");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "keeper-tree",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s' '[{{\"uid\":\"uid-1\",\"title\":\"Prod DB\",\"path\":\"Finance/Prod DB\",\"password\":\"hunter2\"}},{{\"uid\":\"uid-2\",\"title\":\"Router\",\"path\":\"Router\"}}]'\n",
                args_file.display()
            ),
        );
        let provider = KeeperProvider::with_binary(as_str(&script));

        let items = provider.list_items().expect("catalog");
        assert_eq!(
            items,
            vec![
                SecretCatalogItem {
                    scheme: "keeper",
                    vault: Some("Finance".to_owned()),
                    name: "Prod DB".to_owned(),
                    reference_base: "keeper://uid-1".to_owned(),
                },
                SecretCatalogItem {
                    scheme: "keeper",
                    vault: None,
                    name: "Router".to_owned(),
                    reference_base: "keeper://uid-2".to_owned(),
                },
            ]
        );
        assert!(!format!("{items:?}").contains("hunter2"));
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "tree\n--records\n--format\njson\n-v\n"
        );
    }

    #[test]
    fn rejects_option_shaped_empty_segments_and_other_schemes() {
        for raw in [
            "keeper://-record",
            "keeper://record//username",
            "keeper://record/",
        ] {
            let reference = SecretRef::parse(raw).expect("parse ref");
            assert!(
                matches!(
                    KeeperProvider::default().resolve(&reference),
                    Err(CoreError::Validation(ValidationError::InvalidSecretRef))
                ),
                "{raw}"
            );
        }
        let reference = SecretRef::parse("op://vault/item").expect("parse ref");
        let error = KeeperProvider::default()
            .resolve(&reference)
            .expect_err("wrong scheme");
        assert!(matches!(error, CoreError::Adapter(message) if message.contains("keeper://")));
    }

    #[test]
    fn failed_lookup_reports_secret_not_found_without_leaking_output() {
        let temp = TempDir::new("keeper-fail");
        let script = mock_cli(
            temp.path(),
            "keeper-fail",
            "echo 'no record hunter2' >&2\nexit 1\n",
        );
        let provider = KeeperProvider::with_binary(as_str(&script));
        let reference = SecretRef::parse("keeper://record-uid").expect("parse ref");

        let error = provider.resolve(&reference).expect_err("must fail");
        assert!(matches!(error, CoreError::SecretNotFound { .. }));
        assert!(!error.to_string().contains("hunter2"));
    }

    #[test]
    fn streaming_payload_parser_handles_record_and_field_array_while_ignoring_unknown_secrets() {
        use pylora_core::ExposeSecret;

        let record_json = br#"{
            "password": "unrelated-master-password",
            "totp_secret": "JBSWY3DPEHPK3PXP",
            "login": "ops-user",
            "customFields": [
                {"label": "api_token", "field_value": "tok-12345"}
            ]
        }"#;
        let token = keeper_field_value(record_json.to_vec(), "api_token", "keeper://uid/api_token")
            .expect("extract custom field");
        assert_eq!(token.expose_secret(), "tok-12345");

        let fields_json = br#"[
            {"name": "token", "value": "bare-array-secret"}
        ]"#;
        let bare = keeper_field_value(fields_json.to_vec(), "token", "keeper://uid/token")
            .expect("extract bare field list");
        assert_eq!(bare.expose_secret(), "bare-array-secret");
    }
}
