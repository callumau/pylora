//! Injection-safe validation of values that become process arguments.
//!
//! Shared vaults are untrusted input. A host or user that starts with `-` could
//! be interpreted as an option (e.g. `-oProxyCommand=...`), and shell
//! metacharacters must never reach a client invocation.

use std::fmt;

use crate::model::{FieldValue, SerialConfig, SshTunnel, TunnelKind};

/// Maximum length of a DNS hostname, per RFC 1035.
const MAX_HOSTNAME_LEN: usize = 253;

/// Characters that are unsafe in any value handed to a client or shell.
const SHELL_METACHARACTERS: &[char] =
    &[';', '|', '&', '$', '`', '(', ')', '<', '>', '\\', '\'', '"'];

/// Substrings that mark an identity field name as secret-bearing.
///
/// A plaintext [`FieldValue::Text`] under such a name would put a password or
/// token into Git, so only a [`FieldValue::SecretRef`] may be used there.
const SECRET_FIELD_KEYWORDS: [&str; 17] = [
    "password",
    "passphrase",
    "passwd",
    "passcode",
    "privatekey",
    "apikey",
    "sshkey",
    "secret",
    "token",
    "credential",
    "bearer",
    "authorization",
    "clientsecret",
    "refreshtoken",
    "accesstoken",
    "cookie",
    "pincode",
];

/// Short keywords matched only as whole tokens so `shipping` / `author` pass.
const SHORT_SECRET_FIELD_TOKENS: [&str; 8] =
    ["pwd", "pin", "auth", "pass", "otp", "totp", "cookie", "jwt"];

/// Validation failure for a vault field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    Empty {
        field: &'static str,
    },
    TooLong {
        field: &'static str,
        max: usize,
    },
    LeadingDash {
        field: &'static str,
    },
    Whitespace {
        field: &'static str,
    },
    ControlCharacter {
        field: &'static str,
    },
    InvalidPort {
        field: &'static str,
    },
    InvalidJumpHost,
    ShellMetacharacter {
        field: &'static str,
        character: char,
    },
    InvalidSecretRef,
    UnsupportedSecretScheme(String),
    ReservedKeychainService {
        prefix: &'static str,
    },
    PlaintextSecret {
        name: String,
    },
    PathTraversal {
        field: &'static str,
    },
    InvalidSerialDevice {
        field: &'static str,
    },
    OutOfRange {
        field: &'static str,
        min: u32,
        max: u32,
    },
    InvalidValue {
        field: &'static str,
        value: String,
    },
    InvalidField {
        field: &'static str,
        reason: String,
    },
    UnexpectedField {
        field: &'static str,
    },
}

impl fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty { field } => write!(formatter, "{field} must not be empty"),
            Self::TooLong { field, max } => {
                write!(formatter, "{field} exceeds {max} characters")
            }
            Self::LeadingDash { field } => {
                write!(
                    formatter,
                    "{field} must not start with '-' (option injection)"
                )
            }
            Self::Whitespace { field } => {
                write!(formatter, "{field} must not contain whitespace")
            }
            Self::ControlCharacter { field } => {
                write!(formatter, "{field} must not contain control characters")
            }
            Self::InvalidPort { field } => {
                write!(formatter, "{field} must be a port between 1 and 65535")
            }
            Self::InvalidJumpHost => {
                write!(
                    formatter,
                    "jump host must be comma-separated '[user@]host[:port]' hops"
                )
            }
            Self::ShellMetacharacter { field, character } => {
                write!(
                    formatter,
                    "{field} must not contain shell metacharacter '{character}'"
                )
            }
            Self::InvalidSecretRef => {
                write!(
                    formatter,
                    "secret reference must be a non-empty 'scheme://path' URI"
                )
            }
            Self::UnsupportedSecretScheme(scheme) => {
                write!(formatter, "unsupported secret reference scheme '{scheme}'")
            }
            Self::ReservedKeychainService { prefix } => {
                write!(
                    formatter,
                    "keychain service prefix '{prefix}' is reserved for internal vault key caching"
                )
            }
            Self::PlaintextSecret { name } => {
                write!(
                    formatter,
                    "identity field '{name}' looks secret; store a secret reference, not plaintext text"
                )
            }
            Self::PathTraversal { field } => {
                write!(formatter, "{field} must not contain path traversal '..'")
            }
            Self::InvalidSerialDevice { field } => {
                write!(
                    formatter,
                    "{field} must be a Unix '/dev/...' path or Windows COM1..COM256"
                )
            }
            Self::OutOfRange { field, min, max } => {
                write!(formatter, "{field} must be between {min} and {max}")
            }
            Self::InvalidValue { field, value } => {
                write!(formatter, "{field} has unsupported value '{value}'")
            }
            Self::InvalidField { field, reason } => {
                write!(formatter, "{field} is invalid: {reason}")
            }
            Self::UnexpectedField { field } => {
                write!(formatter, "{field} must not be set")
            }
        }
    }
}

impl std::error::Error for ValidationError {}

/// Validate a hostname before it becomes an argument to a protocol client.
///
/// # Errors
///
/// Rejects empty values, more than 253 characters, a leading `-`, whitespace,
/// control characters, and shell metacharacters.
pub fn validate_hostname(host: &str) -> Result<(), ValidationError> {
    validate_token("host", host, Some(MAX_HOSTNAME_LEN))
}

/// Validate a username before it becomes an argument to a protocol client.
///
/// # Errors
///
/// Rejects empty values, a leading `-`, whitespace, control characters, and
/// shell metacharacters.
pub fn validate_username(user: &str) -> Result<(), ValidationError> {
    validate_token("username", user, None)
}

/// Validate an OpenSSH `ProxyJump` target (`-J hop1,hop2`).
///
/// Each hop may be `[user@]host[:port]`; the user, host, and port are
/// validated individually so a shared vault can never inject an option or
/// shell syntax through a jump host.
///
/// # Errors
///
/// Rejects empty values, a leading `-`, whitespace, control characters, and
/// shell metacharacters, plus any hop with an invalid user, host, or port.
/// An unbracketed IPv6 literal is rejected because a trailing `:port` would be
/// ambiguous; use `[addr]:port` instead.
pub fn validate_jump_host(raw: &str) -> Result<(), ValidationError> {
    validate_token("jump_host", raw, None)?;
    for hop in raw.split(',') {
        validate_jump_hop(hop)?;
    }
    Ok(())
}

/// Validate an SSH identity file path passed via `-i`.
///
/// A path is handed to `ssh` as a single argv element, so spaces and `/` are
/// harmless and stay allowed. Empty values, a leading `-` (option injection),
/// control characters (including NUL), and shell metacharacters are rejected
/// so a shared vault can never smuggle shell syntax (`$(...)`, backticks,
/// `;`, `|`, quotes, ...) through a key path. Backslash is a shell
/// metacharacter too, except on Windows where it is a path separator in
/// legitimate paths such as `C:\keys\id_ed25519` and no existing test
/// requires rejecting it there.
///
/// # Errors
///
/// Rejects empty values, a leading `-`, control characters, and shell
/// metacharacters (`;`, `|`, `&`, `$`, `` ` ``, `(`, `)`, `<`, `>`, `'`, `"`,
/// and `\` off Windows).
pub fn validate_identity_file(path: &str) -> Result<(), ValidationError> {
    let field = "identity_file";
    if path.is_empty() {
        return Err(ValidationError::Empty { field });
    }
    if path.starts_with('-') {
        return Err(ValidationError::LeadingDash { field });
    }
    for character in path.chars() {
        if character.is_control() {
            return Err(ValidationError::ControlCharacter { field });
        }
        if SHELL_METACHARACTERS.contains(&character) && !(cfg!(windows) && character == '\\') {
            return Err(ValidationError::ShellMetacharacter { field, character });
        }
    }
    Ok(())
}

/// Maximum serial baud rate accepted by validation.
const MAX_SERIAL_BAUD_RATE: u32 = 12_000_000;

/// Validate a serial/UART device path before it becomes a client argument.
///
/// Accepts Unix `/dev/...` paths and Windows `COM1`..`COM256`. Rejects empty
/// values, leading `-` (option injection), control characters (including NUL),
/// whitespace, `..` path traversal, shell metacharacters, and unusual device
/// syntax.
///
/// # Errors
///
/// Returns a [`ValidationError`] describing the first unsafe component.
pub fn validate_serial_device(device: &str) -> Result<(), ValidationError> {
    let field = "serial_device";
    if device.is_empty() {
        return Err(ValidationError::Empty { field });
    }
    if device.starts_with('-') {
        return Err(ValidationError::LeadingDash { field });
    }
    if device.contains("..") {
        return Err(ValidationError::PathTraversal { field });
    }
    for character in device.chars() {
        if character.is_control() {
            return Err(ValidationError::ControlCharacter { field });
        }
        if character.is_whitespace() {
            return Err(ValidationError::Whitespace { field });
        }
        if SHELL_METACHARACTERS.contains(&character) {
            return Err(ValidationError::ShellMetacharacter { field, character });
        }
    }

    if let Some(rest) = device.strip_prefix("/dev/") {
        if rest.is_empty() || rest.starts_with('/') || rest.ends_with('/') {
            return Err(ValidationError::InvalidSerialDevice { field });
        }
        if !rest.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '/' | '.' | '_' | '-' | '+')
        }) {
            return Err(ValidationError::InvalidSerialDevice { field });
        }
        if rest.split('/').any(str::is_empty) {
            return Err(ValidationError::InvalidSerialDevice { field });
        }
        return Ok(());
    }

    if is_windows_com_port(device) {
        return Ok(());
    }
    Err(ValidationError::InvalidSerialDevice { field })
}

/// Whether `device` is a canonical Windows `COM1`..`COM256` name.
fn is_windows_com_port(device: &str) -> bool {
    let upper = device.to_ascii_uppercase();
    let Some(digits) = upper.strip_prefix("COM") else {
        return false;
    };
    if digits.is_empty()
        || digits.starts_with('0')
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        return false;
    }
    digits
        .parse::<u32>()
        .is_ok_and(|port| (1..=256).contains(&port))
}

/// Validate complete serial/UART settings before building client argv.
///
/// # Errors
///
/// Returns [`ValidationError`] when the device path, baud rate, data bits, or
/// stop bits are outside their supported values.
pub fn validate_serial_config(config: &SerialConfig) -> Result<(), ValidationError> {
    validate_serial_device(&config.device)?;
    if config.baud_rate == 0 || config.baud_rate > MAX_SERIAL_BAUD_RATE {
        return Err(ValidationError::OutOfRange {
            field: "serial_baud_rate",
            min: 1,
            max: MAX_SERIAL_BAUD_RATE,
        });
    }
    if !(5..=8).contains(&config.data_bits) {
        return Err(ValidationError::OutOfRange {
            field: "serial_data_bits",
            min: 5,
            max: 8,
        });
    }
    if !(1..=2).contains(&config.stop_bits) {
        return Err(ValidationError::OutOfRange {
            field: "serial_stop_bits",
            min: 1,
            max: 2,
        });
    }
    Ok(())
}

/// Validate an SSH port-forwarding tunnel definition before building argv.
///
/// # Errors
///
/// Rejects local/remote tunnels without a valid target host or non-zero target
/// port, dynamic tunnels that carry a target, zero bind ports, non-loopback
/// bind addresses, and invalid target addresses.
pub fn validate_ssh_tunnel(tunnel: &SshTunnel) -> Result<(), ValidationError> {
    if tunnel.bind_port == 0 {
        return Err(ValidationError::InvalidPort {
            field: "tunnel_bind_port",
        });
    }
    if let Some(bind_address) = tunnel.bind_address.as_deref() {
        validate_token("tunnel_bind_address", bind_address, Some(MAX_HOSTNAME_LEN))?;
        let loopback = matches!(bind_address, "127.0.0.1" | "::1")
            || bind_address.eq_ignore_ascii_case("localhost");
        if !loopback {
            return Err(ValidationError::InvalidValue {
                field: "tunnel_bind_address",
                value: bind_address.to_owned(),
            });
        }
    }
    match tunnel.kind {
        TunnelKind::Local | TunnelKind::Remote => {
            let target_host = tunnel
                .target_host
                .as_deref()
                .ok_or(ValidationError::Empty {
                    field: "tunnel_target_host",
                })?;
            validate_hostname(target_host)?;
            match tunnel.target_port {
                Some(port) if port != 0 => {}
                _ => {
                    return Err(ValidationError::InvalidPort {
                        field: "tunnel_target_port",
                    });
                }
            }
        }
        TunnelKind::Dynamic => {
            if tunnel.target_host.is_some() || tunnel.target_port.is_some() {
                return Err(ValidationError::UnexpectedField {
                    field: "tunnel_target",
                });
            }
        }
    }
    Ok(())
}

/// Validate an identity's custom field before it is written to a shared vault.
///
/// Field names must be non-empty and free of control characters. A plaintext
/// [`FieldValue::Text`] under a secret-bearing name (`password`, `token`,
/// `api_key`, `credential`, ...) is rejected, so a shared identity can never
/// carry a plaintext secret; [`FieldValue::SecretRef`] is always allowed.
///
/// # Errors
///
/// Returns [`ValidationError::Empty`] or [`ValidationError::ControlCharacter`]
/// for a bad name, and [`ValidationError::PlaintextSecret`] when a plaintext
/// value uses a secret-bearing name.
pub fn validate_identity_custom_field(
    name: &str,
    value: &FieldValue,
) -> Result<(), ValidationError> {
    let field = "custom_field";
    if name.is_empty() {
        return Err(ValidationError::Empty { field });
    }
    if name.chars().any(char::is_control) {
        return Err(ValidationError::ControlCharacter { field });
    }
    if matches!(value, FieldValue::Text(_)) {
        let compact = compact_field_name(name);
        let shares_keyword = SECRET_FIELD_KEYWORDS
            .iter()
            .any(|keyword| compact.contains(keyword));
        let has_short_token = field_name_tokens(name).iter().any(|token| {
            SHORT_SECRET_FIELD_TOKENS
                .iter()
                .any(|keyword| token == keyword)
        });
        if shares_keyword || has_short_token {
            return Err(ValidationError::PlaintextSecret {
                name: name.to_owned(),
            });
        }
    }
    Ok(())
}

/// Lowercase a field name and strip separators before keyword matching.
fn compact_field_name(name: &str) -> String {
    name.chars()
        .filter(|character| {
            *character != '-'
                && *character != '.'
                && *character != '_'
                && !character.is_whitespace()
        })
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

/// Split a field name on separators and camelCase/PascalCase boundaries into
/// lowercase tokens (e.g. `pinCode` -> `["pin", "code"]`).
fn field_name_tokens(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for segment in name.split(|character: char| {
        character == '-' || character == '.' || character == '_' || character.is_whitespace()
    }) {
        if segment.is_empty() {
            continue;
        }
        let chars: Vec<char> = segment.chars().collect();
        let mut current = String::new();
        for (index, &character) in chars.iter().enumerate() {
            let previous = index.checked_sub(1).and_then(|i| chars.get(i)).copied();
            let next = chars.get(index + 1).copied();
            let boundary = !current.is_empty()
                && character.is_uppercase()
                && (previous.is_some_and(|prev| prev.is_lowercase() || prev.is_ascii_digit())
                    || (previous.is_some_and(char::is_uppercase)
                        && next.is_some_and(char::is_lowercase)));
            if boundary {
                tokens.push(current.to_ascii_lowercase());
                current.clear();
            }
            current.push(character);
        }
        if !current.is_empty() {
            tokens.push(current.to_ascii_lowercase());
        }
    }
    tokens
}

fn validate_jump_hop(hop: &str) -> Result<(), ValidationError> {
    let (user, target) = match hop.rsplit_once('@') {
        Some((user, target)) => (Some(user), target),
        None => (None, hop),
    };
    let (host, port) = split_host_port(target)?;
    if let Some(user) = user {
        validate_username(user)?;
    }
    if let Some(port) = port {
        let parsed = port
            .parse::<u16>()
            .map_err(|_| ValidationError::InvalidPort { field: "jump_host" })?;
        if parsed == 0 {
            return Err(ValidationError::InvalidPort { field: "jump_host" });
        }
    }
    validate_hostname(host)
}

/// Split `host[:port]`, honouring bracketed IPv6 addresses.
fn split_host_port(target: &str) -> Result<(&str, Option<&str>), ValidationError> {
    if let Some(rest) = target.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or(ValidationError::InvalidJumpHost)?;
        return match tail {
            "" => Ok((host, None)),
            _ => tail
                .strip_prefix(':')
                .map(|port| (host, Some(port)))
                .ok_or(ValidationError::InvalidJumpHost),
        };
    }
    match target.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Ok((host, Some(port))),
        // An unbracketed IPv6 literal cannot carry an unambiguous port.
        Some(_) => Err(ValidationError::InvalidJumpHost),
        None => Ok((target, None)),
    }
}

fn validate_token(
    field: &'static str,
    value: &str,
    max_len: Option<usize>,
) -> Result<(), ValidationError> {
    if value.is_empty() {
        return Err(ValidationError::Empty { field });
    }
    if let Some(max) = max_len
        && value.chars().count() > max
    {
        return Err(ValidationError::TooLong { field, max });
    }
    if value.starts_with('-') {
        return Err(ValidationError::LeadingDash { field });
    }
    for character in value.chars() {
        if character.is_control() {
            return Err(ValidationError::ControlCharacter { field });
        }
        if character.is_whitespace() {
            return Err(ValidationError::Whitespace { field });
        }
        if SHELL_METACHARACTERS.contains(&character) {
            return Err(ValidationError::ShellMetacharacter { field, character });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ordinary_hostnames_and_users() {
        for host in [
            "example.com",
            "prod.internal",
            "192.168.1.10",
            "fe80::1",
            "localhost",
        ] {
            assert_eq!(validate_hostname(host), Ok(()), "host {host}");
        }
        for user in ["alice", "git", "deploy_bot", "user.name"] {
            assert_eq!(validate_username(user), Ok(()), "user {user}");
        }
    }

    #[test]
    fn rejects_host_option_injection() {
        assert_eq!(
            validate_hostname("-oProxyCommand=sh"),
            Err(ValidationError::LeadingDash { field: "host" })
        );
        assert_eq!(
            validate_hostname("-J jump.example.com"),
            Err(ValidationError::LeadingDash { field: "host" })
        );
    }

    #[test]
    fn rejects_user_option_injection() {
        assert_eq!(
            validate_username("-oProxyCommand=sh"),
            Err(ValidationError::LeadingDash { field: "username" })
        );
    }

    #[test]
    fn rejects_shell_metacharacters() {
        for host in [
            "example.com;rm -rf /",
            "example.com|cat",
            "example.com&whoami",
            "example.com$(id)",
            "example.com`id`",
            "example.com (x)",
            "example.com<x>",
            "example.com\\x",
            "example.com'x'",
            "example.com\"x\"",
        ] {
            assert!(
                matches!(
                    validate_hostname(host),
                    Err(ValidationError::ShellMetacharacter { .. }
                        | ValidationError::Whitespace { .. })
                ),
                "host {host} should be rejected, got {:?}",
                validate_hostname(host)
            );
            assert!(
                validate_username(host).is_err(),
                "user {host} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_empty_control_and_whitespace() {
        assert_eq!(
            validate_hostname(""),
            Err(ValidationError::Empty { field: "host" })
        );
        assert_eq!(
            validate_username(""),
            Err(ValidationError::Empty { field: "username" })
        );
        assert_eq!(
            validate_hostname("example.com\n"),
            Err(ValidationError::ControlCharacter { field: "host" })
        );
        assert_eq!(
            validate_username("alice\tevil"),
            Err(ValidationError::ControlCharacter { field: "username" })
        );
        assert_eq!(
            validate_hostname("example com"),
            Err(ValidationError::Whitespace { field: "host" })
        );
        assert_eq!(
            validate_username("alice\u{a0}evil"),
            Err(ValidationError::Whitespace { field: "username" })
        );
    }

    #[test]
    fn rejects_overlong_hostname() {
        let host = "a".repeat(MAX_HOSTNAME_LEN + 1);
        assert_eq!(
            validate_hostname(&host),
            Err(ValidationError::TooLong {
                field: "host",
                max: MAX_HOSTNAME_LEN
            })
        );
    }

    #[test]
    fn accepts_jump_host_specs() {
        for jump in [
            "bastion.example.com",
            "alice@bastion:2222",
            "hop1,user@hop2:2200",
            "ops@bastion.example.com:22,inner.example.com",
            "[fe80::1]:2222",
        ] {
            assert_eq!(validate_jump_host(jump), Ok(()), "jump {jump}");
        }
    }

    #[test]
    fn rejects_injecting_jump_hosts() {
        for jump in [
            "",
            "-oProxyCommand=sh",
            "host;rm -rf /",
            "host|cat",
            "host$(id)",
            "host`id`",
            "host\nother",
            "host other",
            "host:0",
            "host:99999",
            "host:notaport",
            "-user@host",
            "user@-host",
            "hop1,,",
            "host:22:33",
        ] {
            assert!(
                validate_jump_host(jump).is_err(),
                "jump {jump:?} should be rejected"
            );
        }
        assert_eq!(
            validate_jump_host("host:0"),
            Err(ValidationError::InvalidPort { field: "jump_host" })
        );
    }

    #[test]
    fn accepts_and_rejects_identity_files() {
        for path in [
            "~/.ssh/id_ed25519",
            "/home/alice/.ssh/id_rsa",
            "keys/with space.pem",
        ] {
            assert_eq!(validate_identity_file(path), Ok(()), "path {path}");
        }
        assert_eq!(
            validate_identity_file(""),
            Err(ValidationError::Empty {
                field: "identity_file"
            })
        );
        assert_eq!(
            validate_identity_file("-oFoo"),
            Err(ValidationError::LeadingDash {
                field: "identity_file"
            })
        );
        assert_eq!(
            validate_identity_file("key\0name"),
            Err(ValidationError::ControlCharacter {
                field: "identity_file"
            })
        );
    }

    #[test]
    fn rejects_shell_metacharacters_in_identity_files() {
        for path in [
            "$(id)",
            "keys/$(cat /etc/passwd)",
            "`id`",
            "keys/`whoami`.pem",
            "key;rm -rf /",
            "key|cat",
            "key&whoami",
            "key$(id).pem",
            "key<x>",
            "key>x",
            "key(x)",
            "key'x'",
            "key\"x\"",
            "it's-a-key.pem",
            "\"quoted.pem\"",
        ] {
            assert!(
                matches!(
                    validate_identity_file(path),
                    Err(ValidationError::ShellMetacharacter { .. })
                ),
                "path {path:?} should be rejected, got {:?}",
                validate_identity_file(path)
            );
        }
        // Backslash is a metacharacter off Windows, a separator on it.
        #[cfg(not(windows))]
        assert!(matches!(
            validate_identity_file(r"keys\id_ed25519"),
            Err(ValidationError::ShellMetacharacter { .. })
        ));
        #[cfg(windows)]
        assert_eq!(validate_identity_file(r"C:\keys\id_ed25519"), Ok(()));
        // Spaces and '/' stay allowed alongside the metacharacter rejection.
        assert_eq!(validate_identity_file("keys/with space.pem"), Ok(()));
    }

    #[test]
    fn identity_custom_fields_reject_plaintext_secrets() {
        let plaintext = FieldValue::Text("hunter2".to_owned());
        let secret_ref =
            FieldValue::SecretRef(crate::SecretRef::OnePassword("Team/Prod/api".to_owned()));

        for name in [
            "password",
            "db_passwd",
            "client_secret",
            "api_token",
            "passphrase",
            "private_key",
            "private key",
            "api_key",
            "apikey",
            "aws_credential",
            "API_TOKEN",
            "pass-word",
            "api--key",
            "user-pin",
            "auth-header",
            "db.pwd",
        ] {
            assert_eq!(
                validate_identity_custom_field(name, &plaintext),
                Err(ValidationError::PlaintextSecret {
                    name: name.to_owned()
                }),
                "field {name} must reject plaintext"
            );
            assert_eq!(
                validate_identity_custom_field(name, &secret_ref),
                Ok(()),
                "field {name} must accept a secret reference"
            );
        }

        for name in ["domain", "region", "username", "port"] {
            assert_eq!(
                validate_identity_custom_field(name, &plaintext),
                Ok(()),
                "field {name} must accept plaintext"
            );
        }

        assert_eq!(
            validate_identity_custom_field("", &plaintext),
            Err(ValidationError::Empty {
                field: "custom_field"
            })
        );
        assert_eq!(
            validate_identity_custom_field("api\ntoken", &secret_ref),
            Err(ValidationError::ControlCharacter {
                field: "custom_field"
            })
        );
    }

    #[test]
    fn identity_custom_field_names_are_normalized_for_secret_checks() {
        let plaintext = FieldValue::Text("hunter2".to_owned());
        for name in [
            "private-key",
            "api-key",
            "ssh-key",
            "auth-token",
            "private.key",
            "api key",
        ] {
            assert_eq!(
                validate_identity_custom_field(name, &plaintext),
                Err(ValidationError::PlaintextSecret {
                    name: name.to_owned()
                }),
                "field {name} must reject plaintext"
            );
        }
        for name in ["region", "department", "shipping", "author"] {
            assert_eq!(
                validate_identity_custom_field(name, &plaintext),
                Ok(()),
                "field {name} must accept plaintext"
            );
        }
    }

    #[test]
    fn expanded_secret_field_names_reject_plaintext_and_accept_references() {
        let plaintext = FieldValue::Text("hunter2".to_owned());
        let secret_ref =
            FieldValue::SecretRef(crate::SecretRef::OnePassword("Team/Prod/secret".to_owned()));
        for name in [
            "authorization",
            "pinCode",
            "passcode",
            "pass",
            "otp",
            "cookie",
            "jwt",
            "apiKey",
            "authHeader",
        ] {
            assert_eq!(
                validate_identity_custom_field(name, &plaintext),
                Err(ValidationError::PlaintextSecret {
                    name: name.to_owned()
                }),
                "field {name} must reject plaintext"
            );
            assert_eq!(
                validate_identity_custom_field(name, &secret_ref),
                Ok(()),
                "field {name} must accept a secret reference"
            );
        }
    }

    #[test]
    fn accepts_valid_unix_and_windows_serial_devices() {
        for device in [
            "/dev/ttyUSB0",
            "/dev/ttyACM0",
            "/dev/ttyAMA0",
            "/dev/ttyS0",
            "/dev/cu.usbserial-1234",
            "/dev/serial/by-id/usb-FTDI_FT232R_USB_UART",
            "COM1",
            "COM3",
            "COM256",
            "com7",
        ] {
            assert_eq!(validate_serial_device(device), Ok(()), "device {device}");
        }
    }

    #[test]
    fn rejects_unsafe_or_invalid_serial_devices() {
        for device in [
            "",
            "-/dev/ttyUSB0",
            "/dev/ttyUSB0\0",
            "/dev/ttyUSB0\n",
            "/dev/tty USB0",
            "/dev/../etc/passwd",
            "/dev/serial/../../etc/passwd",
            "/dev/",
            "/dev//ttyUSB0",
            "/etc/passwd",
            "ttyUSB0",
            "/dev/ttyUSB0;rm -rf /",
            "/dev/ttyUSB0|sh",
            "/dev/ttyUSB0$(id)",
            "/dev/ttyUSB0`id`",
            "COM0",
            "COM01",
            "COM257",
            "COM3;rm",
            "COM3\r\n",
        ] {
            assert!(
                validate_serial_device(device).is_err(),
                "device {device:?} must be rejected"
            );
        }
        assert!(matches!(
            validate_serial_device("/dev/../etc/passwd"),
            Err(ValidationError::PathTraversal {
                field: "serial_device"
            })
        ));
        assert!(matches!(
            validate_serial_device("/dev/ttyUSB0;rm"),
            Err(ValidationError::ShellMetacharacter {
                field: "serial_device",
                ..
            })
        ));
        assert!(matches!(
            validate_serial_device("COM0"),
            Err(ValidationError::InvalidSerialDevice {
                field: "serial_device"
            })
        ));
    }

    #[test]
    fn validates_ssh_tunnels() {
        use crate::model::{SshTunnel, TunnelKind};

        let local = SshTunnel {
            kind: TunnelKind::Local,
            bind_address: Some("127.0.0.1".to_owned()),
            bind_port: 5432,
            target_host: Some("db.internal".to_owned()),
            target_port: Some(5432),
            label: Some("postgres".to_owned()),
        };
        assert_eq!(validate_ssh_tunnel(&local), Ok(()));

        let remote = SshTunnel {
            kind: TunnelKind::Remote,
            bind_address: None,
            bind_port: 8080,
            target_host: Some("fe80::1".to_owned()),
            target_port: Some(80),
            label: None,
        };
        assert_eq!(validate_ssh_tunnel(&remote), Ok(()));

        let dynamic = SshTunnel {
            kind: TunnelKind::Dynamic,
            bind_address: Some("::1".to_owned()),
            bind_port: 1080,
            target_host: None,
            target_port: None,
            label: None,
        };
        assert_eq!(validate_ssh_tunnel(&dynamic), Ok(()));

        // Zero bind port is rejected for every tunnel kind.
        let mut zero_bind = local.clone();
        zero_bind.bind_port = 0;
        assert!(matches!(
            validate_ssh_tunnel(&zero_bind),
            Err(ValidationError::InvalidPort {
                field: "tunnel_bind_port"
            })
        ));

        // Bind addresses must be safe tokens.
        for bind in [
            String::new(),
            "-oProxyCommand=sh".to_owned(),
            "bad host".to_owned(),
            "bad\nhost".to_owned(),
        ] {
            let tunnel = SshTunnel {
                bind_address: Some(bind.clone()),
                ..local.clone()
            };
            assert!(
                validate_ssh_tunnel(&tunnel).is_err(),
                "bind address {bind:?} must be rejected"
            );
        }

        // Only loopback bind addresses are allowed; wildcard and LAN binds
        // would expose forwarded ports from an untrusted shared vault.
        for bind in ["localhost", "LOCALHOST"] {
            let tunnel = SshTunnel {
                bind_address: Some(bind.to_owned()),
                ..local.clone()
            };
            assert_eq!(validate_ssh_tunnel(&tunnel), Ok(()));
        }
        for bind in [
            "0.0.0.0",
            "::",
            "*",
            "192.168.1.10",
            "10.0.0.1",
            "example.com",
        ] {
            let tunnel = SshTunnel {
                bind_address: Some(bind.to_owned()),
                ..local.clone()
            };
            assert_eq!(
                validate_ssh_tunnel(&tunnel),
                Err(ValidationError::InvalidValue {
                    field: "tunnel_bind_address",
                    value: bind.to_owned()
                }),
                "bind address {bind:?} must be rejected"
            );
        }

        // Local and remote tunnels require a valid target host and non-zero port.
        let mut missing_host = local.clone();
        missing_host.target_host = None;
        assert!(validate_ssh_tunnel(&missing_host).is_err());

        let mut bad_host = local.clone();
        bad_host.target_host = Some("-oProxyCommand=sh".to_owned());
        assert!(validate_ssh_tunnel(&bad_host).is_err());

        let mut missing_port = local.clone();
        missing_port.target_port = None;
        assert!(validate_ssh_tunnel(&missing_port).is_err());

        let mut zero_target_port = local.clone();
        zero_target_port.target_port = Some(0);
        assert!(validate_ssh_tunnel(&zero_target_port).is_err());

        let mut remote_missing_host = remote.clone();
        remote_missing_host.target_host = None;
        assert!(validate_ssh_tunnel(&remote_missing_host).is_err());

        // Dynamic tunnels must not carry a target.
        let mut dynamic_with_host = dynamic.clone();
        dynamic_with_host.target_host = Some("example.com".to_owned());
        assert!(validate_ssh_tunnel(&dynamic_with_host).is_err());

        let mut dynamic_with_port = dynamic.clone();
        dynamic_with_port.target_port = Some(80);
        assert!(validate_ssh_tunnel(&dynamic_with_port).is_err());
    }

    #[test]
    fn validates_serial_config_ranges() {
        use crate::model::{SerialConfig, SerialFlowControl, SerialParity};

        let valid = SerialConfig {
            device: "/dev/ttyUSB0".to_owned(),
            ..SerialConfig::default()
        };
        assert_eq!(validate_serial_config(&valid), Ok(()));

        for data_bits in [4, 9] {
            let config = SerialConfig {
                data_bits,
                ..valid.clone()
            };
            assert!(matches!(
                validate_serial_config(&config),
                Err(ValidationError::OutOfRange {
                    field: "serial_data_bits",
                    ..
                })
            ));
        }
        for stop_bits in [0, 3] {
            let config = SerialConfig {
                stop_bits,
                ..valid.clone()
            };
            assert!(matches!(
                validate_serial_config(&config),
                Err(ValidationError::OutOfRange {
                    field: "serial_stop_bits",
                    ..
                })
            ));
        }
        for baud_rate in [0, 12_000_001] {
            let config = SerialConfig {
                baud_rate,
                ..valid.clone()
            };
            assert!(matches!(
                validate_serial_config(&config),
                Err(ValidationError::OutOfRange {
                    field: "serial_baud_rate",
                    ..
                })
            ));
        }
        let full = SerialConfig {
            device: "COM3".to_owned(),
            baud_rate: 9_216_000,
            data_bits: 5,
            parity: SerialParity::Odd,
            stop_bits: 2,
            flow_control: SerialFlowControl::Hardware,
        };
        assert_eq!(validate_serial_config(&full), Ok(()));
    }
}
