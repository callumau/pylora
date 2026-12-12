//! Injection-safe validation of values that become process arguments.
//!
//! Shared vaults are untrusted input. A host or user that starts with `-` could
//! be interpreted as an option (e.g. `-oProxyCommand=...`), and shell
//! metacharacters must never reach a client invocation.

use thiserror::Error;

use crate::model::FieldValue;

/// Maximum length of a DNS hostname, per RFC 1035.
const MAX_HOSTNAME_LEN: usize = 253;

/// Characters that are unsafe in any value handed to a client or shell.
const SHELL_METACHARACTERS: &[char] =
    &[';', '|', '&', '$', '`', '(', ')', '<', '>', '\\', '\'', '"'];

/// Substrings that mark an identity field name as secret-bearing.
///
/// A plaintext [`FieldValue::Text`] under such a name would put a password or
/// token into Git, so only a [`FieldValue::SecretRef`] may be used there.
const SECRET_FIELD_KEYWORDS: [&str; 10] = [
    "password",
    "passwd",
    "secret",
    "token",
    "passphrase",
    "private_key",
    "private key",
    "api_key",
    "apikey",
    "credential",
];

/// Validation failure for a vault field.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidationError {
    #[error("{field} must not be empty")]
    Empty { field: &'static str },
    #[error("{field} exceeds {max} characters")]
    TooLong { field: &'static str, max: usize },
    #[error("{field} must not start with '-' (option injection)")]
    LeadingDash { field: &'static str },
    #[error("{field} must not contain whitespace")]
    Whitespace { field: &'static str },
    #[error("{field} must not contain control characters")]
    ControlCharacter { field: &'static str },
    #[error("{field} must be a port between 1 and 65535")]
    InvalidPort { field: &'static str },
    #[error("jump host must be comma-separated '[user@]host[:port]' hops")]
    InvalidJumpHost,
    #[error("{field} must not contain shell metacharacter '{character}'")]
    ShellMetacharacter {
        field: &'static str,
        character: char,
    },
    #[error("secret reference must be a non-empty 'scheme://path' URI")]
    InvalidSecretRef,
    #[error("unsupported secret reference scheme '{0}'")]
    UnsupportedSecretScheme(String),
    #[error("keychain service prefix '{prefix}' is reserved for internal vault key caching")]
    ReservedKeychainService { prefix: &'static str },
    #[error("identity field '{name}' looks secret; store a secret reference, not plaintext text")]
    PlaintextSecret { name: String },
}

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
        let lowered = name.to_ascii_lowercase();
        if SECRET_FIELD_KEYWORDS
            .iter()
            .any(|keyword| lowered.contains(keyword))
        {
            return Err(ValidationError::PlaintextSecret {
                name: name.to_owned(),
            });
        }
    }
    Ok(())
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
}
