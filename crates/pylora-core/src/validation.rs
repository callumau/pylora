//! Injection-safe validation of values that become process arguments.
//!
//! Shared vaults are untrusted input. A host or user that starts with `-` could
//! be interpreted as an option (e.g. `-oProxyCommand=...`), and shell
//! metacharacters must never reach a client invocation.

use thiserror::Error;

/// Maximum length of a DNS hostname, per RFC 1035.
const MAX_HOSTNAME_LEN: usize = 253;

/// Characters that are unsafe in any value handed to a client or shell.
const SHELL_METACHARACTERS: &[char] =
    &[';', '|', '&', '$', '`', '(', ')', '<', '>', '\\', '\'', '"'];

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
    #[error("{field} must not contain shell metacharacter '{character}'")]
    ShellMetacharacter {
        field: &'static str,
        character: char,
    },
    #[error("secret reference must be a non-empty 'scheme://path' URI")]
    InvalidSecretRef,
    #[error("unsupported secret reference scheme '{0}'")]
    UnsupportedSecretScheme(String),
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
}
