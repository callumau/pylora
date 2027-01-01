//! SSH agent provider.
//!
//! The agent is asked for its **public** key listing only (`ssh-add -L`); the
//! private key never leaves the agent's memory. A reference matches by key
//! comment (or any identifier contained in the listing line) and the provider
//! hands back that public-key line, never key material to be decrypted here.

use std::io::ErrorKind;
use std::process::Command;

use pylora_core::SecretString;
use pylora_core::{CoreError, SecretProvider, SecretRef};

use crate::{COMMAND_TIMEOUT, ProviderStatus, STATUS_TIMEOUT, SecretCatalogItem, run_with_timeout};

const DEFAULT_BINARY: &str = "ssh-add";
const AGENT_SOCKET_ENV: &str = "SSH_AUTH_SOCK";

/// SSH agent public-key provider.
#[derive(Debug, Clone)]
pub struct SshAgentProvider {
    binary: String,
}

impl Default for SshAgentProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl SshAgentProvider {
    /// Use the `ssh-add` binary found on `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            binary: DEFAULT_BINARY.to_owned(),
        }
    }

    /// Use a specific `ssh-add` binary (tests, or a non-`PATH` install).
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

    /// Probe the agent: socket reachable, binary present, keys listed.
    #[must_use]
    pub fn status(&self) -> ProviderStatus {
        if std::env::var_os(AGENT_SOCKET_ENV).is_none() {
            return ProviderStatus::Unavailable(format!("{AGENT_SOCKET_ENV} is not set"));
        }

        let mut cmd = Command::new(&self.binary);
        cmd.arg("-L");
        match run_with_timeout(&mut cmd, STATUS_TIMEOUT) {
            Ok(output) if output.status.success() => {
                let keys = String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .filter(|line| !line.trim().is_empty())
                    .count();
                ProviderStatus::Connected {
                    detail: format!("{keys} key(s) loaded in ssh-agent"),
                }
            }
            Ok(_) => ProviderStatus::Unavailable(format!(
                "'{}' -L failed; the ssh-agent may be locked",
                self.binary
            )),
            Err(error) if error.kind() == ErrorKind::NotFound => ProviderStatus::CliMissing {
                binary: self.binary.clone(),
            },
            Err(error) => {
                ProviderStatus::Unavailable(format!("failed to run '{}': {error}", self.binary))
            }
        }
    }

    /// Public-key lines currently loaded in the agent.
    ///
    /// `ssh-add` itself reports when no agent socket is reachable, so the
    /// listing is attempted unconditionally (the result is public key material
    /// only, never a private key).
    fn list_public_keys(&self) -> Result<String, CoreError> {
        let mut cmd = Command::new(&self.binary);
        cmd.arg("-L");
        let output =
            run_with_timeout(&mut cmd, COMMAND_TIMEOUT).map_err(|error| match error.kind() {
                ErrorKind::NotFound => {
                    CoreError::Adapter(format!("'{}' is not installed", self.binary))
                }
                _ => CoreError::Adapter(format!("failed to run '{}': {error}", self.binary)),
            })?;

        if !output.status.success() {
            return Err(CoreError::Adapter(format!(
                "'{}' -L failed; the ssh-agent may be locked",
                self.binary
            )));
        }

        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// List key metadata from `ssh-add -L` without reading key material.
    ///
    /// Each item is named by the key comment (the fields after the key type and
    /// blob); a key without a comment falls back to a short prefix of its public
    /// blob, which is stable for that key and never secret. Only the public
    /// listing is read; the agent still holds the private keys.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when `ssh-add` is missing or the agent
    /// cannot be reached.
    pub fn list_items(&self) -> Result<Vec<SecretCatalogItem>, CoreError> {
        let listing = self.list_public_keys()?;
        let mut catalog = Vec::new();
        for line in listing.lines() {
            let Some(name) = ssh_key_name(line) else {
                continue;
            };
            catalog.push(SecretCatalogItem {
                scheme: "ssh-agent",
                vault: None,
                name: name.clone(),
                reference_base: name,
            });
        }
        Ok(catalog)
    }
}

/// Name of one `ssh-add -L` line: its comment, or a public-blob prefix.
///
/// `<keytype> <base64-blob> <comment...>`; anything shorter than a key type plus
/// blob is not a key line and yields `None`.
fn ssh_key_name(line: &str) -> Option<String> {
    let mut fields = line.split_whitespace();
    let key_type = fields.next()?;
    let blob = fields.next()?;
    let comment = fields.collect::<Vec<_>>().join(" ");
    if !comment.is_empty() {
        return Some(comment);
    }
    Some(format!(
        "{key_type} {}",
        blob.chars().take(16).collect::<String>()
    ))
}

impl SecretProvider for SshAgentProvider {
    fn scheme(&self) -> &'static str {
        "ssh-agent"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<SecretString, CoreError> {
        let SecretRef::SshAgent(query) = secret_ref else {
            return Err(CoreError::Adapter(format!(
                "SSH agent provider cannot resolve '{}' references (expected 'ssh-agent://...')",
                secret_ref.scheme()
            )));
        };

        let listing = self.list_public_keys()?;
        for line in listing.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            // `<keytype> <base64-blob> <comment>`; a fingerprint-style query is
            // matched against the whole line.
            let comment = line
                .split_whitespace()
                .skip(2)
                .collect::<Vec<_>>()
                .join(" ");
            if comment == *query || line.contains(query.as_str()) {
                return Ok(SecretString::from(line));
            }
        }

        Err(CoreError::SecretNotFound {
            reference: secret_ref.as_uri(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_agent_references() {
        let reference = SecretRef::parse("op://vault/item").expect("parse ref");
        let error = SshAgentProvider::default()
            .resolve(&reference)
            .expect_err("wrong scheme");
        assert!(matches!(error, CoreError::Adapter(message) if message.contains("ssh-agent://")));
    }

    #[test]
    fn advertises_scheme_and_binary() {
        assert_eq!(SshAgentProvider::default().scheme(), "ssh-agent");
        assert_eq!(SshAgentProvider::default().binary(), "ssh-add");
        assert_eq!(
            SshAgentProvider::with_binary("/opt/bin/ssh-add").binary(),
            "/opt/bin/ssh-add"
        );
    }

    #[test]
    fn names_keys_by_comment_with_blob_prefix_fallback() {
        assert_eq!(
            ssh_key_name("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc alice@laptop"),
            Some("alice@laptop".to_owned())
        );
        assert_eq!(
            ssh_key_name("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc work key"),
            Some("work key".to_owned())
        );
        assert_eq!(
            ssh_key_name("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ=="),
            Some("ssh-rsa AAAAB3NzaC1yc2EA".to_owned())
        );
        assert_eq!(ssh_key_name("ssh-ed25519"), None);
        assert_eq!(ssh_key_name("   "), None);
    }

    #[cfg(unix)]
    #[test]
    fn lists_agent_keys_from_public_listing_with_exact_argv() {
        use crate::test_support::{TempDir, as_str, mock_cli};

        let temp = TempDir::new("agent-catalog");
        let args_file = temp.path().join("argv.txt");
        let script = mock_cli(
            temp.path(),
            "ssh-add",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s\\n' \
                 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc alice@laptop' \
                 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ=='\n",
                args_file.display()
            ),
        );
        let provider = SshAgentProvider::with_binary(as_str(&script));

        let items = provider.list_items().expect("catalog");
        assert_eq!(
            items,
            vec![
                SecretCatalogItem {
                    scheme: "ssh-agent",
                    vault: None,
                    name: "alice@laptop".to_owned(),
                    reference_base: "alice@laptop".to_owned(),
                },
                SecretCatalogItem {
                    scheme: "ssh-agent",
                    vault: None,
                    name: "ssh-rsa AAAAB3NzaC1yc2EA".to_owned(),
                    reference_base: "ssh-rsa AAAAB3NzaC1yc2EA".to_owned(),
                },
            ]
        );
        assert_eq!(
            std::fs::read_to_string(&args_file).expect("read argv"),
            "-L\n"
        );

        let broken = mock_cli(
            temp.path(),
            "ssh-add-broken",
            "echo 'no agent' >&2\nexit 1\n",
        );
        let error = SshAgentProvider::with_binary(as_str(&broken))
            .list_items()
            .expect_err("must fail");
        assert!(matches!(error, CoreError::Adapter(_)));
        assert!(!error.to_string().contains("AAAA"));
    }

    #[cfg(unix)]
    #[test]
    fn missing_agent_socket_is_reported_when_unset() {
        // Cannot mutate the environment from safe code, so only assert the
        // documented outcome for a genuinely unset socket.
        if std::env::var_os(AGENT_SOCKET_ENV).is_some() {
            return;
        }
        assert!(matches!(
            SshAgentProvider::default().status(),
            ProviderStatus::Unavailable(_)
        ));
    }
}
