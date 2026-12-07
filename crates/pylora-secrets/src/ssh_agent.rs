//! SSH agent provider.
//!
//! The agent is asked for its **public** key listing only (`ssh-add -L`); the
//! private key never leaves the agent's memory. A reference matches by key
//! comment (or any identifier contained in the listing line) and the provider
//! hands back that public-key line, never key material to be decrypted here.

use std::io::ErrorKind;
use std::process::{Command, Stdio};

use pylora_core::{CoreError, SecretProvider, SecretRef};
use secrecy::SecretString;

use crate::ProviderStatus;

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

        match Command::new(&self.binary)
            .arg("-L")
            .stdin(Stdio::null())
            .output()
        {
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
    fn list_public_keys(&self) -> Result<String, CoreError> {
        if std::env::var_os(AGENT_SOCKET_ENV).is_none() {
            return Err(CoreError::Adapter(format!(
                "{AGENT_SOCKET_ENV} is not set; no ssh-agent is available"
            )));
        }

        let output = Command::new(&self.binary)
            .arg("-L")
            .stdin(Stdio::null())
            .output()
            .map_err(|error| match error.kind() {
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
