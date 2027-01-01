//! SSH agent provider.
//!
//! The agent is asked for its **public** key listing only (`ssh-add -L`); the
//! private key never leaves the agent's memory. A reference matches by key
//! comment (or any identifier contained in the listing line) and the provider
//! hands back that public-key line, never key material to be decrypted here.

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

use pylora_core::SecretString;
use pylora_core::{CoreError, SecretProvider, SecretRef};

use crate::{COMMAND_TIMEOUT, ProviderStatus, STATUS_TIMEOUT, SecretCatalogItem, run_with_timeout};

const DEFAULT_BINARY: &str = "ssh-add";
const AGENT_SOCKET_ENV: &str = "SSH_AUTH_SOCK";

/// Resolve the SSH agent socket from the environment or, on Unix, from
/// `~/.ssh/config` and standard desktop-launcher socket locations.
fn resolve_ssh_auth_sock() -> Option<PathBuf> {
    let env_sock = std::env::var_os(AGENT_SOCKET_ENV);
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    let xdg_runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    resolve_ssh_auth_sock_in(env_sock.as_deref(), home.as_deref(), xdg_runtime.as_deref())
}

/// Testable core of [`resolve_ssh_auth_sock`].
fn resolve_ssh_auth_sock_in(
    env_sock: Option<&OsStr>,
    home: Option<&Path>,
    xdg_runtime: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(sock) = env_sock.filter(|sock| !sock.is_empty()) {
        return Some(PathBuf::from(sock));
    }
    #[cfg(unix)]
    {
        if let Some(home) = home
            && let Some(sock) = identity_agent_socket(home)
        {
            return Some(sock);
        }
        let mut candidates = Vec::new();
        if let Some(xdg) = xdg_runtime {
            candidates.push(xdg.join("ssh-agent.socket"));
            candidates.push(xdg.join("openssh_agent"));
            candidates.push(xdg.join("gcr").join("ssh"));
            candidates.push(xdg.join("keyring").join("ssh"));
        }
        if let Some(home) = home {
            candidates.push(home.join(".1password").join("agent.sock"));
        }
        if let Some(sock) = candidates.into_iter().find(|path| path.exists()) {
            return Some(sock);
        }
    }
    #[cfg(not(unix))]
    let _ = (home, xdg_runtime);
    None
}

/// First existing `IdentityAgent` path from `$HOME/.ssh/config`.
#[cfg(unix)]
fn identity_agent_socket(home: &Path) -> Option<PathBuf> {
    let config = std::fs::read_to_string(home.join(".ssh").join("config")).ok()?;
    for raw_line in config.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(key) = fields.next() else {
            continue;
        };
        if !key.eq_ignore_ascii_case("identityagent") {
            continue;
        }
        let Some(value) = fields.next() else {
            continue;
        };
        let value = value.trim_matches(|character| character == '"' || character == '\'');
        if value.is_empty() || value.eq_ignore_ascii_case("none") {
            continue;
        }
        let candidate = if let Some(rest) = value.strip_prefix("~/") {
            home.join(rest)
        } else if value == "~" {
            home.to_path_buf()
        } else {
            PathBuf::from(value)
        };
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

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
        let Some(sock) = resolve_ssh_auth_sock() else {
            return ProviderStatus::Unavailable(format!(
                "{AGENT_SOCKET_ENV} is not set and no ssh-agent socket was found"
            ));
        };

        let mut cmd = Command::new(&self.binary);
        cmd.arg("-L").env(AGENT_SOCKET_ENV, &sock);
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
        if let Some(sock) = resolve_ssh_auth_sock() {
            cmd.env(AGENT_SOCKET_ENV, &sock);
        }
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
        use crate::test_support::TempDir;

        let temp = TempDir::new("agent-missing");
        let home = temp.path().join("home");
        let xdg = temp.path().join("xdg");
        std::fs::create_dir_all(&home).expect("home");
        assert_eq!(
            resolve_ssh_auth_sock_in(None, Some(&home), Some(&xdg)),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolves_socket_from_env_config_and_standard_paths() {
        use crate::test_support::TempDir;

        let temp = TempDir::new("agent-discovery");
        let home = temp.path().join("home");
        let xdg = temp.path().join("xdg");
        std::fs::create_dir_all(home.join(".ssh")).expect("ssh dir");
        std::fs::create_dir_all(&xdg).expect("xdg dir");

        assert_eq!(
            resolve_ssh_auth_sock_in(Some(OsStr::new("/tmp/env.sock")), None, None),
            Some(PathBuf::from("/tmp/env.sock"))
        );

        let configured = home.join("agent.sock");
        std::fs::write(&configured, b"").expect("configured socket placeholder");
        std::fs::write(
            home.join(".ssh").join("config"),
            "# IdentityAgent ~/.ssh/ignored\nIdentityAgent none\nIdentityAgent ~/agent.sock\n",
        )
        .expect("ssh config");
        assert_eq!(
            resolve_ssh_auth_sock_in(None, Some(&home), Some(&xdg)),
            Some(configured)
        );

        let standard = xdg.join("gcr").join("ssh");
        std::fs::create_dir_all(standard.parent().expect("parent")).expect("gcr dir");
        std::fs::write(&standard, b"").expect("standard socket placeholder");
        std::fs::write(home.join(".ssh").join("config"), "IdentityAgent none\n")
            .expect("ssh config");
        assert_eq!(
            resolve_ssh_auth_sock_in(None, Some(&home), Some(&xdg)),
            Some(standard)
        );
    }
}
