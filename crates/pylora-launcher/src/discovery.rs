//! SSH client-config device discovery.
//!
//! The user's `~/.ssh/config` is untrusted input as far as Pylora is concerned:
//! every resolved hostname and user is validated before it becomes a candidate
//! connection, wildcard/negated patterns are skipped (they are rules, not
//! hosts), and unsafe entries are dropped silently so one bad block cannot
//! poison the discovery list.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use pylora_core::{
    CoreError, DeviceDiscovery, DiscoveredDevice, ProtocolKind, validate_hostname,
    validate_username,
};

/// Discovery source name reported on every device.
pub const SOURCE: &str = "ssh-config";

/// Default SSH port when a `Host` block does not set `Port`.
const DEFAULT_SSH_PORT: u16 = 22;

/// Wildcard/negation characters that make a `Host` pattern a rule, not a host.
const WILDCARD_CHARS: [char; 3] = ['*', '?', '!'];

/// Parses `~/.ssh/config` `Host` blocks into candidate connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshConfigDiscovery {
    config_path: PathBuf,
}

impl Default for SshConfigDiscovery {
    fn default() -> Self {
        Self::new()
    }
}

impl SshConfigDiscovery {
    /// Discover from `$HOME/.ssh/config`.
    #[must_use]
    pub fn new() -> Self {
        let path = std::env::var_os("HOME")
            .map(|home| PathBuf::from(home).join(".ssh").join("config"))
            .unwrap_or_else(|| PathBuf::from(".ssh").join("config"));
        Self::with_path(path)
    }

    /// Discover from an explicit config path.
    #[must_use]
    pub fn with_path(config_path: impl Into<PathBuf>) -> Self {
        Self {
            config_path: config_path.into(),
        }
    }

    /// Config file this source reads.
    #[must_use]
    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// Parse config text into devices.
    ///
    /// A missing file is an empty result (not an error), because "no SSH
    /// config" is a normal state on fresh machines.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the file exists but cannot be read.
    pub fn discover_from_path(path: &Path) -> Result<Vec<DiscoveredDevice>, CoreError> {
        match fs::read_to_string(path) {
            Ok(content) => Ok(parse_ssh_config(&content)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(CoreError::Adapter(format!(
                "failed to read SSH config '{}': {error}",
                path.display()
            ))),
        }
    }
}

impl DeviceDiscovery for SshConfigDiscovery {
    fn name(&self) -> &'static str {
        SOURCE
    }

    fn discover(&self) -> Result<Vec<DiscoveredDevice>, CoreError> {
        Self::discover_from_path(&self.config_path)
    }
}

/// Parse OpenSSH config text into devices, one per non-wildcard `Host` alias.
///
/// Only `Host`, `HostName`, `Port` and `User` are interpreted; every other
/// keyword (and `Match` blocks) is ignored. Blocks whose hostname or username
/// fail validation are skipped entirely.
#[must_use]
pub fn parse_ssh_config(content: &str) -> Vec<DiscoveredDevice> {
    let mut devices = Vec::new();
    let mut block = HostBlock::default();

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((keyword, value)) = split_option(line) else {
            continue;
        };

        match keyword.to_ascii_lowercase().as_str() {
            "host" => {
                block.flush_into(&mut devices);
                block = HostBlock::default();
                for pattern in value.split_whitespace() {
                    // A wildcard or negated pattern is a rule, not a host.
                    if pattern.starts_with('#') {
                        break;
                    }
                    if !pattern.contains(WILDCARD_CHARS) {
                        block.aliases.push(pattern.to_owned());
                    }
                }
            }
            "hostname" => block.hostname = first_token(value),
            "port" => block.port = first_token(value).and_then(|port| port.parse().ok()),
            "user" => block.user = first_token(value),
            _ => {}
        }
    }
    block.flush_into(&mut devices);

    devices
}

/// Keywords and values of the `Host` block currently being parsed.
#[derive(Default)]
struct HostBlock {
    aliases: Vec<String>,
    hostname: Option<String>,
    port: Option<u16>,
    user: Option<String>,
}

impl HostBlock {
    /// Emit one device per alias, silently dropping invalid entries.
    fn flush_into(&mut self, devices: &mut Vec<DiscoveredDevice>) {
        for alias in std::mem::take(&mut self.aliases) {
            let host = self.hostname.clone().unwrap_or_else(|| alias.clone());
            if validate_hostname(&host).is_err() {
                continue;
            }
            if let Some(user) = &self.user
                && validate_username(user).is_err()
            {
                continue;
            }

            let port = self.port.unwrap_or(DEFAULT_SSH_PORT);
            devices.push(DiscoveredDevice {
                id: format!("{SOURCE}:{alias}"),
                label: alias,
                protocol: ProtocolKind::Ssh,
                endpoint: match &self.user {
                    Some(user) => format!("{user}@{host}:{port}"),
                    None => format!("{host}:{port}"),
                },
                source: SOURCE.to_owned(),
            });
        }
    }
}

/// Split `Keyword value` / `Keyword=value` into keyword and value.
fn split_option(line: &str) -> Option<(&str, &str)> {
    let mut parts = line.splitn(2, |character: char| {
        character.is_whitespace() || character == '='
    });
    let keyword = parts.next()?.trim();
    if keyword.is_empty() {
        return None;
    }
    let value = parts
        .next()
        .unwrap_or_default()
        .trim_start_matches(['=', ' ', '\t'])
        .trim();
    Some((keyword, value))
}

/// First whitespace-separated token of `value`, ignoring inline comments.
fn first_token(value: &str) -> Option<String> {
    value
        .split_whitespace()
        .next()
        .filter(|token| !token.starts_with('#'))
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    const SAMPLE: &str = "\
# personal SSH config
Host prod
    HostName prod.example.com
    User alice
    Port 2222

Host db
    HostName 10.0.0.5

Host *
    User root

Host dev?
    HostName dev.example.com

Host !negated
    HostName negated.example.com

Host unsafe
    HostName -oProxyCommand=sh

Host evil-user
    HostName evil.example.com
    User -oProxyCommand=sh

Host plain-alias
    User deploy
";

    #[test]
    fn parses_host_blocks_and_resolves_fields() {
        let devices = parse_ssh_config(SAMPLE);
        let labels: Vec<&str> = devices.iter().map(|device| device.label.as_str()).collect();
        assert_eq!(labels, ["prod", "db", "plain-alias"]);

        let prod = &devices[0];
        assert_eq!(prod.id, "ssh-config:prod");
        assert_eq!(prod.protocol, ProtocolKind::Ssh);
        assert_eq!(prod.endpoint, "alice@prod.example.com:2222");
        assert_eq!(prod.source, SOURCE);

        // HostName falls back to the alias, Port to 22, User to none.
        assert_eq!(devices[1].endpoint, "10.0.0.5:22");
        assert_eq!(devices[2].endpoint, "deploy@plain-alias:22");
    }

    #[test]
    fn skips_wildcards_negations_and_unsafe_hostnames() {
        let devices = parse_ssh_config(SAMPLE);
        for device in &devices {
            assert!(!device.label.contains(WILDCARD_CHARS), "{}", device.label);
            assert!(!device.label.starts_with('!'));
        }
        assert!(devices.iter().all(|device| device.label != "dev?"));
        assert!(devices.iter().all(|device| device.label != "unsafe"));
        assert!(devices.iter().all(|device| device.label != "evil-user"));
    }

    #[test]
    fn accepts_equals_form_and_inline_comments() {
        let devices = parse_ssh_config(
            "Host=eq\n  HostName=eq.example.com\n  Port=2200\n  User=deploy # note\n",
        );
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].endpoint, "deploy@eq.example.com:2200");
    }

    #[test]
    fn ignores_invalid_ports_and_unrelated_keywords() {
        let devices = parse_ssh_config(
            "Host weird\n  HostName weird.example.com\n  Port not-a-port\n  ProxyCommand noop\n",
        );
        assert_eq!(devices[0].endpoint, "weird.example.com:22");
    }

    #[test]
    fn missing_config_file_discoveries_nothing() {
        let path = std::env::temp_dir().join("pylora-ssh-config-does-not-exist");
        assert_eq!(
            SshConfigDiscovery::discover_from_path(&path).expect("missing file"),
            Vec::new()
        );
    }

    #[test]
    fn reads_config_from_disk_through_the_trait() {
        static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

        struct TempDir(PathBuf);

        impl TempDir {
            fn new() -> Self {
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |elapsed| elapsed.as_nanos());
                let path = std::env::temp_dir().join(format!(
                    "pylora-ssh-config-{}-{nanos}-{}",
                    std::process::id(),
                    TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
                ));
                fs::create_dir_all(&path).expect("create temp dir");
                Self(path)
            }
        }

        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let temp = TempDir::new();
        let config = temp.0.join("config");
        fs::write(&config, "Host work\n  HostName work.example.com\n").expect("write config");

        let discovery = SshConfigDiscovery::with_path(&config);
        assert_eq!(discovery.name(), SOURCE);
        assert_eq!(discovery.config_path(), config);
        let devices = discovery.discover().expect("discover");
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].endpoint, "work.example.com:22");
    }
}
