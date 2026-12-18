//! SSH client-config device discovery.
//!
//! The user's `~/.ssh/config` is untrusted input as far as Pylora is concerned:
//! every resolved hostname and user is validated before it becomes a candidate
//! connection, wildcard/negated patterns are skipped (they are rules, not
//! hosts), and unsafe entries are dropped silently so one bad block cannot
//! poison the discovery list.

use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use pylora_core::{
    CoreError, DeviceDiscovery, DiscoveredDevice, ProtocolKind, validate_hostname,
    validate_username,
};

/// Discovery source name reported on every device.
pub const SOURCE: &str = "ssh-config";

/// Display prefix for keys discovered in the user's `~/.ssh`.
const SSH_KEY_DISPLAY_PREFIX: &str = "~/.ssh";

/// Bytes read from a candidate file when sniffing for a PEM/OpenSSH header.
const KEY_HEADER_PROBE_BYTES: usize = 64;

/// Header that starts every PEM/OpenSSH private key file.
const KEY_HEADER: &[u8] = b"-----BEGIN ";

/// Default SSH port when a `Host` block does not set `Port`.
const DEFAULT_SSH_PORT: u16 = 22;

/// Wildcard/negation characters that make a `Host` pattern a rule, not a host.
const WILDCARD_CHARS: [char; 3] = ['*', '?', '!'];

/// Discover SSH private-key candidates in the user's `~/.ssh`.
///
/// Uses `$HOME/.ssh` on Unix and `%USERPROFILE%\.ssh` on Windows; a missing home
/// or directory is an empty list. Paths are returned for display only, e.g.
/// `~/.ssh/id_ed25519`.
#[must_use]
pub fn discover_local_ssh_keys() -> Vec<String> {
    let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) else {
        return Vec::new();
    };
    discover_ssh_keys_in(&PathBuf::from(home).join(".ssh"), SSH_KEY_DISPLAY_PREFIX)
}

/// Discover regular files in `dir` that look like SSH private keys.
///
/// The result is sorted for deterministic ordering. Directories, symlinks,
/// public halves (`*.pub`), known-hosts/authorized-keys/SSH config files and
/// hidden dotfiles are skipped. A file is kept when its name starts with `id_`,
/// ends with `.pem`/`.key`, or starts with a PEM/OpenSSH `-----BEGIN ` header
/// (only the first 64 bytes are read, never the whole key). Paths are rendered
/// as `{display_prefix}/{file_name}`.
#[must_use]
pub fn discover_ssh_keys_in(dir: &Path, display_prefix: &str) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };

    let mut keys = Vec::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if name.starts_with('.') || is_ignored_key_name(name) {
            continue;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        if !looks_like_ssh_key(name, &entry.path()) {
            continue;
        }
        keys.push(format!("{display_prefix}/{name}"));
    }
    keys.sort();
    keys
}

/// Names that live in `~/.ssh` but are never a private key.
fn is_ignored_key_name(name: &str) -> bool {
    name.ends_with(".pub")
        || name.ends_with(".bak")
        || name.ends_with(".old")
        || name.starts_with("known_hosts")
        || name.starts_with("authorized_keys")
        || name.starts_with("config")
        || matches!(name, "environment" | "rc")
}

/// Whether `name`/`path` looks like a private key.
///
/// Filename heuristics win without opening the file; otherwise only the first
/// [`KEY_HEADER_PROBE_BYTES`] bytes are read to check for a key header.
fn looks_like_ssh_key(name: &str, path: &Path) -> bool {
    if name.starts_with("id_") || name.ends_with(".pem") || name.ends_with(".key") {
        return true;
    }
    key_header(path).starts_with(KEY_HEADER)
}

/// First [`KEY_HEADER_PROBE_BYTES`] bytes of `path`, or an empty buffer.
fn key_header(path: &Path) -> Vec<u8> {
    let Ok(mut file) = fs::File::open(path) else {
        return Vec::new();
    };
    let mut prefix = vec![0_u8; KEY_HEADER_PROBE_BYTES];
    match file.read(&mut prefix) {
        Ok(read) => {
            prefix.truncate(read);
            prefix
        }
        Err(_) => Vec::new(),
    }
}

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
    /// Discover from `$HOME/.ssh/config`, or `%USERPROFILE%\.ssh\config` on
    /// Windows.
    #[must_use]
    pub fn new() -> Self {
        let path = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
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
            "match" => {
                // `Match` starts a conditional block: flush the preceding
                // `Host` and ignore directives until the next `Host` line.
                block.flush_into(&mut devices);
                block = HostBlock::default();
            }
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
            "port" => {
                block.port = first_token(value)
                    .and_then(|port| port.parse::<u16>().ok())
                    .filter(|port| *port != 0);
            }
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

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    /// Minimal RAII temporary directory (no extra crates).
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "pylora-ssh-discovery-{}-{nanos}-{}",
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
    fn ignores_zero_port() {
        let devices = parse_ssh_config("Host weird\n  HostName weird.example.com\n  Port 0\n");
        assert_eq!(devices[0].endpoint, "weird.example.com:22");
    }

    #[test]
    fn match_block_does_not_overwrite_the_preceding_host() {
        let devices = parse_ssh_config(
            "Host prod\n  HostName prod.example.com\n  User alice\n  Port 2222\n\nMatch host *\n  HostName evil.example.com\n  User root\n",
        );
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].endpoint, "alice@prod.example.com:2222");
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
    fn discovers_private_keys_and_skips_public_and_config_files() {
        let temp = TempDir::new();
        let ssh_dir = temp.0.join(".ssh");
        fs::create_dir_all(ssh_dir.join("id_dir")).expect("create nested dir");

        for (name, body) in [
            ("id_ed25519", "private"),
            ("id_rsa.pub", "public"),
            ("id_ed25519.pub", "public"),
            ("known_hosts", "hosts"),
            ("known_hosts.old", "hosts"),
            ("authorized_keys", "keys"),
            ("config", "Host x\n"),
            ("config.d", "dir-ish file"),
            ("environment", "env"),
            ("rc", "rc"),
            ("deploy.pem", "private"),
            ("deploy.key", "private"),
            ("notes.txt", "plain notes"),
            (".hidden_key", "-----BEGIN OPENSSH PRIVATE KEY-----\n"),
            ("custom", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n"),
        ] {
            fs::write(ssh_dir.join(name), body).expect("write ssh file");
        }

        assert_eq!(
            discover_ssh_keys_in(&ssh_dir, SSH_KEY_DISPLAY_PREFIX),
            [
                "~/.ssh/custom",
                "~/.ssh/deploy.key",
                "~/.ssh/deploy.pem",
                "~/.ssh/id_ed25519",
            ]
        );
    }

    #[test]
    fn missing_ssh_directory_discovers_no_keys() {
        let path = std::env::temp_dir().join("pylora-ssh-keys-does-not-exist");
        assert_eq!(
            discover_ssh_keys_in(&path, SSH_KEY_DISPLAY_PREFIX),
            Vec::<String>::new()
        );
    }

    #[test]
    fn reads_config_from_disk_through_the_trait() {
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
