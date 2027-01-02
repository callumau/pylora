//! SSH client-config device discovery.
//!
//! The user's `~/.ssh/config` is untrusted input as far as Pylora is concerned:
//! every resolved hostname and user is validated before it becomes a candidate
//! connection, wildcard/negated patterns are skipped (they are rules, not
//! hosts), and unsafe entries are dropped silently so one bad block cannot
//! poison the discovery list.

use std::collections::HashSet;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use pylora_core::{
    CoreError, DeviceDiscovery, DiscoveredDevice, ProtocolKind, validate_hostname,
    validate_identity_file, validate_jump_host, validate_username,
};

/// Maximum nesting depth of `Include` directives.
pub const MAX_INCLUDE_DEPTH: usize = 8;

/// Maximum number of files pulled in through `Include` directives.
pub const MAX_INCLUDE_FILES: usize = 64;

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

    /// Parse config text into devices, following `Include` directives.
    ///
    /// A missing file is an empty result (not an error), because "no SSH
    /// config" is a normal state on fresh machines. Missing or unreadable
    /// included files are ignored, and include cycles, excessive nesting, and
    /// excessive include counts are cut off by fixed guards.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the root file exists but cannot be
    /// read.
    pub fn discover_from_path(path: &Path) -> Result<Vec<DiscoveredDevice>, CoreError> {
        let content = load_ssh_config(path)?;
        Ok(parse_ssh_config(&content))
    }

    /// Parse host entries from config text, following `Include` directives.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Adapter`] when the root file exists but cannot be
    /// read.
    pub fn discover_hosts_from_path(path: &Path) -> Result<Vec<SshConfigHost>, CoreError> {
        let content = load_ssh_config(path)?;
        Ok(parse_ssh_config_hosts(&content))
    }
}

/// One non-wildcard `Host` entry with the directives Pylora understands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshConfigHost {
    pub alias: String,
    pub hostname: String,
    pub port: u16,
    pub user: Option<String>,
    pub proxy_jump: Option<String>,
    pub identity_file: Option<String>,
    pub local_forwards: Vec<String>,
    pub remote_forwards: Vec<String>,
    pub dynamic_forwards: Vec<String>,
}

/// Maximum bytes read from a single SSH config file (1 MiB).
const MAX_SSH_CONFIG_FILE_BYTES: usize = 1024 * 1024;
/// Maximum total bytes accumulated across root + `Include` files (4 MiB).
const MAX_SSH_CONFIG_TOTAL_BYTES: usize = 4 * 1024 * 1024;

#[derive(Default)]
struct IncludeState {
    visited: HashSet<PathBuf>,
    included_files: usize,
    output: String,
}

/// Read a regular file into a UTF-8 string up to `max_bytes`.
fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> std::io::Result<String> {
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("SSH config exceeds maximum size of {max_bytes} bytes"),
        ));
    }
    String::from_utf8(bytes).map_err(|error| std::io::Error::new(ErrorKind::InvalidData, error))
}

/// Read `path` and expand `Include` directives inline, bounded by safety guards.
fn load_ssh_config(path: &Path) -> Result<String, CoreError> {
    let root = match read_regular_file_bounded(path, MAX_SSH_CONFIG_FILE_BYTES) {
        Ok(content) => content,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(String::new()),
        Err(error) => {
            return Err(CoreError::Adapter(format!(
                "failed to read SSH config '{}': {error}",
                path.display()
            )));
        }
    };

    let mut state = IncludeState::default();
    let canonical_root = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    state.visited.insert(canonical_root);
    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    append_config_lines(&root, base_dir, 0, &mut state);
    Ok(state.output)
}

fn append_config_lines(content: &str, base_dir: &Path, depth: usize, state: &mut IncludeState) {
    for line in content.lines() {
        if state.output.len() >= MAX_SSH_CONFIG_TOTAL_BYTES {
            return;
        }
        let trimmed = line.trim();
        if !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && let Some((keyword, value)) = split_option(trimmed)
            && keyword.eq_ignore_ascii_case("include")
        {
            for pattern in value
                .split_whitespace()
                .take_while(|token| !token.starts_with('#'))
            {
                let Some(resolved) = resolve_include_pattern(pattern, base_dir) else {
                    continue;
                };
                for candidate in expand_include_pattern(&resolved) {
                    include_file(&candidate, depth + 1, base_dir, state);
                }
            }
            continue;
        }
        if state
            .output
            .len()
            .saturating_add(line.len())
            .saturating_add(1)
            > MAX_SSH_CONFIG_TOTAL_BYTES
        {
            return;
        }
        state.output.push_str(line);
        state.output.push('\n');
    }
}

fn include_file(candidate: &Path, depth: usize, parent_base: &Path, state: &mut IncludeState) {
    if depth > MAX_INCLUDE_DEPTH
        || state.included_files >= MAX_INCLUDE_FILES
        || state.output.len() >= MAX_SSH_CONFIG_TOTAL_BYTES
    {
        return;
    }
    let Ok(canonical) = fs::canonicalize(candidate) else {
        return;
    };
    if !state.visited.insert(canonical) {
        return;
    }
    let Ok(content) = read_regular_file_bounded(candidate, MAX_SSH_CONFIG_FILE_BYTES) else {
        return;
    };
    state.included_files += 1;
    let base_dir = candidate
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(parent_base);
    append_config_lines(&content, base_dir, depth, state);
}

fn resolve_include_pattern(raw: &str, base_dir: &Path) -> Option<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
        return Some(PathBuf::from(home).join(rest));
    }
    let path = PathBuf::from(raw);
    Some(if path.is_absolute() {
        path
    } else {
        base_dir.join(path)
    })
}

fn expand_include_pattern(pattern: &Path) -> Vec<PathBuf> {
    let Some(file_name) = pattern.file_name().and_then(|name| name.to_str()) else {
        return Vec::new();
    };
    if !file_name.contains('*') {
        return vec![pattern.to_path_buf()];
    }
    let parent = pattern
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let include_dotfiles = file_name.starts_with('.');
    let mut matches = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !include_dotfiles && name.starts_with('.') {
            continue;
        }
        if wildcard_match(file_name, name) {
            matches.push(entry.path());
        }
    }
    matches.sort();
    matches
}

/// Pure-`std` glob matching for a filename pattern where `*` matches any run.
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut pattern_index, mut text_index) = (0, 0);
    let mut star_index = None;
    let mut star_text_index = 0;

    while text_index < text.len() {
        if pattern_index < pattern.len() && pattern[pattern_index] == text[text_index] {
            pattern_index += 1;
            text_index += 1;
        } else if pattern_index < pattern.len() && pattern[pattern_index] == '*' {
            star_index = Some(pattern_index);
            pattern_index += 1;
            star_text_index = text_index;
        } else if let Some(star) = star_index {
            pattern_index = star + 1;
            star_text_index += 1;
            text_index = star_text_index;
        } else {
            return false;
        }
    }
    while pattern_index < pattern.len() && pattern[pattern_index] == '*' {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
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

/// Parse OpenSSH config text into rich host entries, one per non-wildcard
/// `Host` alias.
///
/// Only `HostName`, `Port`, `User`, `ProxyJump`, `IdentityFile` and the
/// forward directives are interpreted; every other keyword (and `Match`
/// blocks) is ignored. Invalid hostnames, usernames, jump targets, and key
/// paths are dropped.
#[must_use]
pub fn parse_ssh_config_hosts(content: &str) -> Vec<SshConfigHost> {
    let mut hosts = Vec::new();
    let mut block = RichHostBlock::default();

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
                block.flush_into(&mut hosts);
                block = RichHostBlock::default();
            }
            "host" => {
                block.flush_into(&mut hosts);
                block = RichHostBlock::default();
                for pattern in value.split_whitespace() {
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
            "proxyjump" => {
                block.proxy_jump = first_token(value).filter(|jump| {
                    !jump.eq_ignore_ascii_case("none") && validate_jump_host(jump).is_ok()
                });
            }
            "identityfile" => {
                block.identity_file =
                    first_token(value).filter(|path| validate_identity_file(path).is_ok());
            }
            "localforward" => push_forward(&mut block.local_forwards, value),
            "remoteforward" => push_forward(&mut block.remote_forwards, value),
            "dynamicforward" => push_forward(&mut block.dynamic_forwards, value),
            _ => {}
        }
    }
    block.flush_into(&mut hosts);

    hosts
}

fn push_forward(forwards: &mut Vec<String>, value: &str) {
    let tokens: Vec<&str> = value
        .split_whitespace()
        .take_while(|token| !token.starts_with('#'))
        .collect();
    if tokens.is_empty() || tokens.iter().any(|token| !is_valid_forward_token(token)) {
        return;
    }
    forwards.push(tokens.join(" "));
}

fn is_valid_forward_token(token: &str) -> bool {
    !token.is_empty()
        && !token.starts_with('-')
        && !token.chars().any(|character| {
            character.is_control() || matches!(character, ';' | '|' | '&' | '$' | '`' | '<' | '>')
        })
}

#[derive(Default)]
struct RichHostBlock {
    aliases: Vec<String>,
    hostname: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    proxy_jump: Option<String>,
    identity_file: Option<String>,
    local_forwards: Vec<String>,
    remote_forwards: Vec<String>,
    dynamic_forwards: Vec<String>,
}

impl RichHostBlock {
    fn flush_into(&mut self, hosts: &mut Vec<SshConfigHost>) {
        for alias in std::mem::take(&mut self.aliases) {
            let hostname = self.hostname.clone().unwrap_or_else(|| alias.clone());
            if validate_hostname(&hostname).is_err() {
                continue;
            }
            if let Some(user) = &self.user
                && validate_username(user).is_err()
            {
                continue;
            }
            hosts.push(SshConfigHost {
                alias,
                hostname,
                port: self.port.unwrap_or(DEFAULT_SSH_PORT),
                user: self.user.clone(),
                proxy_jump: self.proxy_jump.clone(),
                identity_file: self.identity_file.clone(),
                local_forwards: self.local_forwards.clone(),
                remote_forwards: self.remote_forwards.clone(),
                dynamic_forwards: self.dynamic_forwards.clone(),
            });
        }
    }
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

    #[test]
    fn expands_relative_include_and_globbed_files_deterministically() {
        let temp = TempDir::new();
        let config = temp.0.join("config");
        let config_d = temp.0.join("config.d");
        fs::create_dir_all(&config_d).expect("create config.d");
        fs::write(
            &config,
            "Host base\n  HostName base.example.com\nInclude config.d/*.conf local.conf\n",
        )
        .expect("write config");
        fs::write(
            config_d.join("b.conf"),
            "Host from-b\n  HostName b.example.com\n",
        )
        .expect("write b");
        fs::write(
            config_d.join("a.conf"),
            "Host from-a\n  HostName a.example.com\n",
        )
        .expect("write a");
        fs::write(config_d.join("ignored.txt"), "Host ignored\n").expect("write ignored");
        fs::write(
            temp.0.join("local.conf"),
            "Host local\n  HostName local.example.com\n",
        )
        .expect("write local");

        let hosts = SshConfigDiscovery::discover_hosts_from_path(&config).expect("hosts");
        let aliases: Vec<&str> = hosts.iter().map(|host| host.alias.as_str()).collect();
        assert_eq!(aliases, ["base", "from-a", "from-b", "local"]);

        let devices = SshConfigDiscovery::discover_from_path(&config).expect("devices");
        let labels: Vec<&str> = devices.iter().map(|device| device.label.as_str()).collect();
        assert_eq!(labels, ["base", "from-a", "from-b", "local"]);
    }

    #[test]
    fn include_cycle_is_ignored_and_depth_is_capped() {
        let temp = TempDir::new();
        let root = temp.0.join("config");
        let nested = temp.0.join("nested.conf");
        fs::write(
            &root,
            "Host root\n  HostName root.example.com\nInclude nested.conf\n",
        )
        .expect("write root");
        fs::write(&nested, "Host nested\nInclude config\n").expect("write nested");

        let hosts = SshConfigDiscovery::discover_hosts_from_path(&root).expect("hosts");
        let aliases: Vec<&str> = hosts.iter().map(|host| host.alias.as_str()).collect();
        assert_eq!(aliases, ["root", "nested"]);

        // A chain deeper than MAX_INCLUDE_DEPTH stops at the guard.
        let deep_root = temp.0.join("deep");
        fs::write(&deep_root, "Host depth0\nInclude deep1\n").expect("write deep");
        for level in 1..=MAX_INCLUDE_DEPTH + 2 {
            fs::write(
                temp.0.join(format!("deep{level}")),
                format!("Host depth{level}\nInclude deep{}\n", level + 1),
            )
            .expect("write deep level");
        }
        let deep_hosts = SshConfigDiscovery::discover_hosts_from_path(&deep_root).expect("deep");
        assert_eq!(deep_hosts.len(), MAX_INCLUDE_DEPTH + 1);
    }

    #[test]
    fn include_missing_files_are_ignored_and_file_count_is_capped() {
        let temp = TempDir::new();
        let config = temp.0.join("config");
        fs::write(
            &config,
            "Host root\nInclude does-not-exist include-dir/*.conf\n",
        )
        .expect("write config");
        let include_dir = temp.0.join("include-dir");
        fs::create_dir_all(&include_dir).expect("create include dir");
        for index in 0..(MAX_INCLUDE_FILES + 5) {
            fs::write(
                include_dir.join(format!("host-{index:03}.conf")),
                format!("Host h{index}\n"),
            )
            .expect("write include");
        }

        let hosts = SshConfigDiscovery::discover_hosts_from_path(&config).expect("hosts");
        assert_eq!(hosts.len(), 1 + MAX_INCLUDE_FILES);
    }

    #[test]
    fn parses_rich_host_directives_and_drops_invalid_ones() {
        let content = "\
Host prod\n  HostName prod.example.com\n  User alice\n  Port 2222\n  ProxyJump ops@bastion.example.com:22\n  IdentityFile ~/.ssh/id_ed25519\n  LocalForward 8080 localhost:80\n  LocalForward 8443 localhost:443\n  RemoteForward 9090 localhost:3000\n  DynamicForward 1080\n\nHost unsafe\n  HostName unsafe.example.com\n  ProxyJump -oProxyCommand=sh\n  IdentityFile -oFoo\n  LocalForward 9000 localhost:9000\n";
        let hosts = parse_ssh_config_hosts(content);
        assert_eq!(hosts.len(), 2);

        let prod = &hosts[0];
        assert_eq!(prod.alias, "prod");
        assert_eq!(prod.hostname, "prod.example.com");
        assert_eq!(prod.port, 2222);
        assert_eq!(prod.user.as_deref(), Some("alice"));
        assert_eq!(
            prod.proxy_jump.as_deref(),
            Some("ops@bastion.example.com:22")
        );
        assert_eq!(prod.identity_file.as_deref(), Some("~/.ssh/id_ed25519"));
        assert_eq!(
            prod.local_forwards,
            ["8080 localhost:80", "8443 localhost:443"]
        );
        assert_eq!(prod.remote_forwards, ["9090 localhost:3000"]);
        assert_eq!(prod.dynamic_forwards, ["1080"]);

        let unsafe_host = &hosts[1];
        assert!(unsafe_host.proxy_jump.is_none());
        assert!(unsafe_host.identity_file.is_none());
        assert_eq!(unsafe_host.local_forwards, ["9000 localhost:9000"]);
    }
}
