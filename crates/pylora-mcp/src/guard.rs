//! Read-only SSH command guard for MCP tools.
//!
//! `ReadOnly` rejects control-character/line-discipline bypasses, shell
//! substitution/redirection, network-device configuration/destructive
//! commands, destructive OS commands, and shells/scripting interpreters while
//! allowing ordinary inspection commands (`show running-config`,
//! `show ip int brief`, `ls -la`, `uname -a`, ...). Custom deny patterns are
//! always enforced in both modes.

use serde::{Deserialize, Serialize};

/// SSH command execution mode selected by the MCP settings or CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SshMode {
    /// Block mutating/destructive commands (default).
    #[default]
    ReadOnly,
    /// Allow any command except custom deny patterns.
    Full,
}

impl SshMode {
    /// Stable kebab-case identifier used in settings and CLI flags.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::Full => "full",
        }
    }

    /// Parse a CLI/settings spelling of the SSH guard mode.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read-only" | "readonly" | "read_only" => Some(Self::ReadOnly),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

/// Network-device configuration/privileged/destructive command prefixes.
const NETWORK_BLOCKED: [&str; 24] = [
    "conf",
    "configure",
    "sys",
    "system-view",
    "edit",
    "commit",
    "write mem",
    "write memory",
    "wr",
    "copy run start",
    "copy running-config",
    "reload",
    "erase",
    "format",
    "shutdown",
    "no shutdown",
    "reboot",
    "reset",
    "request system reboot",
    "request system halt",
    "request system power-off",
    "request system zeroize",
    "file delete",
    "conf t",
];

/// Mutating/destructive OS command prefixes.
const OS_BLOCKED: [&str; 28] = [
    "rm",
    "mkfs",
    "dd",
    "poweroff",
    "halt",
    "init",
    "chmod",
    "chown",
    "useradd",
    "userdel",
    "usermod",
    "passwd",
    "iptables",
    "nft",
    "ufw",
    "apt",
    "apt-get",
    "yum",
    "dnf",
    "pacman",
    "tee",
    "sed -i",
    "systemctl stop",
    "systemctl restart",
    "systemctl disable",
    "systemctl mask",
    "shutdown",
    "reboot",
];

/// Shells and scripting interpreters blocked in read-only mode.
const SHELL_INTERPRETERS: [&str; 28] = [
    "sh", "bash", "zsh", "dash", "ash", "ksh", "csh", "tcsh", "fish", "python", "python3", "perl",
    "ruby", "php", "node", "lua", "awk", "gawk", "nawk", "expect", "vtysh", "xargs", "eval",
    "exec", "source", ".", "python2", "busybox",
];

/// Options that consume a following value for `sudo`.
const SUDO_VALUE_OPTIONS: [&str; 16] = [
    "-u", "-g", "-C", "-D", "-R", "-T", "-U", "-p", "-r", "-t", "-h", "--user", "--group",
    "--host", "--prompt", "--role",
];

/// Enforces the read-only SSH command policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCommandGuard {
    mode: SshMode,
    custom_deny_patterns: Vec<String>,
}

impl SshCommandGuard {
    /// Build a guard for `mode` and always-enforced custom deny substrings.
    #[must_use]
    pub fn new(mode: SshMode, custom_deny_patterns: Vec<String>) -> Self {
        Self {
            mode,
            custom_deny_patterns: custom_deny_patterns
                .into_iter()
                .map(|pattern| pattern.trim().to_owned())
                .filter(|pattern| !pattern.is_empty())
                .collect(),
        }
    }

    /// Active guard mode.
    #[must_use]
    pub fn mode(&self) -> SshMode {
        self.mode
    }

    /// Check one command line, returning a user-facing reason when blocked.
    ///
    /// # Errors
    ///
    /// Returns a message when the command matches a custom deny pattern or,
    /// in [`SshMode::ReadOnly`], contains disallowed control bytes, shell
    /// substitution/redirection, a blocked interpreter/network/OS command, or
    /// matches a destructive prefix after wrapper/quoting normalization.
    pub fn check_command(&self, input: &str) -> Result<(), String> {
        let lower_input = input.to_ascii_lowercase();
        for pattern in &self.custom_deny_patterns {
            if lower_input.contains(&pattern.to_ascii_lowercase()) {
                return Err(format!(
                    "blocked by custom MCP SSH deny pattern '{pattern}'"
                ));
            }
        }
        if self.mode == SshMode::Full {
            return Ok(());
        }

        for &byte in input.as_bytes() {
            if (byte < 0x20 && !matches!(byte, b'\n' | b'\r' | b'\t')) || byte == 0x7f {
                return Err(
                    "blocked by SSH read-only guard: ASCII control character in command".to_owned(),
                );
            }
        }
        if input.contains("$(")
            || input.contains('`')
            || input.contains("<(")
            || input.contains(">(")
            || input.contains('>')
        {
            return Err(
                "blocked by SSH read-only guard: shell substitution or output redirection"
                    .to_owned(),
            );
        }

        for raw_segment in split_command_segments(input) {
            let segment = raw_segment.trim();
            if segment.is_empty() {
                continue;
            }
            self.check_segment(segment)?;
        }
        Ok(())
    }

    fn check_segment(&self, segment: &str) -> Result<(), String> {
        let tokens = normalize_command_tokens(segment);
        let Some(first) = tokens.first() else {
            return Ok(());
        };
        if is_shell_interpreter(first) {
            return Err(format!(
                "blocked by SSH read-only guard: shell/scripting interpreter '{first}'"
            ));
        }
        let normalized = tokens.join(" ");
        if let Some(command) = NETWORK_BLOCKED
            .iter()
            .find(|pattern| matches_command_prefix(&normalized, pattern))
        {
            return Err(format!(
                "blocked by SSH read-only guard: network configuration command '{command}'"
            ));
        }
        if let Some(command) = OS_BLOCKED
            .iter()
            .find(|pattern| matches_os_pattern(&normalized, pattern))
        {
            return Err(format!(
                "blocked by SSH read-only guard: destructive OS command '{command}'"
            ));
        }
        Ok(())
    }
}

/// Split on `;`, `&&`, `||`, `|`, `\n`, and `\r` into command segments.
fn split_command_segments(input: &str) -> impl Iterator<Item = &str> {
    input.split([';', '|', '&', '\n', '\r'])
}

fn is_shell_interpreter(token: &str) -> bool {
    SHELL_INTERPRETERS.contains(&token)
        || token.starts_with("python3.")
        || token.starts_with("perl5")
}

/// Strip wrapper commands, assignments, quoting/backslash tricks, and paths
/// to obtain the actual command tokens.
fn normalize_command_tokens(segment: &str) -> Vec<String> {
    let mut tokens: Vec<String> = segment.split_whitespace().map(str::to_owned).collect();
    loop {
        while tokens.first().is_some_and(|token| is_assignment(token)) {
            tokens.remove(0);
        }
        let Some(first) = tokens.first() else {
            return Vec::new();
        };
        let command = normalize_command_token(first);
        match command.as_str() {
            "sudo" => {
                tokens.remove(0);
                strip_wrapper_options(&mut tokens, &SUDO_VALUE_OPTIONS);
            }
            "doas" => {
                tokens.remove(0);
                strip_wrapper_options(&mut tokens, &["-u", "-C"]);
            }
            "env" => {
                tokens.remove(0);
                strip_wrapper_options(&mut tokens, &["-u", "--unset", "-C", "--chdir", "-S"]);
            }
            "command" => {
                tokens.remove(0);
                strip_wrapper_options(&mut tokens, &["-p"]);
            }
            "builtin" => {
                tokens.remove(0);
            }
            "nohup" => {
                tokens.remove(0);
            }
            "time" => {
                tokens.remove(0);
                strip_wrapper_options(&mut tokens, &["-f", "-o", "--format", "--output"]);
            }
            "nice" => {
                tokens.remove(0);
                strip_wrapper_options(&mut tokens, &["-n", "--adjustment"]);
            }
            "do" => {
                tokens.remove(0);
            }
            _ => break,
        }
    }
    if tokens.is_empty() {
        return tokens;
    }
    tokens[0] = normalize_command_token(&tokens[0]);
    for token in tokens.iter_mut().skip(1) {
        *token = strip_quotes_and_backslashes(token).to_ascii_lowercase();
    }
    tokens
}

fn strip_wrapper_options(tokens: &mut Vec<String>, value_options: &[&str]) {
    while let Some(first) = tokens.first() {
        let option = strip_quotes_and_backslashes(first).to_ascii_lowercase();
        if option == "--" {
            tokens.remove(0);
            break;
        }
        if !option.starts_with('-') || option == "-" {
            break;
        }
        tokens.remove(0);
        if value_options.contains(&option.as_str()) && !tokens.is_empty() {
            tokens.remove(0);
        }
    }
}

fn is_assignment(token: &str) -> bool {
    let token = strip_quotes_and_backslashes(token);
    if token.starts_with('-') {
        return false;
    }
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
        && !name.chars().next().is_some_and(|c| c.is_ascii_digit())
}

fn normalize_command_token(token: &str) -> String {
    let stripped = strip_quotes_and_backslashes(token);
    let basename = stripped.rsplit('/').next().unwrap_or(&stripped);
    basename.to_ascii_lowercase()
}

fn strip_quotes_and_backslashes(token: &str) -> String {
    token
        .chars()
        .filter(|character| !matches!(character, '\'' | '"' | '\\'))
        .collect()
}

/// Whether `candidate` starts with `pattern` at a word/command boundary.
fn matches_command_prefix(candidate: &str, pattern: &str) -> bool {
    if let Some(rest) = candidate.strip_prefix(pattern) {
        rest.is_empty() || rest.starts_with(char::is_whitespace)
    } else {
        false
    }
}

/// OS matching: `mkfs` blocks `mkfs.ext4`, `sed -i` blocks `sed -i.bak`,
/// other commands require a command/word boundary after the pattern.
fn matches_os_pattern(candidate: &str, pattern: &str) -> bool {
    if pattern == "mkfs" {
        return candidate.starts_with("mkfs");
    }
    if pattern == "sed -i" {
        return candidate.starts_with("sed -i");
    }
    matches_command_prefix(candidate, pattern)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_blocks_network_device_commands() {
        let guard = SshCommandGuard::new(SshMode::ReadOnly, Vec::new());
        for command in [
            "conf",
            "conf t",
            "configure",
            "configure terminal",
            "sys",
            "system-view",
            "edit",
            "commit",
            "write mem",
            "write memory",
            "wr",
            "copy run start",
            "copy running-config startup-config",
            "reload",
            "erase startup-config",
            "format flash:",
            "shutdown",
            "no shutdown",
            "reboot",
            "reset",
            "request system reboot",
            "request system halt",
            "request system power-off",
            "request system zeroize",
            "file delete flash:c2960.bin",
            "do write memory",
            "CONF T",
            "SYSTEM-VIEW",
        ] {
            assert!(
                guard.check_command(command).is_err(),
                "{command:?} must be blocked"
            );
        }
    }

    #[test]
    fn read_only_blocks_destructive_os_commands_and_redirection() {
        let guard = SshCommandGuard::new(SshMode::ReadOnly, Vec::new());
        for command in [
            "rm -rf /",
            "rm file",
            "/bin/rm -rf /",
            "\\rm -rf /",
            "r''m -rf /",
            "env rm -rf /",
            "sudo rm -rf /",
            "sudo -u root rm -rf /",
            "doas -u root rm -rf /",
            "FOO=bar rm -rf /",
            "command rm -rf /",
            "builtin rm -rf /",
            "nohup rm -rf /",
            "nice -n 10 rm -rf /",
            "time rm -rf /",
            "mkfs.ext4 /dev/sda",
            "dd if=/dev/zero of=/dev/sda",
            "chmod 777 /etc/shadow",
            "chown root:root /tmp/x",
            "useradd bob",
            "userdel bob",
            "usermod -aG sudo bob",
            "passwd bob",
            "iptables -F",
            "nft flush ruleset",
            "ufw disable",
            "apt install vim",
            "apt-get upgrade",
            "yum install x",
            "dnf remove x",
            "pacman -Syu",
            "tee /etc/passwd",
            "sed -i 's/a/b/' /etc/hosts",
            "systemctl stop nginx",
            "systemctl restart nginx",
            "systemctl disable nginx",
            "systemctl mask nginx",
            "poweroff",
            "halt",
            "init 0",
            "/sbin/reboot",
            "echo hi > /etc/x",
            "echo hi >> /etc/x",
            "cat /etc/hosts | tee /tmp/x",
            "show version; conf t",
            "show version && reload",
        ] {
            assert!(
                guard.check_command(command).is_err(),
                "{command:?} must be blocked"
            );
        }
    }

    #[test]
    fn read_only_blocks_shells_interpreters_and_substitution_bypasses() {
        let guard = SshCommandGuard::new(SshMode::ReadOnly, Vec::new());
        for command in [
            "echo cm0gLXJmIC8= | base64 -d | sh",
            "sh -c 'rm -rf /'",
            "bash -c 'echo hi'",
            "zsh",
            "dash -c id",
            "python3 -c 'print(1)'",
            "perl -e 'system(\"id\")'",
            "ruby -e 'puts 1'",
            "node -e 'console.log(1)'",
            "awk '{print $1}' /etc/passwd",
            "vtysh -c 'conf t'",
            "xargs rm",
            "eval rm -rf /",
            "exec sh",
            "source /tmp/x",
            ". /tmp/x",
            "echo $(rm -rf /)",
            "echo `rm -rf /`",
            "cat <(rm -rf /)",
            "tee >(cat) /etc/x",
            "safe\x7f\x7f\x7f\x7frm -rf /\n",
            "uptime\x15rm -rf /\n",
        ] {
            assert!(
                guard.check_command(command).is_err(),
                "{command:?} must be blocked"
            );
        }
    }

    #[test]
    fn read_only_allows_inspection_commands() {
        let guard = SshCommandGuard::new(SshMode::ReadOnly, Vec::new());
        for command in [
            "show running-config",
            "show ip int brief",
            "ls -la",
            "uname -a",
            "cat /etc/os-release",
            "display current-configuration",
            "ping -c 1 1.1.1.1",
            "show version | include uptime",
        ] {
            assert!(
                guard.check_command(command).is_ok(),
                "{command:?} must be allowed: {:?}",
                guard.check_command(command)
            );
        }
    }

    #[test]
    fn custom_deny_patterns_apply_in_both_modes_case_insensitively() {
        for mode in [SshMode::ReadOnly, SshMode::Full] {
            let guard = SshCommandGuard::new(mode, vec!["secret-host".to_owned()]);
            assert!(guard.check_command("show SECRET-HOST status").is_err());
            assert!(guard.check_command("healthy command").is_ok());
        }
        let full = SshCommandGuard::new(SshMode::Full, Vec::new());
        assert!(full.check_command("conf t").is_ok());
        assert!(full.check_command("rm -rf /").is_ok());
        assert!(full.check_command("echo hi > /etc/x").is_ok());
        assert!(full.check_command("echo $(rm -rf /)").is_ok());
    }

    #[test]
    fn ssh_mode_serde_is_kebab_case() {
        assert_eq!(
            serde_json::to_string(&SshMode::ReadOnly).unwrap(),
            "\"read-only\""
        );
        assert_eq!(serde_json::to_string(&SshMode::Full).unwrap(), "\"full\"");
        assert_eq!(
            serde_json::from_str::<SshMode>("\"read-only\"").unwrap(),
            SshMode::ReadOnly
        );
        assert_eq!(SshMode::parse("full"), Some(SshMode::Full));
        assert_eq!(SshMode::parse("read-only"), Some(SshMode::ReadOnly));
    }
}
