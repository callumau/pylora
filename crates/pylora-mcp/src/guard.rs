//! Layered SSH command guard for MCP tools.
//!
//! - `NetworkReadOnly` (default) is a strict default-deny allowlist for
//!   network-device inspection commands and safe pipe filters. Built-in rules
//!   live in Rust so application updates deliver security fixes automatically;
//!   only user overrides are persisted in `mcp-settings.json`.
//! - `ReadOnly` is the general denylist that blocks destructive/network
//!   configuration commands, shells/interpreters, and shell metacharacters.
//! - `Full` allows anything except user custom deny patterns.
//!
//! Custom deny patterns are always enforced first in every mode.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// SSH command execution mode selected by the MCP settings or CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SshMode {
    /// Strict default-deny allowlist for network-device read-only commands.
    #[default]
    NetworkReadOnly,
    /// General denylist mode for ordinary host commands.
    ReadOnly,
    /// Unrestricted except custom deny patterns.
    Full,
}

impl SshMode {
    /// Stable kebab-case identifier used in settings and CLI flags.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetworkReadOnly => "network-read-only",
            Self::ReadOnly => "read-only",
            Self::Full => "full",
        }
    }

    /// Parse a CLI/settings spelling of the SSH guard mode.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "network-read-only" | "network_read_only" | "networkreadonly" => {
                Some(Self::NetworkReadOnly)
            }
            "read-only" | "readonly" | "read_only" => Some(Self::ReadOnly),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

/// Built-in filter rule category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BuiltinFilterKind {
    /// Allowed read-only command prefix/pattern for the left-hand side.
    AllowCommand,
    /// Allowed safe pipe filter prefix/pattern for right-hand pipe stages.
    AllowPipe,
    /// Config-mode PTY prompt signature.
    ConfigPrompt,
}

/// Static built-in filter rule definition shipped in code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinFilterRule {
    /// Stable built-in rule identifier used in `disabled_builtin_ids`.
    pub id: &'static str,
    /// Preset identifier used in `enabled_presets`.
    pub preset: &'static str,
    /// Human-readable vendor/preset label shown in the UI.
    pub vendor_label: &'static str,
    /// Command or pipe pattern (trailing space means prefix match).
    pub pattern: &'static str,
    /// Rule category.
    pub kind: BuiltinFilterKind,
    /// Short explanation shown beside the rule in the UI.
    pub description: &'static str,
}

/// Serde-serializable owned view of a built-in filter rule for IPC/UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltinFilterRuleView {
    pub id: String,
    pub preset: String,
    pub vendor_label: String,
    pub pattern: String,
    pub kind: BuiltinFilterKind,
    pub description: String,
}

impl From<&BuiltinFilterRule> for BuiltinFilterRuleView {
    fn from(rule: &BuiltinFilterRule) -> Self {
        Self {
            id: rule.id.to_owned(),
            preset: rule.preset.to_owned(),
            vendor_label: rule.vendor_label.to_owned(),
            pattern: rule.pattern.to_owned(),
            kind: rule.kind,
            description: rule.description.to_owned(),
        }
    }
}

/// Built-in vendor preset identifiers, all enabled by default.
pub const BUILTIN_PRESET_IDS: [&str; 6] = [
    "cisco_arista",
    "huawei_h3c",
    "juniper_junos",
    "mikrotik_routeros",
    "fortios_panos",
    "network_pipes",
];

static BUILTIN_FILTERS: &[BuiltinFilterRule] = &[
    // Cisco IOS / NX-OS / Arista EOS
    BuiltinFilterRule {
        id: "cisco_arista.show_prefix",
        preset: "cisco_arista",
        vendor_label: "Cisco IOS / NX-OS / Arista EOS",
        pattern: "show ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Show commands with arguments (show running-config, show ip int brief, ...)",
    },
    BuiltinFilterRule {
        id: "cisco_arista.show",
        preset: "cisco_arista",
        vendor_label: "Cisco IOS / NX-OS / Arista EOS",
        pattern: "show",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Bare show command",
    },
    BuiltinFilterRule {
        id: "cisco_arista.ping",
        preset: "cisco_arista",
        vendor_label: "Cisco IOS / NX-OS / Arista EOS",
        pattern: "ping ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Ping target",
    },
    BuiltinFilterRule {
        id: "cisco_arista.traceroute",
        preset: "cisco_arista",
        vendor_label: "Cisco IOS / NX-OS / Arista EOS",
        pattern: "traceroute ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Traceroute target",
    },
    BuiltinFilterRule {
        id: "cisco_arista.terminal_length_0",
        preset: "cisco_arista",
        vendor_label: "Cisco IOS / NX-OS / Arista EOS",
        pattern: "terminal length 0",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Disable paging for the current session",
    },
    BuiltinFilterRule {
        id: "cisco_arista.terminal_width",
        preset: "cisco_arista",
        vendor_label: "Cisco IOS / NX-OS / Arista EOS",
        pattern: "terminal width ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Set terminal width for the current session",
    },
    BuiltinFilterRule {
        id: "cisco_arista.dir",
        preset: "cisco_arista",
        vendor_label: "Cisco IOS / NX-OS / Arista EOS",
        pattern: "dir",
        kind: BuiltinFilterKind::AllowCommand,
        description: "List files in the current directory",
    },
    BuiltinFilterRule {
        id: "cisco_arista.dir_prefix",
        preset: "cisco_arista",
        vendor_label: "Cisco IOS / NX-OS / Arista EOS",
        pattern: "dir ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "List files with a path argument",
    },
    BuiltinFilterRule {
        id: "cisco_arista.where",
        preset: "cisco_arista",
        vendor_label: "Cisco IOS / NX-OS / Arista EOS",
        pattern: "where",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Show current connection context",
    },
    BuiltinFilterRule {
        id: "cisco_arista.who",
        preset: "cisco_arista",
        vendor_label: "Cisco IOS / NX-OS / Arista EOS",
        pattern: "who",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Show logged-in users",
    },
    BuiltinFilterRule {
        id: "cisco_arista.exit",
        preset: "cisco_arista",
        vendor_label: "Cisco IOS / NX-OS / Arista EOS",
        pattern: "exit",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Exit the current CLI context",
    },
    BuiltinFilterRule {
        id: "cisco_arista.quit",
        preset: "cisco_arista",
        vendor_label: "Cisco IOS / NX-OS / Arista EOS",
        pattern: "quit",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Quit the current CLI context",
    },
    BuiltinFilterRule {
        id: "cisco_arista.logout",
        preset: "cisco_arista",
        vendor_label: "Cisco IOS / NX-OS / Arista EOS",
        pattern: "logout",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Log out of the device",
    },
    // Huawei VRP / H3C Comware
    BuiltinFilterRule {
        id: "huawei_h3c.display",
        preset: "huawei_h3c",
        vendor_label: "Huawei VRP / H3C Comware",
        pattern: "display ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Display inspection commands with arguments",
    },
    BuiltinFilterRule {
        id: "huawei_h3c.screen_length_0",
        preset: "huawei_h3c",
        vendor_label: "Huawei VRP / H3C Comware",
        pattern: "screen-length 0 temporary",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Disable paging for the current session",
    },
    BuiltinFilterRule {
        id: "huawei_h3c.tracert",
        preset: "huawei_h3c",
        vendor_label: "Huawei VRP / H3C Comware",
        pattern: "tracert ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Traceroute target",
    },
    // Juniper JunOS
    BuiltinFilterRule {
        id: "juniper_junos.set_cli_screen_length",
        preset: "juniper_junos",
        vendor_label: "Juniper JunOS",
        pattern: "set cli screen-length 0",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Exact: disable screen paging without allowing arbitrary 'set' commands",
    },
    // MikroTik RouterOS
    BuiltinFilterRule {
        id: "mikrotik_routeros.print",
        preset: "mikrotik_routeros",
        vendor_label: "MikroTik RouterOS",
        pattern: "print",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Print current menu",
    },
    BuiltinFilterRule {
        id: "mikrotik_routeros.export",
        preset: "mikrotik_routeros",
        vendor_label: "MikroTik RouterOS",
        pattern: "/export",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Export configuration",
    },
    BuiltinFilterRule {
        id: "mikrotik_routeros.system_resource_print",
        preset: "mikrotik_routeros",
        vendor_label: "MikroTik RouterOS",
        pattern: "/system resource print",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Show system resource usage",
    },
    BuiltinFilterRule {
        id: "mikrotik_routeros.interface_print",
        preset: "mikrotik_routeros",
        vendor_label: "MikroTik RouterOS",
        pattern: "/interface print",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Show interfaces",
    },
    BuiltinFilterRule {
        id: "mikrotik_routeros.ip_address_print",
        preset: "mikrotik_routeros",
        vendor_label: "MikroTik RouterOS",
        pattern: "/ip address print",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Show IP addresses",
    },
    BuiltinFilterRule {
        id: "mikrotik_routeros.ip_route_print",
        preset: "mikrotik_routeros",
        vendor_label: "MikroTik RouterOS",
        pattern: "/ip route print",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Show IP routes",
    },
    BuiltinFilterRule {
        id: "mikrotik_routeros.tool_traceroute",
        preset: "mikrotik_routeros",
        vendor_label: "MikroTik RouterOS",
        pattern: "/tool traceroute ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Traceroute target",
    },
    // FortiOS / Palo Alto PAN-OS
    BuiltinFilterRule {
        id: "fortios_panos.get",
        preset: "fortios_panos",
        vendor_label: "FortiOS / Palo Alto PAN-OS",
        pattern: "get ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Get operational status",
    },
    BuiltinFilterRule {
        id: "fortios_panos.diagnose_sys",
        preset: "fortios_panos",
        vendor_label: "FortiOS / Palo Alto PAN-OS",
        pattern: "diagnose sys ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Safe diagnose sys inspection",
    },
    BuiltinFilterRule {
        id: "fortios_panos.diagnose_netlink",
        preset: "fortios_panos",
        vendor_label: "FortiOS / Palo Alto PAN-OS",
        pattern: "diagnose netlink ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Safe diagnose netlink inspection",
    },
    BuiltinFilterRule {
        id: "fortios_panos.diagnose_hardware",
        preset: "fortios_panos",
        vendor_label: "FortiOS / Palo Alto PAN-OS",
        pattern: "diagnose hardware ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Safe diagnose hardware inspection",
    },
    BuiltinFilterRule {
        id: "fortios_panos.set_cli_pager_off",
        preset: "fortios_panos",
        vendor_label: "FortiOS / Palo Alto PAN-OS",
        pattern: "set cli pager off",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Exact: disable CLI pager without allowing arbitrary 'set' commands",
    },
    // Safe Network Pipe Filters
    BuiltinFilterRule {
        id: "network_pipes.include",
        preset: "network_pipes",
        vendor_label: "Safe Network Pipe Filters",
        pattern: "include",
        kind: BuiltinFilterKind::AllowPipe,
        description: "Include matching output lines",
    },
    BuiltinFilterRule {
        id: "network_pipes.exclude",
        preset: "network_pipes",
        vendor_label: "Safe Network Pipe Filters",
        pattern: "exclude",
        kind: BuiltinFilterKind::AllowPipe,
        description: "Exclude matching output lines",
    },
    BuiltinFilterRule {
        id: "network_pipes.begin",
        preset: "network_pipes",
        vendor_label: "Safe Network Pipe Filters",
        pattern: "begin",
        kind: BuiltinFilterKind::AllowPipe,
        description: "Begin output at match",
    },
    BuiltinFilterRule {
        id: "network_pipes.section",
        preset: "network_pipes",
        vendor_label: "Safe Network Pipe Filters",
        pattern: "section",
        kind: BuiltinFilterKind::AllowPipe,
        description: "Show matching section",
    },
    BuiltinFilterRule {
        id: "network_pipes.count",
        preset: "network_pipes",
        vendor_label: "Safe Network Pipe Filters",
        pattern: "count",
        kind: BuiltinFilterKind::AllowPipe,
        description: "Count matching lines",
    },
    BuiltinFilterRule {
        id: "network_pipes.match",
        preset: "network_pipes",
        vendor_label: "Safe Network Pipe Filters",
        pattern: "match",
        kind: BuiltinFilterKind::AllowPipe,
        description: "Match lines (JunOS)",
    },
    BuiltinFilterRule {
        id: "network_pipes.except",
        preset: "network_pipes",
        vendor_label: "Safe Network Pipe Filters",
        pattern: "except",
        kind: BuiltinFilterKind::AllowPipe,
        description: "Exclude lines (JunOS)",
    },
    BuiltinFilterRule {
        id: "network_pipes.find",
        preset: "network_pipes",
        vendor_label: "Safe Network Pipe Filters",
        pattern: "find",
        kind: BuiltinFilterKind::AllowPipe,
        description: "Find output lines",
    },
    BuiltinFilterRule {
        id: "network_pipes.nomore",
        preset: "network_pipes",
        vendor_label: "Safe Network Pipe Filters",
        pattern: "nomore",
        kind: BuiltinFilterKind::AllowPipe,
        description: "Disable paging",
    },
    BuiltinFilterRule {
        id: "network_pipes.no_more",
        preset: "network_pipes",
        vendor_label: "Safe Network Pipe Filters",
        pattern: "no-more",
        kind: BuiltinFilterKind::AllowPipe,
        description: "Disable paging (JunOS)",
    },
    BuiltinFilterRule {
        id: "network_pipes.json",
        preset: "network_pipes",
        vendor_label: "Safe Network Pipe Filters",
        pattern: "json",
        kind: BuiltinFilterKind::AllowPipe,
        description: "Render output as JSON",
    },
    BuiltinFilterRule {
        id: "network_pipes.xml",
        preset: "network_pipes",
        vendor_label: "Safe Network Pipe Filters",
        pattern: "xml",
        kind: BuiltinFilterKind::AllowPipe,
        description: "Render output as XML",
    },
];

/// Return the owned view of every built-in network filter rule.
#[must_use]
pub fn builtin_network_filters() -> Vec<BuiltinFilterRuleView> {
    BUILTIN_FILTERS
        .iter()
        .map(BuiltinFilterRuleView::from)
        .collect()
}

/// User overrides layered on top of the built-in rules shipped in Rust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkFilterConfig {
    /// Enabled built-in vendor presets (defaults to all six built-ins).
    pub enabled_presets: BTreeSet<String>,
    /// Specific built-in rule IDs the user turned off.
    pub disabled_builtin_ids: BTreeSet<String>,
    /// Extra allowed left-hand commands (prefix/exact match).
    pub extra_allow_commands: Vec<String>,
    /// Extra allowed pipe filter stages.
    pub extra_allow_pipes: Vec<String>,
    /// Block interactive PTY input while a network config-mode prompt is shown.
    pub block_config_prompts: bool,
}

impl Default for NetworkFilterConfig {
    fn default() -> Self {
        Self {
            enabled_presets: BUILTIN_PRESET_IDS
                .iter()
                .map(|preset| (*preset).to_owned())
                .collect(),
            disabled_builtin_ids: BTreeSet::new(),
            extra_allow_commands: Vec::new(),
            extra_allow_pipes: Vec::new(),
            block_config_prompts: true,
        }
    }
}

/// Network-device configuration/privileged/destructive command prefixes for
/// general `ReadOnly` mode.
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

/// Mutating/destructive OS command prefixes for general `ReadOnly` mode.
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

/// Shells and scripting interpreters blocked in general `ReadOnly` mode.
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

/// Commands that must match exactly on the left-hand side in strict mode.
const EXACT_NETWORK_COMMANDS: [&str; 9] = [
    "exit",
    "quit",
    "logout",
    "print",
    "/export",
    "where",
    "who",
    "terminal length 0",
    "screen-length 0 temporary",
];

/// Enforces the SSH command policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCommandGuard {
    mode: SshMode,
    custom_deny_patterns: Vec<String>,
    network_filters: NetworkFilterConfig,
}

impl SshCommandGuard {
    /// Build a guard using the default layered network filter configuration.
    #[must_use]
    pub fn new(mode: SshMode, custom_deny_patterns: Vec<String>) -> Self {
        Self::with_network_config(mode, custom_deny_patterns, NetworkFilterConfig::default())
    }

    /// Build a guard with explicit user network-filter overrides.
    #[must_use]
    pub fn with_network_config(
        mode: SshMode,
        custom_deny_patterns: Vec<String>,
        network_filters: NetworkFilterConfig,
    ) -> Self {
        Self {
            mode,
            custom_deny_patterns: custom_deny_patterns
                .into_iter()
                .map(|pattern| pattern.trim().to_owned())
                .filter(|pattern| !pattern.is_empty())
                .collect(),
            network_filters,
        }
    }

    /// Active guard mode.
    #[must_use]
    pub fn mode(&self) -> SshMode {
        self.mode
    }

    /// Whether interactive PTY config-mode prompt blocking is enabled.
    #[must_use]
    pub fn block_config_prompts(&self) -> bool {
        self.network_filters.block_config_prompts
    }

    /// Active network filter configuration.
    #[must_use]
    pub fn network_filters(&self) -> &NetworkFilterConfig {
        &self.network_filters
    }

    /// Detect common network config-mode prompts in one cleaned PTY line.
    #[must_use]
    pub fn is_config_mode_prompt(line: &str) -> bool {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return false;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("(config") || lower.starts_with("[edit") {
            return true;
        }
        trimmed.starts_with('[')
            && trimmed.ends_with(']')
            && !trimmed.chars().any(char::is_whitespace)
    }

    /// Check one command line, returning a user-facing reason when blocked.
    ///
    /// # Errors
    ///
    /// Returns a message when the command matches a custom deny pattern or the
    /// active mode's allowlist/denylist rules.
    pub fn check_command(&self, input: &str) -> Result<(), String> {
        let lower_input = input.to_ascii_lowercase();
        for pattern in &self.custom_deny_patterns {
            if lower_input.contains(&pattern.to_ascii_lowercase()) {
                return Err(format!(
                    "blocked by custom MCP SSH deny pattern '{pattern}'"
                ));
            }
        }
        match self.mode {
            SshMode::Full => Ok(()),
            SshMode::ReadOnly => self.check_read_only(input),
            SshMode::NetworkReadOnly => self.check_network_read_only(input),
        }
    }

    fn check_read_only(&self, input: &str) -> Result<(), String> {
        check_control_bytes(input)?;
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
            self.check_read_only_segment(segment)?;
        }
        Ok(())
    }

    fn check_read_only_segment(&self, segment: &str) -> Result<(), String> {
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

    fn check_network_read_only(&self, input: &str) -> Result<(), String> {
        check_control_bytes(input)?;
        for forbidden in [";", "&&", "||", "&", ">", "<", "`", "$(", "<(", ">("] {
            if input.contains(forbidden) {
                return Err(format!(
                    "blocked by SSH network-read-only guard: forbidden shell syntax '{forbidden}'"
                ));
            }
        }
        for raw_line in input.split(['\n', '\r']) {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let mut stages = line.split('|');
            let command = normalize_network_text(stages.next().unwrap_or_default());
            if command.is_empty() || !self.network_command_allowed(&command) {
                return Err(format!(
                    "blocked by SSH network-read-only guard: command '{}' is not on the allowlist",
                    command
                ));
            }
            for stage in stages {
                let pipe = normalize_network_text(stage);
                if pipe.is_empty() || !self.network_pipe_allowed(&pipe) {
                    return Err(format!(
                        "blocked by SSH network-read-only guard: pipe stage '{}' is not an allowed safe filter",
                        pipe
                    ));
                }
            }
        }
        Ok(())
    }

    fn network_command_allowed(&self, command: &str) -> bool {
        for rule in BUILTIN_FILTERS {
            if rule.kind != BuiltinFilterKind::AllowCommand
                || !self.network_filters.enabled_presets.contains(rule.preset)
                || self.network_filters.disabled_builtin_ids.contains(rule.id)
            {
                continue;
            }
            if builtin_command_pattern_matches(command, rule.pattern) {
                return true;
            }
        }
        for extra in &self.network_filters.extra_allow_commands {
            if extra_command_pattern_matches(command, extra) {
                return true;
            }
        }
        false
    }

    fn network_pipe_allowed(&self, stage: &str) -> bool {
        for rule in BUILTIN_FILTERS {
            if rule.kind != BuiltinFilterKind::AllowPipe
                || !self.network_filters.enabled_presets.contains(rule.preset)
                || self.network_filters.disabled_builtin_ids.contains(rule.id)
            {
                continue;
            }
            if pipe_pattern_matches(stage, rule.pattern) {
                return true;
            }
        }
        for extra in &self.network_filters.extra_allow_pipes {
            if pipe_pattern_matches(stage, extra.trim()) {
                return true;
            }
        }
        false
    }
}

fn check_control_bytes(input: &str) -> Result<(), String> {
    for &byte in input.as_bytes() {
        if (byte < 0x20 && !matches!(byte, b'\n' | b'\r' | b'\t')) || byte == 0x7f {
            return Err(
                "blocked by SSH read-only guard: ASCII control character in command".to_owned(),
            );
        }
    }
    Ok(())
}

/// Collapse whitespace and lowercase for strict network matching.
fn normalize_network_text(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn is_exact_network_command(pattern: &str) -> bool {
    EXACT_NETWORK_COMMANDS.contains(&pattern) || pattern.starts_with("set cli ")
}

fn builtin_command_pattern_matches(command: &str, raw_pattern: &str) -> bool {
    let pattern_lower = raw_pattern.trim_start().to_ascii_lowercase();
    if pattern_lower.is_empty() {
        return false;
    }
    if pattern_lower.ends_with(' ') {
        return command.starts_with(&pattern_lower);
    }
    command == pattern_lower
}

fn extra_command_pattern_matches(command: &str, raw_pattern: &str) -> bool {
    let trimmed = raw_pattern.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('/') {
        let body = if let Some(body) = trimmed
            .strip_prefix('/')
            .and_then(|rest| rest.strip_suffix("/i"))
        {
            (!body.is_empty()).then_some(body)
        } else if let Some(body) = trimmed
            .strip_prefix('/')
            .and_then(|rest| rest.strip_suffix('/'))
        {
            (!body.is_empty()).then_some(body)
        } else {
            None
        };
        if let Some(body) = body {
            let Ok(regex) = regex::RegexBuilder::new(body)
                .case_insensitive(true)
                .size_limit(1 << 20)
                .build()
            else {
                return false;
            };
            return regex.is_match(command.trim());
        }
    }
    let raw = raw_pattern.trim_start();
    if raw.is_empty() {
        return false;
    }
    let pattern_lower = raw.to_ascii_lowercase();
    if raw.ends_with(' ') {
        return command.starts_with(&pattern_lower);
    }
    let pattern = pattern_lower.trim_end();
    if is_exact_network_command(pattern) {
        return command == pattern;
    }
    command == pattern || command.starts_with(&format!("{pattern} "))
}

fn pipe_pattern_matches(stage: &str, raw_pattern: &str) -> bool {
    let pattern = raw_pattern.trim().to_ascii_lowercase();
    if pattern.is_empty() {
        return false;
    }
    stage == pattern || stage.starts_with(&format!("{pattern} "))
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
/// to obtain the actual command tokens for general read-only mode.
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
    fn network_read_only_blocks_dangerous_and_non_allowlisted_commands() {
        let guard = SshCommandGuard::new(SshMode::NetworkReadOnly, Vec::new());
        for command in [
            "c t",
            "co t",
            "con t",
            "conf t",
            "sy",
            "sys",
            "wr",
            "rel",
            "reload",
            "show run | redirect flash:x",
            "show run | tee /tmp/x",
            "show run | append flash:x",
            "show run | write memory",
            "show run | sh",
            "show run; reload",
            "show run && reload",
            "show run || reload",
            "set system root-authentication",
            "set interfaces ge-0/0/0 unit 0",
            "tclsh",
            "guestshell",
            "rm -rf /",
            "show running-config | include up\necho nope",
            "safe\x7frm -rf /",
            "show $(rm -rf /)",
        ] {
            assert!(
                guard.check_command(command).is_err(),
                "{command:?} must be blocked"
            );
        }
    }

    #[test]
    fn network_read_only_allows_strict_allowlisted_inspection_commands() {
        let guard = SshCommandGuard::new(SshMode::NetworkReadOnly, Vec::new());
        for command in [
            "show running-config",
            "show ip int brief | include up",
            "display current-configuration | include vlan",
            "set cli screen-length 0",
            "get system status",
            "/interface print",
            "set cli pager off",
            "screen-length 0 temporary",
            "terminal length 0",
            "show version | nomore",
            "show version | json",
            "show version | xml",
        ] {
            assert!(
                guard.check_command(command).is_ok(),
                "{command:?} must be allowed: {:?}",
                guard.check_command(command)
            );
        }
    }

    #[test]
    fn extra_allow_commands_support_regex_literals() {
        let mut config = NetworkFilterConfig::default();
        config.enabled_presets.clear();
        config
            .extra_allow_commands
            .push("/^show ip route .+/".to_owned());
        let guard =
            SshCommandGuard::with_network_config(SshMode::NetworkReadOnly, Vec::new(), config);
        assert!(guard.check_command("show ip route 10.0.0.0").is_ok());
        assert!(guard.check_command("show ip interface brief").is_err());
        assert!(guard.check_command("show ip route").is_err());
    }

    #[test]
    fn invalid_extra_allow_regex_fails_closed() {
        let mut config = NetworkFilterConfig::default();
        config.enabled_presets.clear();
        config.extra_allow_commands.push("/[unclosed/".to_owned());
        let guard =
            SshCommandGuard::with_network_config(SshMode::NetworkReadOnly, Vec::new(), config);
        assert!(guard.check_command("show version").is_err());
        assert!(guard.check_command("[unclosed").is_err());
    }

    #[test]
    fn extra_allow_commands_keep_prefix_and_exact_rules() {
        let mut config = NetworkFilterConfig::default();
        config
            .extra_allow_commands
            .push("custom-inspect ".to_owned());
        config.extra_allow_commands.push("custom-exact".to_owned());
        let guard =
            SshCommandGuard::with_network_config(SshMode::NetworkReadOnly, Vec::new(), config);
        assert!(guard.check_command("custom-inspect device").is_ok());
        assert!(guard.check_command("custom-inspect").is_err());
        assert!(guard.check_command("custom-exact").is_ok());
        assert!(guard.check_command("custom-exact extra").is_ok());
        assert!(guard.check_command("custom-other").is_err());
    }

    #[test]
    fn network_filter_overrides_disable_enable_and_custom_deny_override() {
        let mut config = NetworkFilterConfig::default();
        assert_eq!(config.enabled_presets.len(), 6);
        config
            .disabled_builtin_ids
            .insert("cisco_arista.show_prefix".to_owned());
        let guard = SshCommandGuard::with_network_config(
            SshMode::NetworkReadOnly,
            Vec::new(),
            config.clone(),
        );
        assert!(guard.check_command("show running-config").is_err());
        assert!(
            guard
                .check_command("show ip int brief | include up")
                .is_err()
        );
        // Bare `show` remains allowed by its separate built-in rule.
        assert!(guard.check_command("show").is_ok());

        config.disabled_builtin_ids.clear();
        config
            .extra_allow_commands
            .push("custom-inspect ".to_owned());
        config.extra_allow_pipes.push("myfilter".to_owned());
        let guard = SshCommandGuard::with_network_config(
            SshMode::NetworkReadOnly,
            vec!["secret-host".to_owned()],
            config.clone(),
        );
        assert!(guard.check_command("custom-inspect device").is_ok());
        assert!(guard.check_command("show version | myfilter up").is_ok());
        assert!(
            guard.check_command("custom-inspect secret-host").is_err(),
            "custom deny patterns must override extra allow commands"
        );

        config.enabled_presets.clear();
        let guard =
            SshCommandGuard::with_network_config(SshMode::NetworkReadOnly, Vec::new(), config);
        // Extra allow commands still work even when built-in presets are off.
        assert!(guard.check_command("custom-inspect device").is_ok());
        assert!(guard.check_command("show running-config").is_err());
    }

    #[test]
    fn config_mode_prompt_detection() {
        for prompt in [
            "Switch(config)#",
            "Switch(config-if)#",
            "router(config-router)#",
            "[HUAWEI]",
            "[HUAWEI-GigabitEthernet0/0/1]",
            "[edit interfaces]",
            "[edit]",
        ] {
            assert!(
                SshCommandGuard::is_config_mode_prompt(prompt),
                "{prompt:?} must detect config mode"
            );
        }
        for prompt in [
            "Switch#",
            "Switch>",
            "<HUAWEI>",
            "user@host:~$",
            "user@host:/etc#",
            "",
        ] {
            assert!(
                !SshCommandGuard::is_config_mode_prompt(prompt),
                "{prompt:?} must not be treated as config mode"
            );
        }
    }

    #[test]
    fn custom_deny_patterns_apply_in_all_modes_case_insensitively() {
        for mode in [SshMode::ReadOnly, SshMode::NetworkReadOnly, SshMode::Full] {
            let guard = SshCommandGuard::new(mode, vec!["secret-host".to_owned()]);
            assert!(guard.check_command("show SECRET-HOST status").is_err());
        }
        assert!(
            SshCommandGuard::new(SshMode::NetworkReadOnly, vec!["secret-host".to_owned()])
                .check_command("show running-config")
                .is_ok()
        );
        assert!(
            SshCommandGuard::new(SshMode::ReadOnly, vec!["secret-host".to_owned()])
                .check_command("healthy command")
                .is_ok()
        );
        assert!(
            SshCommandGuard::new(SshMode::Full, vec!["secret-host".to_owned()])
                .check_command("healthy command")
                .is_ok()
        );
        let full = SshCommandGuard::new(SshMode::Full, Vec::new());
        assert!(full.check_command("conf t").is_ok());
        assert!(full.check_command("rm -rf /").is_ok());
        assert!(full.check_command("echo hi > /etc/x").is_ok());
        assert!(full.check_command("echo $(rm -rf /)").is_ok());
    }

    #[test]
    fn ssh_mode_serde_is_kebab_case_with_network_default() {
        assert_eq!(SshMode::default(), SshMode::NetworkReadOnly);
        assert_eq!(
            serde_json::to_string(&SshMode::NetworkReadOnly).unwrap(),
            "\"network-read-only\""
        );
        assert_eq!(
            serde_json::to_string(&SshMode::ReadOnly).unwrap(),
            "\"read-only\""
        );
        assert_eq!(serde_json::to_string(&SshMode::Full).unwrap(), "\"full\"");
        assert_eq!(
            serde_json::from_str::<SshMode>("\"network-read-only\"").unwrap(),
            SshMode::NetworkReadOnly
        );
        assert_eq!(
            serde_json::from_str::<SshMode>("\"read-only\"").unwrap(),
            SshMode::ReadOnly
        );
        assert_eq!(SshMode::parse("full"), Some(SshMode::Full));
        assert_eq!(SshMode::parse("read-only"), Some(SshMode::ReadOnly));
        assert_eq!(
            SshMode::parse("network-read-only"),
            Some(SshMode::NetworkReadOnly)
        );
    }

    #[test]
    fn builtin_filter_catalog_has_all_six_presets_and_views() {
        let rules = builtin_network_filters();
        let presets: BTreeSet<&str> = rules.iter().map(|rule| rule.preset.as_str()).collect();
        for preset in BUILTIN_PRESET_IDS {
            assert!(presets.contains(preset), "missing preset {preset}");
        }
        assert!(rules.iter().any(|rule| rule.pattern == "show "));
        assert!(
            rules
                .iter()
                .any(|rule| rule.id == "juniper_junos.set_cli_screen_length")
        );
        assert!(
            rules
                .iter()
                .any(|rule| rule.kind == BuiltinFilterKind::AllowPipe)
        );
        let json = serde_json::to_value(&rules[0]).expect("serializable view");
        assert!(json["id"].is_string());
        assert!(json["vendor_label"].is_string());
        assert!(json["kind"].is_string());
    }
}
