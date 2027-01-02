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
pub const BUILTIN_PRESET_IDS: [&str; 7] = [
    "cisco_arista",
    "huawei_h3c",
    "juniper_junos",
    "mikrotik_routeros",
    "fortios_panos",
    "linux-read-only",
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
    // FortiOS / FortiGate / Palo Alto PAN-OS / pfSense / OPNsense / Cisco ASA
    BuiltinFilterRule {
        id: "fortios_panos.get",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "get ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Get operational status (get system status, ...)",
    },
    BuiltinFilterRule {
        id: "fortios_panos.show_system",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "show system",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Read-only show system diagnostics",
    },
    BuiltinFilterRule {
        id: "fortios_panos.show_system_args",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "show system ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Read-only show system diagnostics",
    },
    BuiltinFilterRule {
        id: "fortios_panos.show_router",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "show router",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Read-only show router diagnostics",
    },
    BuiltinFilterRule {
        id: "fortios_panos.show_router_args",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "show router ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Read-only show router diagnostics",
    },
    BuiltinFilterRule {
        id: "fortios_panos.show_firewall",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "show firewall",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Read-only show firewall diagnostics",
    },
    BuiltinFilterRule {
        id: "fortios_panos.show_firewall_args",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "show firewall ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Read-only show firewall diagnostics",
    },
    BuiltinFilterRule {
        id: "fortios_panos.show_interface",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "show interface",
        kind: BuiltinFilterKind::AllowCommand,
        description: "PAN-OS/ASA show interface diagnostics",
    },
    BuiltinFilterRule {
        id: "fortios_panos.show_interface_args",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "show interface ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "PAN-OS/ASA show interface diagnostics",
    },
    BuiltinFilterRule {
        id: "fortios_panos.show_routing",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "show routing",
        kind: BuiltinFilterKind::AllowCommand,
        description: "PAN-OS show routing diagnostics",
    },
    BuiltinFilterRule {
        id: "fortios_panos.show_routing_args",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "show routing ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "PAN-OS show routing diagnostics",
    },
    BuiltinFilterRule {
        id: "fortios_panos.show_config",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "show config",
        kind: BuiltinFilterKind::AllowCommand,
        description: "PAN-OS read-only running configuration",
    },
    BuiltinFilterRule {
        id: "fortios_panos.show_config_args",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "show config ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "PAN-OS read-only running configuration",
    },
    BuiltinFilterRule {
        id: "fortios_panos.diagnose_sys",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "diagnose sys ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Safe diagnose sys inspection (mutating verbs are always denied)",
    },
    BuiltinFilterRule {
        id: "fortios_panos.diagnose_netlink",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "diagnose netlink ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Safe diagnose netlink inspection",
    },
    BuiltinFilterRule {
        id: "fortios_panos.diagnose_hardware",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "diagnose hardware ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Safe diagnose hardware inspection",
    },
    BuiltinFilterRule {
        id: "fortios_panos.diagnose_vpn",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "diagnose vpn ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Read-only VPN IKE/tunnel diagnostics",
    },
    BuiltinFilterRule {
        id: "fortios_panos.diagnose_ip",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "diagnose ip ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Read-only IP route diagnostics",
    },
    BuiltinFilterRule {
        id: "fortios_panos.pfctl_show",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "pfctl -s ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "pfSense/OPNsense pfctl read-only show state",
    },
    BuiltinFilterRule {
        id: "fortios_panos.pfctl_show_exact",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "pfctl -s",
        kind: BuiltinFilterKind::AllowCommand,
        description: "pfSense/OPNsense pfctl show",
    },
    BuiltinFilterRule {
        id: "fortios_panos.pfctl_sr",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "pfctl -sr",
        kind: BuiltinFilterKind::AllowCommand,
        description: "pfctl show rules",
    },
    BuiltinFilterRule {
        id: "fortios_panos.pfctl_ss",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "pfctl -ss",
        kind: BuiltinFilterKind::AllowCommand,
        description: "pfctl show state table",
    },
    BuiltinFilterRule {
        id: "fortios_panos.pfctl_sa",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "pfctl -sa",
        kind: BuiltinFilterKind::AllowCommand,
        description: "pfctl show all",
    },
    BuiltinFilterRule {
        id: "fortios_panos.pfctl_si",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "pfctl -si",
        kind: BuiltinFilterKind::AllowCommand,
        description: "pfctl show information",
    },
    BuiltinFilterRule {
        id: "fortios_panos.pfctl_st",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "pfctl -st",
        kind: BuiltinFilterKind::AllowCommand,
        description: "pfctl show tables",
    },
    BuiltinFilterRule {
        id: "fortios_panos.pfctl_sn",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "pfctl -sn",
        kind: BuiltinFilterKind::AllowCommand,
        description: "pfctl show NAT rules",
    },
    BuiltinFilterRule {
        id: "fortios_panos.pfctl_sd",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "pfctl -sd",
        kind: BuiltinFilterKind::AllowCommand,
        description: "pfctl show tables",
    },
    BuiltinFilterRule {
        id: "fortios_panos.pfctl_sp",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
        pattern: "pfctl -sp",
        kind: BuiltinFilterKind::AllowCommand,
        description: "pfctl show pools",
    },
    // Linux read-only diagnostics
    BuiltinFilterRule {
        id: "linux_read_only.uname",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "uname",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Kernel version",
    },
    BuiltinFilterRule {
        id: "linux_read_only.uname_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "uname ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Kernel version with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.uptime",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "uptime",
        kind: BuiltinFilterKind::AllowCommand,
        description: "System uptime",
    },
    BuiltinFilterRule {
        id: "linux_read_only.uptime_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "uptime ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "System uptime with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.hostnamectl",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "hostnamectl",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Hostname and OS information",
    },
    BuiltinFilterRule {
        id: "linux_read_only.hostnamectl_status",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "hostnamectl status",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Hostname status",
    },
    BuiltinFilterRule {
        id: "linux_read_only.hostnamectl_hostname",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "hostnamectl hostname",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Show current hostname",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ip_addr",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ip addr",
        kind: BuiltinFilterKind::AllowCommand,
        description: "IP addresses",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ip_addr_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ip addr ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "IP addresses with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ip_address",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ip address",
        kind: BuiltinFilterKind::AllowCommand,
        description: "IP addresses",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ip_address_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ip address ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "IP addresses with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ip_route",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ip route",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Routing table",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ip_route_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ip route ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Routing table queries",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ip_neigh",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ip neigh",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Neighbour table",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ip_neigh_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ip neigh ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Neighbour table with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ip_neighbour",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ip neighbour",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Neighbour table",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ip_neighbour_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ip neighbour ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Neighbour table with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ip_link",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ip link",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Network links",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ip_link_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ip link ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Network links with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ip_rule",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ip rule",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Policy routing rules",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ip_rule_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ip rule ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Policy routing rules with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ip_stats",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ip -s ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "IP statistics",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ip_brief",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ip -br ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Brief IP output",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ss",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ss",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Socket statistics",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ss_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ss ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Socket statistics with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.netstat",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "netstat",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Network statistics",
    },
    BuiltinFilterRule {
        id: "linux_read_only.netstat_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "netstat ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Network statistics with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.df",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "df",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Filesystem usage",
    },
    BuiltinFilterRule {
        id: "linux_read_only.df_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "df ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Filesystem usage with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.free",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "free",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Memory usage",
    },
    BuiltinFilterRule {
        id: "linux_read_only.free_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "free ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Memory usage with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.vmstat",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "vmstat",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Virtual memory statistics",
    },
    BuiltinFilterRule {
        id: "linux_read_only.vmstat_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "vmstat ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Virtual memory statistics with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.iostat",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "iostat",
        kind: BuiltinFilterKind::AllowCommand,
        description: "I/O statistics",
    },
    BuiltinFilterRule {
        id: "linux_read_only.iostat_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "iostat ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "I/O statistics with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ps",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ps",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Process list",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ps_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ps ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Process list with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.top",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "top -bn1",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Non-interactive process snapshot",
    },
    BuiltinFilterRule {
        id: "linux_read_only.top_spaced",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "top -b -n 1",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Non-interactive process snapshot",
    },
    BuiltinFilterRule {
        id: "linux_read_only.lsblk",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "lsblk",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Block devices",
    },
    BuiltinFilterRule {
        id: "linux_read_only.lsblk_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "lsblk ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Block devices with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.lscpu",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "lscpu",
        kind: BuiltinFilterKind::AllowCommand,
        description: "CPU information",
    },
    BuiltinFilterRule {
        id: "linux_read_only.lscpu_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "lscpu ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "CPU information with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.systemctl_status",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "systemctl status",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Service status",
    },
    BuiltinFilterRule {
        id: "linux_read_only.systemctl_status_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "systemctl status ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Service status",
    },
    BuiltinFilterRule {
        id: "linux_read_only.systemctl_is_active",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "systemctl is-active",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Check active state",
    },
    BuiltinFilterRule {
        id: "linux_read_only.systemctl_is_active_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "systemctl is-active ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Check active state",
    },
    BuiltinFilterRule {
        id: "linux_read_only.systemctl_list_units",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "systemctl list-units",
        kind: BuiltinFilterKind::AllowCommand,
        description: "List units",
    },
    BuiltinFilterRule {
        id: "linux_read_only.systemctl_list_units_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "systemctl list-units ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "List units with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.systemctl_list_timers",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "systemctl list-timers",
        kind: BuiltinFilterKind::AllowCommand,
        description: "List timers",
    },
    BuiltinFilterRule {
        id: "linux_read_only.systemctl_list_timers_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "systemctl list-timers ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "List timers with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.journalctl",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "journalctl",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Journal logs",
    },
    BuiltinFilterRule {
        id: "linux_read_only.journalctl_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "journalctl ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Journal logs with filters",
    },
    BuiltinFilterRule {
        id: "linux_read_only.dmesg",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "dmesg",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Kernel ring buffer",
    },
    BuiltinFilterRule {
        id: "linux_read_only.dmesg_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "dmesg ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Kernel ring buffer with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ethtool",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ethtool",
        kind: BuiltinFilterKind::AllowCommand,
        description: "NIC diagnostics",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ethtool_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ethtool ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "NIC diagnostics (write flags are denied)",
    },
    BuiltinFilterRule {
        id: "linux_read_only.nmcli_device_status",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "nmcli device status",
        kind: BuiltinFilterKind::AllowCommand,
        description: "NetworkManager device status",
    },
    BuiltinFilterRule {
        id: "linux_read_only.nmcli_device_show",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "nmcli device show",
        kind: BuiltinFilterKind::AllowCommand,
        description: "NetworkManager device details",
    },
    BuiltinFilterRule {
        id: "linux_read_only.nmcli_device_show_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "nmcli device show ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "NetworkManager device details",
    },
    BuiltinFilterRule {
        id: "linux_read_only.nmcli_connection_show",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "nmcli connection show",
        kind: BuiltinFilterKind::AllowCommand,
        description: "NetworkManager connections",
    },
    BuiltinFilterRule {
        id: "linux_read_only.nmcli_connection_show_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "nmcli connection show ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "NetworkManager connections",
    },
    BuiltinFilterRule {
        id: "linux_read_only.nmcli_general_status",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "nmcli general status",
        kind: BuiltinFilterKind::AllowCommand,
        description: "NetworkManager general status",
    },
    BuiltinFilterRule {
        id: "linux_read_only.timedatectl",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "timedatectl",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Time and timezone status",
    },
    BuiltinFilterRule {
        id: "linux_read_only.timedatectl_status",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "timedatectl status",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Time and timezone status",
    },
    BuiltinFilterRule {
        id: "linux_read_only.timedatectl_show",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "timedatectl show",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Show time properties",
    },
    BuiltinFilterRule {
        id: "linux_read_only.timedatectl_timesync",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "timedatectl timesync-status",
        kind: BuiltinFilterKind::AllowCommand,
        description: "NTP sync status",
    },
    BuiltinFilterRule {
        id: "linux_read_only.chronyc_tracking",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "chronyc tracking",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Chrony tracking status",
    },
    BuiltinFilterRule {
        id: "linux_read_only.chronyc_sources",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "chronyc sources",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Chrony sources",
    },
    BuiltinFilterRule {
        id: "linux_read_only.chronyc_sourcestats",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "chronyc sourcestats",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Chrony source statistics",
    },
    BuiltinFilterRule {
        id: "linux_read_only.chronyc_activity",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "chronyc activity",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Chrony activity",
    },
    BuiltinFilterRule {
        id: "linux_read_only.iptables_list",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "iptables -l",
        kind: BuiltinFilterKind::AllowCommand,
        description: "List iptables rules (read-only)",
    },
    BuiltinFilterRule {
        id: "linux_read_only.iptables_list_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "iptables -l ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "List iptables rules with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.nft_list",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "nft list",
        kind: BuiltinFilterKind::AllowCommand,
        description: "List nftables rules",
    },
    BuiltinFilterRule {
        id: "linux_read_only.nft_list_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "nft list ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "List nftables tables/rules",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ufw_status",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ufw status",
        kind: BuiltinFilterKind::AllowCommand,
        description: "UFW status",
    },
    BuiltinFilterRule {
        id: "linux_read_only.ufw_status_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "ufw status ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "UFW status with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.firewall_cmd_list",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "firewall-cmd --list",
        kind: BuiltinFilterKind::AllowCommand,
        description: "firewalld list configuration",
    },
    BuiltinFilterRule {
        id: "linux_read_only.firewall_cmd_list_all",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "firewall-cmd --list-all",
        kind: BuiltinFilterKind::AllowCommand,
        description: "firewalld list all configuration",
    },
    BuiltinFilterRule {
        id: "linux_read_only.firewall_cmd_list_all_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "firewall-cmd --list-all ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "firewalld list all configuration",
    },
    BuiltinFilterRule {
        id: "linux_read_only.firewall_cmd_list_services",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "firewall-cmd --list-services",
        kind: BuiltinFilterKind::AllowCommand,
        description: "firewalld list services",
    },
    BuiltinFilterRule {
        id: "linux_read_only.firewall_cmd_list_ports",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "firewall-cmd --list-ports",
        kind: BuiltinFilterKind::AllowCommand,
        description: "firewalld list ports",
    },
    BuiltinFilterRule {
        id: "linux_read_only.firewall_cmd_list_zones",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "firewall-cmd --list-zones",
        kind: BuiltinFilterKind::AllowCommand,
        description: "firewalld list zones",
    },
    BuiltinFilterRule {
        id: "linux_read_only.firewall_cmd_list_space",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "firewall-cmd --list ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "firewalld list configuration",
    },
    BuiltinFilterRule {
        id: "linux_read_only.firewall_cmd_state",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "firewall-cmd --state",
        kind: BuiltinFilterKind::AllowCommand,
        description: "firewalld state",
    },
    BuiltinFilterRule {
        id: "linux_read_only.docker_ps",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "docker ps",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Docker containers",
    },
    BuiltinFilterRule {
        id: "linux_read_only.docker_ps_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "docker ps ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Docker containers with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.docker_logs",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "docker logs",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Docker container logs",
    },
    BuiltinFilterRule {
        id: "linux_read_only.docker_logs_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "docker logs ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Docker container logs",
    },
    BuiltinFilterRule {
        id: "linux_read_only.docker_inspect",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "docker inspect",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Docker inspect",
    },
    BuiltinFilterRule {
        id: "linux_read_only.docker_inspect_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "docker inspect ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Docker inspect",
    },
    BuiltinFilterRule {
        id: "linux_read_only.podman_ps",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "podman ps",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Podman containers",
    },
    BuiltinFilterRule {
        id: "linux_read_only.podman_ps_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "podman ps ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Podman containers with flags",
    },
    BuiltinFilterRule {
        id: "linux_read_only.podman_logs",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "podman logs",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Podman container logs",
    },
    BuiltinFilterRule {
        id: "linux_read_only.podman_logs_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "podman logs ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Podman container logs",
    },
    BuiltinFilterRule {
        id: "linux_read_only.podman_inspect",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "podman inspect",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Podman inspect",
    },
    BuiltinFilterRule {
        id: "linux_read_only.podman_inspect_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "podman inspect ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Podman inspect",
    },
    BuiltinFilterRule {
        id: "linux_read_only.kubectl_get",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "kubectl get",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Kubernetes resources",
    },
    BuiltinFilterRule {
        id: "linux_read_only.kubectl_get_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "kubectl get ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Kubernetes resources",
    },
    BuiltinFilterRule {
        id: "linux_read_only.kubectl_describe",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "kubectl describe",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Kubernetes resource details",
    },
    BuiltinFilterRule {
        id: "linux_read_only.kubectl_describe_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "kubectl describe ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Kubernetes resource details",
    },
    BuiltinFilterRule {
        id: "linux_read_only.kubectl_logs",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "kubectl logs",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Kubernetes pod logs",
    },
    BuiltinFilterRule {
        id: "linux_read_only.kubectl_logs_args",
        preset: "linux-read-only",
        vendor_label: "Linux Read-Only Diagnostics",
        pattern: "kubectl logs ",
        kind: BuiltinFilterKind::AllowCommand,
        description: "Kubernetes pod logs",
    },
    BuiltinFilterRule {
        id: "fortios_panos.set_cli_pager_off",
        preset: "fortios_panos",
        vendor_label: "FortiOS / PAN-OS / pfSense / OPNsense / Cisco ASA",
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
    /// Enabled built-in vendor presets (defaults to all seven built-ins).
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
const OS_BLOCKED: [&str; 43] = [
    "rm",
    "mv",
    "mkfs",
    "dd",
    "truncate",
    "kill",
    "pkill",
    "killall",
    "poweroff",
    "halt",
    "init",
    "chmod",
    "chown",
    "useradd",
    "userdel",
    "usermod",
    "passwd",
    "su",
    "mount",
    "umount",
    "swapon",
    "swapoff",
    "crontab",
    "visudo",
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
    "systemctl start",
    "systemctl restart",
    "systemctl reload",
    "systemctl enable",
    "systemctl disable",
    "systemctl mask",
    "systemctl daemon-reload",
    "systemctl isolate",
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

    /// Detect a clear non-config operational CLI prompt that safely indicates
    /// the device has exited configuration mode (used to unlatch sticky
    /// config-mode state without letting pager lines like `--More--` disarm it).
    #[must_use]
    pub fn is_operational_non_config_prompt(line: &str) -> bool {
        let trimmed = line.trim();
        if trimmed.is_empty() || Self::is_config_mode_prompt(trimmed) {
            return false;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("more") && (trimmed.contains("--") || trimmed.starts_with('(')) {
            return false;
        }
        // Huawei operational view `<Hostname>` (single token).
        if trimmed.starts_with('<')
            && trimmed.ends_with('>')
            && trimmed.len() >= 3
            && !trimmed.chars().any(char::is_whitespace)
        {
            return true;
        }
        // Cisco / Arista / FortiOS / Junos operational prompts ending in `>` or `#`
        // (excluding Junos config prompt `user@host#` which contains `@` before `#`).
        if !trimmed.chars().any(char::is_whitespace) && trimmed.len() >= 2 {
            if trimmed.ends_with('>') {
                return true;
            }
            if trimmed.ends_with('#') && !trimmed.contains('@') {
                return true;
            }
        }
        // Standard non-root POSIX shell prompt ending with `$`.
        trimmed.ends_with('$') && trimmed.contains('@')
    }

    /// Check one command line, returning a user-facing reason when blocked.
    ///
    /// # Errors
    ///
    /// Returns a message when the command matches a custom deny pattern or the
    /// active mode's allowlist/denylist rules.
    pub fn check_command(&self, input: &str) -> Result<(), String> {
        let lower_input = input.to_ascii_lowercase();
        let collapsed_lower = lower_input.split_whitespace().collect::<Vec<_>>().join(" ");
        for pattern in &self.custom_deny_patterns {
            let pat_lower = pattern.to_ascii_lowercase();
            let pat_collapsed = pat_lower.split_whitespace().collect::<Vec<_>>().join(" ");
            if lower_input.contains(&pat_lower)
                || (!pat_collapsed.is_empty() && collapsed_lower.contains(&pat_collapsed))
            {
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
        if input.contains('\\') {
            return Err(
                "blocked by SSH read-only guard: backslash escape or line continuation".to_owned(),
            );
        }
        if input.contains("$(")
            || input.contains('`')
            || input.contains("<(")
            || input.contains(">(")
            || input.contains('>')
            || contains_shell_variable_expansion(input)
        {
            return Err(
                "blocked by SSH read-only guard: shell substitution, variable expansion, or output redirection"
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
        if let Some(reason) = check_disallowed_wrapper_or_assignment(segment) {
            return Err(reason);
        }
        let tokens = normalize_command_tokens(segment);
        let Some(first) = tokens.first() else {
            return Ok(());
        };
        if is_shell_interpreter(first)
            || matches!(
                first.as_str(),
                "export" | "declare" | "typeset" | "local" | "readonly" | "alias" | "unalias"
            )
        {
            return Err(format!(
                "blocked by SSH read-only guard: shell/scripting interpreter or builtin '{first}'"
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
        if first == "sed" && has_sed_in_place_flag(&tokens) {
            return Err("blocked by SSH read-only guard: sed in-place editing".to_owned());
        }
        if first == "find" && has_find_mutating_flag(&tokens) {
            return Err(
                "blocked by SSH read-only guard: find mutating or command-executing flag"
                    .to_owned(),
            );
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
            let raw_command = stages.next().unwrap_or_default().trim();
            if raw_command.contains(['\'', '"', '\\']) {
                return Err(
                    "blocked by SSH network-read-only guard: shell quoting/escaping characters are forbidden"
                        .to_owned(),
                );
            }
            let command = normalize_network_text(raw_command);
            if command.is_empty() || !self.network_command_allowed(&command) {
                return Err(format!(
                    "blocked by SSH network-read-only guard: command '{}' is not on the allowlist",
                    command
                ));
            }
            if let Some(reason) = network_command_denied(&command, raw_command) {
                return Err(format!("blocked by SSH network-read-only guard: {reason}"));
            }
            for raw_stage in stages {
                let raw_stage = raw_stage.trim();
                if raw_stage.contains(['\'', '"', '\\']) {
                    return Err(
                        "blocked by SSH network-read-only guard: shell quoting/escaping characters are forbidden in pipe stage"
                            .to_owned(),
                    );
                }
                let pipe = normalize_network_text(raw_stage);
                if pipe.is_empty() || !self.network_pipe_allowed(&pipe) {
                    return Err(format!(
                        "blocked by SSH network-read-only guard: pipe stage '{}' is not an allowed safe filter",
                        pipe
                    ));
                }
                if let Some(reason) = network_pipe_denied(&pipe, raw_stage) {
                    return Err(format!("blocked by SSH network-read-only guard: {reason}"));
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

/// Hard deny mutations, privilege wrappers, and interactive shells even when a
/// broad allowlist prefix (e.g. `ip link `, `diagnose sys `, `docker `) matches.
fn network_command_denied(command: &str, raw_command: &str) -> Option<String> {
    if matches!(command, "set cli pager off" | "set cli screen-length 0") {
        return None;
    }
    let tokens: Vec<&str> = command.split_whitespace().collect();
    let raw_tokens: Vec<&str> = raw_command.split_whitespace().collect();
    let first = tokens.first().copied().unwrap_or_default();

    if first == "hostnamectl"
        && !matches!(
            command,
            "hostnamectl" | "hostnamectl status" | "hostnamectl hostname"
        )
    {
        return Some(format!(
            "hostnamectl subcommand '{command}' is not permitted"
        ));
    }
    if first == "timedatectl"
        && !matches!(
            command,
            "timedatectl"
                | "timedatectl status"
                | "timedatectl show"
                | "timedatectl timesync-status"
        )
    {
        return Some(format!(
            "timedatectl subcommand '{command}' is not permitted"
        ));
    }
    if first == "chronyc"
        && !matches!(
            command,
            "chronyc tracking" | "chronyc sources" | "chronyc sourcestats" | "chronyc activity"
        )
    {
        return Some(format!("chronyc subcommand '{command}' is not permitted"));
    }
    if first == "ip" {
        const IP_OBJECTS: &[&str] = &[
            "link",
            "addr",
            "address",
            "route",
            "neigh",
            "neighbour",
            "rule",
            "a",
            "l",
            "r",
            "n",
        ];
        const IP_VALUE_OPTIONS: &[&str] = &["-n", "-netns", "-f", "-family", "-l", "-loops", "-rc"];
        let mut index = 1;
        while index < tokens.len() && tokens[index].starts_with('-') {
            let opt = tokens[index];
            if matches!(opt, "-b" | "-batch" | "--batch" | "-force" | "--force")
                || opt.starts_with("-b=")
                || opt.starts_with("-batch=")
            {
                return Some(format!("ip option '{opt}' is not permitted"));
            }
            index += 1;
            if IP_VALUE_OPTIONS.contains(&opt) && index < tokens.len() {
                index += 1;
            }
        }
        if let Some(object) = tokens.get(index).copied()
            && IP_OBJECTS.contains(&object)
        {
            let mut next = index + 1;
            while next < tokens.len() && tokens[next].starts_with('-') {
                next += 1;
            }
            if let Some(subcommand) = tokens.get(next).copied()
                && !matches!(subcommand, "show" | "list" | "ls" | "get" | "help")
            {
                return Some(format!("ip subcommand '{subcommand}' is not permitted"));
            }
        }
    }
    if first == "ss" {
        for token in &raw_tokens {
            let lower = token.to_ascii_lowercase();
            let long_opt = lower.split('=').next().unwrap_or("");
            let long_kill_prefix =
                long_opt.starts_with("--") && long_opt.len() >= 3 && "--kill".starts_with(long_opt);
            let short_kill = token.starts_with('-')
                && !token.starts_with("--")
                && token
                    .chars()
                    .skip(1)
                    .any(|character| character.eq_ignore_ascii_case(&'k'));
            if long_kill_prefix || short_kill {
                return Some("ss socket-kill option is not permitted".to_owned());
            }
        }
    }
    if first == "iptables" || first == "ip6tables" {
        const IPTABLES_WRITE_CHARS: &[char] = &['Z', 'F', 'D', 'A', 'I', 'R', 'P', 'X', 'N', 'E'];
        const IPTABLES_WRITE_LONG: &[&str] = &[
            "--zero",
            "--flush",
            "--delete",
            "--append",
            "--insert",
            "--replace",
            "--policy",
            "--delete-chain",
            "--new-chain",
            "--rename-chain",
        ];
        for token in &raw_tokens {
            let short_write = token.starts_with('-')
                && !token.starts_with("--")
                && token
                    .chars()
                    .skip(1)
                    .any(|ch| IPTABLES_WRITE_CHARS.contains(&ch));
            let lower = token.to_ascii_lowercase();
            let long_write = IPTABLES_WRITE_LONG
                .iter()
                .any(|flag| matches_long_opt_prefix(&lower, flag));
            if short_write || long_write {
                return Some(format!("iptables write option '{token}' is not permitted"));
            }
        }
    }
    if first == "journalctl" {
        const JOURNALCTL_MUTATING: &[&str] = &[
            "--rotate",
            "--vacuum-size",
            "--vacuum-time",
            "--vacuum-files",
            "--flush",
            "--relinquish-var",
            "--smart-relinquish-var",
            "--sync",
        ];
        for token in &raw_tokens {
            let lower = token.to_ascii_lowercase();
            if JOURNALCTL_MUTATING
                .iter()
                .any(|forbidden| matches_long_opt_prefix(&lower, forbidden))
            {
                return Some(format!(
                    "journalctl mutating option '{token}' is not permitted"
                ));
            }
        }
    }
    if first == "pfctl" {
        const PFCTL_SHOW_TOKENS: &[&str] =
            &["-s", "-sr", "-ss", "-sa", "-si", "-st", "-sn", "-sd", "-sp"];
        for token in raw_tokens.iter().skip(1) {
            if token.starts_with('-') && !PFCTL_SHOW_TOKENS.contains(token) {
                return Some(format!("pfctl option '{token}' is not permitted"));
            }
        }
    }
    const DENIED_FIRST: &[&str] = &[
        "sudo",
        "doas",
        "su",
        "env",
        "command",
        "busybox",
        "sh",
        "bash",
        "zsh",
        "dash",
        "fish",
        "python",
        "python3",
        "perl",
        "ruby",
        "node",
        "awk",
        "gawk",
        "eval",
        "exec",
        "source",
        ".",
        "config",
        "configure",
        "execute",
        "edit",
        "set",
        "unset",
        "delete",
        "purge",
    ];
    if DENIED_FIRST.contains(&first) {
        return Some(format!("'{first}' is not permitted"));
    }
    const DENIED_TOKENS: &[&str] = &[
        "set",
        "unset",
        "delete",
        "del",
        "add",
        "create",
        "modify",
        "edit",
        "apply",
        "patch",
        "update",
        "remove",
        "rm",
        "rmi",
        "prune",
        "purge",
        "clear",
        "flush",
        "reset",
        "restart",
        "start",
        "stop",
        "reload",
        "enable",
        "disable",
        "mask",
        "unmask",
        "kill",
        "pkill",
        "killall",
        "reboot",
        "poweroff",
        "halt",
        "shutdown",
        "suspend",
        "hibernate",
        "isolate",
        "exec",
        "source",
        "eval",
        "chmod",
        "chown",
        "truncate",
        "vacuum",
        "wipe",
        "format",
        "erase",
        "save",
        "restore",
        "append",
        "prepend",
        "replace",
        "change",
        "rename",
        "move",
        "copy",
        "ln",
        "touch",
        "mkdir",
        "rmdir",
        "mount",
        "umount",
        "swapon",
        "swapoff",
        "write",
        "commit",
        "rollback",
        "activate",
        "deactivate",
        "connect",
        "disconnect",
        "destroy",
        "scale",
        "drain",
        "cordon",
        "uncordon",
        "taint",
        "label",
        "annotate",
        "failover",
        "downgrade",
        "upgrade",
        "install",
    ];
    for token in &tokens {
        if DENIED_TOKENS.contains(token) {
            return Some(format!("mutating token '{token}' is not permitted"));
        }
        if token.starts_with("--vacuum") || token.starts_with("--rotate") {
            return Some(format!("mutating option '{token}' is not permitted"));
        }
    }
    if first == "ethtool" {
        const ETHTOOL_WRITE_SHORT_CHARS: &[char] = &[
            's', 'k', 'a', 'c', 'g', 'l', 'e', 'p', 'r', 't', 'f', 'C', 'G', 'K', 'L', 'N', 'U',
            'X', 'W', 'E',
        ];
        const ETHTOOL_WRITE_LONG: &[&str] = &[
            "--change",
            "--reset",
            "--flash",
            "--identify",
            "--set",
            "--features",
            "--offload",
            "--coalesce",
            "--eee",
            "--config-nfc",
            "--config-ntuple",
        ];
        if raw_tokens.iter().skip(1).any(|token| {
            let short_write = token.starts_with('-')
                && !token.starts_with("--")
                && token
                    .chars()
                    .nth(1)
                    .is_some_and(|ch| ETHTOOL_WRITE_SHORT_CHARS.contains(&ch));
            let lower = token.to_ascii_lowercase();
            let long_write = ETHTOOL_WRITE_LONG
                .iter()
                .any(|flag| matches_long_opt_prefix(&lower, flag));
            short_write || long_write
        }) {
            return Some("ethtool write option is not permitted".to_owned());
        }
    }
    if first == "dmesg" {
        const DMESG_MUTATING_LONG: &[&str] = &[
            "--clear",
            "--read-clear",
            "--console-off",
            "--console-on",
            "--console-level",
        ];
        if raw_tokens.iter().skip(1).any(|token| {
            let short_mutating = token.starts_with('-')
                && !token.starts_with("--")
                && token
                    .chars()
                    .skip(1)
                    .any(|ch| matches!(ch, 'c' | 'C' | 'n' | 'D' | 'E'));
            let lower = token.to_ascii_lowercase();
            let long_mutating = DMESG_MUTATING_LONG
                .iter()
                .any(|flag| matches_long_opt_prefix(&lower, flag));
            short_mutating || long_mutating
        }) {
            return Some(
                "dmesg buffer-clearing or console-mutating option is not permitted".to_owned(),
            );
        }
    }
    None
}

/// Hard-deny mutating or command-executing arguments inside a pipe stage.
///
/// Prevents a Linux host from turning a network-device pipe filter such as
/// `| find ...` into `| find / -exec ... +` or `| find / -delete`.
fn network_pipe_denied(pipe: &str, raw_stage: &str) -> Option<String> {
    let tokens: Vec<&str> = pipe.split_whitespace().collect();
    let first = tokens.first().copied().unwrap_or_default();
    if first == "find" {
        for token in tokens.iter().skip(1) {
            if token.starts_with('-') {
                return Some(format!(
                    "pipe filter 'find' does not permit option '{token}'"
                ));
            }
        }
    }
    network_command_denied(pipe, raw_stage)
}

/// Whether a `sed` invocation requests in-place file modification (`-i`,
/// `--in-place`, or bundled short flags such as `-ni` / `-ei`).
fn has_sed_in_place_flag(tokens: &[String]) -> bool {
    for token in tokens.iter().skip(1) {
        if token == "--" {
            break;
        }
        if token == "--in-place" || token.starts_with("--in-place=") {
            return true;
        }
        if token.starts_with('-') && !token.starts_with("--") && token[1..].contains('i') {
            return true;
        }
    }
    false
}

/// Whether a `find` invocation uses mutating or command-executing actions.
fn has_find_mutating_flag(tokens: &[String]) -> bool {
    tokens.iter().skip(1).any(|token| {
        matches!(
            token.as_str(),
            "-delete"
                | "-exec"
                | "-execdir"
                | "-ok"
                | "-okdir"
                | "-fls"
                | "-fprint"
                | "-fprint0"
                | "-fprintf"
        )
    })
}

/// Whether a lowercased option token is an unambiguous prefix (GNU
/// `getopt_long` abbreviation) of a forbidden long option. Splits at `=` so
/// `--vacuum-time=1s` and `--vacuum-t=1s` are both matched.
fn matches_long_opt_prefix(token_lower: &str, forbidden: &str) -> bool {
    let option = token_lower.split('=').next().unwrap_or(token_lower);
    option.starts_with("--") && option.len() >= 3 && forbidden.starts_with(option)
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

/// Bounded cache of compiled user `/regex/` allow-list patterns so repeated
/// command classifications do not recompile regex automata on every call.
fn cached_custom_regex(body: &str) -> Option<regex::Regex> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    const MAX_CACHED_REGEXES: usize = 256;
    static CACHE: OnceLock<Mutex<HashMap<String, Option<regex::Regex>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(entry) = guard.get(body)
    {
        return entry.clone();
    }
    let compiled = regex::RegexBuilder::new(body)
        .case_insensitive(true)
        .size_limit(1 << 20)
        .build()
        .ok();
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= MAX_CACHED_REGEXES {
            guard.clear();
        }
        guard.insert(body.to_owned(), compiled.clone());
    }
    compiled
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
            let Some(regex) = cached_custom_regex(body) else {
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
    matches_command_prefix(command, pattern)
}

fn pipe_pattern_matches(stage: &str, raw_pattern: &str) -> bool {
    let pattern = raw_pattern.trim().to_ascii_lowercase();
    if pattern.is_empty() {
        return false;
    }
    matches_command_prefix(stage, &pattern)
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
            "timeout" => {
                tokens.remove(0);
                strip_wrapper_options(&mut tokens, &["-k", "--kill-after", "-s", "--signal"]);
                // Drop the positional duration argument.
                if !tokens.is_empty() {
                    tokens.remove(0);
                }
            }
            "stdbuf" => {
                tokens.remove(0);
                strip_wrapper_options(
                    &mut tokens,
                    &["-i", "--input", "-o", "--output", "-e", "--error"],
                );
            }
            "setsid" => {
                tokens.remove(0);
                strip_wrapper_options(&mut tokens, &[]);
            }
            "strace" | "ltrace" => {
                tokens.remove(0);
                strip_wrapper_options(&mut tokens, &["-e", "-o", "-p", "-s", "-u", "-E"]);
            }
            "ionice" => {
                tokens.remove(0);
                strip_wrapper_options(&mut tokens, &["-c", "--class", "-n", "--classdata", "-p"]);
            }
            "chrt" => {
                tokens.remove(0);
                strip_wrapper_options(&mut tokens, &[]);
                // Drop the positional priority argument when numeric.
                if tokens
                    .first()
                    .is_some_and(|tok| tok.chars().all(|c| c.is_ascii_digit()))
                {
                    tokens.remove(0);
                }
            }
            "taskset" => {
                tokens.remove(0);
                strip_wrapper_options(&mut tokens, &["-c", "--cpu-list"]);
                if !tokens.is_empty() {
                    tokens.remove(0);
                }
            }
            "pkexec" => {
                tokens.remove(0);
                strip_wrapper_options(&mut tokens, &["--user"]);
            }
            "runuser" => {
                tokens.remove(0);
                strip_wrapper_options(
                    &mut tokens,
                    &["-u", "--user", "-g", "--group", "-s", "--shell"],
                );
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
        // Match short flags case-sensitively so uppercase value options like
        // `sudo -C 3`, `doas -C /path`, `env -C /dir`, `strace -E K=V` consume
        // their argument properly instead of mistaking the argument for the command.
        let option = strip_quotes_and_backslashes(first);
        if option == "--" {
            tokens.remove(0);
            break;
        }
        if !option.starts_with('-') || option == "-" {
            break;
        }
        tokens.remove(0);
        let option_lower = option.to_ascii_lowercase();
        let takes_value = value_options.contains(&option.as_str())
            || (option.starts_with("--") && value_options.contains(&option_lower.as_str()));
        if takes_value && !tokens.is_empty() {
            tokens.remove(0);
        }
    }
}

fn contains_shell_variable_expansion(input: &str) -> bool {
    let bytes = input.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'$'
            && let Some(&next) = bytes.get(idx + 1)
            && (next.is_ascii_alphanumeric()
                || matches!(next, b'_' | b'{' | b'@' | b'*' | b'?' | b'!'))
        {
            return true;
        }
    }
    false
}

fn check_disallowed_wrapper_or_assignment(segment: &str) -> Option<String> {
    let tokens: Vec<String> = segment.split_whitespace().map(str::to_owned).collect();
    if tokens.is_empty() {
        return None;
    }
    // Reject pure variable assignment segments (`a=rm`) so a subsequent
    // segment cannot reference them.
    if tokens.iter().all(|tok| is_assignment(tok)) {
        return Some("blocked by SSH read-only guard: shell variable assignment".to_owned());
    }
    // Inspect privilege/exec wrappers for interactive shell or split-string flags
    // (`sudo -s`, `sudo -i`, `doas -s`, `env -S`, `runuser` without a command).
    let mut idx = 0;
    while idx < tokens.len() && is_assignment(&tokens[idx]) {
        idx += 1;
    }
    let first = tokens.get(idx)?;
    let cmd = normalize_command_token(first);
    let rest = &tokens[idx + 1..];
    match cmd.as_str() {
        "sudo" | "doas" | "pkexec" | "runuser" => {
            for tok in rest {
                let clean = strip_quotes_and_backslashes(tok);
                if clean == "--" {
                    break;
                }
                if !clean.starts_with('-') {
                    break;
                }
                let lower = clean.to_ascii_lowercase();
                let short_shell = !clean.starts_with("--")
                    && clean.chars().skip(1).any(|c| matches!(c, 's' | 'i'));
                if short_shell
                    || matches_long_opt_prefix(&lower, "--shell")
                    || matches_long_opt_prefix(&lower, "--login")
                {
                    return Some(format!(
                        "blocked by SSH read-only guard: interactive shell via '{cmd} {clean}'"
                    ));
                }
            }
            if normalize_command_tokens(segment).is_empty() {
                return Some(format!(
                    "blocked by SSH read-only guard: '{cmd}' without an explicit read-only command"
                ));
            }
        }
        "env" => {
            for tok in rest {
                let clean = strip_quotes_and_backslashes(tok);
                if clean == "--" {
                    break;
                }
                if !clean.starts_with('-') {
                    break;
                }
                let lower = clean.to_ascii_lowercase();
                let short_split =
                    !clean.starts_with("--") && clean.chars().skip(1).any(|c| c == 'S');
                if short_split || matches_long_opt_prefix(&lower, "--split-string") {
                    return Some(
                        "blocked by SSH read-only guard: env --split-string/-S command parsing"
                            .to_owned(),
                    );
                }
            }
        }
        _ => {}
    }
    None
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
        assert_eq!(config.enabled_presets.len(), BUILTIN_PRESET_IDS.len());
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
    fn builtin_filter_catalog_has_all_presets_and_views() {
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

    fn preset_only_guard(preset: &str) -> SshCommandGuard {
        let mut config = NetworkFilterConfig::default();
        config.enabled_presets.clear();
        config.enabled_presets.insert(preset.to_owned());
        SshCommandGuard::with_network_config(SshMode::NetworkReadOnly, Vec::new(), config)
    }

    #[test]
    fn network_read_only_blocks_quoting_escapes_and_mutating_subcommands() {
        let guard = preset_only_guard("linux-read-only");
        for command in [
            "ip link s eth0 down",
            "ip addr f eth0",
            "ip route d default",
            "ip -br link s eth0 down",
            "ss --ki dst 1.2.3.4",
            "ss --kil -t",
            "journalctl --rot",
            "journalctl --relin",
            "journalctl --smart-relinquish-var",
            "journalctl --vacuum-t=1s",
            "ip link 'set' eth0 down",
            "ip addr \"flush\" dev eth0",
            "ip link \\set eth0 down",
            "ss -K dst 1.2.3.4",
            "ss --kill dst 1.2.3.4",
            "iptables -L -Z",
            "iptables -L -F",
            "iptables -L --zero",
            "iptables -L -A INPUT -j DROP",
            "iptables -L -D INPUT",
            "hostnamectl set-hostname evil",
            "hostnamectl set-machine-id abc",
            "timedatectl set-time 2020-01-01",
            "timedatectl set-timezone UTC",
            "journalctl --vacuum-time=1s",
            "journalctl --rotate",
            "journalctl --flush",
            "journalctl --sync",
            "journalctl --relinquish-var",
            "chronyc makestep",
            "chronyc add server evil",
        ] {
            assert!(
                guard.check_command(command).is_err(),
                "{command:?} must be blocked"
            );
        }
        for command in [
            "ss -tulpn",
            "iptables -L -n -v",
            "hostnamectl",
            "hostnamectl status",
            "hostnamectl hostname",
            "timedatectl status",
            "timedatectl show",
            "timedatectl timesync-status",
            "journalctl -u sshd -n 100",
            "chronyc tracking",
            "chronyc sources",
            "chronyc sourcestats",
            "chronyc activity",
        ] {
            assert!(
                guard.check_command(command).is_ok(),
                "{command:?} must be allowed: {:?}",
                guard.check_command(command)
            );
        }

        let fortigate = preset_only_guard("fortios_panos");
        for command in [
            "pfctl -s rules -F all",
            "pfctl -F rules",
            "pfctl -f rules.conf",
            "pfctl -s rules -e",
            "pfctl -s rules -d",
            "pfctl -s rules -k host",
            "pfctl -s rules -K host",
            "pfctl -s rules -T 1",
            "diagnose sys \"kill\" 123",
            "config \"system\" global",
        ] {
            assert!(
                fortigate.check_command(command).is_err(),
                "{command:?} must be blocked"
            );
        }
    }

    #[test]
    fn read_only_blocks_backslash_line_continuation() {
        let guard = SshCommandGuard::new(SshMode::ReadOnly, Vec::new());
        for command in [
            "r\\\nm -rf /",
            "rm -rf / \\\n--no-preserve-root",
            "sudo \\\nrm -rf /",
        ] {
            assert!(
                guard.check_command(command).is_err(),
                "{command:?} must be blocked"
            );
        }
    }

    #[test]
    fn linux_read_only_preset_allows_safe_diagnostics_and_blocks_writes() {
        let guard = preset_only_guard("linux-read-only");
        for command in [
            "uname -a",
            "uptime",
            "hostnamectl status",
            "ip addr show",
            "ip -br link show",
            "ip route show",
            "ip neigh show",
            "ip rule list",
            "ss -tulpn",
            "netstat -rn",
            "df -h",
            "free -m",
            "vmstat 1 5",
            "iostat -xz",
            "ps aux",
            "top -bn1",
            "lsblk -f",
            "lscpu",
            "systemctl status sshd",
            "systemctl is-active sshd",
            "systemctl list-units --type=service",
            "systemctl list-timers --all",
            "journalctl -u sshd --since today",
            "dmesg -T",
            "ethtool eth0",
            "nmcli device status",
            "nmcli connection show",
            "timedatectl status",
            "chronyc tracking",
            "iptables -L -n -v",
            "nft list ruleset",
            "ufw status verbose",
            "firewall-cmd --list-all",
            "docker ps -a",
            "docker logs --tail 50 web",
            "docker inspect web",
            "podman ps",
            "podman logs web",
            "podman inspect web",
            "kubectl get pods -A",
            "kubectl describe pod web",
            "kubectl logs deployment/web",
            "journalctl --no-pager -n 100",
        ] {
            assert!(
                guard.check_command(command).is_ok(),
                "{command:?} must be allowed: {:?}",
                guard.check_command(command)
            );
        }

        for command in [
            "sudo uptime",
            "sudo ip addr flush dev eth0",
            "ip addr add 10.0.0.1/24 dev eth0",
            "ip link set eth0 down",
            "ip route del default",
            "ip neigh flush all",
            "systemctl restart sshd",
            "systemctl stop sshd",
            "systemctl disable sshd",
            "journalctl --vacuum-time=1d",
            "dmesg -c",
            "ethtool -s eth0 speed 100",
            "ethtool -K eth0 gro off",
            "ufw enable",
            "iptables -F",
            "iptables -A INPUT -j DROP",
            "nft flush ruleset",
            "firewall-cmd --add-port=80/tcp",
            "nmcli connection modify eth0 ipv4.method manual",
            "nmcli device disconnect eth0",
            "docker run --rm alpine",
            "docker exec web sh",
            "docker rm -f web",
            "podman start web",
            "kubectl delete pod web",
            "kubectl apply -f x.yaml",
            "kubectl exec -it web -- sh",
            "uname -a; rm -rf /",
            "uname -a && reboot",
            "ip addr show | sh",
            "uname -a > /tmp/out",
            "echo $(id)",
            "sh -c 'uname -a'",
            "bash",
        ] {
            assert!(
                guard.check_command(command).is_err(),
                "{command:?} must be blocked"
            );
        }
    }

    #[test]
    fn fortigate_panos_pfsense_read_only_allow_and_deny_matrix() {
        let guard = preset_only_guard("fortios_panos");
        for command in [
            "get system status",
            "get system interface physical",
            "diagnose sys top-summary",
            "diagnose sys session stat",
            "diagnose sys session list",
            "diagnose hardware deviceinfo",
            "diagnose vpn ike list",
            "diagnose vpn tunnel list",
            "diagnose netlink interface list",
            "diagnose ip route list",
            "show system status",
            "show router bgp summary",
            "show firewall policy",
            "show config running",
            "show interface all",
            "show routing route",
            "pfctl -s rules",
            "pfctl -sr",
            "pfctl -ss",
            "pfctl -si",
            "set cli pager off",
        ] {
            assert!(
                guard.check_command(command).is_ok(),
                "{command:?} must be allowed: {:?}",
                guard.check_command(command)
            );
        }

        for command in [
            "diagnose debug enable",
            "diagnose sys kill 123",
            "execute ping 1.1.1.1",
            "execute reboot",
            "config system global",
            "configure",
            "edit 1",
            "set system hostname evil",
            "unset system hostname",
            "delete firewall policy 1",
            "purge",
            "diagnose vpn tunnel flush",
            "pfctl -f rules.conf",
            "pfctl -F rules",
            "show system status; config system global",
        ] {
            assert!(
                guard.check_command(command).is_err(),
                "{command:?} must be blocked"
            );
        }
    }

    #[test]
    fn network_read_only_blocks_find_pipe_code_exec_and_hardened_linux_flags() {
        let guard = SshCommandGuard::new(SshMode::NetworkReadOnly, Vec::new());
        for command in [
            "uname | find /tmp -maxdepth 0 -exec id +",
            "uname | find /tmp -delete",
            "uname | find /tmp -fprint /tmp/out",
            "ps aux | find / -ok rm {} +",
            "show version | include 'quoted'",
            "show version | include \"quoted\"",
            "show version | include \\escaped",
            "ip -s -b /tmp/batch",
            "ip -br -netns ns1 link set eth0 down",
            "dmesg -C",
            "dmesg -D",
            "dmesg --console-off",
            "dmesg --console-level=1",
            "iptables -L -N evilchain",
            "iptables -L -E old new",
        ] {
            assert!(
                guard.check_command(command).is_err(),
                "{command:?} must be blocked in NetworkReadOnly"
            );
        }
        // Safe network-device `| find <pattern>` remains allowed.
        assert!(guard.check_command("show version | find uptime").is_ok());
    }

    #[test]
    fn read_only_blocks_wrapper_sed_find_and_mutating_os_bypasses() {
        let guard = SshCommandGuard::new(SshMode::ReadOnly, Vec::new());
        for command in [
            "timeout 5 rm -rf /tmp/x",
            "stdbuf -oL rm -rf /tmp/x",
            "setsid rm -rf /tmp/x",
            "strace -o /tmp/t rm -rf /tmp/x",
            "ionice -c 3 rm -rf /tmp/x",
            "pkexec rm -rf /tmp/x",
            "runuser -u root -- rm -rf /tmp/x",
            "su - root",
            "sed --in-place 's/a/b/' /etc/hosts",
            "sed --in-place=.bak 's/a/b/' /etc/hosts",
            "sed -ni 's/a/b/' /etc/hosts",
            "find /tmp -delete",
            "find /tmp -exec rm -rf {} +",
            "find /tmp -execdir sh -c id +",
            "mv /etc/hosts /tmp/x",
            "truncate -s 0 /var/log/syslog",
            "kill -9 1",
            "pkill sshd",
            "crontab -r",
            "systemctl start evil",
            "systemctl reload sshd",
            "systemctl enable evil",
        ] {
            assert!(
                guard.check_command(command).is_err(),
                "{command:?} must be blocked in ReadOnly"
            );
        }
        // Read-only find and sed without in-place remain allowed.
        assert!(guard.check_command("find /var/log -name '*.log'").is_ok());
        assert!(guard.check_command("sed -n '1,10p' /etc/hosts").is_ok());
    }

    #[test]
    fn independent_review_remediations_block_wrapper_case_variable_and_option_bypasses() {
        let ro = SshCommandGuard::new(SshMode::ReadOnly, Vec::new());
        for cmd in [
            "a=rm; $a -rf /",
            "export CMD=rm",
            "sudo -C 3 rm -rf /tmp/x",
            "env -C /tmp rm -rf /tmp/x",
            "sudo -s",
            "sudo -i",
            "sudo --shell",
            "doas -s",
            "env -S 'rm -rf /'",
            "runuser -u root",
            "pkexec",
        ] {
            assert!(
                ro.check_command(cmd).is_err(),
                "{cmd:?} must be blocked in ReadOnly"
            );
        }

        let net = SshCommandGuard::new(SshMode::NetworkReadOnly, Vec::new());
        for cmd in [
            "iptables -L -vN evil",
            "iptables --new-chain=evil",
            "dmesg --read-c",
            "dmesg --clea",
            "dmesg --console-of",
            "ethtool -seth0 speed 100",
            "ethtool --change=eth0 speed 100",
        ] {
            assert!(
                net.check_command(cmd).is_err(),
                "{cmd:?} must be blocked in NetworkReadOnly"
            );
        }

        let deny = SshCommandGuard::new(SshMode::Full, vec!["rm -rf".to_owned()]);
        assert!(deny.check_command("rm\t-rf /").is_err());
        assert!(deny.check_command("rm   -rf /").is_err());

        assert!(SshCommandGuard::is_operational_non_config_prompt("Switch#"));
        assert!(SshCommandGuard::is_operational_non_config_prompt(
            "<Huawei>"
        ));
        assert!(SshCommandGuard::is_operational_non_config_prompt(
            "user@router>"
        ));
        assert!(!SshCommandGuard::is_operational_non_config_prompt(
            "--More--"
        ));
        assert!(!SshCommandGuard::is_operational_non_config_prompt(
            "user@router#"
        ));
        assert!(!SshCommandGuard::is_operational_non_config_prompt(
            "Switch(config)#"
        ));
    }
}
