/**
 * Stateful in-memory stand-in for the Rust `AppState` behind `ipc.rs`.
 *
 * The browser preview (plain Vite, headless Chromium) uses this module so every
 * navigator action, modal, launch, Git operation, theme switch and settings
 * toggle behaves live without a Tauri runtime. It intentionally mirrors the
 * same DTOs and command names; nothing here is shipped in the desktop binary's
 * IPC path.
 */

import type {
  AiExecutionPolicyId,
  AiProviderStatusDto,
  AiTerminalSettingsBundleDto,
  AiTerminalSettingsDto,
  ApplyBulkSshProbeItemInput,
  BuiltinFilterRuleDto,
  AppSnapshot,
  BulkSshProbePlanDto,
  BulkSshProbeResultDto,
  BindingDto,
  CommitDto,
  DeviceProfileId,
  ExternalUpdateStatusDto,
  ConnectionDto,
  DiscoveredDto,
  DnsLookupResultDto,
  FolderDto,
  GitAuthSnapshot,
  GitRemoteTestResult,
  GitScopeId,
  GitSyncModeId,
  IdentityDto,
  InstallInfoDto,
  IdentitiesDto,
  InspectorDto,
  LaunchSerialPortInput,
  LogLayoutId,
  LogReadPageDto,
  LogSearchMatchDto,
  ManifestSignatureStatusDto,
  McpSettingsDto,
  NoticeDto,
  PackageManagerUpgradeDto,
  NotificationItem,
  PingSampleDto,
  PasswordManagerDto,
  ProtocolFilterId,
  ProtocolId,
  ProvidersDto,
  SaveConnectionInput,
  SaveIdentityInput,
  SaveSerialPortToVaultInput,
  SecretCatalogItemDto,
  SerialConfigDto,
  SerialPortDto,
  SessionDto,
  SettingsDto,
  SshTunnelDto,
  SettingsPatchInput,
  TcpCheckResultDto,
  TagDto,
  TerminalEventDto,
  TerminalSessionInfoDto,
  ThemePaletteDto,
  ThemePresetDto,
  ToneId,
  TourStepDto,
  TracerouteHopDto,
  TracerouteResultDto,
  UpdateChannelId,
  UpdateCheckDto,
  VaultDto,
  VaultFolderTreeDto,
  VaultRecipientDto,
} from './types'

// ---------------------------------------------------------------------------
// Static catalogs
// ---------------------------------------------------------------------------

const VAULTS_ROOT = '/home/alice/.local/share/pylora/vaults'
const LOG_ROOT = '/home/alice/.local/state/pylora/logs'

const FONT_FAMILIES = [
  'JetBrains Mono',
  'Inter',
  'Fira Code',
  'Cascadia Code',
  'SF Mono',
  'Ubuntu Mono',
]

const AVAILABLE_TERMINALS = [
  { id: 'ghostty', label: 'Ghostty' },
  { id: 'wezterm', label: 'WezTerm' },
  { id: 'kitty', label: 'Kitty' },
  { id: 'alacritty', label: 'Alacritty' },
  { id: 'foot', label: 'Foot' },
]

const SERIAL_PORTS: SerialPortDto[] = [
  {
    device: '/dev/ttyUSB0',
    label: 'FTDI FT232R USB UART',
    isActive: true,
    isUsb: true,
    manufacturer: 'FTDI',
    product: 'FT232R USB UART',
    detectedBaudRate: 115200,
    detectedDataBits: 8,
    detectedParity: 'none',
    detectedStopBits: 1,
  },
  {
    device: '/dev/ttyACM0',
    label: 'Arduino Uno',
    isActive: true,
    isUsb: true,
    manufacturer: 'Arduino LLC',
    product: 'Arduino Uno',
    detectedBaudRate: 9600,
    detectedDataBits: 8,
    detectedParity: 'none',
    detectedStopBits: 1,
  },
  {
    device: '/dev/ttyUSB1',
    label: 'Prolific PL2303 Serial',
    isActive: true,
    isUsb: true,
    manufacturer: 'Prolific Technology Inc.',
    product: 'PL2303 Serial Port',
    detectedBaudRate: 57600,
    detectedDataBits: 8,
    detectedParity: 'even',
    detectedStopBits: 1,
  },
  {
    device: '/dev/ttyS0',
    label: 'Built-in serial port (COM1)',
    isActive: false,
    isUsb: false,
    manufacturer: null,
    product: null,
    detectedBaudRate: null,
    detectedDataBits: null,
    detectedParity: null,
    detectedStopBits: null,
  },
  {
    device: '/dev/ttyS1',
    label: 'Built-in serial port (COM2)',
    isActive: false,
    isUsb: false,
    manufacturer: null,
    product: null,
    detectedBaudRate: null,
    detectedDataBits: null,
    detectedParity: null,
    detectedStopBits: null,
  },
]

const PASSWORD_MANAGERS: PasswordManagerDto[] = [
  { id: 'auto', label: 'Auto' },
  { id: 'keychain', label: 'OS Keychain' },
  { id: 'one-password', label: '1Password' },
  { id: 'bitwarden', label: 'Bitwarden' },
  { id: 'keepassxc', label: 'KeePassXC' },
  { id: 'pass', label: 'pass' },
  { id: 'keeper', label: 'Keeper' },
  { id: 'proton-pass', label: 'Proton Pass' },
  { id: 'dashlane', label: 'Dashlane' },
  { id: 'doppler', label: 'Doppler' },
  { id: 'infisical', label: 'Infisical' },
]

const MOCK_INSTALL_INFO: InstallInfoDto = {
  installMode: 'in-app',
  source: 'appimage',
  label: 'AppImage',
  packageName: null,
  upgradeCommand: null,
  canRunUpgrade: false,
  upgradeNote: null,
}

const MOCK_BUILTIN_FILTERS: BuiltinFilterRuleDto[] = [
  {
    id: "cisco_arista.show_prefix",
    preset: "cisco_arista",
    vendor_label: "Cisco IOS / NX-OS / Arista EOS",
    pattern: "show ",
    kind: 'allow-command',
    description: "Show commands with arguments (show running-config, show ip int brief, ...)",
  },
  {
    id: "cisco_arista.show",
    preset: "cisco_arista",
    vendor_label: "Cisco IOS / NX-OS / Arista EOS",
    pattern: "show",
    kind: 'allow-command',
    description: "Bare show command",
  },
  {
    id: "cisco_arista.ping",
    preset: "cisco_arista",
    vendor_label: "Cisco IOS / NX-OS / Arista EOS",
    pattern: "ping ",
    kind: 'allow-command',
    description: "Ping target",
  },
  {
    id: "cisco_arista.traceroute",
    preset: "cisco_arista",
    vendor_label: "Cisco IOS / NX-OS / Arista EOS",
    pattern: "traceroute ",
    kind: 'allow-command',
    description: "Traceroute target",
  },
  {
    id: "cisco_arista.terminal_length_0",
    preset: "cisco_arista",
    vendor_label: "Cisco IOS / NX-OS / Arista EOS",
    pattern: "terminal length 0",
    kind: 'allow-command',
    description: "Disable paging for the current session",
  },
  {
    id: "cisco_arista.terminal_width",
    preset: "cisco_arista",
    vendor_label: "Cisco IOS / NX-OS / Arista EOS",
    pattern: "terminal width ",
    kind: 'allow-command',
    description: "Set terminal width for the current session",
  },
  {
    id: "cisco_arista.dir",
    preset: "cisco_arista",
    vendor_label: "Cisco IOS / NX-OS / Arista EOS",
    pattern: "dir",
    kind: 'allow-command',
    description: "List files in the current directory",
  },
  {
    id: "cisco_arista.dir_prefix",
    preset: "cisco_arista",
    vendor_label: "Cisco IOS / NX-OS / Arista EOS",
    pattern: "dir ",
    kind: 'allow-command',
    description: "List files with a path argument",
  },
  {
    id: "cisco_arista.where",
    preset: "cisco_arista",
    vendor_label: "Cisco IOS / NX-OS / Arista EOS",
    pattern: "where",
    kind: 'allow-command',
    description: "Show current connection context",
  },
  {
    id: "cisco_arista.who",
    preset: "cisco_arista",
    vendor_label: "Cisco IOS / NX-OS / Arista EOS",
    pattern: "who",
    kind: 'allow-command',
    description: "Show logged-in users",
  },
  {
    id: "cisco_arista.exit",
    preset: "cisco_arista",
    vendor_label: "Cisco IOS / NX-OS / Arista EOS",
    pattern: "exit",
    kind: 'allow-command',
    description: "Exit the current CLI context",
  },
  {
    id: "cisco_arista.quit",
    preset: "cisco_arista",
    vendor_label: "Cisco IOS / NX-OS / Arista EOS",
    pattern: "quit",
    kind: 'allow-command',
    description: "Quit the current CLI context",
  },
  {
    id: "cisco_arista.logout",
    preset: "cisco_arista",
    vendor_label: "Cisco IOS / NX-OS / Arista EOS",
    pattern: "logout",
    kind: 'allow-command',
    description: "Log out of the device",
  },
  {
    id: "huawei_h3c.display",
    preset: "huawei_h3c",
    vendor_label: "Huawei VRP / H3C Comware",
    pattern: "display ",
    kind: 'allow-command',
    description: "Display inspection commands with arguments",
  },
  {
    id: "huawei_h3c.screen_length_0",
    preset: "huawei_h3c",
    vendor_label: "Huawei VRP / H3C Comware",
    pattern: "screen-length 0 temporary",
    kind: 'allow-command',
    description: "Disable paging for the current session",
  },
  {
    id: "huawei_h3c.tracert",
    preset: "huawei_h3c",
    vendor_label: "Huawei VRP / H3C Comware",
    pattern: "tracert ",
    kind: 'allow-command',
    description: "Traceroute target",
  },
  {
    id: "juniper_junos.set_cli_screen_length",
    preset: "juniper_junos",
    vendor_label: "Juniper JunOS",
    pattern: "set cli screen-length 0",
    kind: 'allow-command',
    description: "Exact: disable screen paging without allowing arbitrary 'set' commands",
  },
  {
    id: "mikrotik_routeros.print",
    preset: "mikrotik_routeros",
    vendor_label: "MikroTik RouterOS",
    pattern: "print",
    kind: 'allow-command',
    description: "Print current menu",
  },
  {
    id: "mikrotik_routeros.export",
    preset: "mikrotik_routeros",
    vendor_label: "MikroTik RouterOS",
    pattern: "/export",
    kind: 'allow-command',
    description: "Export configuration",
  },
  {
    id: "mikrotik_routeros.system_resource_print",
    preset: "mikrotik_routeros",
    vendor_label: "MikroTik RouterOS",
    pattern: "/system resource print",
    kind: 'allow-command',
    description: "Show system resource usage",
  },
  {
    id: "mikrotik_routeros.interface_print",
    preset: "mikrotik_routeros",
    vendor_label: "MikroTik RouterOS",
    pattern: "/interface print",
    kind: 'allow-command',
    description: "Show interfaces",
  },
  {
    id: "mikrotik_routeros.ip_address_print",
    preset: "mikrotik_routeros",
    vendor_label: "MikroTik RouterOS",
    pattern: "/ip address print",
    kind: 'allow-command',
    description: "Show IP addresses",
  },
  {
    id: "mikrotik_routeros.ip_route_print",
    preset: "mikrotik_routeros",
    vendor_label: "MikroTik RouterOS",
    pattern: "/ip route print",
    kind: 'allow-command',
    description: "Show IP routes",
  },
  {
    id: "mikrotik_routeros.tool_traceroute",
    preset: "mikrotik_routeros",
    vendor_label: "MikroTik RouterOS",
    pattern: "/tool traceroute ",
    kind: 'allow-command',
    description: "Traceroute target",
  },
  {
    id: "fortios_panos.get",
    preset: "fortios_panos",
    vendor_label: "FortiOS / Palo Alto PAN-OS",
    pattern: "get ",
    kind: 'allow-command',
    description: "Get operational status",
  },
  {
    id: "fortios_panos.diagnose_sys",
    preset: "fortios_panos",
    vendor_label: "FortiOS / Palo Alto PAN-OS",
    pattern: "diagnose sys ",
    kind: 'allow-command',
    description: "Safe diagnose sys inspection",
  },
  {
    id: "fortios_panos.diagnose_netlink",
    preset: "fortios_panos",
    vendor_label: "FortiOS / Palo Alto PAN-OS",
    pattern: "diagnose netlink ",
    kind: 'allow-command',
    description: "Safe diagnose netlink inspection",
  },
  {
    id: "fortios_panos.diagnose_hardware",
    preset: "fortios_panos",
    vendor_label: "FortiOS / Palo Alto PAN-OS",
    pattern: "diagnose hardware ",
    kind: 'allow-command',
    description: "Safe diagnose hardware inspection",
  },
  {
    id: "fortios_panos.set_cli_pager_off",
    preset: "fortios_panos",
    vendor_label: "FortiOS / Palo Alto PAN-OS",
    pattern: "set cli pager off",
    kind: 'allow-command',
    description: "Exact: disable CLI pager without allowing arbitrary 'set' commands",
  },
  {
    id: "network_pipes.include",
    preset: "network_pipes",
    vendor_label: "Safe Network Pipe Filters",
    pattern: "include",
    kind: 'allow-pipe',
    description: "Include matching output lines",
  },
  {
    id: "network_pipes.exclude",
    preset: "network_pipes",
    vendor_label: "Safe Network Pipe Filters",
    pattern: "exclude",
    kind: 'allow-pipe',
    description: "Exclude matching output lines",
  },
  {
    id: "network_pipes.begin",
    preset: "network_pipes",
    vendor_label: "Safe Network Pipe Filters",
    pattern: "begin",
    kind: 'allow-pipe',
    description: "Begin output at match",
  },
  {
    id: "network_pipes.section",
    preset: "network_pipes",
    vendor_label: "Safe Network Pipe Filters",
    pattern: "section",
    kind: 'allow-pipe',
    description: "Show matching section",
  },
  {
    id: "network_pipes.count",
    preset: "network_pipes",
    vendor_label: "Safe Network Pipe Filters",
    pattern: "count",
    kind: 'allow-pipe',
    description: "Count matching lines",
  },
  {
    id: "network_pipes.match",
    preset: "network_pipes",
    vendor_label: "Safe Network Pipe Filters",
    pattern: "match",
    kind: 'allow-pipe',
    description: "Match lines (JunOS)",
  },
  {
    id: "network_pipes.except",
    preset: "network_pipes",
    vendor_label: "Safe Network Pipe Filters",
    pattern: "except",
    kind: 'allow-pipe',
    description: "Exclude lines (JunOS)",
  },
  {
    id: "network_pipes.find",
    preset: "network_pipes",
    vendor_label: "Safe Network Pipe Filters",
    pattern: "find",
    kind: 'allow-pipe',
    description: "Find output lines",
  },
  {
    id: "network_pipes.nomore",
    preset: "network_pipes",
    vendor_label: "Safe Network Pipe Filters",
    pattern: "nomore",
    kind: 'allow-pipe',
    description: "Disable paging",
  },
  {
    id: "network_pipes.no_more",
    preset: "network_pipes",
    vendor_label: "Safe Network Pipe Filters",
    pattern: "no-more",
    kind: 'allow-pipe',
    description: "Disable paging (JunOS)",
  },
  {
    id: "network_pipes.json",
    preset: "network_pipes",
    vendor_label: "Safe Network Pipe Filters",
    pattern: "json",
    kind: 'allow-pipe',
    description: "Render output as JSON",
  },
  {
    id: "network_pipes.xml",
    preset: "network_pipes",
    vendor_label: "Safe Network Pipe Filters",
    pattern: "xml",
    kind: 'allow-pipe',
    description: "Render output as XML",
  },
]

const TOUR_STEPS: TourStepDto[] = [
  {
    title: 'Git-Backed Encrypted Vaults',
    body: 'Personal and shared vaults are real Git repositories, so every connection change has history, branches and pull-request review. Each connection is one readable file, and with encryption at rest enabled every file is encrypted on its own while staying diff-friendly when left unencrypted.',
  },
  {
    title: 'Local Overrides & No Plaintext Secrets',
    body: 'Shared vaults never carry your secrets. Personal usernames, keys and per-connection overrides live only on this machine with owner-only permissions and are never pushed. Passwords and keys stay in a password manager, the OS Keychain or SSH Agent and are referenced as op://, keychain:// or ssh-agent:// — nothing plaintext in Git, nothing on the command line.',
  },
  {
    title: 'Discovered Hosts & SSH Security Review',
    body: 'Hosts already configured in ~/.ssh/config appear under Discovered (SSH) with one-click Import to Vault and Launch. SSH security checks flag weak or outdated server algorithms before you connect, while the detailed review stays inside its own dialog.',
  },
  {
    title: 'External Terminal & Native Client Handoff',
    body: 'SSH sessions open in your own terminal — Ghostty, WezTerm, Kitty, Alacritty, Foot, Windows Terminal, macOS Terminal, GNOME Terminal or Konsole — while RDP, VNC and Serial hand off to FreeRDP, mstsc, Remmina, TigerVNC or your serial client. Need guided troubleshooting? Open any local shell or SSH host in the optional built-in AI-Assisted Terminal with Autofill and Approve & Run.',
  },
  {
    title: 'Live Session Logging & Git History',
    body: 'While a logged session is open, the raw terminal output is captured live to .raw and rendered into a readable .log, with an optional .cast replay — secrets redacted automatically. Logs stay private outside every vault, and the Git inspector tab shows commits and working-tree status.',
  },
]

function palette(
  canvas: string,
  panel: string,
  surface: string,
  border: string,
  text: string,
  muted: string,
  accent: string,
  green: string,
  amber: string,
  red: string,
): ThemePaletteDto {
  return { canvas, panel, surface, border, text, muted, accent, green, amber, red }
}

/** The 12 bundled themes, copied from `crates/pylora-gui/src/theme.rs`. */
const PRESETS: ThemePresetDto[] = [
  {
    id: 'pylora-dark',
    label: 'Pylora Dark',
    palette: palette('#0d1117', '#161b22', '#1f2630', '#2b333f', '#e6edf3', '#8b949e', '#58a6ff', '#3fb950', '#d29922', '#f85149'),
  },
  {
    id: 'catppuccin-mocha',
    label: 'Catppuccin Mocha',
    palette: palette('#1e1e2e', '#181825', '#313244', '#45475a', '#cdd6f4', '#a6adc8', '#89b4fa', '#a6e3a1', '#f9e2af', '#f38ba8'),
  },
  {
    id: 'catppuccin-latte',
    label: 'Catppuccin Latte',
    palette: palette('#eff1f5', '#e6e9ef', '#ccd0da', '#bcc0cc', '#4c4f69', '#6c6f85', '#1e66f5', '#40a02b', '#df8e1d', '#d20f39'),
  },
  {
    id: 'tokyo-night',
    label: 'Tokyo Night',
    palette: palette('#1a1b26', '#16161e', '#292e42', '#3b4261', '#c0caf5', '#737aa2', '#7aa2f7', '#9ece6a', '#e0af68', '#f7768e'),
  },
  {
    id: 'dracula',
    label: 'Dracula',
    palette: palette('#282a36', '#21222c', '#44475a', '#6272a4', '#f8f8f2', '#6272a4', '#8be9fd', '#50fa7b', '#f1fa8c', '#ff5555'),
  },
  {
    id: 'nord',
    label: 'Nord',
    palette: palette('#2e3440', '#3b4252', '#434c5e', '#4c566a', '#d8dee9', '#81a1c1', '#88c0d0', '#a3be8c', '#ebcb8b', '#bf616a'),
  },
  {
    id: 'gruvbox-dark',
    label: 'Gruvbox Dark',
    palette: palette('#282828', '#1d2021', '#3c3836', '#504945', '#ebdbb2', '#a89984', '#83a598', '#b8bb26', '#fabd2f', '#fb4934'),
  },
  {
    id: 'one-dark',
    label: 'One Dark',
    palette: palette('#282c34', '#21252b', '#3e4451', '#4b5263', '#abb2bf', '#5c6370', '#61afef', '#98c379', '#e5c07b', '#e06c75'),
  },
  {
    id: 'solarized-dark',
    label: 'Solarized Dark',
    palette: palette('#002b36', '#073642', '#0d424f', '#586e75', '#93a1a1', '#657b83', '#268bd2', '#859900', '#b58900', '#dc322f'),
  },
  {
    id: 'kanagawa',
    label: 'Kanagawa',
    palette: palette('#1f1f28', '#16161d', '#2a2a37', '#54546d', '#dcd7ba', '#727169', '#7e9cd8', '#76946a', '#c0a36e', '#c34343'),
  },
  {
    id: 'rose-pine',
    label: 'Rose Pine',
    palette: palette('#191724', '#1f1d2e', '#26233a', '#403d52', '#e0def4', '#6e6a86', '#c4a7e7', '#9ccfd8', '#f6c177', '#eb6f92'),
  },
  {
    id: 'git-hub-light',
    label: 'GitHub Light',
    palette: palette('#ffffff', '#f6f8fa', '#eaeef2', '#d0d7de', '#1f2328', '#656d76', '#0969da', '#1a7f37', '#9a6700', '#cf222e'),
  },
]

const DEFAULT_THEME = 'pylora-dark'

// ---------------------------------------------------------------------------
// Internal models
// ---------------------------------------------------------------------------

interface FolderRow {
  id: string
  name: string
  parentId: string | null
  sortOrder: number
  defaults: Record<string, string>
}

interface ConnRow {
  id: string
  name: string
  protocol: ProtocolId
  host: string
  port: number
  username: string | null
  folderId: string | null
  tags: string[]
  authMethod: string | null
  identityId: string | null
  secretRef: string | null
  jumpHost: string | null
  identityFile: string | null
  loggingEnabled: boolean
  extra: Record<string, string>
  serialConfig?: SerialConfigDto | null
  rdpClient?: string | null
  proxyCommand?: string | null
  initScript?: string | null
  sshTunnels?: SshTunnelDto[]
}

interface IdentityRow {
  id: string
  name: string
  authMethod: string
  shareBindings: boolean
  username: string
  secretRef: string
  identityFile: string
}

interface Overlay {
  vaultVars: Record<string, string>
  folderVars: Record<string, Record<string, string>>
  tagVars: Record<string, Record<string, string>>
  connectionOverrides: Record<string, Record<string, string>>
  /** Vault identity id -> linked personal identity id. */
  identityOverrides: Record<string, string>
}

interface GitCommitRow {
  hash: string
  author: string
  timestamp: string
  subject: string
  affected: string[]
  diff: string[]
}

interface GitState {
  remote: string
  commits: GitCommitRow[]
  status: string[]
  inspectedHash: string | null
}

interface SessionRow {
  id: string
  connectionName: string
  startedAt: number | null
  durationMs: number | null
  exitCode: number | null
  logPath: string | null
  rawPath: string | null
  castPath: string | null
  sizeBytes: number
}

interface VaultState {
  id: string
  name: string
  root: string
  branch: string
  encrypted: boolean
  locked: boolean
  gitSyncMode: GitSyncModeId
  gitAutoPullMins: number
  gitAuth: GitAuthSnapshot
  /** Whether the vault passphrase is cached in the OS keychain. */
  keychainPassphrase: boolean
  folders: FolderRow[]
  connections: ConnRow[]
  identities: IdentityRow[]
  overlay: Overlay
  git: GitState
  gitStatusScope: GitScopeId
  sessions: SessionRow[]
  logDir: string
  recipients: VaultRecipientDto[]
  manifestSignature: ManifestSignatureStatusDto
}

interface ProviderRow {
  id: string
  name: string
  label: string
  scheme: string
  tone: ToneId
  detail: string
}

interface MockDb {
  vaults: VaultState[]
  activeIndex: number
  discovered: DiscoveredRow[]
  protocolFilter: ProtocolFilterId
  folderFilter: string | null
  tagFilters: Set<string>
  searchQuery: string
  showDiscovered: boolean
  selectedConnectionId: string | null
  selectedDiscoveredId: string | null
  collapsedFolders: Set<string>
  collapsedVaults: Set<string>
  /** Locally approved `<vaultId>:<secretRef>@<host>` secret-host pairs. */
  approvedSecretHosts: Set<string>
  probingConnectionId: string | null
  notice: NoticeDto
  notifications: NotificationItem[]
  providers: ProviderRow[]
  // Settings
  themePreset: string
  fontFamily: string | null
  fontSize: number
  customBg: string | null
  customText: string | null
  preferredTerminal: string | null
  logLayout: LogLayoutId
  recordCast: boolean
  defaultLogging: boolean
  storeRaw: boolean
  storeClean: boolean
  filenameTemplate: string
  redactSecrets: boolean
  passwordManager: string
  gitSyncMode: GitSyncModeId
  gitAutoPullMins: number
  autoLockMins: number
  locale: string
  appVersion: string
  autoCheckUpdates: boolean
  notifyUpdateFailures: boolean
  updateDelayHours: number
  updateChannel: UpdateChannelId
  skippedUpdateVersion: string | null
  sshKeepaliveIntervalSecs: number
  ptyAntiIdleEnabled: boolean
  keepaliveMaxIdleMins: number
  mcpSettings: McpSettingsDto
  tour: { open: boolean; step: number }
}

interface DiscoveredRow {
  id: string
  name: string
  host: string
  port: number
  username: string | null
  source: string
}

// ---------------------------------------------------------------------------
// Seed data
// ---------------------------------------------------------------------------

const FOLDER_PROD = 'ace00000-0000-0000-0000-000000000010'
const FOLDER_STAGING = 'ace00000-0000-0000-0000-000000000011'
const FOLDER_LAB = 'ace00000-0000-0000-0000-000000000012'
const FOLDER_BASTIONS = 'ace00000-0000-0000-0000-000000000013'
const FOLDER_DATABASES = 'ace00000-0000-0000-0000-000000000014'
const FOLDER_SWITCHES = 'ace00000-0000-0000-0000-000000000015'

const CONN_BASTION = 'ace00000-0000-0000-0000-000000000101'
const CONN_DATABASE = 'ace00000-0000-0000-0000-000000000102'
const CONN_WIN_JUMP = 'ace00000-0000-0000-0000-000000000103'
const CONN_STAGING_WEB = 'ace00000-0000-0000-0000-000000000104'
const CONN_STAGING_GRAFANA = 'ace00000-0000-0000-0000-000000000105'
const CONN_LAB_SERIAL = 'ace00000-0000-0000-0000-000000000106'
const CONN_METRICS = 'ace00000-0000-0000-0000-000000000107'

const IDENTITY_PROD_DEPLOY = '1de00000-0000-0000-0000-000000000001'
const IDENTITY_DB_DBA = '1de00000-0000-0000-0000-000000000002'
const IDENTITY_PROD_YUBIKEY = '1de00000-0000-0000-0000-000000000003'
const IDENTITY_ALICE_LAPTOP = '1de00000-0000-0000-0000-000000000011'
const IDENTITY_ALICE_YUBIKEY = '1de00000-0000-0000-0000-000000000012'

let personalIdentities: IdentityRow[] = [
  {
    id: IDENTITY_ALICE_LAPTOP,
    name: 'alice-laptop',
    authMethod: 'ssh-key',
    shareBindings: true,
    username: 'alice',
    secretRef: '',
    identityFile: '~/.ssh/id_ed25519',
  },
  {
    id: IDENTITY_ALICE_YUBIKEY,
    name: 'yubikey-5c',
    authMethod: 'ssh-agent',
    shareBindings: true,
    username: 'alice',
    secretRef: 'ssh-agent://alice-yubikey',
    identityFile: '',
  },
]

function acmeFolders(): FolderRow[] {
  return [
    { id: FOLDER_PROD, name: 'Production', parentId: null, sortOrder: 0, defaults: { user: 'deploy' } },
    { id: FOLDER_BASTIONS, name: 'Bastions', parentId: FOLDER_PROD, sortOrder: 0, defaults: {} },
    { id: FOLDER_DATABASES, name: 'Databases', parentId: FOLDER_PROD, sortOrder: 1, defaults: {} },
    { id: FOLDER_STAGING, name: 'Staging', parentId: null, sortOrder: 1, defaults: {} },
    { id: FOLDER_LAB, name: 'Lab', parentId: null, sortOrder: 2, defaults: {} },
    { id: FOLDER_SWITCHES, name: 'Switches', parentId: FOLDER_LAB, sortOrder: 0, defaults: {} },
  ]
}

function acmeConnections(): ConnRow[] {
  return [
    {
      id: CONN_BASTION,
      name: 'prod-bastion-1',
      protocol: 'ssh',
      host: 'bastion1.acme.internal',
      port: 22,
      username: '{{ user }}',
      folderId: FOLDER_BASTIONS,
      tags: ['prod', 'bastion'],
      authMethod: null,
      identityId: IDENTITY_PROD_DEPLOY,
      secretRef: 'op://acme-infra/prod-bastion/ssh',
      jumpHost: null,
      identityFile: null,
      loggingEnabled: true,
      extra: {},
      sshTunnels: [
        {
          kind: 'dynamic',
          bindAddress: '127.0.0.1',
          bindPort: 1080,
          targetHost: null,
          targetPort: null,
          label: 'SOCKS proxy for internal tools',
        },
      ],
    },
    {
      id: CONN_DATABASE,
      name: 'prod-db-primary',
      protocol: 'ssh',
      host: 'db1.prod.acme.internal',
      port: 22,
      username: '{{ user }}',
      folderId: FOLDER_DATABASES,
      tags: ['prod', 'db'],
      authMethod: null,
      identityId: IDENTITY_DB_DBA,
      secretRef: 'ssh-agent://pylora/prod-db',
      jumpHost: null,
      identityFile: null,
      loggingEnabled: true,
      extra: {},
      sshTunnels: [
        {
          kind: 'local',
          bindAddress: '127.0.0.1',
          bindPort: 5432,
          targetHost: 'db1.prod.acme.internal',
          targetPort: 5432,
          label: 'PostgreSQL primary',
        },
        {
          kind: 'remote',
          bindAddress: '127.0.0.1',
          bindPort: 9090,
          targetHost: 'metrics.acme.internal',
          targetPort: 3000,
          label: 'Metrics scrape endpoint',
        },
      ],
    },
    {
      id: CONN_WIN_JUMP,
      name: 'prod-win-jump',
      protocol: 'rdp',
      host: 'win1.prod.acme.internal',
      port: 3389,
      username: '{{ user }}',
      folderId: FOLDER_PROD,
      tags: ['prod', 'windows'],
      authMethod: 'password',
      identityId: null,
      secretRef: 'op://acme-infra/prod-win-jump/password',
      jumpHost: null,
      identityFile: null,
      loggingEnabled: false,
      extra: {},
    },
    {
      id: CONN_STAGING_WEB,
      name: 'staging-web',
      protocol: 'ssh',
      host: 'web.staging.acme.internal',
      port: 22,
      username: '{{ user }}',
      folderId: FOLDER_STAGING,
      tags: ['staging'],
      authMethod: 'ssh-agent',
      identityId: null,
      secretRef: 'keychain://pylora/staging-web',
      jumpHost: null,
      identityFile: null,
      loggingEnabled: true,
      extra: {},
    },
    {
      id: CONN_STAGING_GRAFANA,
      name: 'staging-grafana',
      protocol: 'vnc',
      host: 'grafana.staging.acme.internal',
      port: 5900,
      username: null,
      folderId: FOLDER_STAGING,
      tags: ['staging', 'windows'],
      authMethod: 'password',
      identityId: null,
      secretRef: 'keychain://pylora/staging-grafana',
      jumpHost: null,
      identityFile: null,
      loggingEnabled: false,
      extra: {},
    },
    {
      id: CONN_LAB_SERIAL,
      name: 'lab-serial-01',
      protocol: 'ssh',
      host: '10.0.9.14',
      port: 22,
      username: '{{ user }}',
      folderId: FOLDER_SWITCHES,
      tags: ['lab', 'bastion'],
      authMethod: 'ssh-key',
      identityId: null,
      secretRef: 'ssh-agent://pylora/lab-serial',
      jumpHost: 'bastion1.acme.internal',
      identityFile: '~/.ssh/id_ed25519_lab',
      loggingEnabled: true,
      extra: { ssh_security_tier: 'Legacy' },
    },
    {
      id: CONN_METRICS,
      name: 'prod-metrics',
      protocol: 'ssh',
      host: 'metrics.prod.acme.internal',
      port: 22,
      username: '{{ user }}',
      folderId: FOLDER_DATABASES,
      tags: ['prod', 'db'],
      authMethod: 'ssh-key',
      identityId: IDENTITY_PROD_YUBIKEY,
      secretRef: 'op://acme-infra/prod-metrics/ssh',
      jumpHost: 'db1.prod.acme.internal',
      identityFile: '~/.ssh/id_ed25519_metrics',
      loggingEnabled: true,
      extra: { ssh_security_tier: 'PostQuantum' },
    },
  ]
}

function acmeIdentities(): IdentityRow[] {
  return [
    {
      id: IDENTITY_PROD_DEPLOY,
      name: 'prod-deploy-key',
      authMethod: 'ssh-key',
      shareBindings: true,
      username: 'deploy',
      secretRef: 'op://acme-infra/prod-deploy-key',
      identityFile: '~/.ssh/acme_prod',
    },
    {
      id: IDENTITY_DB_DBA,
      name: 'db-dba-key',
      authMethod: 'ssh-key',
      shareBindings: false,
      username: 'dba',
      secretRef: '',
      identityFile: '~/.ssh/dba_ed25519',
    },
    {
      id: IDENTITY_PROD_YUBIKEY,
      name: 'prod-yubikey',
      authMethod: 'ssh-agent',
      shareBindings: true,
      username: 'deploy',
      secretRef: 'ssh-agent://acme-prod',
      identityFile: '',
    },
  ]
}

function genericDiff(path: string, subject: string): string[] {
  return [
    `commit ${randomHash()}`,
    `Author: Alice Chen <alice@acme.dev>`,
    `Date:   ${new Date().toISOString()}`,
    '',
    `    ${subject}`,
    '',
    `diff --git a/${path} b/${path}`,
    `index 3c9f1a2..8de4b70 100644`,
    `--- a/${path}`,
    `+++ b/${path}`,
    '@@ -1,8 +1,9 @@',
    ' {',
    '   "kind": "connection",',
    '   "id": "ace00000-0000-0000-0000-000000000106",',
    '-  "updated_at": "2025-12-09T16:22:10Z",',
    '+  "updated_at": "2025-12-11T09:14:03Z",',
    '   "name": "lab-serial-01",',
    '   "protocol": "ssh",',
    '   "host": "10.0.9.14",',
  ]
}

function acmeGit(): GitState {
  return {
    remote: 'git@github.com:acme-infra/pylora-vault.git',
    status: ['M connections/ace00000-0000-0000-0000-000000000106.json'],
    inspectedHash: null,
    commits: [
      {
        hash: '4f8d2c19ab7e5d6032b8c4f6a1d9e0b3c5f7a2d8',
        author: 'Maya Ortiz',
        timestamp: '2025-12-11T09:12:44Z',
        subject: 'connections: rotate prod-db-primary key reference',
        affected: [CONN_DATABASE],
        diff: [
          'commit 4f8d2c19ab7e5d6032b8c4f6a1d9e0b3c5f7a2d8',
          'Author: Maya Ortiz <maya@acme.dev>',
          'Date:   Thu Dec 11 09:12:44 2025 +0000',
          '',
          '    connections: rotate prod-db-primary key reference',
          '',
          'diff --git a/connections/ace00000-0000-0000-0000-000000000102.json b/connections/ace00000-0000-0000-0000-000000000102.json',
          'index 6b1e9f2..c40a78d 100644',
          '--- a/connections/ace00000-0000-0000-0000-000000000102.json',
          '+++ b/connections/ace00000-0000-0000-0000-000000000102.json',
          '@@ -8,9 +8,9 @@',
          '   "name": "prod-db-primary",',
          '   "protocol": "ssh",',
          '   "host": "db1.prod.acme.internal",',
          '   "port": 22,',
          '-  "secret_ref": "keychain://pylora/prod-db-old",',
          '+  "secret_ref": "ssh-agent://pylora/prod-db",',
          '   "tags": ["prod", "db"],',
          '   "logging_enabled": true',
          ' }',
        ],
      },
      {
        hash: '9a2e7b4c1d8f3056a4c2e9d7b1f6c3a8e5d0b2f4',
        author: 'Alice Chen',
        timestamp: '2025-12-10T17:41:09Z',
        subject: 'identities: add prod-yubikey',
        affected: ['*'],
        diff: genericDiff('identities/1de00000-0000-0000-0000-000000000003.json', 'identities: add prod-yubikey'),
      },
      {
        hash: 'c7b3e0d5a9f14c628d5e7a0b3f8c2d6e9a1b4c7f',
        author: 'Alice Chen',
        timestamp: '2025-12-09T16:22:10Z',
        subject: 'folders: add Databases',
        affected: ['*'],
        diff: genericDiff('folders/ace00000-0000-0000-0000-000000000014.json', 'folders: add Databases'),
      },
      {
        hash: '2d8f5a1c9e3b7046f1a8c5d2b9e6f3a0c7d4b1e8',
        author: 'Maya Ortiz',
        timestamp: '2025-12-08T11:03:55Z',
        subject: 'connections: update prod-bastion-1',
        affected: [CONN_BASTION],
        diff: genericDiff('connections/ace00000-0000-0000-0000-000000000101.json', 'connections: update prod-bastion-1'),
      },
      {
        hash: '8e1b6c3a0f9d247b5c8e1a4d7f0b3c6e9a2d5b8f',
        author: 'Alice Chen',
        timestamp: '2025-12-06T08:15:31Z',
        subject: 'Initial vault import',
        affected: ['*'],
        diff: genericDiff('vault.json', 'Initial vault import'),
      },
    ],
  }
}

function acmeSessions(logDir: string): SessionRow[] {
  const session = (
    id: string,
    connectionName: string,
    startedAt: number,
    durationMs: number,
    exitCode: number | null,
    sizeBytes: number,
    cast: boolean,
  ): SessionRow => ({
    id,
    connectionName,
    startedAt,
    durationMs,
    exitCode,
    logPath: `${logDir}/2025/12/${id}.log`,
    rawPath: `${logDir}/2025/12/${id}.raw`,
    castPath: cast ? `${logDir}/2025/12/${id}.cast` : null,
    sizeBytes,
  })
  return [
    session('20251211_prod-bastion-1_bastion1.acme.internal_a1b2c3', 'prod-bastion-1', 1765444440, 1845000, 0, 48213, false),
    session('20251211_prod-db-primary_db1.prod.acme.internal_d4e5f6', 'prod-db-primary', 1765451100, 932000, 0, 20481, true),
    session('20251210_lab-serial-01_10.0.9.14_g7h8i9', 'lab-serial-01', 1765382400, 12400, 130, 5120, false),
    session('20251209_staging-web_web.staging.acme.internal_j1k2l3', 'staging-web', 1765299300, 64000, 255, 8300, false),
  ]
}

function personalVault(): VaultState {
  const id = 'ace00000-0000-0000-0000-000000000002'
  const logDir = `${LOG_ROOT}/${id}`
  return {
    id,
    name: 'personal',
    root: `${VAULTS_ROOT}/personal`,
    branch: 'main',
    encrypted: false,
    locked: false,
    gitSyncMode: 'instant',
    gitAutoPullMins: 5,
    gitAuth: { mode: 'system-default', identityFile: null, personalIdentityId: null, sshAgentRef: null },
    keychainPassphrase: false,
    folders: [
      { id: 'ace00000-0000-0000-0000-000000001001', name: 'Homelab', parentId: null, sortOrder: 0, defaults: {} },
      { id: 'ace00000-0000-0000-0000-000000001002', name: 'Cloud', parentId: null, sortOrder: 1, defaults: {} },
    ],
    connections: [
      {
        id: 'ace00000-0000-0000-0000-000000002001',
        name: 'homelab-nas',
        protocol: 'ssh',
        host: 'nas.home.arpa',
        port: 22,
        username: 'alice',
        folderId: 'ace00000-0000-0000-0000-000000001001',
        tags: ['home', 'nas'],
        authMethod: 'ssh-key',
        identityId: null,
        secretRef: 'keychain://homelab-nas',
        jumpHost: null,
        identityFile: '~/.ssh/home_ed25519',
        loggingEnabled: true,
        extra: {},
      },
      {
        id: 'ace00000-0000-0000-0000-000000002002',
        name: 'home-router',
        protocol: 'rdp',
        host: '192.168.1.1',
        port: 3389,
        username: 'admin',
        folderId: 'ace00000-0000-0000-0000-000000001001',
        tags: ['home', 'router'],
        authMethod: 'password',
        identityId: null,
        secretRef: 'keychain://home-router',
        jumpHost: null,
        identityFile: null,
        loggingEnabled: false,
        extra: {},
      },
      {
        id: 'ace00000-0000-0000-0000-000000002003',
        name: 'vps-edge',
        protocol: 'ssh',
        host: 'edge.example.net',
        port: 2222,
        username: 'alice',
        folderId: 'ace00000-0000-0000-0000-000000001002',
        tags: ['cloud'],
        authMethod: 'ssh-key',
        identityId: null,
        secretRef: 'ssh-agent://vps-edge',
        jumpHost: null,
        identityFile: '~/.ssh/id_ed25519',
        loggingEnabled: true,
        extra: {},
      },
    ],
    identities: [],
    overlay: {
      vaultVars: { user: 'alice' },
      folderVars: {},
      tagVars: {},
      connectionOverrides: {},
      identityOverrides: {},
    },
    gitStatusScope: 'selected-connection',
    git: {
      remote: 'git@github.com:alice/pylora-personal.git',
      status: [],
      inspectedHash: null,
      commits: [
        {
          hash: 'b6a1d9e4c7f2035a8d1e4b7c0f3a6d9e2b5c8f1a',
          author: 'Alice Chen',
          timestamp: '2025-12-07T20:11:02Z',
          subject: 'connections: add vps-edge',
          affected: ['*'],
          diff: genericDiff('connections/ace00000-0000-0000-0000-000000002003.json', 'connections: add vps-edge'),
        },
        {
          hash: 'e3c8a5f1d9b6042e7a1c4f8d2b5e9a6c3f0d7b1e',
          author: 'Alice Chen',
          timestamp: '2025-12-05T13:42:18Z',
          subject: 'Initial personal vault',
          affected: ['*'],
          diff: genericDiff('vault.json', 'Initial personal vault'),
        },
      ],
    },
    sessions: [
      {
        id: '20251208_homelab-nas_nas.home.arpa_m4n5o6',
        connectionName: 'homelab-nas',
        startedAt: 1765202100,
        durationMs: 412000,
        exitCode: 0,
        logPath: `${logDir}/2025/12/20251208_homelab-nas_nas.home.arpa_m4n5o6.log`,
        rawPath: `${logDir}/2025/12/20251208_homelab-nas_nas.home.arpa_m4n5o6.raw`,
        castPath: null,
        sizeBytes: 11904,
      },
    ],
    logDir,
    recipients: [
      {
        recipientId: 'alice@personal',
        publicKeyFingerprint: 'SHA256:9e21c4b7a0f6d35c',
        createdAt: '2025-12-05T09:15:00Z',
      },
    ],
    manifestSignature: {
      status: 'unsigned',
      signerId: null,
      fingerprint: null,
      detail: null,
    },
  }
}

function acmeVault(): VaultState {
  const id = 'ace00000-0000-0000-0000-000000000001'
  const logDir = `${LOG_ROOT}/${id}`
  return {
    id,
    name: 'acme-infra',
    root: `${VAULTS_ROOT}/acme-infra`,
    branch: 'main',
    encrypted: true,
    locked: false,
    gitSyncMode: 'instant',
    gitAutoPullMins: 5,
    gitAuth: { mode: 'system-default', identityFile: null, personalIdentityId: null, sshAgentRef: null },
    keychainPassphrase: true,
    folders: acmeFolders(),
    connections: acmeConnections(),
    identities: acmeIdentities(),
    overlay: {
      vaultVars: { user: 'alice' },
      folderVars: {
        [FOLDER_PROD]: { env: 'production' },
        [FOLDER_STAGING]: { env: 'staging' },
      },
      tagVars: {
        prod: { identity_file: 'keychain://acme-infra/prod-ssh-key' },
      },
      connectionOverrides: {
        [CONN_DATABASE]: { user: 'dba' },
        [CONN_METRICS]: { username: 'alice.metrics' },
      },
      identityOverrides: {
        [IDENTITY_DB_DBA]: IDENTITY_ALICE_YUBIKEY,
      },
    },
    git: acmeGit(),
    gitStatusScope: 'selected-connection',
    sessions: acmeSessions(logDir),
    logDir,
    recipients: [
      {
        recipientId: 'alice@acme.dev',
        publicKeyFingerprint: 'SHA256:7a3f5c91b2d84e60',
        createdAt: '2025-12-05T10:00:00Z',
      },
      {
        recipientId: 'maya@acme.dev',
        publicKeyFingerprint: 'SHA256:4d1be8a02c6f9731',
        createdAt: '2025-12-06T11:30:00Z',
      },
    ],
    manifestSignature: {
      status: 'verified',
      signerId: 'alice@acme.dev',
      fingerprint: 'SHA256:7a3f5c91b2d84e60',
      detail: 'Vault manifest signed by alice@acme.dev',
    },
  }
}

function discoveredHosts(): DiscoveredRow[] {
  return [
    { id: 'ssh-config:0', name: 'homelab-router', host: '192.168.1.1', port: 22, username: 'admin', source: '~/.ssh/config' },
    { id: 'ssh-config:1', name: 'edge-gw', host: 'edge.acme.internal', port: 22, username: 'deploy', source: '~/.ssh/config' },
    { id: 'ssh-config:2', name: 'nas', host: '10.0.9.2', port: 22, username: 'alice', source: '~/.ssh/config' },
    { id: 'ssh-config:3', name: 'k8s-node-3', host: '10.0.9.23', port: 22, username: 'ops', source: '~/.ssh/config' },
    { id: 'ssh-config:4', name: 'staging-jump', host: 'jump.staging.acme.internal', port: 2222, username: 'root', source: '~/.ssh/config' },
  ]
}

function initialDb(): MockDb {
  return {
    vaults: [acmeVault(), personalVault()],
    activeIndex: 0,
    discovered: discoveredHosts(),
    protocolFilter: 'all',
    folderFilter: null,
    tagFilters: new Set(),
    searchQuery: '',
    showDiscovered: false,
    selectedConnectionId: CONN_BASTION,
    selectedDiscoveredId: null,
    collapsedFolders: new Set(),
    collapsedVaults: new Set(),
    approvedSecretHosts: new Set(),
    probingConnectionId: null,
    notice: {
      message: 'Ready — pick a connection and launch it into Ghostty / FreeRDP / TigerVNC',
      tone: 'idle',
    },
    notifications: [],
    providers: [
      { id: 'keychain', name: 'OS Keychain', label: 'Connected', scheme: 'keychain://', tone: 'success', detail: 'Connected — Secret Service via secret-tool' },
      { id: 'op', name: '1Password', label: 'Connected', scheme: 'op://', tone: 'success', detail: 'Connected — op CLI 2.30.0, account alice@acme.dev' },
      { id: 'bw', name: 'Bitwarden', label: 'bw missing', scheme: 'bw://', tone: 'error', detail: 'bw missing — install the Bitwarden CLI to resolve bw:// references' },
      { id: 'keepassxc', name: 'KeePassXC', label: 'Locked', scheme: 'keepassxc://', tone: 'warning', detail: 'Locked — unlock the KeePassXC database to resolve keepassxc:// references' },
      { id: 'pass', name: 'pass', label: 'Unavailable', scheme: 'pass://', tone: 'error', detail: 'Unavailable — no pass store at ~/.password-store' },
      { id: 'keeper', name: 'Keeper', label: 'keeper missing', scheme: 'keeper://', tone: 'error', detail: 'keeper missing — install Keeper Commander to resolve keeper:// references' },
      { id: 'protonpass', name: 'Proton Pass', label: 'pass-cli missing', scheme: 'protonpass://', tone: 'error', detail: 'pass-cli missing — install the Proton Pass CLI to resolve protonpass:// references' },
      { id: 'dashlane', name: 'Dashlane', label: 'dcli missing', scheme: 'dashlane://', tone: 'error', detail: 'dcli missing — install the Dashlane CLI to resolve dashlane:// references' },
      { id: 'doppler', name: 'Doppler', label: 'doppler missing', scheme: 'doppler://', tone: 'error', detail: 'doppler missing — install the Doppler CLI to resolve doppler:// references' },
      { id: 'infisical', name: 'Infisical', label: 'infisical missing', scheme: 'infisical://', tone: 'error', detail: 'infisical missing — install the Infisical CLI to resolve infisical:// references' },
      { id: 'ssh-agent', name: 'SSH Agent', label: 'Connected', scheme: 'ssh-agent://', tone: 'success', detail: 'Connected — 2 keys loaded in ssh-agent' },
    ],
    themePreset: DEFAULT_THEME,
    fontFamily: null,
    fontSize: 13,
    customBg: null,
    customText: null,
    preferredTerminal: null,
    logLayout: 'year-month',
    recordCast: false,
    defaultLogging: true,
    storeRaw: true,
    storeClean: true,
    filenameTemplate: '{timestamp}_{name}_{host}_{id}',
    redactSecrets: true,
    passwordManager: 'auto',
    gitSyncMode: 'instant',
    gitAutoPullMins: 5,
    autoLockMins: 15,
    locale: 'en',
    appVersion: '0.1.5',
    autoCheckUpdates: true,
    notifyUpdateFailures: true,
    updateDelayHours: 24,
    updateChannel: 'stable',
    skippedUpdateVersion: null,
    sshKeepaliveIntervalSecs: 30,
    ptyAntiIdleEnabled: false,
    keepaliveMaxIdleMins: 60,
    mcpSettings: {
      enabled: false,
      local_only: true,
      allow_write: false,
      allow_ssh: false,
      ssh_mode: 'network-read-only',
      network_filters: {
        enabled_presets: [
          'cisco_arista',
          'huawei_h3c',
          'juniper_junos',
          'mikrotik_routeros',
          'fortios_panos',
          'network_pipes',
        ],
        disabled_builtin_ids: [],
        extra_allow_commands: [],
        extra_allow_pipes: [],
        block_config_prompts: true,
      },
      custom_deny_patterns: [],
      allowed_vaults: [],
      allowed_folders: [],
      allowed_tags: [],
      allowed_connections: [],
    },
    tour: { open: false, step: 0 },
  }
}

let db: MockDb = initialDb()

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function active(): VaultState {
  return db.vaults[db.activeIndex] ?? db.vaults[0]
}

let mockIdCounter = 0

function newId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID()
  }
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    const bytes = new Uint8Array(16)
    crypto.getRandomValues(bytes)
    return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
  }
  mockIdCounter += 1
  return `mock-${Date.now()}-${mockIdCounter}`
}

function randomHash(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    const bytes = new Uint8Array(20)
    crypto.getRandomValues(bytes)
    return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
  }
  mockIdCounter += 1
  return `${Date.now().toString(16)}${mockIdCounter.toString(16)}`.padEnd(40, '0').slice(0, 40)
}

function shortHash(hash: string): string {
  return hash.slice(0, 7)
}

function setNotice(message: string, tone: ToneId = 'idle'): void {
  db.notice = { message, tone }
}

function protocolLabel(protocol: ProtocolId): string {
  if (protocol === 'ssh') return 'SSH'
  if (protocol === 'rdp') return 'RDP'
  if (protocol === 'vnc') return 'VNC'
  return 'Serial'
}

function authMethodLabel(method: string | null): string {
  switch (method) {
    case 'ssh-agent':
      return 'SSH Agent'
    case 'ssh-key':
      return 'SSH Key'
    case 'password':
      return 'Password'
    case 'shared-identity':
      return 'Shared Identity'
    default:
      return 'Default — inferred at launch'
  }
}

function identityAuthLabel(method: string): string {
  switch (method) {
    case 'password':
      return 'Password'
    case 'ssh-agent':
      return 'SSH Agent'
    default:
      return 'SSH Key'
  }
}

function defaultPort(protocol: ProtocolId): number {
  if (protocol === 'rdp') return 3389
  if (protocol === 'vnc') return 5900
  if (protocol === 'serial') return 0
  return 22
}

function folderById(vault: VaultState, id: string | null): FolderRow | undefined {
  return id ? vault.folders.find(folder => folder.id === id) : undefined
}

function folderPath(vault: VaultState, id: string | null): string {
  const names: string[] = []
  const seen = new Set<string>()
  let cursor = id
  while (cursor && !seen.has(cursor)) {
    seen.add(cursor)
    const folder = folderById(vault, cursor)
    if (!folder) break
    names.push(folder.name)
    cursor = folder.parentId
  }
  if (names.length === 0) return id ? 'missing folder' : 'Root'
  return names.reverse().join(' / ')
}

function folderChain(vault: VaultState, conn: ConnRow): FolderRow[] {
  const chain: FolderRow[] = []
  const seen = new Set<string>()
  let cursor = conn.folderId
  while (cursor && !seen.has(cursor)) {
    seen.add(cursor)
    const folder = folderById(vault, cursor)
    if (!folder) break
    chain.push(folder)
    cursor = folder.parentId
  }
  return chain.reverse()
}

function folderSubtree(vault: VaultState, rootId: string): Set<string> {
  const scope = new Set([rootId])
  const pending = [rootId]
  while (pending.length > 0) {
    const current = pending.pop()
    for (const folder of vault.folders) {
      if (folder.parentId === current && !scope.has(folder.id)) {
        scope.add(folder.id)
        pending.push(folder.id)
      }
    }
  }
  return scope
}

function variableMap(vault: VaultState, conn: ConnRow): Map<string, string> {
  const map = new Map<string, string>()
  for (const folder of folderChain(vault, conn)) {
    for (const [key, value] of Object.entries(folder.defaults)) {
      map.set(key, value)
    }
  }
  for (const [key, value] of Object.entries(vault.overlay.vaultVars)) {
    map.set(key, value)
  }
  for (const folder of folderChain(vault, conn)) {
    for (const [key, value] of Object.entries(vault.overlay.folderVars[folder.id] ?? {})) {
      map.set(key, value)
    }
  }
  for (const tag of conn.tags) {
    for (const [key, value] of Object.entries(vault.overlay.tagVars[tag] ?? {})) {
      map.set(key, value)
    }
  }
  for (const [key, value] of Object.entries(vault.overlay.connectionOverrides[conn.id] ?? {})) {
    map.set(key, value)
  }
  return map
}

function resolveTemplate(template: string, variables: Map<string, string>): string {
  let unresolved = false
  const resolved = template.replace(/\{\{\s*(?:var\.)?([\w.-]+)\s*\}\}/g, (_match, key: string) => {
    const value = variables.get(key)
    if (value === undefined) {
      unresolved = true
      return `{{ ${key} }}`
    }
    return value
  })
  return unresolved ? `unresolved: ${template}` : resolved
}

function resolvedUsername(vault: VaultState, conn: ConnRow): string | null {
  if (!conn.username) return null
  return resolveTemplate(conn.username, variableMap(vault, conn))
}

function hasLocalOverride(vault: VaultState, conn: ConnRow): boolean {
  return (
    Boolean(vault.overlay.connectionOverrides[conn.id]) ||
    folderChain(vault, conn).some(folder => Boolean(vault.overlay.folderVars[folder.id])) ||
    conn.tags.some(tag => Boolean(vault.overlay.tagVars[tag]))
  )
}

function localBindings(vault: VaultState, conn: ConnRow): BindingDto[] {
  const bindings = new Map<string, BindingDto>()
  const put = (key: string, value: string, provenance: string) => {
    bindings.set(key, { key, value, provenance })
  }
  for (const [key, value] of Object.entries(vault.overlay.vaultVars)) {
    put(key, value, 'vault')
  }
  for (const folder of folderChain(vault, conn)) {
    for (const [key, value] of Object.entries(vault.overlay.folderVars[folder.id] ?? {})) {
      put(key, value, `folder ${folder.name}`)
    }
  }
  for (const tag of conn.tags) {
    for (const [key, value] of Object.entries(vault.overlay.tagVars[tag] ?? {})) {
      put(key, value, `tag #${tag}`)
    }
  }
  for (const [key, value] of Object.entries(vault.overlay.connectionOverrides[conn.id] ?? {})) {
    put(key, value, 'connection override')
  }
  return [...bindings.values()]
    .sort((left, right) => left.key.localeCompare(right.key))
    .map(binding => ({
      ...binding,
      value: vault.locked ? '[locked]' : binding.value,
    }))
}

function bashQuote(value: string): string {
  return /\s/.test(value) ? `"${value.replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"` : value
}

function launchPreview(vault: VaultState, conn: ConnRow): string {
  if (vault.locked) return '[locked] — unlock the vault to view the launch command'
  const username = resolvedUsername(vault, conn)
  const user = username ? `${username}@` : ''
  let base: string
  if (conn.protocol === 'ssh') {
    base = [
      'ghostty',
      '-e',
      'ssh',
      '-o',
      'StrictHostKeyChecking=accept-new',
      '-o',
      'ServerAliveInterval=30',
      '-p',
      String(conn.port),
      `${user}${conn.host}`,
    ].join(' ')
  } else if (conn.protocol === 'serial') {
    const cfg = conn.serialConfig
    const device = cfg?.device ?? conn.host
    const baud = cfg?.baudRate ?? 115200
    const dataBits = cfg?.dataBits ?? 8
    const parity = cfg?.parity ?? 'none'
    const stopBits = cfg?.stopBits ?? 1
    base = [
      'pylora-serial',
      '--device',
      device,
      '--baud',
      String(baud),
      '--data-bits',
      String(dataBits),
      '--parity',
      parity,
      '--stop-bits',
      String(stopBits),
    ].join(' ')
  } else if (conn.protocol === 'rdp') {
    base = [
      'xfreerdp3',
      `/v:${conn.host}:${conn.port}`,
      ...(username ? [`/u:${username}`] : []),
      '/size:1600x900',
      '/dynamic-resolution',
      '+clipboard',
    ].join(' ')
  } else {
    base = ['vncviewer', '-SecurityTypes', 'VeNCrypt,TLSVnc', `${conn.host}:${conn.port}`].join(' ')
  }
  if (conn.loggingEnabled && db.defaultLogging) {
    return ['pylora', 'record', '--vault-root', bashQuote(vault.root), '--', base].join(' ')
  }
  return base
}

/** Overlay-only variable map (no shared folder defaults), for `var://` secrets. */
function localVariableMap(vault: VaultState, conn: ConnRow): Map<string, string> {
  const map = new Map<string, string>()
  for (const [key, value] of Object.entries(vault.overlay.vaultVars)) {
    map.set(key, value)
  }
  for (const folder of folderChain(vault, conn)) {
    for (const [key, value] of Object.entries(vault.overlay.folderVars[folder.id] ?? {})) {
      map.set(key, value)
    }
  }
  for (const tag of conn.tags) {
    for (const [key, value] of Object.entries(vault.overlay.tagVars[tag] ?? {})) {
      map.set(key, value)
    }
  }
  for (const [key, value] of Object.entries(vault.overlay.connectionOverrides[conn.id] ?? {})) {
    map.set(key, value)
  }
  return map
}

function mockCommandDigest(value: string): string {
  const lanes = [
    0x811c9dc5, 0x9e3779b9, 0x85ebca6b, 0xc2b2ae35, 0x27d4eb2f, 0x165667b1, 0xd3a2646c,
    0xfd7046c5,
  ]
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index)
    for (let lane = 0; lane < lanes.length; lane += 1) {
      lanes[lane] = Math.imul(lanes[lane] ^ (code + lane), 16777619) >>> 0
    }
  }
  return lanes.map(lane => lane.toString(16).padStart(8, '0')).join('')
}

function commandApprovalPreview(vault: VaultState, conn: ConnRow) {
  const fullMap = variableMap(vault, conn)
  const localMap = localVariableMap(vault, conn)
  const commands: { kind: string; payload: string }[] = []
  let commandUsesSharedDefaults = false
  const resolveField = (kind: string, template: string): string | null => {
    const payload = tryResolveTemplate(template, fullMap)
    if (payload === null) return null
    const localPayload = tryResolveTemplate(template, localMap)
    if (localPayload !== payload) commandUsesSharedDefaults = true
    commands.push({ kind, payload })
    return payload
  }
  const resolvedProxyCommand = conn.proxyCommand
    ? resolveField('proxy-command', conn.proxyCommand)
    : null
  const resolvedInitScript = conn.initScript ? resolveField('init-script', conn.initScript) : null
  const resolvedCustomCommand: string | null = null
  let commandApprovalDigest: string | null = null
  if (commands.length === 1) {
    commandApprovalDigest = mockCommandDigest(`${commands[0].kind}:${commands[0].payload}`)
  } else if (commands.length > 1) {
    commandApprovalDigest = mockCommandDigest(
      commands.map(command => `${command.kind}:${command.payload}`).join('\n'),
    )
  }
  return {
    resolvedProxyCommand,
    resolvedInitScript,
    resolvedCustomCommand,
    commandApprovalDigest,
    commandUsesSharedDefaults,
  }
}

function tryResolveTemplate(template: string, variables: Map<string, string>): string | null {
  let unresolved = false
  const resolved = template.replace(/\{\{\s*(?:var\.)?([\w.-]+)\s*\}\}/g, (_match, key: string) => {
    const value = variables.get(key)
    if (value === undefined) {
      unresolved = true
      return `{{ ${key} }}`
    }
    return value
  })
  return unresolved ? null : resolved
}

function resolvedSecretRefForPending(vault: VaultState, conn: ConnRow): string | null {
  if (!conn.secretRef) return null
  if (!conn.secretRef.startsWith('var://')) return conn.secretRef
  const name = conn.secretRef.slice('var://'.length)
  const value = localVariableMap(vault, conn).get(name)
  if (!value || value.startsWith('var://')) return null
  return value
}

function pendingSecretApproval(
  vault: VaultState,
  conn: ConnRow,
): { secretRef: string; host: string } | null {
  if (vault.locked || !vault.git.remote || !conn.secretRef) return null
  const secretRef = resolvedSecretRefForPending(vault, conn)
  const host = tryResolveTemplate(conn.host, variableMap(vault, conn))
  if (!secretRef || !host) return null
  if (db.approvedSecretHosts.has(`${vault.id}:${secretRef}@${host}`)) return null
  return { secretRef, host }
}

function connectionDto(vault: VaultState, conn: ConnRow): ConnectionDto {
  const username = resolvedUsername(vault, conn)
  const pendingSecret = pendingSecretApproval(vault, conn)
  const resolvedCommands = vault.locked ? null : commandApprovalPreview(vault, conn)
  const identity =
    vault.identities.find(row => row.id === conn.identityId) ??
    personalIdentities.find(row => row.id === conn.identityId)
  return {
    id: conn.id,
    name: conn.name,
    protocol: protocolLabel(conn.protocol),
    host: vault.locked ? '[locked]' : conn.host,
    port: conn.port,
    username: conn.username,
    resolvedUsername: vault.locked ? (conn.username ? '[locked]' : null) : username,
    folderId: conn.folderId,
    folderPath: folderPath(vault, conn.folderId),
    tags: [...conn.tags],
    authMethod: conn.authMethod,
    authMethodLabel: authMethodLabel(conn.authMethod),
    identityId: conn.identityId,
    identityName: identity?.name ?? null,
    secretRef: conn.secretRef,
    jumpHost: conn.jumpHost ? (vault.locked ? '[locked]' : conn.jumpHost) : null,
    identityFile: conn.identityFile ? (vault.locked ? '[locked]' : conn.identityFile) : null,
    loggingEnabled: conn.loggingEnabled,
    hasLocalOverride: hasLocalOverride(vault, conn),
    secretApprovalRequired: pendingSecret !== null,
    pendingSecretRef: pendingSecret?.secretRef ?? null,
    pendingSecretHost: pendingSecret?.host ?? null,
    localOverrideUsername: vault.locked
      ? null
      : (vault.overlay.connectionOverrides[conn.id]?.username ??
        vault.overlay.connectionOverrides[conn.id]?.user ??
        null),
    localOverrideIdentityId: vault.locked
      ? null
      : conn.identityId
        ? (vault.overlay.identityOverrides[conn.identityId] ?? null)
        : null,
    sshCipherTier: conn.extra.ssh_security_tier ?? null,
    launchPreview: launchPreview(vault, conn),
    sshTunnels: (conn.sshTunnels ?? []).map(tunnel => ({
      ...tunnel,
      bindAddress: vault.locked ? (tunnel.bindAddress ? '[locked]' : null) : tunnel.bindAddress,
      targetHost: vault.locked ? (tunnel.targetHost ? '[locked]' : null) : tunnel.targetHost,
    })),
    serialConfig: conn.serialConfig ?? null,
    rdpClient: conn.rdpClient ?? null,
    proxyCommand: conn.proxyCommand ? (vault.locked ? '[locked]' : conn.proxyCommand) : null,
    initScript: conn.initScript ? (vault.locked ? '[locked]' : conn.initScript) : null,
    resolvedProxyCommand: resolvedCommands?.resolvedProxyCommand ?? null,
    resolvedInitScript: resolvedCommands?.resolvedInitScript ?? null,
    resolvedCustomCommand: resolvedCommands?.resolvedCustomCommand ?? null,
    commandApprovalDigest: resolvedCommands?.commandApprovalDigest ?? null,
    commandUsesSharedDefaults: resolvedCommands?.commandUsesSharedDefaults ?? false,
    sshKeepaliveSecs:
      conn.extra.ssh_keepalive_secs !== undefined
        ? Number.parseInt(conn.extra.ssh_keepalive_secs, 10)
        : null,
    ptyAntiIdle:
      conn.extra.pty_anti_idle === 'true' || conn.extra.pty_anti_idle === 'false'
        ? conn.extra.pty_anti_idle
        : 'inherit',
    keepaliveMaxIdleMins:
      conn.extra.keepalive_max_idle_mins !== undefined
        ? Number.parseInt(conn.extra.keepalive_max_idle_mins, 10)
        : null,
    sshForwardAgent: conn.extra.ssh_forward_agent === 'true',
  }
}

function compareFolders(left: FolderRow, right: FolderRow): number {
  return left.sortOrder - right.sortOrder || left.name.toLowerCase().localeCompare(right.name.toLowerCase())
}

function folderDtos(vault: VaultState): FolderDto[] {
  const byParent = new Map<string | null, FolderRow[]>()
  for (const folder of vault.folders) {
    const parent = folder.parentId && vault.folders.some(row => row.id === folder.parentId) ? folder.parentId : null
    const siblings = byParent.get(parent) ?? []
    siblings.push(folder)
    byParent.set(parent, siblings)
  }
  for (const siblings of byParent.values()) siblings.sort(compareFolders)

  const directCount = (id: string) => vault.connections.filter(conn => conn.folderId === id).length
  const totalCount = (id: string): number =>
    directCount(id) +
    vault.folders.filter(folder => folder.parentId === id).reduce((sum, folder) => sum + totalCount(folder.id), 0)

  const nodes: FolderDto[] = []
  const visit = (folder: FolderRow, depth: number) => {
    const children = byParent.get(folder.id) ?? []
    const expanded = !db.collapsedFolders.has(folder.id)
    nodes.push({
      id: folder.id,
      name: folder.name,
      parentId: folder.parentId,
      depth,
      hasChildren: children.length > 0,
      expanded,
      count: totalCount(folder.id),
    })
    if (expanded) {
      for (const child of children) visit(child, depth + 1)
    }
  }
  for (const root of byParent.get(null) ?? []) visit(root, 0)
  return nodes
}

/** Complete folder tree ignoring collapsed state, for the folder picker. */
function fullFolderDtos(vault: VaultState): FolderDto[] {
  const byParent = new Map<string | null, FolderRow[]>()
  for (const folder of vault.folders) {
    const parent =
      folder.parentId && vault.folders.some(row => row.id === folder.parentId)
        ? folder.parentId
        : null
    const siblings = byParent.get(parent) ?? []
    siblings.push(folder)
    byParent.set(parent, siblings)
  }
  for (const siblings of byParent.values()) siblings.sort(compareFolders)

  const nodes: FolderDto[] = []
  const visit = (folder: FolderRow, depth: number) => {
    const children = byParent.get(folder.id) ?? []
    nodes.push({
      id: folder.id,
      name: folder.name,
      parentId: folder.parentId,
      depth,
      hasChildren: children.length > 0,
      expanded: true,
      count: 0,
    })
    for (const child of children) visit(child, depth + 1)
  }
  for (const root of byParent.get(null) ?? []) visit(root, 0)
  return nodes
}

function vaultFolderTreeDtos(): VaultFolderTreeDto[] {
  const current = active()
  return db.vaults.map(row => {
    const isActive = row === current
    const locked = isActive ? row.locked : row.encrypted
    return {
      vaultName: row.name,
      vaultRoot: row.root,
      branch: row.branch,
      active: isActive,
      locked,
      encrypted: row.encrypted,
      folders: locked && !isActive ? [] : fullFolderDtos(row),
    }
  })
}

function matchesSearch(vault: VaultState, conn: ConnRow): boolean {
  const query = db.searchQuery.trim().toLowerCase()
  if (!query) return true
  const needle = query.startsWith('#') ? query.slice(1) : query
  const folderName = folderById(vault, conn.folderId)?.name.toLowerCase() ?? ''
  const username = (conn.username ?? '').toLowerCase()
  return (
    conn.name.toLowerCase().includes(needle) ||
    conn.host.toLowerCase().includes(needle) ||
    username.includes(needle) ||
    folderName.includes(needle) ||
    conn.tags.some(tag => tag.toLowerCase().includes(needle))
  )
}

function visibleConnections(): ConnRow[] {
  const vault = active()
  if (db.showDiscovered) return []
  let list = [...vault.connections]
  if (db.folderFilter) {
    const scope = folderSubtree(vault, db.folderFilter)
    list = list.filter(conn => conn.folderId !== null && scope.has(conn.folderId))
  }
  if (db.protocolFilter !== 'all') {
    list = list.filter(conn => conn.protocol === db.protocolFilter)
  }
  if (db.tagFilters.size > 0) {
    list = list.filter(conn => [...db.tagFilters].every(tag => conn.tags.includes(tag)))
  }
  return list.filter(conn => matchesSearch(vault, conn))
}

function syncSelection(): void {
  const vault = active()
  if (db.showDiscovered) {
    db.selectedConnectionId = null
    if (!db.discovered.some(host => host.id === db.selectedDiscoveredId)) {
      db.selectedDiscoveredId = db.discovered[0]?.id ?? null
    }
    return
  }
  const visible = visibleConnections()
  if (!visible.some(conn => conn.id === db.selectedConnectionId)) {
    db.selectedConnectionId = visible[0]?.id ?? null
  }
  if (db.selectedConnectionId) db.selectedDiscoveredId = null
  if (vault.git.inspectedHash && !commitList(vault).some(commit => commit.hash === vault.git.inspectedHash)) {
    vault.git.inspectedHash = null
  }
}

function tagDtos(vault: VaultState): TagDto[] {
  const counts = new Map<string, number>()
  for (const conn of vault.connections) {
    for (const tag of conn.tags) counts.set(tag, (counts.get(tag) ?? 0) + 1)
  }
  return [...counts.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([name, count]) => ({ name, count, active: db.tagFilters.has(name) }))
}

function commitList(vault: VaultState): GitCommitRow[] {
  if (db.selectedConnectionId == null) return vault.git.commits
  if (vault.gitStatusScope === 'entire-vault') return vault.git.commits
  return vault.git.commits.filter(
    commit => commit.affected.includes('*') || commit.affected.includes(db.selectedConnectionId as string),
  )
}

function commitDto(commit: GitCommitRow): CommitDto {
  return {
    hash: commit.hash,
    shortHash: shortHash(commit.hash),
    subject: commit.subject,
    author: commit.author,
    timestamp: commit.timestamp,
  }
}

function sessionDto(session: SessionRow): SessionDto {
  return {
    id: session.id,
    connectionName: session.connectionName,
    startedAt: session.startedAt,
    durationMs: session.durationMs,
    exitCode: session.exitCode,
    logPath: session.logPath,
    rawPath: session.rawPath,
    castPath: session.castPath,
    sizeBytes: session.sizeBytes,
  }
}

const MOCK_DISCOVERED_CONTAINERS: DiscoveredDto[] = [
  {
    index: 0,
    name: 'acme-web-1',
    host: '172.17.0.2',
    port: 22,
    username: 'root',
    source: 'docker',
    identityFile: null,
  },
  {
    index: 1,
    name: 'acme-redis-1',
    host: '172.17.0.3',
    port: 6379,
    username: null,
    source: 'docker',
    identityFile: null,
  },
  {
    index: 2,
    name: 'podman-builder',
    host: '10.88.0.4',
    port: 22,
    username: 'builder',
    source: 'podman',
    identityFile: null,
  },
  {
    index: 3,
    name: 'prod/api-gateway-7d9c',
    host: 'api-gateway.prod.svc',
    port: 8443,
    username: null,
    source: 'kubernetes',
    identityFile: null,
  },
  {
    index: 4,
    name: 'Ubuntu-24.04',
    host: 'wsl-ubuntu-24.04',
    port: 22,
    username: 'alice',
    source: 'wsl',
    identityFile: null,
  },
]

function mockSessionLogLines(session: SessionRow): string[] {
  const started = session.startedAt
    ? new Date(session.startedAt * 1000).toISOString()
    : 'unknown time'
  const lines = [
    `$ ssh ${session.connectionName}`,
    `Connected to ${session.connectionName} — session ${session.id}`,
    `Last login: ${started}`,
    '[pylora] recording clean transcript; raw PTY stream stored separately',
    '$ hostname',
    session.connectionName,
    '$ uname -srm',
    'Linux 6.12.4 x86_64',
    '$ uptime',
    ' 09:12:01 up 42 days,  3:14,  1 user,  load average: 0.18, 0.24, 0.31',
    '$ systemctl is-active sshd',
    'active',
    '$ df -h /',
    'Filesystem      Size  Used Avail Use% Mounted on',
    '/dev/vda1        40G   18G   20G  48% /',
    '$ journalctl -n 12 --no-pager',
  ]
  for (let index = 1; index <= 48; index += 1) {
    const healthy = index % 7 !== 0
    lines.push(
      `Dec 11 09:${String(index % 60).padStart(2, '0')}:00 host kernel: worker-${String(index).padStart(2, '0')} ${
        healthy ? 'heartbeat healthy' : 'retrying connection'
      }`,
    )
  }
  lines.push('$ exit', `Session closed with exit code ${session.exitCode ?? 0}`)
  return lines
}

function findMockSession(sessionId: string): { vault: VaultState; session: SessionRow } {
  const vault = active()
  const session = vault.sessions.find(row => row.id === sessionId)
  if (!session) throw new Error(`session log not found: ${sessionId}`)
  return { vault, session }
}

function identityDto(row: IdentityRow, personal: boolean, vault: VaultState): IdentityDto {
  const linkedId = personal ? undefined : vault.overlay.identityOverrides[row.id]
  const linked = linkedId ? personalIdentities.find(identity => identity.id === linkedId) : undefined
  const resolve = (value: string, fallback: string) => value || fallback || '—'
  return {
    id: row.id,
    name: row.name,
    authMethod: row.authMethod,
    authMethodLabel: identityAuthLabel(row.authMethod),
    shareBindings: row.shareBindings,
    personal,
    username: row.username || '—',
    secretRef: row.secretRef || '—',
    identityFile: row.identityFile || '—',
    resolvedUsername: resolve(linked?.username ?? '', row.username),
    resolvedSecretRef: resolve(linked?.secretRef ?? '', row.secretRef),
    resolvedIdentityFile: resolve(linked?.identityFile ?? '', row.identityFile),
    hasLocalOverride: Boolean(linked),
    linkedPersonalIdentity: linked?.name ?? null,
    linkedPersonalIdentityId: linked?.id ?? null,
  }
}

function identitiesDto(vault: VaultState): IdentitiesDto {
  const personal = personalIdentities
  return {
    summary: `Identities · ${personal.length} personal · ${vault.identities.length} vault`,
    vaultIdentities: vault.identities.map(row => identityDto(row, false, vault)),
    personalIdentities: personal.map(row => identityDto(row, true, vault)),
  }
}

function providerById(id: string): ProviderRow | undefined {
  return db.providers.find(provider => provider.id === id)
}

function passwordManagerLabel(): string {
  const choice = db.passwordManager
  const resolved = choice === 'auto' ? 'keychain' : choice
  const provider = providerById(resolved)
  if (!provider) return 'Password Mgr: Not configured'
  const label = provider.label.startsWith('Connected') ? provider.name : `${provider.name} · ${provider.label}`
  return `Password Mgr: ${label}`
}

function passwordManagerTone(): ToneId {
  const resolved = db.passwordManager === 'auto' ? 'keychain' : db.passwordManager
  return providerById(resolved)?.tone ?? 'idle'
}

function providersDto(): ProvidersDto {
  const ssh = providerById('ssh-agent')
  return {
    items: db.providers.map(provider => ({
      id: provider.id,
      name: provider.name,
      label: provider.label,
      scheme: provider.scheme,
      tone: provider.tone,
      detail: provider.detail,
    })),
    passwordManagerLabel: passwordManagerLabel(),
    passwordManagerTone: passwordManagerTone(),
    sshAgentLabel: ssh ? `SSH Agent: ${ssh.label.toLowerCase()}` : 'SSH Agent: unavailable',
    sshAgentTone: ssh?.tone ?? 'idle',
  }
}

function presetFor(id: string): ThemePresetDto {
  return PRESETS.find(preset => preset.id === id) ?? PRESETS[0]
}

function activePalette(): ThemePaletteDto {
  const base = presetFor(db.themePreset).palette
  return {
    ...base,
    canvas: db.customBg ?? base.canvas,
    text: db.customText ?? base.text,
  }
}

function settingsDto(): SettingsDto {
  return {
    themePreset: db.themePreset,
    activePalette: activePalette(),
    presets: PRESETS.map(preset => ({ ...preset, palette: { ...preset.palette } })),
    fontFamily: db.fontFamily,
    fontSize: db.fontSize,
    fontFamilies: [...FONT_FAMILIES],
    customBg: db.customBg,
    customText: db.customText,
    preferredTerminal: db.preferredTerminal,
    availableTerminals: AVAILABLE_TERMINALS.map(terminal => ({ ...terminal })),
    logLayout: db.logLayout,
    recordCast: db.recordCast,
    defaultLogging: db.defaultLogging,
    storeRaw: db.storeRaw,
    storeClean: db.storeClean,
    filenameTemplate: db.filenameTemplate,
    redactSecrets: db.redactSecrets,
    logDir: active().logDir,
    passwordManager: db.passwordManager,
    passwordManagers: PASSWORD_MANAGERS.map(choice => ({ ...choice })),
    gitSyncMode: db.gitSyncMode,
    gitAutoPullMins: db.gitAutoPullMins,
    autoLockMins: db.autoLockMins,
    locale: db.locale,
    appVersion: db.appVersion,
    autoCheckUpdates: db.autoCheckUpdates,
    notifyUpdateFailures: db.notifyUpdateFailures,
    updateDelayHours: db.updateDelayHours,
    updateChannel: db.updateChannel,
    skippedUpdateVersion: db.skippedUpdateVersion,
    sshKeepaliveIntervalSecs: db.sshKeepaliveIntervalSecs,
    ptyAntiIdleEnabled: db.ptyAntiIdleEnabled,
    keepaliveMaxIdleMins: db.keepaliveMaxIdleMins,
  }
}

function workingTreeSummary(vault: VaultState): string {
  return vault.git.status.length === 0 ? 'Working tree clean' : `${vault.git.status.length} changed file(s)`
}

function logLayoutLabel(layout: LogLayoutId): string {
  return layout === 'flat' ? 'Flat' : 'Year / Month (YYYY/MM)'
}

function inspectorDto(vault: VaultState): InspectorDto {
  const selected = vault.connections.find(conn => conn.id === db.selectedConnectionId)
  const commits = selected ? commitList(vault) : vault.git.commits
  const inspected = commits.find(commit => commit.hash === vault.git.inspectedHash)
  const allVaultSessions = vault.sessions.map(sessionDto)
  return {
    localBindings: selected ? localBindings(vault, selected) : [],
    gitScope: vault.gitStatusScope,
    gitCommits: commits.map(commitDto),
    inspectedCommitHash: inspected ? inspected.hash : null,
    inspectedDiff: inspected ? inspected.diff : [],
    sessions: selected
      ? allVaultSessions.filter(session => sessionBelongsTo(session.id, selected.name))
      : [],
    allVaultSessions,
    logDir: vault.logDir,
    logLayout: logLayoutLabel(db.logLayout),
  }
}

/** Slug the log writer derives from a connection name (mirrors `pylora-logging`). */
function sessionNameSlug(name: string): string {
  return name
    .replace(/[^A-Za-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .toLowerCase()
}

/** Whether a session id belongs to the named connection (whole slug fragments). */
function sessionBelongsTo(sessionId: string, connectionName: string): boolean {
  const slug = sessionNameSlug(connectionName)
  if (!slug) return false
  const haystack = sessionId.toLowerCase()
  const delimiter = (character: string | undefined) =>
    character === undefined || character === '-' || character === '_'
  let from = 0
  for (;;) {
    const start = haystack.indexOf(slug, from)
    if (start < 0) return false
    const end = start + slug.length
    if (delimiter(haystack[start - 1]) && delimiter(haystack[end])) return true
    from = end
  }
}

function snapshot(): AppSnapshot {
  const vault = active()
  const selected = vault.connections.find(conn => conn.id === db.selectedConnectionId)
  const discoveredIndex = db.discovered.findIndex(host => host.id === db.selectedDiscoveredId)
  return {
    vaults: db.vaults.map<VaultDto>(row => ({
      id: row.id,
      name: row.name,
      root: row.root,
      branch: row.branch,
      encrypted: row.encrypted,
      active: row === vault,
      expanded: !db.collapsedVaults.has(row.root),
      connectionCount: row === vault ? row.connections.length : 0,
      lockedFolderCount: row.locked ? row.folders.length : 0,
      lockedConnectionCount: row.locked ? row.connections.length : 0,
      manifestSignatureStatus: row.manifestSignature.status,
      manifestSignerId: row.manifestSignature.signerId,
      recipientCount: row.recipients.length,
    })),
    activeVault: {
      name: vault.name,
      root: vault.root,
      branch: vault.branch,
      encrypted: vault.encrypted,
      locked: vault.locked,
      lockLabel: vault.locked
        ? 'Locked · Unlock'
        : vault.encrypted
          ? 'Unlocked · Encrypted'
          : 'Plaintext · Encrypt',
      lockTone: vault.encrypted && !vault.locked ? 'success' : 'warning',
      modeLabel: vault.encrypted ? 'Encrypted Vault' : 'Local · Plaintext Vault',
      gitRemote: vault.git.remote || 'No remote configured',
      gitSyncMode: vault.gitSyncMode,
      gitAutoPullMins: vault.gitAutoPullMins,
      gitAuth: { ...vault.gitAuth },
      workingTreeSummary: workingTreeSummary(vault),
      hasKeychainPassphrase: vault.keychainPassphrase,
    },
    folders: folderDtos(vault),
    vaultFolderTrees: vaultFolderTreeDtos(),
    connections: visibleConnections().map(conn => connectionDto(vault, conn)),
    totalConnections: vault.connections.length,
    discovered: db.discovered.map<DiscoveredDto>((host, index) => ({
      index,
      name: host.name,
      host: host.host,
      port: host.port,
      username: host.username,
      source: host.source,
      identityFile: null,
    })),
    tags: tagDtos(vault),
    selection: {
      connectionId: selected?.id ?? null,
      discoveredIndex: discoveredIndex >= 0 ? discoveredIndex : null,
      showDiscoveredFolder: db.showDiscovered,
      folderFilter: db.folderFilter,
      protocolFilter: db.protocolFilter,
      searchQuery: db.searchQuery,
    },
    inspector: inspectorDto(vault),
    identities: identitiesDto(vault),
    providers: providersDto(),
    settings: settingsDto(),
    notice: { ...db.notice },
    notifications: db.notifications,
    probingConnectionId: db.probingConnectionId,
    currentOsUser: 'alice',
    tour: { open: db.tour.open, step: db.tour.step, steps: TOUR_STEPS.map(step => ({ ...step })) },
  }
}

// ---------------------------------------------------------------------------
// Argument helpers
// ---------------------------------------------------------------------------

type Args = Record<string, unknown> | undefined

function stringArg(args: Args, key: string): string {
  const value = args?.[key]
  return typeof value === 'string' ? value : ''
}

function optionalStringArg(args: Args, key: string): string | null {
  const value = args?.[key]
  return typeof value === 'string' && value.trim() ? value : null
}

function numberArg(args: Args, key: string): number | null {
  const value = args?.[key]
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

function boolArg(args: Args, key: string): boolean {
  return args?.[key] === true
}

function mockHostHash(value: string): number {
  let hash = 0
  for (let index = 0; index < value.length; index += 1) {
    hash = (hash * 31 + value.charCodeAt(index)) % 100_003
  }
  return hash
}

/** Keychain preference: absent means "remember" (the UI switch is on). */
function rememberArg(args: Args): boolean {
  const value = args?.rememberInKeychain
  return typeof value === 'boolean' ? value : true
}

function payloadArg<T>(args: Args, key: string): T {
  return args?.[key] as T
}

function cloneMcpSettings(settings: McpSettingsDto): McpSettingsDto {
  return {
    enabled: settings.enabled,
    local_only: settings.local_only,
    allow_write: settings.allow_write,
    allow_ssh: settings.allow_ssh,
    ssh_mode: settings.ssh_mode,
    network_filters: {
      enabled_presets: [...settings.network_filters.enabled_presets],
      disabled_builtin_ids: [...settings.network_filters.disabled_builtin_ids],
      extra_allow_commands: [...settings.network_filters.extra_allow_commands],
      extra_allow_pipes: [...settings.network_filters.extra_allow_pipes],
      block_config_prompts: settings.network_filters.block_config_prompts,
    },
    custom_deny_patterns: [...settings.custom_deny_patterns],
    allowed_vaults: [...settings.allowed_vaults],
    allowed_folders: [...settings.allowed_folders],
    allowed_tags: [...settings.allowed_tags],
    allowed_connections: [...settings.allowed_connections],
  }
}

function delay(ms: number): Promise<void> {
  return new Promise(resolve => {
    window.setTimeout(resolve, ms)
  })
}

function nowIso(): string {
  return new Date().toISOString()
}

function pushCommit(
  vault: VaultState,
  subject: string,
  affected: string[],
  path: string,
): void {
  const hash = randomHash()
  vault.git.commits.unshift({
    hash,
    author: 'Alice Chen',
    timestamp: nowIso(),
    subject,
    affected,
    diff: [
      `commit ${hash}`,
      'Author: Alice Chen <alice@acme.dev>',
      `Date:   ${nowIso()}`,
      '',
      `    ${subject}`,
      '',
      `diff --git a/${path} b/${path}`,
      'index 1a2b3c4..5d6e7f8 100644',
      `--- a/${path}`,
      `+++ b/${path}`,
      '@@ -1,6 +1,6 @@',
      ' {',
      '   "kind": "connection",',
      '-  "updated_at": "2025-12-11T09:12:44Z",',
      `+  "updated_at": "${nowIso()}",`,
      '   "logging_enabled": true',
      ' }',
    ],
  })
  vault.git.commits = vault.git.commits.slice(0, 30)
}

// ---------------------------------------------------------------------------
// Command dispatch
// ---------------------------------------------------------------------------

export async function mockInvoke(
  command: string,
  rawArgs?: Record<string, unknown>,
): Promise<
  | AppSnapshot
  | AiTerminalSettingsBundleDto
  | TerminalSessionInfoDto
  | TerminalSessionInfoDto[]
  | { runId: string }
  | GitRemoteTestResult
  | DiscoveredDto[]
  | SerialPortDto[]
  | PingSampleDto
  | TracerouteResultDto
  | TcpCheckResultDto
  | DnsLookupResultDto
  | VaultRecipientDto[]
  | LogReadPageDto
  | LogSearchMatchDto[]
  | UpdateCheckDto
  | InstallInfoDto
  | PackageManagerUpgradeDto
  | ExternalUpdateStatusDto
  | ManifestSignatureStatusDto
  | McpSettingsDto
  | BuiltinFilterRuleDto[]
  | undefined
> {
  const args = rawArgs as Args
  let vault = active()

  switch (command) {
    case 'get_snapshot':
      return snapshot()

    case 'record_notification':
      return snapshot()

    case 'mark_notifications_read':
      return snapshot()

    case 'clear_notifications':
      return snapshot()

    case 'dismiss_notification': {
      const id = stringArg(args, 'id')
      db.notifications = db.notifications.filter(notification => notification.id !== id)
      return snapshot()
    }

    case 'probe_providers': {
      await delay(420)
      setNotice(`${passwordManagerLabel()} · ${providersDto().sshAgentLabel}`, 'success')
      return snapshot()
    }

    case 'unlock_secret_provider': {
      const scheme = stringArg(args, 'scheme')
      if (scheme !== 'op' && scheme !== 'bw') {
        throw new Error(`unsupported secret provider scheme: ${scheme}`)
      }
      setNotice(
        scheme === 'op' ? '1Password signed in' : 'Opened Bitwarden unlock in your terminal',
        'success',
      )
      return undefined
    }

    case 'set_search': {
      db.searchQuery = stringArg(args, 'query')
      syncSelection()
      return snapshot()
    }

    case 'set_protocol_filter': {
      const filter = stringArg(args, 'filter') as ProtocolFilterId
      db.protocolFilter = ['all', 'ssh', 'rdp', 'vnc'].includes(filter) ? filter : 'all'
      syncSelection()
      return snapshot()
    }

    case 'select_vault': {
      const root = stringArg(args, 'root')
      const index = db.vaults.findIndex(row => row.root === root)
      if (index < 0) {
        setNotice(`Cannot switch vault: '${root}' is not mounted`, 'error')
        return snapshot()
      }
      if (index === db.activeIndex) {
        // Clicking the active vault row shows every connection it holds.
        db.folderFilter = null
        db.showDiscovered = false
        db.selectedDiscoveredId = null
        syncSelection()
        setNotice(`Showing every connection in '${active().name}'`)
        return snapshot()
      }
      db.activeIndex = index
      const next = active()
      db.folderFilter = null
      db.tagFilters.clear()
      db.searchQuery = ''
      db.showDiscovered = false
      db.selectedDiscoveredId = null
      db.selectedConnectionId = next.connections[0]?.id ?? null
      next.git.inspectedHash = null
      if (next.encrypted) next.locked = true
      setNotice(
        next.locked
          ? `Switched to vault '${next.name}' — unlock it to inspect entities`
          : `Switched to vault '${next.name}'`,
        next.locked ? 'warning' : 'success',
      )
      return snapshot()
    }

    case 'toggle_vault_expanded': {
      const root = stringArg(args, 'root')
      if (db.collapsedVaults.has(root)) db.collapsedVaults.delete(root)
      else db.collapsedVaults.add(root)
      return snapshot()
    }

    case 'select_folder': {
      const folderId = optionalStringArg(args, 'folderId')
      if (folderId && !folderById(vault, folderId)) {
        setNotice('Cannot select folder: not found', 'error')
        return snapshot()
      }
      db.folderFilter = folderId
      db.showDiscovered = false
      db.selectedDiscoveredId = null
      syncSelection()
      setNotice(folderId ? `Filtering by folder '${folderPath(vault, folderId)}'` : 'Showing all connections')
      return snapshot()
    }

    case 'toggle_folder_expanded': {
      const folderId = stringArg(args, 'folderId')
      if (db.collapsedFolders.has(folderId)) db.collapsedFolders.delete(folderId)
      else db.collapsedFolders.add(folderId)
      return snapshot()
    }

    case 'select_discovered_folder': {
      db.showDiscovered = true
      db.folderFilter = null
      db.selectedConnectionId = null
      db.selectedDiscoveredId = db.discovered[0]?.id ?? null
      setNotice(`Discovered ${db.discovered.length} host(s) from ~/.ssh/config — import or launch`)
      return snapshot()
    }

    case 'refresh_discovered': {
      db.discovered = discoveredHosts()
      if (!db.discovered.some(host => host.id === db.selectedDiscoveredId)) {
        db.selectedDiscoveredId = db.showDiscovered ? (db.discovered[0]?.id ?? null) : null
      }
      syncSelection()
      setNotice(`Refreshed discovered hosts — ${db.discovered.length} host(s) from ~/.ssh/config`, 'success')
      return snapshot()
    }

    case 'toggle_tag': {
      const tag = stringArg(args, 'tag')
      const multi = boolArg(args, 'multi')
      if (multi) {
        if (!db.tagFilters.delete(tag)) db.tagFilters.add(tag)
      } else {
        const onlyThis = db.tagFilters.size === 1 && db.tagFilters.has(tag)
        db.tagFilters.clear()
        if (!onlyThis) db.tagFilters.add(tag)
      }
      db.showDiscovered = false
      syncSelection()
      return snapshot()
    }

    case 'clear_filters': {
      db.folderFilter = null
      db.tagFilters.clear()
      db.searchQuery = ''
      db.protocolFilter = 'all'
      db.showDiscovered = false
      syncSelection()
      setNotice('Filters cleared')
      return snapshot()
    }

    case 'select_connection': {
      const id = stringArg(args, 'id')
      const connection = vault.connections.find(conn => conn.id === id)
      if (!connection) {
        setNotice('Connection not found', 'error')
        return snapshot()
      }
      db.selectedConnectionId = id
      db.selectedDiscoveredId = null
      db.showDiscovered = false
      vault.git.inspectedHash = null
      return snapshot()
    }

    case 'select_discovered': {
      const index = numberArg(args, 'index')
      const host = index === null ? undefined : db.discovered[index]
      if (!host) {
        setNotice(`No discovered host at index ${index ?? '?'}`, 'error')
        return snapshot()
      }
      db.selectedDiscoveredId = host.id
      db.selectedConnectionId = null
      db.showDiscovered = true
      setNotice(`Previewing discovered host '${host.name}' — not yet in vault`)
      return snapshot()
    }

    case 'launch_connection': {
      const id = stringArg(args, 'id')
      const forceNew = boolArg(args, 'forceNew')
      const runtimeOverrides = args?.runtimeOverrides
      const overrideCount =
        runtimeOverrides && typeof runtimeOverrides === 'object'
          ? Object.keys(runtimeOverrides as Record<string, unknown>).length
          : 0
      const connection = vault.connections.find(conn => conn.id === id)
      if (!connection) {
        setNotice('Launch failed: connection not found', 'error')
        return snapshot()
      }
      if (vault.locked) {
        setNotice('Vault is locked — unlock it before launching', 'warning')
        return snapshot()
      }
      const pending = pendingSecretApproval(vault, connection)
      if (pending) {
        setNotice(
          `Shared vault secret '${pending.secretRef}' is not approved for host '${pending.host}'; approve it before launching`,
          'error',
        )
        return snapshot()
      }
      const target =
        connection.protocol === 'ssh'
          ? db.preferredTerminal
            ? AVAILABLE_TERMINALS.find(terminal => terminal.id === db.preferredTerminal)?.label ?? 'Ghostty'
            : 'Ghostty'
          : connection.protocol === 'rdp'
            ? 'FreeRDP'
            : connection.protocol === 'serial'
              ? 'serial device'
              : 'TigerVNC'
      const overrideNote = overrideCount > 0 ? ` with ${overrideCount} one-off override(s)` : ''
      setNotice(
        forceNew
          ? `Opening new session '${connection.name}' in ${target}${overrideNote}`
          : `Launching '${connection.name}' into ${target}${overrideNote}`,
        'success',
      )
      return snapshot()
    }

    case 'launch_sftp': {
      const id = stringArg(args, 'id')
      const connection = vault.connections.find(conn => conn.id === id)
      if (!connection) {
        setNotice('SFTP launch failed: connection not found', 'error')
        return snapshot()
      }
      if (vault.locked) {
        setNotice('Vault is locked — unlock it before launching SFTP', 'warning')
        return snapshot()
      }
      if (connection.protocol !== 'ssh') {
        setNotice('SFTP launch is only supported for SSH connections', 'error')
        return snapshot()
      }
      const pending = pendingSecretApproval(vault, connection)
      if (pending) {
        setNotice(
          `Shared vault secret '${pending.secretRef}' is not approved for host '${pending.host}'; approve it before launching`,
          'error',
        )
        return snapshot()
      }
      const target = db.preferredTerminal
        ? AVAILABLE_TERMINALS.find(terminal => terminal.id === db.preferredTerminal)?.label ?? 'Ghostty'
        : 'Ghostty'
      setNotice(`Launching SFTP for '${connection.name}' into ${target}`, 'success')
      return snapshot()
    }

    case 'duplicate_connection': {
      const id = stringArg(args, 'id')
      if (vault.locked) {
        setNotice('Vault is locked — unlock it before duplicating a connection', 'error')
        return snapshot()
      }
      const source = vault.connections.find(conn => conn.id === id)
      if (!source) {
        setNotice('Duplicate failed: connection not found', 'error')
        return snapshot()
      }
      const copy: ConnRow = {
        ...source,
        id: newId(),
        name: `${source.name} (Copy)`,
        tags: [...source.tags],
        extra: { ...source.extra },
        sshTunnels: source.sshTunnels ? source.sshTunnels.map(t => ({ ...t })) : undefined,
        serialConfig: source.serialConfig ? { ...source.serialConfig } : null,
      }
      vault.connections.push(copy)
      db.selectedConnectionId = copy.id
      db.showDiscovered = false
      pushCommit(
        vault,
        `connections: duplicate ${source.name} -> ${copy.name}`,
        [copy.id],
        `connections/${copy.id}.json`,
      )
      setNotice(`Duplicated '${source.name}' as '${copy.name}'`, 'success')
      return snapshot()
    }

    case 'quick_connect': {
      const protocol = stringArg(args, 'protocol').trim().toLowerCase()
      const host = stringArg(args, 'host').trim()
      if (!host) {
        setNotice('Quick Connect failed: host cannot be empty', 'error')
        return snapshot()
      }
      if (protocol !== 'ssh' && protocol !== 'rdp' && protocol !== 'vnc') {
        setNotice(`Quick Connect failed: unsupported protocol '${protocol}'`, 'error')
        return snapshot()
      }
      const rawPort = args?.port
      const port = typeof rawPort === 'number' && rawPort > 0 ? rawPort : defaultPort(protocol)
      const username = typeof args?.username === 'string' && args.username.trim() ? args.username.trim() : null
      const saveToVault = boolArg(args, 'saveToVault')
      const displayName = typeof args?.name === 'string' && args.name.trim() ? args.name.trim() : host
      if (saveToVault) {
        if (vault.locked) {
          setNotice('Vault is locked — unlock it before saving a Quick Connect entry', 'error')
          return snapshot()
        }
        const entry: ConnRow = {
          id: newId(),
          name: displayName,
          protocol,
          host,
          port,
          username,
          folderId: null,
          tags: ['quick-connect'],
          authMethod: protocol === 'ssh' ? 'ssh-agent' : null,
          identityId: null,
          secretRef: null,
          jumpHost: null,
          identityFile: null,
          loggingEnabled: db.defaultLogging,
          extra: {},
        }
        vault.connections.push(entry)
        db.selectedConnectionId = entry.id
        db.showDiscovered = false
        pushCommit(vault, `connections: add ${entry.name}`, [entry.id], `connections/${entry.id}.json`)
      }
      const endpoint = username ? `${username}@${host}:${port}` : `${host}:${port}`
      setNotice(
        saveToVault
          ? `Saved and launched Quick Connect ${protocol.toUpperCase()} → ${endpoint}`
          : `Launched Quick Connect ${protocol.toUpperCase()} → ${endpoint}`,
        'success',
      )
      return snapshot()
    }

    case 'launch_discovered': {
      const index = numberArg(args, 'index')
      const host = index === null ? undefined : db.discovered[index]
      if (!host) {
        setNotice('Launch failed: no discovered host at that index', 'error')
        return snapshot()
      }
      db.selectedDiscoveredId = host.id
      setNotice(`Launching '${host.name}' — ${host.host}:${host.port}`, 'success')
      return snapshot()
    }

    case 'import_discovered': {
      const index = numberArg(args, 'index')
      const host = index === null ? undefined : db.discovered[index]
      if (!host) {
        setNotice('Import failed: no discovered host at that index', 'error')
        return snapshot()
      }
      const existing = vault.connections.find(conn => conn.name === host.name)
      if (existing) {
        db.selectedConnectionId = existing.id
        setNotice(`'${host.name}' is already in this vault`, 'warning')
        return snapshot()
      }
      const connection: ConnRow = {
        id: newId(),
        name: host.name,
        protocol: 'ssh',
        host: host.host,
        port: host.port,
        username: host.username,
        folderId: null,
        tags: ['ssh', 'imported'],
        authMethod: null,
        identityId: null,
        secretRef: null,
        jumpHost: null,
        identityFile: null,
        loggingEnabled: true,
        extra: {},
      }
      vault.connections.push(connection)
      db.selectedConnectionId = connection.id
      db.showDiscovered = false
      pushCommit(vault, `vault: import ${connection.name}`, [connection.id], `connections/${connection.id}.json`)
      setNotice(`Imported '${connection.name}' into ${vault.name}`, 'success')
      return snapshot()
    }

    case 'probe_ssh_ciphers': {
      const id = stringArg(args, 'id')
      const connection = vault.connections.find(conn => conn.id === id)
      if (!connection) {
        setNotice('SSH probe failed: connection not found', 'error')
        return snapshot()
      }
      db.selectedConnectionId = connection.id
      db.probingConnectionId = connection.id
      await delay(650)
      connection.extra.ssh_security_tier =
        connection.extra.ssh_security_tier === 'PostQuantum' ? 'Modern' : 'PostQuantum'
      db.probingConnectionId = null
      setNotice(
        `SSH security checked for '${connection.name}'`,
        'success',
      )
      return snapshot()
    }

    case 'prepare_bulk_ssh_probe': {
      const vaultRoot = optionalStringArg(args, 'vaultRoot')
      if (vaultRoot && vaultRoot !== vault.root) {
        const index = db.vaults.findIndex(row => row.root === vaultRoot)
        if (index < 0) throw new Error(`unknown vault '${vaultRoot}'`)
        db.activeIndex = index
        vault = active()
        db.folderFilter = null
        db.showDiscovered = false
      }
      if (vault.locked) {
        throw new Error('Probe blocked: vault is locked — unlock it before probing')
      }
      const folderId = optionalStringArg(args, 'folderId')
      let allowed: Set<string> | null = null
      if (folderId) {
        if (!folderById(vault, folderId)) throw new Error('Probe failed: folder not found')
        allowed = folderSubtree(vault, folderId)
      }
      const targets = vault.connections
        .filter(conn => conn.protocol === 'ssh')
        .filter(conn => !allowed || (conn.folderId !== null && allowed.has(conn.folderId)))
        .map(conn => {
          const resolved = tryResolveTemplate(conn.host, variableMap(vault, conn))
          return {
            connectionId: conn.id,
            name: conn.name,
            host: resolved ?? conn.host,
            port: conn.port,
            folderName: folderById(vault, conn.folderId)?.name ?? null,
            currentTier: conn.extra.ssh_security_tier ?? null,
            resolveError: resolved === null ? 'cannot resolve host template' : null,
          }
        })
        .sort(
          (left, right) =>
            String(left.folderName ?? '').localeCompare(String(right.folderName ?? '')) ||
            left.name.localeCompare(right.name) ||
            left.connectionId.localeCompare(right.connectionId),
        )
      const plan: BulkSshProbePlanDto = { vaultRoot: vault.root, targets }
      return plan as unknown as AppSnapshot
    }

    case 'probe_ssh_ciphers_dry_run': {
      const connectionId = stringArg(args, 'connectionId')
      if (vault.locked) {
        throw new Error('Probe blocked: vault is locked — unlock it before probing')
      }
      const connection = vault.connections.find(conn => conn.id === connectionId)
      if (!connection) throw new Error('Probe failed: connection not found')
      if (connection.protocol !== 'ssh') throw new Error('Probe failed: connection is not SSH')
      const host = tryResolveTemplate(connection.host, variableMap(vault, connection))
      if (host === null) throw new Error(`Probe failed: cannot resolve host '${connection.host}'`)
      await delay(320)
      const isLegacy = connection.name.includes('serial')
      const result: BulkSshProbeResultDto = isLegacy
        ? {
            connectionId: connection.id,
            host,
            port: connection.port,
            tier: 'Legacy',
            kexAlgorithms: 'diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1',
            ciphers: 'aes256-ctr,aes128-ctr,aes256-cbc,aes128-cbc',
            warnings: [
              'LEGACY profile selected: SHA-1 key exchange and ssh-rsa host keys are cryptographically weak and should be upgraded.',
            ],
          }
        : {
            connectionId: connection.id,
            host,
            port: connection.port,
            tier: 'Modern',
            kexAlgorithms:
              'curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256',
            ciphers: 'chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com',
            warnings: [],
          }
      return result as unknown as AppSnapshot
    }

    case 'apply_bulk_ssh_probes': {
      const vaultRoot = stringArg(args, 'vaultRoot')
      if (vault.locked || vaultRoot !== vault.root) {
        throw new Error('Vault changed or locked while reviewing probes')
      }
      const items = (args?.items as ApplyBulkSshProbeItemInput[] | undefined) ?? []
      const validTiers = ['PostQuantum', 'Modern', 'Compat', 'Legacy', 'AncientLegacy']
      let applied = 0
      const paths: string[] = []
      for (const item of items) {
        if (!validTiers.includes(item.tier)) {
          throw new Error(`unknown SSH security tier '${item.tier}'`)
        }
        const connection = vault.connections.find(conn => conn.id === item.connectionId)
        if (!connection || connection.protocol !== 'ssh') continue
        connection.extra.ssh_security_tier = item.tier
        applied += 1
        paths.push(`connections/${connection.id}.json`)
      }
      if (applied > 0) {
        pushCommit(
          vault,
          `vault: apply ssh cipher probes (${applied} connections)`,
          paths,
          paths[0] ?? 'connections',
        )
      }
      setNotice(`Applied SSH cipher probes to ${applied} connection(s)`, 'success')
      return snapshot()
    }

    case 'save_connection': {
      const input = payloadArg<SaveConnectionInput>(args, 'payload')
      if (input.vaultRoot && input.vaultRoot !== vault.root) {
        const index = db.vaults.findIndex(row => row.root === input.vaultRoot)
        if (index < 0) {
          setNotice(`Save failed: unknown vault '${input.vaultRoot}'`, 'error')
          return snapshot()
        }
        db.activeIndex = index
        vault = active()
        db.folderFilter = null
        db.tagFilters.clear()
        db.searchQuery = ''
        db.showDiscovered = false
        db.selectedDiscoveredId = null
      }
      const name = input.name.trim()
      const host = input.host.trim()
      if (!name) {
        setNotice('Connection name cannot be empty', 'error')
        return snapshot()
      }
      if (!host) {
        setNotice('Host cannot be empty', 'error')
        return snapshot()
      }
      if (input.folderId && !folderById(vault, input.folderId)) {
        setNotice('Save failed: folder not found', 'error')
        return snapshot()
      }
      const existing = input.id ? vault.connections.find(conn => conn.id === input.id) : undefined
      const port = input.port && input.port > 0 ? input.port : defaultPort(input.protocol)
      const trimmed = (value: string | null | undefined) => (value && value.trim() ? value.trim() : null)
      const connection: ConnRow = existing ?? {
        id: newId(),
        name,
        protocol: input.protocol,
        host,
        port,
        username: null,
        folderId: null,
        tags: [],
        authMethod: null,
        identityId: null,
        secretRef: null,
        jumpHost: null,
        identityFile: null,
        loggingEnabled: false,
        extra: {},
      }
      connection.name = name
      connection.protocol = input.protocol
      connection.host = host
      connection.port = port
      connection.username = trimmed(input.username)
      connection.folderId = input.folderId ?? null
      connection.tags = input.tags.map(tag => tag.trim()).filter(Boolean)
      connection.authMethod = trimmed(input.authMethod)
      connection.identityId = trimmed(input.identityId)
      connection.secretRef = trimmed(input.secretRef)
      connection.jumpHost = trimmed(input.jumpHost)
      connection.identityFile = trimmed(input.identityFile)
      connection.loggingEnabled = input.loggingEnabled
      connection.serialConfig = input.serialConfig ?? null
      connection.rdpClient = trimmed(input.rdpClient)
      connection.proxyCommand = trimmed(input.proxyCommand)
      connection.initScript = trimmed(input.initScript)
      if (input.protocol === 'ssh' && input.sshTunnels !== undefined) {
        connection.sshTunnels = input.sshTunnels ?? []
      } else if (input.protocol !== 'ssh') {
        connection.sshTunnels = []
      }
      if (input.protocol === 'ssh') {
        if (input.sshKeepaliveSecs !== null && input.sshKeepaliveSecs !== undefined) {
          connection.extra.ssh_keepalive_secs = String(input.sshKeepaliveSecs)
        } else {
          delete connection.extra.ssh_keepalive_secs
        }
        if (input.ptyAntiIdle === 'true' || input.ptyAntiIdle === 'false') {
          connection.extra.pty_anti_idle = input.ptyAntiIdle
        } else {
          delete connection.extra.pty_anti_idle
        }
        if (input.keepaliveMaxIdleMins !== null && input.keepaliveMaxIdleMins !== undefined) {
          connection.extra.keepalive_max_idle_mins = String(input.keepaliveMaxIdleMins)
        } else {
          delete connection.extra.keepalive_max_idle_mins
        }
        if (input.sshForwardAgent) {
          connection.extra.ssh_forward_agent = 'true'
        } else {
          delete connection.extra.ssh_forward_agent
        }
      }
      if (!existing) vault.connections.push(connection)
      db.selectedConnectionId = connection.id
      db.showDiscovered = false
      pushCommit(
        vault,
        `connections: ${existing ? 'update' : 'add'} ${connection.name}`,
        [connection.id],
        `connections/${connection.id}.json`,
      )
      setNotice(`Saved connection '${connection.name}'`, 'success')
      return snapshot()
    }

    case 'delete_connection': {
      const id = stringArg(args, 'id')
      const connection = vault.connections.find(conn => conn.id === id)
      if (!connection) {
        setNotice('Delete failed: connection not found', 'error')
        return snapshot()
      }
      vault.connections = vault.connections.filter(conn => conn.id !== id)
      delete vault.overlay.connectionOverrides[id]
      db.selectedConnectionId = null
      syncSelection()
      pushCommit(vault, `connections: remove ${connection.name}`, ['*'], `connections/${id}.json`)
      setNotice(`Deleted connection '${connection.name}'`, 'success')
      return snapshot()
    }

    case 'bulk_delete_connections': {
      const ids = Array.isArray(args?.connectionIds) ? (args?.connectionIds as unknown[]) : []
      const connectionIds = ids.filter((id): id is string => typeof id === 'string')
      if (connectionIds.length === 0) {
        setNotice('Select at least one connection to delete', 'error')
        return snapshot()
      }
      const idSet = new Set(connectionIds)
      const removed = vault.connections.filter(conn => idSet.has(conn.id))
      if (removed.length === 0) {
        setNotice('Delete failed: selected connections not found', 'error')
        return snapshot()
      }
      vault.connections = vault.connections.filter(conn => !idSet.has(conn.id))
      for (const id of connectionIds) delete vault.overlay.connectionOverrides[id]
      if (db.selectedConnectionId && idSet.has(db.selectedConnectionId)) {
        db.selectedConnectionId = null
      }
      syncSelection()
      pushCommit(
        vault,
        `connections: remove ${removed.length} connection${removed.length === 1 ? '' : 's'}`,
        ['*'],
        'connections',
      )
      setNotice(`Deleted ${removed.length} connection${removed.length === 1 ? '' : 's'}`, 'success')
      return snapshot()
    }

    case 'bulk_move_connections': {
      const ids = Array.isArray(args?.connectionIds) ? (args?.connectionIds as unknown[]) : []
      const connectionIds = ids.filter((id): id is string => typeof id === 'string')
      const folderId = optionalStringArg(args, 'folderId')
      if (connectionIds.length === 0) {
        setNotice('Select at least one connection to move', 'error')
        return snapshot()
      }
      if (folderId && !folderById(vault, folderId)) {
        setNotice('Move failed: folder not found', 'error')
        return snapshot()
      }
      const idSet = new Set(connectionIds)
      const moved = vault.connections.filter(conn => idSet.has(conn.id))
      if (moved.length === 0) {
        setNotice('Move failed: selected connections not found', 'error')
        return snapshot()
      }
      for (const conn of moved) conn.folderId = folderId
      pushCommit(
        vault,
        `connections: move ${moved.length} connection${moved.length === 1 ? '' : 's'}`,
        moved.map(conn => conn.id),
        'connections',
      )
      setNotice(
        `Moved ${moved.length} connection${moved.length === 1 ? '' : 's'} to ${
          folderId ? `'${folderById(vault, folderId)?.name ?? 'folder'}'` : 'the vault root'
        }`,
        'success',
      )
      return snapshot()
    }

    case 'bulk_tag_connections': {
      const ids = Array.isArray(args?.connectionIds) ? (args?.connectionIds as unknown[]) : []
      const connectionIds = ids.filter((id): id is string => typeof id === 'string')
      const addRaw = Array.isArray(args?.addTags) ? (args?.addTags as unknown[]) : []
      const removeRaw = Array.isArray(args?.removeTags) ? (args?.removeTags as unknown[]) : []
      const cleanTag = (value: unknown) =>
        typeof value === 'string' ? value.trim() : ''
      const addTags = [...new Set(addRaw.map(cleanTag).filter(Boolean))]
      const removeTags = [...new Set(removeRaw.map(cleanTag).filter(Boolean))]
      const removeSet = new Set(removeTags.map(tag => tag.toLowerCase()))
      if (connectionIds.length === 0) {
        setNotice('Select at least one connection to tag', 'error')
        return snapshot()
      }
      if (addTags.length === 0 && removeTags.length === 0) {
        setNotice('Enter at least one tag to add or remove', 'error')
        return snapshot()
      }
      const idSet = new Set(connectionIds)
      const tagged = vault.connections.filter(conn => idSet.has(conn.id))
      if (tagged.length === 0) {
        setNotice('Tag update failed: selected connections not found', 'error')
        return snapshot()
      }
      for (const conn of tagged) {
        const kept = conn.tags.filter(tag => !removeSet.has(tag.toLowerCase()))
        for (const tag of addTags) {
          if (!kept.some(existing => existing.toLowerCase() === tag.toLowerCase())) {
            kept.push(tag)
          }
        }
        conn.tags = kept
      }
      pushCommit(
        vault,
        `connections: update tags on ${tagged.length} connection${tagged.length === 1 ? '' : 's'}`,
        tagged.map(conn => conn.id),
        'connections',
      )
      setNotice(
        `Updated tags on ${tagged.length} connection${tagged.length === 1 ? '' : 's'}`,
        'success',
      )
      return snapshot()
    }

    case 'approve_connection_command': {
      const connectionId = stringArg(args, 'connectionId')
      const connection = vault.connections.find(conn => conn.id === connectionId)
      if (!connection) {
        setNotice('Approve failed: connection not found', 'error')
        return snapshot()
      }
      if (vault.locked) {
        setNotice('Vault is locked — unlock it before approving a command', 'error')
        return snapshot()
      }
      const expectedDigest = optionalStringArg(args, 'expectedDigest') ?? ''
      const preview = commandApprovalPreview(vault, connection)
      if (!preview.commandApprovalDigest) {
        setNotice('Approve failed: connection has no vault-defined command', 'error')
        return snapshot()
      }
      if (expectedDigest === '') {
        setNotice('Approve failed: expected command digest is required', 'error')
        return snapshot()
      }
      if (expectedDigest !== preview.commandApprovalDigest) {
        setNotice(
          'Approve failed: resolved command changed since it was displayed — review the command again',
          'error',
        )
        return snapshot()
      }
      setNotice(`Approved custom command for '${connection.name}'`, 'success')
      return snapshot()
    }

    case 'create_folder': {
      const name = stringArg(args, 'name').trim()
      const parentId = optionalStringArg(args, 'parentId')
      if (!name) {
        setNotice('Folder name cannot be empty', 'error')
        return snapshot()
      }
      if (parentId && !folderById(vault, parentId)) {
        setNotice('Create folder failed: parent folder not found', 'error')
        return snapshot()
      }
      const duplicate = vault.folders.some(
        folder => folder.parentId === parentId && folder.name.toLowerCase() === name.toLowerCase(),
      )
      if (duplicate) {
        setNotice(`A folder named '${name}' already exists here`, 'warning')
        return snapshot()
      }
      const folder: FolderRow = {
        id: newId(),
        name,
        parentId,
        sortOrder: vault.folders.filter(row => row.parentId === parentId).length,
        defaults: {},
      }
      vault.folders.push(folder)
      if (parentId) db.collapsedFolders.delete(parentId)
      pushCommit(vault, `folders: add ${folder.name}`, ['*'], `folders/${folder.id}.json`)
      setNotice(`Created folder '${folder.name}'`, 'success')
      return snapshot()
    }

    case 'move_folder': {
      const id = stringArg(args, 'id')
      const up = boolArg(args, 'up')
      const folder = folderById(vault, id)
      if (!folder) {
        setNotice('Move failed: folder not found', 'error')
        return snapshot()
      }
      const siblings = vault.folders
        .filter(row => row.parentId === folder.parentId)
        .sort(compareFolders)
      const index = siblings.findIndex(row => row.id === folder.id)
      const target = index + (up ? -1 : 1)
      if (index < 0 || target < 0 || target >= siblings.length) {
        setNotice(`Folder '${folder.name}' is already at the ${up ? 'top' : 'bottom'}`, 'idle')
        return snapshot()
      }
      const reordered = [...siblings]
      const [moved] = reordered.splice(index, 1)
      reordered.splice(target, 0, moved)
      reordered.forEach((row, position) => {
        row.sortOrder = position
      })
      setNotice(`Moved folder '${folder.name}' ${up ? 'up' : 'down'}`, 'success')
      return snapshot()
    }

    case 'reorder_folder': {
      const draggedId = stringArg(args, 'draggedId')
      const targetId = stringArg(args, 'targetId')
      const dragged = folderById(vault, draggedId)
      const target = folderById(vault, targetId)
      if (!dragged || !target) {
        setNotice('Reorder failed: folder not found', 'error')
        return snapshot()
      }
      if (dragged.id === target.id) return snapshot()
      if (dragged.parentId !== target.parentId) {
        setNotice('Reorder failed: folders must share a parent', 'error')
        return snapshot()
      }
      const siblings = vault.folders
        .filter(row => row.parentId === dragged.parentId)
        .sort(compareFolders)
      const from = siblings.findIndex(row => row.id === dragged.id)
      const to = siblings.findIndex(row => row.id === target.id)
      if (from < 0 || to < 0) {
        setNotice('Reorder failed: folder not found', 'error')
        return snapshot()
      }
      const reordered = siblings.filter(row => row.id !== dragged.id)
      // Indices shift left once the dragged folder leaves the list.
      reordered.splice(from < to ? to - 1 : to, 0, dragged)
      reordered.forEach((row, position) => {
        row.sortOrder = position
      })
      setNotice(`Moved folder '${dragged.name}' before '${target.name}'`, 'success')
      return snapshot()
    }

    case 'move_folder_to_parent': {
      const folderId = stringArg(args, 'folderId')
      const parentId = optionalStringArg(args, 'parentId')
      const folder = folderById(vault, folderId)
      if (!folder) {
        setNotice('Folder not found', 'error')
        return snapshot()
      }
      if (folder.parentId === parentId) return snapshot()
      if (parentId) {
        const target = folderById(vault, parentId)
        if (!target) {
          setNotice('Target folder not found', 'error')
          return snapshot()
        }
        // Walk the target's ancestor chain: the folder can never land inside
        // itself or one of its own subfolders.
        const seen = new Set<string>()
        let cursor: string | null = parentId
        while (cursor && !seen.has(cursor)) {
          if (cursor === folder.id) {
            setNotice('Cannot move a folder into itself or one of its subfolders', 'error')
            return snapshot()
          }
          seen.add(cursor)
          cursor = folderById(vault, cursor)?.parentId ?? null
        }
      }
      const duplicate = vault.folders.some(
        row =>
          row.id !== folder.id &&
          row.parentId === parentId &&
          row.name.toLowerCase() === folder.name.toLowerCase(),
      )
      if (duplicate) {
        setNotice('A folder with that name already exists in the destination', 'error')
        return snapshot()
      }
      const siblings = vault.folders.filter(row => row.parentId === parentId)
      folder.sortOrder =
        siblings.length > 0 ? Math.max(...siblings.map(row => row.sortOrder)) + 1 : 0
      folder.parentId = parentId
      if (parentId) db.collapsedFolders.delete(parentId)
      const destination = parentId ? (folderById(vault, parentId)?.name ?? 'Root') : 'Root'
      setNotice(`Moved folder '${folder.name}' to ${parentId ? `'${destination}'` : destination}`, 'success')
      return snapshot()
    }

    case 'delete_folder': {
      const id = stringArg(args, 'id')
      const folder = folderById(vault, id)
      if (!folder) {
        setNotice('Delete failed: folder not found', 'error')
        return snapshot()
      }
      const parentId = folder.parentId
      for (const row of vault.folders) {
        if (row.parentId === id) row.parentId = parentId
      }
      for (const conn of vault.connections) {
        if (conn.folderId === id) conn.folderId = parentId
      }
      delete vault.overlay.folderVars[id]
      vault.folders = vault.folders.filter(row => row.id !== id)
      if (db.folderFilter === id) db.folderFilter = null
      syncSelection()
      pushCommit(vault, `folders: remove ${folder.name}`, ['*'], `folders/${id}.json`)
      setNotice(`Deleted folder '${folder.name}' — contents moved to ${folderPath(vault, parentId)}`, 'success')
      return snapshot()
    }

    case 'create_vault': {
      const name = stringArg(args, 'name').trim()
      const encrypt = boolArg(args, 'encrypt')
      const password = stringArg(args, 'password')
      if (!name) {
        setNotice('Vault name cannot be empty', 'error')
        return snapshot()
      }
      if (db.vaults.some(row => row.name.toLowerCase() === name.toLowerCase())) {
        setNotice(`A vault named '${name}' already exists`, 'error')
        return snapshot()
      }
      if (encrypt && !password) {
        setNotice('Encryption requires a vault password', 'error')
        return snapshot()
      }
      const remember = rememberArg(args)
      const id = newId()
      const slug = name
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-|-$/g, '')
      const created: VaultState = {
        id,
        name,
        root: `${VAULTS_ROOT}/${slug || 'vault'}`,
        branch: 'main',
        encrypted: encrypt,
        locked: false,
        gitSyncMode: 'instant',
        gitAutoPullMins: 5,
        gitAuth: { mode: 'system-default', identityFile: null, personalIdentityId: null, sshAgentRef: null },
        keychainPassphrase: encrypt && remember,
        folders: [],
        connections: [],
        identities: [],
        overlay: {
          vaultVars: {},
          folderVars: {},
          tagVars: {},
          connectionOverrides: {},
          identityOverrides: {},
        },
        gitStatusScope: 'selected-connection',
        git: {
          remote: '',
          status: [],
          inspectedHash: null,
          commits: [
            {
              hash: randomHash(),
              author: 'Alice Chen',
              timestamp: nowIso(),
              subject: 'Initialise vault',
              affected: ['*'],
              diff: genericDiff('vault.json', 'Initialise vault'),
            },
          ],
        },
        sessions: [],
        logDir: `${LOG_ROOT}/${id}`,
        recipients: [],
        manifestSignature: {
          status: 'unsigned',
          signerId: null,
          fingerprint: null,
          detail: null,
        },
      }
      db.vaults.push(created)
      db.activeIndex = db.vaults.length - 1
      db.folderFilter = null
      db.tagFilters.clear()
      db.searchQuery = ''
      db.showDiscovered = false
      db.selectedConnectionId = null
      db.selectedDiscoveredId = null
      setNotice(
        encrypt
          ? `Created encrypted vault '${name}'${
              remember ? ' · passphrase saved in the OS keychain' : ''
            }`
          : `Created vault '${name}'`,
        'success',
      )
      return snapshot()
    }

    case 'clone_vault': {
      const name = stringArg(args, 'name').trim()
      const url = stringArg(args, 'url').trim()
      if (!name) {
        setNotice('Vault name cannot be empty', 'error')
        return snapshot()
      }
      if (!/^(https?:\/\/|ssh:\/\/|git@)/.test(url)) {
        setNotice('Enter a Git URL (https://…, ssh://… or git@host:repo.git)', 'error')
        return snapshot()
      }
      if (db.vaults.some(row => row.name.toLowerCase() === name.toLowerCase())) {
        setNotice(`A vault named '${name}' already exists`, 'error')
        return snapshot()
      }
      const id = newId()
      const slug = name
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-|-$/g, '')
      const created: VaultState = {
        id,
        name,
        root: `${VAULTS_ROOT}/${slug || 'vault'}`,
        branch: 'main',
        encrypted: false,
        locked: false,
        gitSyncMode: 'instant',
        gitAutoPullMins: 5,
        gitAuth: { mode: 'system-default', identityFile: null, personalIdentityId: null, sshAgentRef: null },
        keychainPassphrase: false,
        folders: [],
        connections: [],
        identities: [],
        overlay: {
          vaultVars: {},
          folderVars: {},
          tagVars: {},
          connectionOverrides: {},
          identityOverrides: {},
        },
        gitStatusScope: 'selected-connection',
        git: {
          remote: url,
          status: [],
          inspectedHash: null,
          commits: [
            {
              hash: randomHash(),
              author: 'Git',
              timestamp: nowIso(),
              subject: `Initial clone from ${url.replace(/\/\/[^/]*@/, '//***@')}`,
              affected: ['*'],
              diff: genericDiff('vault.json', 'Initial clone'),
            },
          ],
        },
        sessions: [],
        logDir: `${LOG_ROOT}/${id}`,
        recipients: [],
        manifestSignature: {
          status: 'unsigned',
          signerId: null,
          fingerprint: null,
          detail: null,
        },
      }
      db.vaults.push(created)
      db.activeIndex = db.vaults.length - 1
      db.folderFilter = null
      db.tagFilters.clear()
      db.searchQuery = ''
      db.showDiscovered = false
      db.selectedConnectionId = null
      db.selectedDiscoveredId = null
      setNotice(`Cloned vault '${name}' from origin`, 'success')
      return snapshot()
    }

    case 'unlock_vault': {
      const password = stringArg(args, 'password')
      if (!vault.encrypted) {
        setNotice('This vault is not encrypted — nothing to unlock')
        return snapshot()
      }
      if (!password) {
        setNotice('Enter the vault password to unlock', 'error')
        return snapshot()
      }
      const remember = rememberArg(args)
      vault.locked = false
      vault.keychainPassphrase = remember
      setNotice(
        `Vault '${vault.name}' unlocked${
          remember ? ' · passphrase saved in the OS keychain' : ''
        }`,
        'success',
      )
      return snapshot()
    }

    case 'unlock_vault_from_keychain': {
      if (!vault.locked) return snapshot()
      if (!vault.keychainPassphrase) {
        throw new Error('No saved passphrase found in OS Keychain for this vault')
      }
      vault.locked = false
      setNotice(`Vault '${vault.name}' unlocked from the OS keychain`, 'success')
      return snapshot()
    }

    case 'lock_vault': {
      if (!vault.encrypted) {
        setNotice('Vault is plaintext — enable encryption to lock it', 'warning')
        return snapshot()
      }
      vault.locked = true
      setNotice(`Vault '${vault.name}' locked`, 'success')
      return snapshot()
    }

    case 'encrypt_vault': {
      const password = stringArg(args, 'password')
      if (!password) {
        setNotice('Enter a vault password to encrypt', 'error')
        return snapshot()
      }
      const remember = rememberArg(args)
      vault.encrypted = true
      vault.locked = false
      vault.keychainPassphrase = remember
      setNotice(
        `Vault encrypted at rest${
          remember ? ' · passphrase saved in the OS keychain' : ''
        }`,
        'success',
      )
      return snapshot()
    }

    case 'forget_vault_passphrase': {
      if (!vault.keychainPassphrase) {
        setNotice(`No saved passphrase for '${vault.name}'`, 'idle')
        return snapshot()
      }
      vault.keychainPassphrase = false
      setNotice(`Removed the saved passphrase for '${vault.name}' from the OS keychain`, 'success')
      return snapshot()
    }

    case 'git_refresh':
      vault.git.inspectedHash = null
      setNotice(`Git refreshed — ${vault.git.status.length} changed file(s)`, 'success')
      return snapshot()

    case 'git_pull': {
      if (!vault.git.remote) {
        setNotice('Cannot pull: no Git remote configured — add one in Vault Settings', 'error')
        return snapshot()
      }
      pushCommit(vault, 'chore(vault): fast-forward from origin', ['*'], 'vault.json')
      setNotice(`Pulled origin/${vault.branch} — ${vault.connections.length} connection(s) loaded`, 'success')
      return snapshot()
    }

    case 'git_push': {
      if (!vault.git.remote) {
        setNotice('Cannot push: no Git remote configured — add one in Vault Settings', 'error')
        return snapshot()
      }
      setNotice(`Pushed origin/${vault.branch}`, 'success')
      return snapshot()
    }

    case 'git_sync_now': {
      // No remote means there is nothing to sync: stay quiet instead of
      // raising an error on every automatic sync after an edit.
      if (!vault.git.remote) return snapshot()
      setNotice(`Synced origin/${vault.branch} — pulled and pushed`, 'success')
      return snapshot()
    }

    case 'git_commit_all': {
      const message = optionalStringArg(args, 'message')
      if (vault.git.status.length === 0) {
        setNotice('Working tree is already clean')
        return snapshot()
      }
      const subject = message ?? 'chore(vault): sync changes from Pylora'
      vault.git.status = []
      pushCommit(vault, subject, ['*'], 'vault.json')
      setNotice(`Committed vault changes: ${subject}`, 'success')
      return snapshot()
    }

    case 'git_set_scope': {
      const scope = stringArg(args, 'scope')
      if (scope !== 'selected-connection' && scope !== 'entire-vault') {
        setNotice(`Unknown Git scope '${scope}'`, 'error')
        return snapshot()
      }
      vault.gitStatusScope = scope
      vault.git.inspectedHash = null
      return snapshot()
    }

    case 'git_inspect_commit': {
      const hash = stringArg(args, 'hash')
      vault.git.inspectedHash = vault.git.inspectedHash === hash ? null : hash
      return snapshot()
    }

    case 'git_revert_commit': {
      const hash = stringArg(args, 'hash')
      const commit = vault.git.commits.find(row => row.hash === hash)
      if (!commit) {
        setNotice('Revert failed: commit not found', 'error')
        return snapshot()
      }
      vault.git.inspectedHash = null
      pushCommit(vault, `Revert "${commit.subject}"`, ['*'], 'vault.json')
      setNotice(`Reverted ${shortHash(hash)} as a new commit`, 'success')
      return snapshot()
    }

    case 'git_restore_vault_to_commit': {
      const hash = stringArg(args, 'hash')
      const commit = vault.git.commits.find(row => row.hash === hash)
      if (!commit) {
        setNotice('Restore failed: commit not found', 'error')
        return snapshot()
      }
      vault.git.inspectedHash = null
      pushCommit(vault, `Restore vault to ${shortHash(hash)}`, ['*'], 'vault.json')
      setNotice(`Restored vault to ${shortHash(hash)}`, 'success')
      return snapshot()
    }

    case 'git_restore_connection_to_commit': {
      const id = stringArg(args, 'id')
      const hash = stringArg(args, 'hash')
      const commit = vault.git.commits.find(row => row.hash === hash)
      const connection = vault.connections.find(row => row.id === id)
      if (!commit) {
        setNotice('Restore failed: commit not found', 'error')
        return snapshot()
      }
      if (!connection) {
        setNotice('Restore failed: connection not found', 'error')
        return snapshot()
      }
      vault.git.inspectedHash = null
      pushCommit(
        vault,
        `Restore connection ${connection.name} to ${shortHash(hash)}`,
        [id],
        `connections/${id}.json`,
      )
      setNotice(`Restored ${connection.name} to ${shortHash(hash)}`, 'success')
      return snapshot()
    }

    case 'set_git_remote': {
      const url = stringArg(args, 'url').trim()
      if (url && !/^(https?:\/\/|ssh:\/\/|git@|\/|file:\/\/)/.test(url)) {
        setNotice('Enter a Git URL (https://…, ssh://…, git@host:repo.git or a local path)', 'error')
        return snapshot()
      }
      vault.git.remote = url
      setNotice(url ? 'Git remote updated' : 'Git remote cleared', 'success')
      return snapshot()
    }

    case 'update_vault_git_sync': {
      if (vault.locked) {
        setNotice('Vault is locked — unlock it before changing Git sync settings', 'error')
        return snapshot()
      }
      const mode = optionalStringArg(args, 'gitSyncMode')
      if (mode !== null) {
        if (mode !== 'instant' && mode !== 'manual') {
          setNotice(`Unknown git sync mode '${mode}'`, 'error')
          return snapshot()
        }
        vault.gitSyncMode = mode
        db.gitSyncMode = mode
      }
      const mins = numberArg(args, 'gitAutoPullMins')
      if (mins !== null) {
        vault.gitAutoPullMins = Math.max(0, Math.round(mins))
        db.gitAutoPullMins = vault.gitAutoPullMins
      }
      pushCommit(vault, 'chore(vault): update Git sync settings', ['*'], 'vault.json')
      setNotice('Per-vault Git sync settings saved', 'success')
      return snapshot()
    }

    case 'set_vault_git_auth': {
      const mode = stringArg(args, 'mode').trim()
      if (mode === 'system-default') {
        vault.gitAuth = {
          mode: 'system-default',
          identityFile: null,
          personalIdentityId: null,
          sshAgentRef: null,
        }
      } else if (mode === 'ssh-key') {
        vault.gitAuth = {
          mode: 'ssh-key',
          identityFile: optionalStringArg(args, 'identityFile'),
          personalIdentityId: optionalStringArg(args, 'personalIdentityId'),
          sshAgentRef: optionalStringArg(args, 'sshAgentRef'),
        }
      } else {
        setNotice(`Unknown git auth mode '${mode}'`, 'error')
        return snapshot()
      }
      setNotice('Git authentication saved (local overlay only)', 'success')
      return snapshot()
    }

    case 'test_git_remote': {
      await delay(300)
      const url = stringArg(args, 'url').trim()
      if (!url) {
        return { ok: false, message: 'Git remote URL must not be empty' }
      }
      if (!/^(https?:\/\/|ssh:\/\/|git@|\/|file:\/\/)/.test(url)) {
        return {
          ok: false,
          message: 'Enter a Git URL (https://…, ssh://…, git@host:repo.git or a local path)',
        }
      }
      const personalIdentityId = optionalStringArg(args, 'personalIdentityId')
      if (personalIdentityId && !personalIdentities.some(row => row.id === personalIdentityId)) {
        return { ok: false, message: 'Personal identity not found' }
      }
      return { ok: true, message: `Connected to ${url} (empty repository)` }
    }

    case 'remove_git_remote': {
      if (vault.locked) {
        setNotice('Vault is locked — unlock it before removing the Git remote', 'error')
        return snapshot()
      }
      vault.git.remote = ''
      setNotice('Git remote removed — vault is local-only now', 'success')
      return snapshot()
    }

    case 'connect_git_remote': {
      if (vault.locked) {
        setNotice('Vault is locked — unlock it before connecting a Git remote', 'error')
        return snapshot()
      }
      const url = stringArg(args, 'url').trim()
      if (!url || !/^(https?:\/\/|ssh:\/\/|git@|\/|file:\/\/)/.test(url)) {
        setNotice('Enter a Git URL (https://…, ssh://…, git@host:repo.git or a local path)', 'error')
        return snapshot()
      }
      vault.git.remote = url
      setNotice(
        boolArg(args, 'pushInitial')
          ? 'Git remote connected — initial commit pushed'
          : 'Git remote connected',
        'success',
      )
      return snapshot()
    }

    case 'list_serial_ports': {
      const includeInactive = boolArg(args, 'includeInactive')
      return SERIAL_PORTS.filter(port => includeInactive || port.isActive).map(port => ({ ...port }))
    }

    case 'net_ping_once': {
      const target = stringArg(args, 'target').trim()
      const seq = numberArg(args, 'seq') ?? 1
      if (!target) throw new Error('target hostname is required')
      await delay(90)
      const hash = mockHostHash(target)
      const reachable = !target.endsWith('.invalid') && !target.includes('offline')
      const jitter = ((hash + seq * 37) % 23) - 11
      const rtt = Math.max(0.4, 8 + (hash % 52) + jitter)
      return {
        seq,
        timestamp_ms: Date.now(),
        target,
        reachable,
        rtt_ms: reachable ? Number(rtt.toFixed(3)) : null,
        ttl: reachable ? 48 + (hash % 16) : null,
        error: reachable ? null : 'Request timed out',
      }
    }

    case 'net_traceroute': {
      const target = stringArg(args, 'target').trim()
      const maxHops = numberArg(args, 'maxHops') ?? 15
      if (!target) throw new Error('target hostname is required')
      await delay(700)
      const hash = mockHostHash(target)
      const totalHops = Math.max(3, Math.min(Math.max(1, maxHops), 6 + (hash % 5)))
      const hops: TracerouteHopDto[] = []
      for (let hop = 1; hop <= totalHops; hop += 1) {
        const base = 2 + hop * (3 + (hash % 4))
        const timedOut = hop === 3
        const rtts = timedOut
          ? [null, null, null]
          : [0, 1, 2].map(index =>
              Number((base + ((hash + hop * 13 + index * 7) % 9) - 4).toFixed(3)),
            )
        const isLast = hop === totalHops
        hops.push({
          hop,
          host: isLast ? target : null,
          ip: isLast
            ? `${93 + (hash % 40)}.${(hash * 7) % 250}.${(hash * 13) % 250}.${1 + (hash % 250)}`
            : `10.${(hash % 20) + 1}.${hop}.${1 + ((hash + hop) % 250)}`,
          rtt_ms: rtts,
          timed_out: timedOut,
        })
      }
      return {
        target,
        max_hops: Math.min(30, Math.max(1, maxHops)),
        hops,
        elapsed_ms: 180 + totalHops * 93,
      }
    }

    case 'net_tcp_port_check': {
      const host = stringArg(args, 'host').trim()
      const port = numberArg(args, 'port') ?? 0
      if (!host) throw new Error('host is required')
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        throw new Error('port must be between 1 and 65535')
      }
      await delay(220)
      const hash = mockHostHash(host)
      const openPorts = [22, 80, 443, 3389, 5900, 5432, 3306, 6379]
      const reachable = openPorts.includes(port) && !host.includes('offline')
      return {
        host,
        port,
        reachable,
        rtt_ms: reachable ? Number((2 + (hash + port) % 24 + 0.4).toFixed(3)) : null,
        error: reachable ? null : 'Connection refused',
      }
    }

    case 'net_dns_lookup': {
      const host = stringArg(args, 'host').trim()
      if (!host) throw new Error('host is required')
      await delay(160)
      const hash = mockHostHash(host)
      return {
        host,
        addresses: [
          `${93 + (hash % 40)}.${(hash * 7) % 250}.${(hash * 13) % 250}.${1 + (hash % 250)}`,
          `2606:4700:4700::${(hash % 9999).toString(16).padStart(4, '0')}`,
        ],
        elapsed_ms: 8 + (hash % 19),
      }
    }

    case 'launch_serial_port': {
      const input = args as LaunchSerialPortInput | undefined
      const device = typeof input?.device === 'string' ? input.device.trim() : ''
      const baudRate = typeof input?.baudRate === 'number' ? input.baudRate : 0
      if (!device) {
        setNotice('Launch failed: serial device is required', 'error')
        return snapshot()
      }
      if (!Number.isFinite(baudRate) || baudRate <= 0) {
        setNotice('Launch failed: baud rate must be a positive number', 'error')
        return snapshot()
      }
      const record = input?.recordSession !== false
      setNotice(
        `Connected to ${device} at ${baudRate} baud${record ? ' — session recording on' : ''}`,
        'success',
      )
      return snapshot()
    }

    case 'save_serial_port_to_vault': {
      const input = args as SaveSerialPortToVaultInput | undefined
      const name = typeof input?.name === 'string' ? input.name.trim() : ''
      const device = typeof input?.device === 'string' ? input.device.trim() : ''
      const folderId = optionalStringArg(args, 'folderId')
      if (!name) {
        setNotice('Save failed: connection name cannot be empty', 'error')
        return snapshot()
      }
      if (!device) {
        setNotice('Save failed: serial device is required', 'error')
        return snapshot()
      }
      if (folderId && !folderById(vault, folderId)) {
        setNotice('Save failed: folder not found', 'error')
        return snapshot()
      }
      const parity =
        input?.parity === 'odd' || input?.parity === 'even' ? input.parity : 'none'
      const flowControl =
        input?.flowControl === 'hardware' || input?.flowControl === 'software'
          ? input.flowControl
          : 'none'
      const serialConfig: SerialConfigDto = {
        device,
        baudRate:
          typeof input?.baudRate === 'number' && input.baudRate > 0
            ? input.baudRate
            : 115200,
        dataBits:
          typeof input?.dataBits === 'number' && input.dataBits >= 5 && input.dataBits <= 8
            ? input.dataBits
            : 8,
        parity,
        stopBits: input?.stopBits === 2 ? 2 : 1,
        flowControl,
      }
      const connection: ConnRow = {
        id: newId(),
        name,
        protocol: 'serial',
        host: device,
        port: 0,
        username: null,
        folderId,
        tags: ['serial'],
        authMethod: null,
        identityId: null,
        secretRef: null,
        jumpHost: null,
        identityFile: null,
        loggingEnabled: true,
        extra: {},
        serialConfig,
        rdpClient: null,
        proxyCommand: null,
        initScript: null,
      }
      vault.connections.push(connection)
      db.selectedConnectionId = connection.id
      db.showDiscovered = false
      pushCommit(vault, `connections: add ${connection.name}`, [connection.id], `connections/${connection.id}.json`)
      setNotice(`Saved serial connection '${connection.name}'`, 'success')
      return snapshot()
    }

    case 'list_vault_recipients':
      return vault.recipients.map(recipient => ({ ...recipient }))

    case 'add_vault_recipient': {
      const recipientId = stringArg(args, 'recipientId').trim()
      const publicKeyJson = stringArg(args, 'publicKeyJson').trim()
      if (!recipientId || !publicKeyJson) {
        setNotice('Recipient ID and public key are both required', 'error')
        return snapshot()
      }
      if (vault.recipients.some(row => row.recipientId === recipientId)) {
        setNotice(`Recipient '${recipientId}' already exists`, 'warning')
        return snapshot()
      }
      const fingerprint = `SHA256:${randomHash().slice(0, 16)}`
      vault.recipients.push({
        recipientId,
        publicKeyFingerprint: fingerprint,
        createdAt: nowIso(),
      })
      pushCommit(vault, `vault: add recipient ${recipientId}`, ['*'], 'vault.json')
      setNotice(`Added recipient '${recipientId}'`, 'success')
      return snapshot()
    }

    case 'remove_vault_recipient': {
      const recipientId = stringArg(args, 'recipientId')
      const rotateVmk = boolArg(args, 'rotateVmk')
      const passphrase = optionalStringArg(args, 'passphrase')
      const index = vault.recipients.findIndex(row => row.recipientId === recipientId)
      if (index < 0) {
        setNotice('Remove failed: recipient not found', 'error')
        return snapshot()
      }
      if (rotateVmk && vault.encrypted && !passphrase) {
        setNotice('Enter the vault password to rotate the vault key', 'error')
        return snapshot()
      }
      vault.recipients.splice(index, 1)
      pushCommit(vault, `vault: remove recipient ${recipientId}`, ['*'], 'vault.json')
      setNotice(
        rotateVmk
          ? `Removed recipient '${recipientId}' and rotated the vault key`
          : `Removed recipient '${recipientId}'`,
        'success',
      )
      return snapshot()
    }

    case 'unlock_vault_with_recipient': {
      const secretKeyJson = stringArg(args, 'secretKeyJson').trim()
      if (!vault.encrypted) {
        setNotice('This vault is not encrypted — nothing to unlock')
        return snapshot()
      }
      if (!secretKeyJson) {
        setNotice('Paste or choose a key file to unlock', 'error')
        return snapshot()
      }
      vault.locked = false
      setNotice(`Vault '${vault.name}' unlocked with team key`, 'success')
      return snapshot()
    }

    case 'verify_vault_signature':
      return { ...vault.manifestSignature }

    case 'save_identity': {
      const input = payloadArg<SaveIdentityInput>(args, 'payload')
      const name = input.name.trim()
      if (!name) {
        setNotice('Identity name cannot be empty', 'error')
        return snapshot()
      }
      const list = input.personal ? personalIdentities : vault.identities
      const existing = input.id ? list.find(row => row.id === input.id) : undefined
      const identity: IdentityRow = existing ?? {
        id: newId(),
        name,
        authMethod: input.authMethod || 'ssh-key',
        shareBindings: input.shareBindings,
        username: '',
        secretRef: '',
        identityFile: '',
      }
      identity.name = name
      identity.authMethod = input.authMethod || 'ssh-key'
      identity.shareBindings = input.shareBindings
      identity.username = input.username?.trim() ?? ''
      identity.secretRef = input.secretRef?.trim() ?? ''
      identity.identityFile = input.identityFile?.trim() ?? ''
      if (!existing) {
        if (input.personal) {
          // Personal identities are global and never committed to a vault.
          personalIdentities.push(identity)
        } else {
          vault.identities.push(identity)
          pushCommit(vault, `identities: ${existing ? 'update' : 'add'} ${name}`, ['*'], `identities/${identity.id}.json`)
        }
      } else if (!input.personal) {
        pushCommit(vault, `identities: update ${name}`, ['*'], `identities/${identity.id}.json`)
      }
      setNotice(`Saved ${input.personal ? 'personal' : 'vault'} identity '${name}'`, 'success')
      return snapshot()
    }

    case 'delete_identity': {
      const id = stringArg(args, 'id')
      const personal = boolArg(args, 'personal')
      if (personal) {
        const index = personalIdentities.findIndex(row => row.id === id)
        if (index < 0) {
          setNotice('Delete failed: personal identity not found', 'error')
          return snapshot()
        }
        const [removed] = personalIdentities.splice(index, 1)
        setNotice(`Deleted personal identity '${removed.name}'`, 'success')
      } else {
        const identity = vault.identities.find(row => row.id === id)
        if (!identity) {
          setNotice('Delete failed: identity not found', 'error')
          return snapshot()
        }
        vault.identities = vault.identities.filter(row => row.id !== id)
        delete vault.overlay.identityOverrides[id]
        for (const conn of vault.connections) {
          if (conn.identityId === id) conn.identityId = null
        }
        pushCommit(vault, `identities: remove ${identity.name}`, ['*'], `identities/${id}.json`)
        setNotice(`Deleted vault identity '${identity.name}'`, 'success')
      }
      return snapshot()
    }

    case 'link_vault_identity': {
      const vaultIdentityId = stringArg(args, 'vaultIdentityId')
      const rawPersonal = optionalStringArg(args, 'personalIdentityId')
      const personalIdentityId = rawPersonal?.trim() ? rawPersonal.trim() : null
      if (vault.locked) {
        setNotice('Unlock the vault first', 'error')
        return snapshot()
      }
      const vaultIdentity = vault.identities.find(row => row.id === vaultIdentityId)
      if (!vaultIdentity) {
        setNotice('Link failed: vault identity not found', 'error')
        return snapshot()
      }
      const personalIdentity = personalIdentityId
        ? personalIdentities.find(row => row.id === personalIdentityId)
        : undefined
      if (personalIdentityId && !personalIdentity) {
        setNotice('Link failed: personal identity not found', 'error')
        return snapshot()
      }
      if (personalIdentityId) {
        vault.overlay.identityOverrides[vaultIdentityId] = personalIdentityId
      } else {
        delete vault.overlay.identityOverrides[vaultIdentityId]
      }
      setNotice(
        personalIdentity
          ? `Linked '${vaultIdentity.name}' to local identity '${personalIdentity.name}' (saved locally, never in Git)`
          : `Cleared local identity link for '${vaultIdentity.name}'`,
        'success',
      )
      return snapshot()
    }

    case 'approve_secret_host': {
      const connectionId = stringArg(args, 'connectionId')
      const secretRef = stringArg(args, 'secretRef')
      const host = stringArg(args, 'host')
      if (!connectionId || !secretRef || !host) {
        setNotice('Approve secret host requires connectionId, secretRef and host', 'error')
        return snapshot()
      }
      if (vault.locked) {
        setNotice('Vault is locked — unlock it before approving a secret host', 'error')
        return snapshot()
      }
      if (!vault.git.remote) {
        setNotice('Secret-host approval only applies to remote-backed shared vaults', 'error')
        return snapshot()
      }
      const connection = vault.connections.find(conn => conn.id === connectionId)
      if (!connection) {
        setNotice('Connection not found', 'error')
        return snapshot()
      }
      const pending = pendingSecretApproval(vault, connection)
      if (!pending) {
        setNotice('No pending secret approval for this connection', 'error')
        return snapshot()
      }
      if (pending.secretRef !== secretRef || pending.host !== host) {
        setNotice(
          'Pending secret or host has changed — refresh and review before approving',
          'error',
        )
        return snapshot()
      }
      // Approving the pair clears `secretApprovalRequired` / `pendingSecretRef`
      // / `pendingSecretHost` on every matching connection in the next DTO.
      db.approvedSecretHosts.add(`${vault.id}:${secretRef}@${host}`)
      setNotice(`Approved secret '${secretRef}' for host '${host}'`, 'success')
      return snapshot()
    }

    case 'open_session_log': {
      const sessionId = stringArg(args, 'sessionId')
      const artifact = stringArg(args, 'artifact')
      if (!sessionId || !artifact) {
        setNotice('No session artifact to open', 'error')
        return snapshot()
      }
      if (artifact !== 'log' && artifact !== 'raw' && artifact !== 'cast') {
        setNotice(`Unknown session artifact '${artifact}'`, 'error')
        return snapshot()
      }
      const session = active().sessions.find(row => row.id === sessionId)
      if (!session) {
        setNotice(`Unknown session '${sessionId}'`, 'error')
        return snapshot()
      }
      const path = artifact === 'log' ? session.logPath : artifact === 'raw' ? session.rawPath : session.castPath
      if (!path) {
        setNotice(`Session '${sessionId}' has no .${artifact} artifact`, 'error')
        return snapshot()
      }
      const name = path.split('/').pop() ?? path
      setNotice(`Opened '${name}' in the system handler`, 'success')
      return snapshot()
    }

    case 'read_session_log': {
      const sessionId = stringArg(args, 'sessionId')
      if (active().locked) {
        throw new Error('Cannot read session log: vault is locked — unlock it first')
      }
      if (!sessionId) throw new Error('session id is required')
      const { session } = findMockSession(sessionId)
      const allLines = mockSessionLogLines(session)
      const offset = Math.max(0, numberArg(args, 'offsetLines') ?? 0)
      const maxLines = Math.min(1000, Math.max(1, numberArg(args, 'maxLines') ?? 300))
      const maxBytes = 512 * 1024
      const lines: string[] = []
      let totalLinesScanned = 0
      let bytesUsed = 0
      let truncated = false
      let index = 0
      for (;;) {
        if (lines.length >= maxLines) {
          if (index < allLines.length) truncated = true
          break
        }
        if (index >= allLines.length) break
        const line = allLines[index]
        index += 1
        totalLinesScanned += 1
        if (totalLinesScanned - 1 < offset) continue
        if (bytesUsed + line.length > maxBytes) {
          truncated = true
          break
        }
        bytesUsed += line.length
        lines.push(line)
      }
      return { lines, totalLinesScanned, truncated }
    }

    case 'search_session_logs': {
      if (active().locked) {
        throw new Error('Cannot search session logs: vault is locked — unlock it first')
      }
      const query = stringArg(args, 'query')
      if (!query) return []
      const caseSensitive = boolArg(args, 'caseSensitive')
      const maxMatches = Math.min(200, Math.max(1, numberArg(args, 'maxMatches') ?? 100))
      const connectionId = optionalStringArg(args, 'connectionId')
      let connectionName: string | null = null
      if (connectionId) {
        const connection = active().connections.find(conn => conn.id === connectionId)
        if (!connection) throw new Error(`unknown connection id: ${connectionId}`)
        connectionName = connection.name
      }
      const queryLower = query.toLowerCase()
      const matches: LogSearchMatchDto[] = []
      for (const session of active().sessions) {
        if (
          connectionName &&
          session.connectionName !== connectionName &&
          !sessionBelongsTo(session.id, connectionName)
        ) {
          continue
        }
        const lines = mockSessionLogLines(session)
        for (let index = 0; index < lines.length; index += 1) {
          const line = lines[index]
          const hit = caseSensitive
            ? line.includes(query)
            : line.toLowerCase().includes(queryLower)
          if (!hit) continue
          matches.push({
            sessionId: session.id,
            connectionName: session.connectionName,
            lineNumber: index + 1,
            line,
          })
          if (matches.length >= maxMatches) return matches
        }
      }
      return matches
    }

    case 'list_discovered_containers':
      return MOCK_DISCOVERED_CONTAINERS.map(device => ({ ...device }))

    case 'open_logs_folder': {
      const sessionId = optionalStringArg(args, 'sessionId')
      if (sessionId) {
        const session = active().sessions.find(row => row.id === sessionId)
        if (!session) {
          setNotice(`Unknown session '${sessionId}'`, 'error')
          return snapshot()
        }
        if (!session.logPath) {
          setNotice(`Session '${sessionId}' has no .log artifact`, 'error')
          return snapshot()
        }
        const name = session.logPath.split('/').pop() ?? session.logPath
        setNotice(`Revealed '${name}'`, 'success')
        return snapshot()
      }
      setNotice(`Opened ${active().logDir}`, 'success')
      return snapshot()
    }

    case 'refresh_sessions':
      return snapshot()

    case 'update_settings': {
      const patch = payloadArg<SettingsPatchInput>(args, 'patch')
      let themeChanged = false
      if (patch.themePreset !== undefined) {
        const preset = PRESETS.find(
          row => row.id.toLowerCase() === patch.themePreset?.toLowerCase() || row.label.toLowerCase() === patch.themePreset?.toLowerCase(),
        )
        if (!preset) {
          setNotice(`Unknown theme preset '${patch.themePreset}'`, 'error')
          return snapshot()
        }
        db.themePreset = preset.id
        themeChanged = true
      }
      if (patch.fontFamily !== undefined) db.fontFamily = patch.fontFamily.trim() || null
      if (patch.fontSize !== undefined) db.fontSize = Math.min(20, Math.max(10, patch.fontSize))
      if (patch.customBg !== undefined) {
        const color = patch.customBg.trim()
        if (!color) db.customBg = null
        else if (/^#?[0-9a-f]{6}$/i.test(color)) db.customBg = `#${color.replace(/^#/, '').toLowerCase()}`
        else {
          setNotice(`'${color}' is not a #rrggbb colour`, 'error')
          return snapshot()
        }
      }
      if (patch.customText !== undefined) {
        const color = patch.customText.trim()
        if (!color) db.customText = null
        else if (/^#?[0-9a-f]{6}$/i.test(color)) db.customText = `#${color.replace(/^#/, '').toLowerCase()}`
        else {
          setNotice(`'${color}' is not a #rrggbb colour`, 'error')
          return snapshot()
        }
      }
      if (patch.preferredTerminal !== undefined) {
        const terminal = patch.preferredTerminal.trim()
        if (!terminal) db.preferredTerminal = null
        else if (AVAILABLE_TERMINALS.some(row => row.id === terminal)) db.preferredTerminal = terminal
        else {
          setNotice(`Terminal '${terminal}' is not available on this host`, 'error')
          return snapshot()
        }
      }
      if (patch.logLayout !== undefined) db.logLayout = patch.logLayout
      if (patch.recordCast !== undefined) db.recordCast = patch.recordCast
      if (patch.defaultLogging !== undefined) db.defaultLogging = patch.defaultLogging
      if (patch.storeRaw !== undefined) db.storeRaw = patch.storeRaw
      if (patch.storeClean !== undefined) db.storeClean = patch.storeClean
      if (patch.redactSecrets !== undefined) db.redactSecrets = patch.redactSecrets
      if (patch.filenameTemplate !== undefined) {
        if (!patch.filenameTemplate.trim()) {
          setNotice('Filename template cannot be empty', 'error')
          return snapshot()
        }
        db.filenameTemplate = patch.filenameTemplate
      }
      if (patch.passwordManager !== undefined) {
        if (!PASSWORD_MANAGERS.some(choice => choice.id === patch.passwordManager)) {
          setNotice(`Unknown password manager '${patch.passwordManager}'`, 'error')
          return snapshot()
        }
        db.passwordManager = patch.passwordManager
      }
      if (patch.gitSyncMode !== undefined) {
        if (patch.gitSyncMode !== 'instant' && patch.gitSyncMode !== 'manual') {
          setNotice(`Unknown git sync mode '${patch.gitSyncMode}'`, 'error')
          return snapshot()
        }
        db.gitSyncMode = patch.gitSyncMode
      }
      if (patch.gitAutoPullMins !== undefined) {
        db.gitAutoPullMins = Math.max(0, Math.round(patch.gitAutoPullMins))
      }
      if (patch.autoLockMins !== undefined) {
        db.autoLockMins = Math.min(1440, Math.max(0, Math.round(patch.autoLockMins)))
      }
      if (patch.locale !== undefined) {
        const locale = patch.locale.trim()
        if (!locale) {
          setNotice('Language cannot be empty', 'error')
          return snapshot()
        }
        db.locale = locale
      }
      if (patch.autoCheckUpdates !== undefined) {
        db.autoCheckUpdates = patch.autoCheckUpdates
      }
      if (patch.notifyUpdateFailures !== undefined) {
        db.notifyUpdateFailures = patch.notifyUpdateFailures
      }
      if (patch.updateDelayHours !== undefined) {
        db.updateDelayHours = Math.max(0, Math.round(patch.updateDelayHours))
      }
      if (patch.updateChannel !== undefined) {
        const channel = patch.updateChannel.trim().toLowerCase()
        if (channel !== 'stable' && channel !== 'prerelease' && channel !== 'pre-release') {
          setNotice(`Unknown update channel '${patch.updateChannel}'`, 'error')
          return snapshot()
        }
        db.updateChannel = channel === 'stable' ? 'stable' : 'prerelease'
      }
      if (patch.skippedUpdateVersion !== undefined) {
        const skipped = patch.skippedUpdateVersion?.trim() ?? ''
        db.skippedUpdateVersion = skipped || null
      }
      if (patch.sshKeepaliveIntervalSecs !== undefined) {
        const secs = Math.round(patch.sshKeepaliveIntervalSecs)
        if (secs !== 0 && (secs < 5 || secs > 300)) {
          setNotice('SSH keep-alive interval must be 0 (off) or between 5 and 300 seconds', 'error')
          return snapshot()
        }
        db.sshKeepaliveIntervalSecs = secs
      }
      if (patch.ptyAntiIdleEnabled !== undefined) {
        db.ptyAntiIdleEnabled = patch.ptyAntiIdleEnabled
      }
      if (patch.keepaliveMaxIdleMins !== undefined) {
        db.keepaliveMaxIdleMins = Math.min(1440, Math.max(0, Math.round(patch.keepaliveMaxIdleMins)))
      }
      if (themeChanged) setNotice(`Theme: ${presetFor(db.themePreset).label}`, 'success')
      else setNotice('Settings saved', 'success')
      return snapshot()
    }

    case 'get_mcp_settings':
      return cloneMcpSettings(db.mcpSettings)

    case 'save_mcp_settings': {
      const incoming = payloadArg<McpSettingsDto>(args, 'settings')
      if (!incoming || typeof incoming !== 'object') {
        setNotice('MCP settings payload is required', 'error')
        return cloneMcpSettings(db.mcpSettings)
      }
      const cleanList = (value: unknown): string[] =>
        Array.isArray(value)
          ? [...new Set(value.map(item => String(item).trim()).filter(Boolean))]
          : []
      const incomingFilters = incoming.network_filters
      const defaultPresets = [
        'cisco_arista',
        'huawei_h3c',
        'juniper_junos',
        'mikrotik_routeros',
        'fortios_panos',
        'network_pipes',
      ]
      db.mcpSettings = {
        enabled: incoming.enabled === true,
        local_only: incoming.local_only !== false,
        allow_write: incoming.allow_write === true,
        allow_ssh: incoming.allow_ssh === true,
        ssh_mode:
          incoming.ssh_mode === 'full'
            ? 'full'
            : incoming.ssh_mode === 'read-only'
              ? 'read-only'
              : 'network-read-only',
        network_filters: {
          enabled_presets: Array.isArray(incomingFilters?.enabled_presets)
            ? cleanList(incomingFilters.enabled_presets)
            : defaultPresets,
          disabled_builtin_ids: cleanList(incomingFilters?.disabled_builtin_ids),
          extra_allow_commands: cleanList(incomingFilters?.extra_allow_commands),
          extra_allow_pipes: cleanList(incomingFilters?.extra_allow_pipes),
          block_config_prompts: incomingFilters?.block_config_prompts !== false,
        },
        custom_deny_patterns: cleanList(incoming.custom_deny_patterns),
        allowed_vaults: cleanList(incoming.allowed_vaults),
        allowed_folders: cleanList(incoming.allowed_folders),
        allowed_tags: cleanList(incoming.allowed_tags),
        allowed_connections: cleanList(incoming.allowed_connections),
      }
      setNotice('MCP settings saved', 'success')
      return cloneMcpSettings(db.mcpSettings)
    }

    case 'get_mcp_builtin_filters':
      return MOCK_BUILTIN_FILTERS.map(rule => ({ ...rule }))

    case 'check_for_updates': {
      await delay(350)
      return {
        status: 'up-to-date',
        currentVersion: db.appVersion,
        installMode: 'in-app',
        message: `Pylora ${db.appVersion} is up to date.`,
        available: null,
        installInfo: { ...MOCK_INSTALL_INFO },
      }
    }

    case 'get_install_info':
      return { ...MOCK_INSTALL_INFO }

    case 'run_package_manager_upgrade': {
      await delay(650)
      return {
        success: true,
        packageManager: 'Homebrew',
        command: 'brew upgrade --cask pylora',
        exitCode: 0,
        stdout: 'Upgraded pylora successfully.\n',
        stderr: '',
        message: 'Homebrew upgrade completed. Restart Pylora to use the new version.',
      }
    }

    case 'check_external_update':
      return {
        updatedOnDisk: false,
        currentVersion: db.appVersion,
        detectedVersion: null,
        executablePath: '/usr/bin/pylora-gui',
        detectedAt: null,
      }

    case 'restart_app':
      setNotice('Restarting Pylora…', 'info')
      return undefined

    case 'install_verified_update': {
      const expectedVersion = stringArg(args, 'expectedVersion')
      if (!expectedVersion.trim()) {
        setNotice('Requested update version is required', 'error')
        return undefined
      }
      await delay(700)
      setNotice(`Update installed — restarting Pylora`, 'success')
      return undefined
    }

    case 'skip_update_version': {
      const raw = args?.version
      const version = typeof raw === 'string' && raw.trim() ? raw.trim() : null
      if (db.skippedUpdateVersion !== version) {
        db.skippedUpdateVersion = version
        setNotice(
          version ? 'Update version skipped' : 'Skipped update version cleared',
          'success',
        )
      }
      return snapshot()
    }

    case 'tour_action': {
      const action = stringArg(args, 'action')
      if (action === 'open') {
        db.tour = { open: true, step: 0 }
      } else if (action === 'next') {
        db.tour.step = Math.min(db.tour.step + 1, TOUR_STEPS.length - 1)
      } else if (action === 'prev') {
        db.tour.step = Math.max(db.tour.step - 1, 0)
      } else if (action === 'dismiss') {
        db.tour = { open: false, step: 0 }
        setNotice('Welcome guide dismissed — replay it any time from Settings')
      } else {
        setNotice(`Unknown tour action '${action}'`, 'error')
      }
      return snapshot()
    }

    // `api.listSecretItems` bypasses `mockInvoke` (see `mockListSecretItems`
    // below); this case only keeps the command recognised as handled.
    case 'list_secret_items':
      return snapshot()

    case 'get_ai_terminal_settings':
      return mockAiTerminalBundle()

    case 'save_ai_terminal_settings': {
      const incoming = payloadArg<AiTerminalSettingsDto>(args, 'settings')
      if (incoming && typeof incoming === 'object') {
        mockAiSettings = {
          provider: incoming.provider ?? 'pi',
          binaryOverride: incoming.binaryOverride?.trim() || null,
          model: incoming.model?.trim() || null,
          thinking: incoming.thinking?.trim() || null,
          defaultPolicy: incoming.defaultPolicy ?? 'auto-read-only-strict',
          maxAutoSteps: Math.min(15, Math.max(1, Math.round(incoming.maxAutoSteps ?? 5))),
          includeTerminalContextByDefault: incoming.includeTerminalContextByDefault !== false,
          perHostOverrides: { ...(incoming.perHostOverrides ?? {}) },
        }
      }
      return mockAiTerminalBundle()
    }

    case 'terminal_open_local': {
      const sessionId = `term-${newId()}`
      const info: TerminalSessionInfoDto = {
        sessionId,
        title: 'Local Shell',
        kind: 'local',
        connectionId: null,
        hostLabel: 'localhost (bash)',
        policy: mockAiSettings.defaultPolicy,
        deviceProfile: 'linux',
        inConfigMode: false,
        keepaliveIntervalSecs: 0,
        keepaliveMaxIdleMins: 0,
        keepalivePausedIdle: false,
        exited: false,
        exitCode: null,
      }
      mockTerminalSessions.set(sessionId, { info, lineBuf: '' })
      window.setTimeout(() => {
        emitMockTerminalEvent({
          event: 'output',
          sessionId,
          data: '\x1b[36mPylora Local Terminal\x1b[0m — interactive PTY ready.\r\n\x1b[32moperator@workstation\x1b[0m:\x1b[34m~\x1b[0m$ ',
        })
      }, 30)
      return { ...info }
    }

    case 'terminal_open_ssh': {
      const connectionId = stringArg(args, 'connectionId')
      if (vault.locked) throw new Error('Vault is locked — unlock it before opening an SSH terminal')
      const connection = vault.connections.find(conn => conn.id === connectionId)
      if (!connection) throw new Error('Connection not found')
      if (connection.protocol !== 'ssh') {
        throw new Error('AI-Assisted Terminal currently supports SSH connections and local shells')
      }
      const pending = pendingSecretApproval(vault, connection)
      if (pending) {
        throw new Error(
          `Shared vault secret '${pending.secretRef}' is not approved for host '${pending.host}'; approve it first`,
        )
      }
      const override = mockAiSettings.perHostOverrides[connection.id]
      const isSwitch = /switch|sw|router|core|edge|huawei|cisco/i.test(
        `${connection.name} ${connection.host} ${connection.tags.join(' ')}`,
      )
      const deviceProfile: DeviceProfileId =
        override?.deviceProfile ?? (isSwitch ? 'cisco-arista' : 'linux')
      const keepaliveEnabled =
        connection.extra.pty_anti_idle === 'true' ||
        (connection.extra.pty_anti_idle !== 'false' && (db.ptyAntiIdleEnabled || isSwitch))
      const keepaliveSecs = keepaliveEnabled
        ? (connection.extra.ssh_keepalive_secs
            ? Number.parseInt(connection.extra.ssh_keepalive_secs, 10)
            : db.sshKeepaliveIntervalSecs) || 30
        : 0
      const maxIdleMins = connection.extra.keepalive_max_idle_mins
        ? Number.parseInt(connection.extra.keepalive_max_idle_mins, 10)
        : db.keepaliveMaxIdleMins
      const sessionId = `term-${newId()}`
      const user =
        connection.username && !connection.username.includes('{{')
          ? connection.username
          : 'alice'
      const info: TerminalSessionInfoDto = {
        sessionId,
        title: connection.name,
        kind: 'ssh',
        connectionId: connection.id,
        hostLabel: `${user}@${connection.host}:${connection.port}`,
        policy: override?.policy ?? mockAiSettings.defaultPolicy,
        deviceProfile,
        inConfigMode: false,
        keepaliveIntervalSecs: keepaliveSecs,
        keepaliveMaxIdleMins: maxIdleMins,
        keepalivePausedIdle: false,
        exited: false,
        exitCode: null,
      }
      mockTerminalSessions.set(sessionId, { info, lineBuf: '' })
      window.setTimeout(() => {
        const banner = isSwitch
          ? `\x1b[36mConnected to ${connection.name} (${connection.host})\x1b[0m — Switch VTY anti-idle active (${keepaliveSecs}s, idle cap ${maxIdleMins}m)\r\n${connection.name}# `
          : `\x1b[36mConnected via SSH to ${user}@${connection.host}:${connection.port}\x1b[0m (PQC hybrid KEX)\r\n\x1b[32m${user}@${connection.name}\x1b[0m:\x1b[34m~\x1b[0m$ `
        emitMockTerminalEvent({ event: 'output', sessionId, data: banner })
      }, 35)
      return { ...info }
    }

    case 'terminal_list_sessions':
      return [...mockTerminalSessions.values()].map(entry => ({ ...entry.info }))

    case 'terminal_write': {
      const sessionId = stringArg(args, 'sessionId')
      const data = stringArg(args, 'data')
      const entry = mockTerminalSessions.get(sessionId)
      if (!entry) throw new Error(`terminal session '${sessionId}' not found`)
      if (data.includes('\r') || data.includes('\n')) {
        const cmd = (entry.lineBuf + data.replace(/[\r\n]+/g, '')).trim()
        entry.lineBuf = ''
        const isSwitch =
          entry.info.deviceProfile === 'cisco-arista' ||
          entry.info.deviceProfile === 'huawei-h3c' ||
          entry.info.deviceProfile === 'network-device'
        let reply = ''
        if (/^conf(igure)?(\s+t(erminal)?)?$/i.test(cmd)) {
          entry.info.inConfigMode = true
          emitMockTerminalEvent({
            event: 'status',
            sessionId,
            exited: false,
            exitCode: null,
            inConfigMode: true,
            keepaliveActive: entry.info.keepaliveIntervalSecs > 0,
            keepalivePausedIdle: false,
            idleSecs: 0,
          })
          reply = `\r\nEnter configuration commands, one per line.\r\n${entry.info.title}(config)# `
        } else if (cmd === 'end' || cmd === 'exit') {
          if (entry.info.inConfigMode) {
            entry.info.inConfigMode = false
            emitMockTerminalEvent({
              event: 'status',
              sessionId,
              exited: false,
              exitCode: null,
              inConfigMode: false,
              keepaliveActive: entry.info.keepaliveIntervalSecs > 0,
              keepalivePausedIdle: false,
              idleSecs: 0,
            })
          }
          reply = isSwitch ? `\r\n${entry.info.title}# ` : `\r\n\x1b[32moperator@${entry.info.title}\x1b[0m:~$ `
        } else {
          const prompt = isSwitch
            ? `${entry.info.title}${entry.info.inConfigMode ? '(config)' : ''}# `
            : `\x1b[32moperator@${entry.info.title}\x1b[0m:~$ `
          reply = `\r\n[ok] executed: ${cmd}\r\n${prompt}`
        }
        emitMockTerminalEvent({ event: 'output', sessionId, data: `${data.replace(/\r/g, '')}${reply}` })
      } else {
        entry.lineBuf += data
        emitMockTerminalEvent({ event: 'output', sessionId, data })
      }
      return undefined
    }

    case 'terminal_resize':
      return undefined

    case 'terminal_close': {
      const sessionId = stringArg(args, 'sessionId')
      mockTerminalSessions.delete(sessionId)
      return undefined
    }

    case 'terminal_update_session_policy': {
      const sessionId = stringArg(args, 'sessionId')
      const policy = stringArg(args, 'policy') as AiExecutionPolicyId
      const deviceProfile = stringArg(args, 'deviceProfile') as DeviceProfileId
      const persistForHost = boolArg(args, 'persistForHost')
      const entry = mockTerminalSessions.get(sessionId)
      if (!entry) throw new Error(`terminal session '${sessionId}' not found`)
      entry.info.policy = policy
      entry.info.deviceProfile = deviceProfile
      if (persistForHost && entry.info.connectionId) {
        mockAiSettings.perHostOverrides[entry.info.connectionId] = { policy, deviceProfile }
      }
      return { ...entry.info }
    }

    case 'terminal_ai_prompt': {
      const sessionId = stringArg(args, 'sessionId')
      const prompt = stringArg(args, 'prompt').trim()
      const entry = mockTerminalSessions.get(sessionId)
      if (!entry) throw new Error(`terminal session '${sessionId}' not found`)
      const runId = `run-${newId()}`
      const isSwitch =
        entry.info.deviceProfile === 'cisco-arista' ||
        entry.info.deviceProfile === 'huawei-h3c' ||
        entry.info.deviceProfile === 'network-device'
      const autoExplore =
        entry.info.policy !== 'suggest-only' && !entry.info.inConfigMode
      window.setTimeout(() => {
        emitMockTerminalEvent({
          event: 'ai-update',
          sessionId,
          runId,
          kind: 'thinking',
          summary: `Consulting ${mockAiProviders().find(p => p.id === mockAiSettings.provider)?.label ?? 'pi.dev'}…`,
          command: null,
          output: null,
          suggestions: [],
          stepNumber: null,
          error: null,
        })
      }, 40)
      window.setTimeout(() => {
        if (autoExplore) {
          const inspectCmd = isSwitch ? 'show ip interface brief' : 'cat /etc/os-release && uname -r'
          const inspectOut = isSwitch
            ? 'Interface              IP-Address      OK? Method Status                Protocol\nGigabitEthernet0/1     10.20.0.1       YES manual up                    up\nGigabitEthernet0/2     10.20.1.1       YES manual up                    down'
            : 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n6.1.0-28-amd64'
          emitMockTerminalEvent({
            event: 'output',
            sessionId,
            data: `${inspectCmd}\r\n${inspectOut.replace(/\n/g, '\r\n')}\r\n${isSwitch ? `${entry.info.title}# ` : `\x1b[32moperator@${entry.info.title}\x1b[0m:~$ `}`,
          })
          emitMockTerminalEvent({
            event: 'ai-update',
            sessionId,
            runId,
            kind: 'step-auto',
            summary: isSwitch
              ? 'Checked switch interface state (read-only allowlist).'
              : 'Detected Debian 12 via read-only inspection before proposing package changes.',
            command: inspectCmd,
            output: inspectOut,
            suggestions: [],
            stepNumber: 1,
            error: null,
          })
        }
      }, 280)
      window.setTimeout(() => {
        const denyHit = db.mcpSettings.custom_deny_patterns.some(pat =>
          pat.trim() !== '' && prompt.toLowerCase().includes(pat.toLowerCase()),
        )
        const suggestions = isSwitch
          ? [
              {
                command: 'show interfaces GigabitEthernet0/2 counters errors',
                explanation: 'Read-only check for CRC/input errors on the down uplink port.',
                verdict: 'read-only' as const,
                autoRunnable: entry.info.policy !== 'suggest-only',
                guardReason: 'Permitted by strict network read-only allowlist',
              },
              {
                command: 'configure terminal',
                explanation: 'Enter configuration mode only if you plan to bounce or reconfigure Gi0/2.',
                verdict: denyHit ? ('blocked-by-deny-list' as const) : ('needs-approval' as const),
                autoRunnable: false,
                guardReason: 'Configuration mode requires explicit operator approval',
              },
            ]
          : [
              {
                command: 'apt list --upgradable',
                explanation: 'Preview pending security and package updates without modifying the host.',
                verdict: 'read-only' as const,
                autoRunnable: entry.info.policy === 'auto-read-only-general',
                guardReason: 'Read-only package list query',
              },
              {
                command: 'sudo apt update && sudo apt upgrade -y',
                explanation: 'Refresh package indexes and apply pending updates (requires your approval).',
                verdict: 'needs-approval' as const,
                autoRunnable: false,
                guardReason: 'Package upgrades modify host state and fall outside the read-only allowlist',
              },
            ]
        emitMockTerminalEvent({
          event: 'ai-update',
          sessionId,
          runId,
          kind: 'suggestions',
          summary: isSwitch
            ? 'Gi0/2 shows protocol down. Review the read-only diagnostics or approve configuration changes below:'
            : 'Host is Debian 12 (bookworm). Read-only check completed; review and approve the update commands below:',
          command: null,
          output: null,
          suggestions,
          stepNumber: null,
          error: null,
        })
      }, 650)
      return { runId }
    }

    case 'terminal_ai_cancel':
      return undefined

    default:
      throw new Error(`mock IPC: unknown command '${command}'`)
  }
}

// ---------------------------------------------------------------------------
// Secret browser catalog
// ---------------------------------------------------------------------------

/**
 * Live-looking provider catalogs for the secret browser.
 *
 * Metadata and reference bases only — a mock value would normalise shipping
 * secrets through IPC, so the map stays deliberately secret-free.
 */
const SECRET_CATALOG: Record<string, SecretCatalogItemDto[]> = {
  op: [
    { scheme: 'op', vaultOrGroup: 'acme-infra', itemName: 'prod-bastion', defaultAttribute: 'password', secretRef: 'op://acme-infra/prod-bastion' },
    { scheme: 'op', vaultOrGroup: 'acme-infra', itemName: 'prod-deploy-key', defaultAttribute: 'private key', secretRef: 'op://acme-infra/prod-deploy-key' },
    { scheme: 'op', vaultOrGroup: 'acme-infra', itemName: 'staging-web', defaultAttribute: 'password', secretRef: 'op://acme-infra/staging-web' },
    { scheme: 'op', vaultOrGroup: 'acme-infra', itemName: 'prod-db-primary', defaultAttribute: 'password', secretRef: 'op://acme-infra/prod-db-primary' },
    { scheme: 'op', vaultOrGroup: 'Personal', itemName: 'homelab-router', defaultAttribute: 'password', secretRef: 'op://Personal/homelab-router' },
    { scheme: 'op', vaultOrGroup: 'Personal', itemName: 'yubikey-passphrase', defaultAttribute: 'passphrase', secretRef: 'op://Personal/yubikey-passphrase' },
  ],
  bw: [
    { scheme: 'bw', vaultOrGroup: 'Acme Infra', itemName: 'edge-gateway', defaultAttribute: 'password', secretRef: 'bw://edge-gateway' },
    { scheme: 'bw', vaultOrGroup: 'Acme Infra', itemName: 'rdp-winapp', defaultAttribute: 'password', secretRef: 'bw://rdp-winapp' },
    { scheme: 'bw', vaultOrGroup: 'Acme Infra', itemName: 'vnc-noc-wall', defaultAttribute: 'password', secretRef: 'bw://vnc-noc-wall' },
    { scheme: 'bw', vaultOrGroup: 'Homelab', itemName: 'nas-admin', defaultAttribute: 'password', secretRef: 'bw://nas-admin' },
  ],
  pass: [
    { scheme: 'pass', vaultOrGroup: 'work', itemName: 'prod-ssh', defaultAttribute: 'password', secretRef: 'pass://work/prod-ssh' },
    { scheme: 'pass', vaultOrGroup: 'work', itemName: 'staging-ssh', defaultAttribute: 'password', secretRef: 'pass://work/staging-ssh' },
    { scheme: 'pass', vaultOrGroup: 'servers', itemName: 'k8s-node-3', defaultAttribute: 'password', secretRef: 'pass://servers/k8s-node-3' },
  ],
  'ssh-agent': [
    { scheme: 'ssh-agent', vaultOrGroup: 'ssh-agent', itemName: 'alice@acme (ED25519)', defaultAttribute: 'private key', secretRef: 'ssh-agent://alice@acme' },
    { scheme: 'ssh-agent', vaultOrGroup: 'ssh-agent', itemName: 'alice@yubikey (ED25519-SK)', defaultAttribute: 'private key', secretRef: 'ssh-agent://alice@yubikey' },
    { scheme: 'ssh-agent', vaultOrGroup: 'ssh-agent', itemName: 'deploy@acme (ECDSA)', defaultAttribute: 'private key', secretRef: 'ssh-agent://deploy@acme' },
  ],
  keychain: [
    { scheme: 'keychain', vaultOrGroup: 'login', itemName: 'acme-prod-ssh', defaultAttribute: 'password', secretRef: 'keychain://login/acme-prod-ssh' },
    { scheme: 'keychain', vaultOrGroup: 'login', itemName: 'acme-prod-ssh-key', defaultAttribute: 'private key', secretRef: 'keychain://login/acme-prod-ssh-key' },
  ],
  keeper: [
    { scheme: 'keeper', vaultOrGroup: 'Finance', itemName: 'prod-db', defaultAttribute: 'password', secretRef: 'keeper://prod-db-uid' },
    { scheme: 'keeper', vaultOrGroup: 'Infrastructure', itemName: 'edge-gateway', defaultAttribute: 'password', secretRef: 'keeper://edge-gateway-uid' },
  ],
  protonpass: [
    { scheme: 'protonpass', vaultOrGroup: 'Private', itemName: 'prod-db', defaultAttribute: 'password', secretRef: 'protonpass://Private/prod-db' },
    { scheme: 'protonpass', vaultOrGroup: 'Private', itemName: 'edge-gateway', defaultAttribute: 'password', secretRef: 'protonpass://Private/edge-gateway' },
  ],
  dashlane: [
    { scheme: 'dashlane', vaultOrGroup: '', itemName: 'prod-db', defaultAttribute: 'password', secretRef: 'dashlane://prod-db' },
    { scheme: 'dashlane', vaultOrGroup: '', itemName: 'edge-gateway', defaultAttribute: 'password', secretRef: 'dashlane://edge-gateway' },
  ],
  doppler: [
    { scheme: 'doppler', vaultOrGroup: 'acme-infra/prod', itemName: 'DATABASE_URL', defaultAttribute: 'password', secretRef: 'doppler://acme-infra/prod/DATABASE_URL' },
    { scheme: 'doppler', vaultOrGroup: 'acme-infra/prod', itemName: 'API_KEY', defaultAttribute: 'password', secretRef: 'doppler://acme-infra/prod/API_KEY' },
  ],
  infisical: [
    { scheme: 'infisical', vaultOrGroup: 'prod', itemName: 'DATABASE_URL', defaultAttribute: 'password', secretRef: 'infisical://project-id/prod/DATABASE_URL' },
    { scheme: 'infisical', vaultOrGroup: 'prod/services', itemName: 'API_KEY', defaultAttribute: 'password', secretRef: 'infisical://project-id/prod/services/API_KEY' },
  ],
}

/** Browser-preview stand-in for the `list_secret_items` IPC command. */
export async function mockListSecretItems(scheme: string): Promise<SecretCatalogItemDto[]> {
  await delay(260)
  const items = SECRET_CATALOG[scheme]
  if (!items) throw new Error(`mock IPC: unknown secret provider '${scheme}'`)
  return items.map(item => ({ ...item }))
}

// ---------------------------------------------------------------------------
// Mock AI-Assisted Terminal state & event bus (browser preview only)
// ---------------------------------------------------------------------------

const mockTerminalListeners = new Set<(event: TerminalEventDto) => void>()

export function subscribeMockTerminalEvents(
  listener: (event: TerminalEventDto) => void,
): () => void {
  mockTerminalListeners.add(listener)
  return () => {
    mockTerminalListeners.delete(listener)
  }
}

function emitMockTerminalEvent(event: TerminalEventDto): void {
  for (const listener of mockTerminalListeners) listener(event)
}

let mockAiSettings: AiTerminalSettingsDto = {
  provider: 'pi',
  binaryOverride: null,
  model: null,
  thinking: 'medium',
  defaultPolicy: 'auto-read-only-strict',
  maxAutoSteps: 5,
  includeTerminalContextByDefault: true,
  perHostOverrides: {},
}

function mockAiProviders(): AiProviderStatusDto[] {
  return [
    {
      id: 'pi',
      label: 'pi.dev (pi)',
      binary: mockAiSettings.provider === 'pi' && mockAiSettings.binaryOverride ? mockAiSettings.binaryOverride : 'pi',
      installed: true,
      resolvedPath: '/home/operator/.pi/agent/bin/pi',
      hint: 'Runs in isolated --print --no-tools --no-mcp mode; Pylora owns all execution.',
    },
    {
      id: 'claude',
      label: 'Claude CLI',
      binary: 'claude',
      installed: true,
      resolvedPath: '/usr/local/bin/claude',
      hint: 'Runs in non-interactive -p mode with tools disabled.',
    },
    {
      id: 'codex',
      label: 'Codex CLI',
      binary: 'codex',
      installed: false,
      resolvedPath: null,
      hint: 'Runs in ephemeral read-only mode; commands execute only through Pylora.',
    },
    {
      id: 'gemini',
      label: 'Gemini CLI',
      binary: 'gemini',
      installed: false,
      resolvedPath: null,
      hint: 'Runs in headless -p prompt mode; commands execute only through Pylora.',
    },
    {
      id: 'opencode',
      label: 'OpenCode CLI',
      binary: 'opencode',
      installed: false,
      resolvedPath: null,
      hint: 'Runs via `opencode run`; commands execute only through Pylora.',
    },
    {
      id: 'ollama',
      label: 'Ollama (Local)',
      binary: 'ollama',
      installed: true,
      resolvedPath: '/usr/bin/ollama',
      hint: 'Local offline models via `ollama run <model>` (set a model name such as qwen2.5-coder).',
    },
  ]
}

function mockAiTerminalBundle(): AiTerminalSettingsBundleDto {
  return {
    settings: {
      ...mockAiSettings,
      perHostOverrides: { ...mockAiSettings.perHostOverrides },
    },
    providers: mockAiProviders(),
  }
}

const mockTerminalSessions = new Map<
  string,
  { info: TerminalSessionInfoDto; lineBuf: string }
>()
