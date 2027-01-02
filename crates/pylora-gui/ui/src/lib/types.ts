/**
 * TypeScript mirror of the Tauri IPC surface in `crates/pylora-gui/src/ipc.rs`.
 *
 * Every DTO is `camelCase` on the wire and every optional Rust field arrives as
 * `null` (never `undefined`). Command payloads follow the same rule; Tauri v2
 * maps JS camelCase arguments onto snake_case Rust parameters.
 */

export type ToneId = 'idle' | 'info' | 'success' | 'warning' | 'error'
export type ProtocolFilterId = 'all' | 'ssh' | 'rdp' | 'vnc'
export type ProtocolId = 'ssh' | 'rdp' | 'vnc' | 'serial'
export type GitScopeId = 'selected-connection' | 'entire-vault'
export type GitSyncModeId = 'instant' | 'manual'
export type GitAuthMode = 'system-default' | 'ssh-key'
export type UpdateChannelId = 'stable' | 'prerelease'
export type UpdateInstallModeId = 'in-app' | 'package-manager'
export type UpdateCheckStatusId = 'up-to-date' | 'available' | 'unconfigured' | 'error'

export type InstallSourceId =
  | 'appimage'
  | 'macos-bundle'
  | 'windows-installer'
  | 'winget'
  | 'scoop'
  | 'homebrew'
  | 'pacman'
  | 'deb'
  | 'rpm'
  | 'cargo'
  | 'unknown'

export interface InstallInfoDto {
  installMode: UpdateInstallModeId
  source: InstallSourceId
  label: string
  packageName: string | null
  upgradeCommand: string | null
  canRunUpgrade: boolean
  upgradeNote: string | null
}

export interface PackageManagerUpgradeDto {
  success: boolean
  packageManager: string
  command: string
  exitCode: number | null
  stdout: string
  stderr: string
  message: string
}

export interface ExternalUpdateStatusDto {
  updatedOnDisk: boolean
  currentVersion: string
  detectedVersion: string | null
  executablePath: string | null
  detectedAt: number | null
}

/** This user's Git SSH auth for the active vault (local overlay only). */
export interface GitAuthSnapshot {
  mode: GitAuthMode
  identityFile: string | null
  personalIdentityId: string | null
  sshAgentRef: string | null
}

/** Reachability probe result for a candidate Git remote URL. */
export interface GitRemoteTestResult {
  ok: boolean
  message: string
}
export type LogLayoutId = 'year-month' | 'flat'

export interface VaultDto {
  id: string
  name: string
  root: string
  branch: string
  encrypted: boolean
  active: boolean
  expanded: boolean
  connectionCount: number
  lockedFolderCount?: number
  lockedConnectionCount?: number
  manifestSignatureStatus?: 'unsigned' | 'verified' | 'unpinned' | 'invalid'
  manifestSignerId?: string | null
  recipientCount?: number
}

/** Alias for callers that refer to the vault list entry as a summary DTO. */
export type VaultSummaryDto = VaultDto

export interface SerialConfigDto {
  device: string
  baudRate: number
  dataBits: number
  parity: 'none' | 'odd' | 'even'
  stopBits: number
  flowControl: 'none' | 'hardware' | 'software'
}

export interface SerialPortDto {
  device: string
  label: string
  isActive: boolean
  isUsb: boolean
  manufacturer: string | null
  product: string | null
  detectedBaudRate: number | null
  detectedDataBits: number | null
  detectedParity: string | null
  detectedStopBits: number | null
}

export interface PingSampleDto {
  seq: number
  timestamp_ms: number
  target: string
  reachable: boolean
  rtt_ms: number | null
  ttl: number | null
  error: string | null
}

export interface TracerouteHopDto {
  hop: number
  host: string | null
  ip: string | null
  rtt_ms: (number | null)[]
  timed_out: boolean
}

export interface TracerouteResultDto {
  target: string
  max_hops: number
  hops: TracerouteHopDto[]
  elapsed_ms: number
}

export interface TcpCheckResultDto {
  host: string
  port: number
  reachable: boolean
  rtt_ms: number | null
  error: string | null
}

export interface DnsLookupResultDto {
  host: string
  addresses: string[]
  elapsed_ms: number
}

export interface VaultRecipientDto {
  recipientId: string
  publicKeyFingerprint: string
  createdAt: string | null
}

export interface ManifestSignatureStatusDto {
  status: 'unsigned' | 'verified' | 'unpinned' | 'invalid'
  signerId: string | null
  fingerprint: string | null
  detail: string | null
}

export interface LaunchSerialPortInput {
  device: string
  baudRate: number
  dataBits: number
  parity: string
  stopBits: number
  flowControl: string
  recordSession?: boolean
}

export interface SaveSerialPortToVaultInput {
  name: string
  folderId: string | null
  device: string
  baudRate: number
  dataBits: number
  parity: string
  stopBits: number
  flowControl: string
}

export interface ActiveVaultDto {
  name: string
  root: string
  branch: string
  encrypted: boolean
  locked: boolean
  lockLabel: string
  lockTone: ToneId
  modeLabel: string
  gitRemote: string
  /** Per-vault Git sync mode from `vault.json`: `instant` or `manual`. */
  gitSyncMode: GitSyncModeId
  /** Per-vault background auto-pull interval (minutes); `0` disables it. */
  gitAutoPullMins: number
  /** This user's Git SSH auth for the active vault (local overlay only). */
  gitAuth: GitAuthSnapshot
  workingTreeSummary: string
  /** Whether this vault's passphrase is cached in the OS keychain. */
  hasKeychainPassphrase: boolean
  lockedFolderCount?: number
  lockedConnectionCount?: number
  manifestSignatureStatus?: 'unsigned' | 'verified' | 'unpinned' | 'invalid'
  manifestSignerId?: string | null
  recipientCount?: number
}

export interface FolderDto {
  id: string
  name: string
  parentId: string | null
  depth: number
  hasChildren: boolean
  expanded: boolean
  count: number
}

/** Complete folder tree for one vault, for the folder picker. */
export interface VaultFolderTreeDto {
  vaultName: string
  vaultRoot: string
  branch: string
  active: boolean
  locked: boolean
  encrypted: boolean
  folders: FolderDto[]
}

export interface SshTunnelDto {
  kind: 'local' | 'remote' | 'dynamic'
  bindAddress: string | null
  bindPort: number
  targetHost: string | null
  targetPort: number | null
  label: string | null
}

export interface ConnectionDto {
  id: string
  name: string
  /** Display label (`SSH`, `RDP`, `VNC`). */
  protocol: string
  host: string
  port: number
  /** Username template as stored in the vault. */
  username: string | null
  resolvedUsername: string | null
  folderId: string | null
  folderPath: string
  tags: string[]
  authMethod: string | null
  authMethodLabel: string
  identityId: string | null
  identityName: string | null
  /** Secret reference URI (`op://…`), never a secret value. */
  secretRef: string | null
  jumpHost: string | null
  identityFile: string | null
  loggingEnabled: boolean
  hasLocalOverride: boolean
  /** Shared-vault secret still needs one-time local approval for this host. */
  secretApprovalRequired: boolean
  /** Resolved secret reference URI awaiting approval, never a value. */
  pendingSecretRef: string | null
  /** Resolved host the pending secret reference would be used against. */
  pendingSecretHost: string | null
  /** Local per-connection username override (`null` while locked). */
  localOverrideUsername: string | null
  /** Local per-connection identity override UUID (`null` while locked). */
  localOverrideIdentityId: string | null
  sshCipherTier: string | null
  launchPreview: string
  /** Configured SSH port-forwarding tunnels (host fields masked while locked). */
  sshTunnels?: SshTunnelDto[]
  serialConfig?: SerialConfigDto | null
  rdpClient?: string | null
  proxyCommand?: string | null
  initScript?: string | null
  /** Exact resolved proxy command (`null` while locked). */
  resolvedProxyCommand: string | null
  /** Exact resolved init script (`null` while locked). */
  resolvedInitScript: string | null
  /** Exact resolved custom command payload (`null` while locked). */
  resolvedCustomCommand: string | null
  /** Canonical digest required to approve this connection's resolved commands. */
  commandApprovalDigest: string | null
  /** Whether a command template expanded from shared folder defaults. */
  commandUsesSharedDefaults: boolean
  /** Per-connection SSH ServerAliveInterval override (`null` inherits global, `0` disables). */
  sshKeepaliveSecs?: number | null
  /** Per-connection switch/PTY anti-idle NUL override (`'inherit' | 'true' | 'false'`). */
  ptyAntiIdle?: 'inherit' | 'true' | 'false' | null
  /** Per-connection max idle minutes before pausing keep-alive (`null` inherits global). */
  keepaliveMaxIdleMins?: number | null
  /** Opt-in SSH agent forwarding (`ForwardAgent=yes`). */
  sshForwardAgent?: boolean
}

export interface DiscoveredDto {
  index: number
  name: string
  host: string
  port: number
  username: string | null
  source: string
  identityFile: string | null
}

export interface TagDto {
  name: string
  count: number
  active: boolean
}

export interface SelectionDto {
  connectionId: string | null
  discoveredIndex: number | null
  showDiscoveredFolder: boolean
  folderFilter: string | null
  protocolFilter: ProtocolFilterId
  searchQuery: string
}

export interface BindingDto {
  key: string
  value: string
  provenance: string
}

export interface CommitDto {
  hash: string
  shortHash: string
  subject: string
  author: string
  timestamp: string
}

export interface SessionDto {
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

export interface LogReadPageDto {
  lines: string[]
  totalLinesScanned: number
  truncated: boolean
}

export interface LogSearchMatchDto {
  sessionId: string
  connectionName: string | null
  lineNumber: number
  line: string
}

export interface InspectorDto {
  localBindings: BindingDto[]
  gitScope: GitScopeId
  gitCommits: CommitDto[]
  inspectedCommitHash: string | null
  inspectedDiff: string[]
  /** Recordings of the selected connection only. */
  sessions: SessionDto[]
  /** Every recording in the active vault. */
  allVaultSessions: SessionDto[]
  logDir: string
  logLayout: string
}

export interface IdentityDto {
  id: string
  name: string
  authMethod: string
  authMethodLabel: string
  shareBindings: boolean
  personal: boolean
  username: string
  secretRef: string
  identityFile: string
  resolvedUsername: string
  resolvedSecretRef: string
  resolvedIdentityFile: string
  hasLocalOverride: boolean
  linkedPersonalIdentity: string | null
  linkedPersonalIdentityId: string | null
}

export interface IdentitiesDto {
  summary: string
  vaultIdentities: IdentityDto[]
  personalIdentities: IdentityDto[]
}

export interface ProviderDto {
  id: string
  name: string
  /** Short status word (`Connected`, `Locked`, `bw missing`, …). */
  label: string
  /** Secret-reference URI scheme the provider resolves. */
  scheme: string
  tone: ToneId
  /** Full status line, never clipped in the UI. */
  detail: string
}

/** One live password-manager entry: metadata and a reference, never a value. */
export interface SecretCatalogItemDto {
  scheme: string
  vaultOrGroup: string
  itemName: string
  defaultAttribute: string
  secretRef: string
}

export interface ProvidersDto {
  items: ProviderDto[]
  passwordManagerLabel: string
  passwordManagerTone: ToneId
  sshAgentLabel: string
  sshAgentTone: ToneId
}

export interface ThemePaletteDto {
  canvas: string
  panel: string
  surface: string
  border: string
  text: string
  muted: string
  accent: string
  green: string
  amber: string
  red: string
}

export interface ThemePresetDto {
  id: string
  label: string
  palette: ThemePaletteDto
}

export interface TerminalDto {
  id: string
  label: string
}

export interface PasswordManagerDto {
  id: string
  label: string
}

/** One verified changelog release entry shown in the update dialog. */
export interface ChangelogEntryDto {
  version: string
  date: string | null
  notes: string[]
}

/** Verified update details safe to send to the frontend. */
export interface UpdateAvailableDto {
  version: string
  channel: UpdateChannelId
  publishedAt: number
  signerId: string
  signerFingerprint: string
  downloadUrl: string
  sizeBytes: number
  sha3256: string
  skipped: boolean
  coolingDown: boolean
  eligibleAt: number | null
  canInstallInApp: boolean
  pqcVerified: boolean
  verificationSource: string
  changelog: ChangelogEntryDto[]
}

/** Result of an update check, safe to send to the frontend. */
export interface UpdateCheckDto {
  status: UpdateCheckStatusId
  currentVersion: string
  installMode: UpdateInstallModeId
  message: string
  available: UpdateAvailableDto | null
  installInfo: InstallInfoDto
}

export interface SettingsDto {
  themePreset: string
  activePalette: ThemePaletteDto
  presets: ThemePresetDto[]
  fontFamily: string | null
  fontSize: number
  fontFamilies: string[]
  customBg: string | null
  customText: string | null
  preferredTerminal: string | null
  availableTerminals: TerminalDto[]
  logLayout: LogLayoutId
  recordCast: boolean
  defaultLogging: boolean
  storeRaw: boolean
  storeClean: boolean
  filenameTemplate: string
  redactSecrets: boolean
  logDir: string
  passwordManager: string
  passwordManagers: PasswordManagerDto[]
  /** `instant` syncs after every vault edit; `manual` only on request. */
  gitSyncMode: GitSyncModeId
  /** Background pull interval in minutes; `0` disables it. */
  gitAutoPullMins: number
  /** Lock the vault after this many inactive minutes; `0` disables it. */
  autoLockMins: number
  /** UI language code; defaults to `en`. */
  locale?: string
  /** Version string of the running desktop shell. */
  appVersion: string
  /** Whether startup update checks are enabled. */
  autoCheckUpdates: boolean
  /** Whether failed automatic update checks record a notification. */
  notifyUpdateFailures: boolean
  /** Hours to wait after a release is published before prompting. */
  updateDelayHours: number
  /** `stable` or `prerelease`. */
  updateChannel: UpdateChannelId
  /** Version the user chose to skip, if any. */
  skippedUpdateVersion: string | null
  /** Default SSH ServerAliveInterval in seconds (`0` disables, `5..=300`). */
  sshKeepaliveIntervalSecs: number
  /** Whether switch/network-device PTY anti-idle NUL keep-alive is enabled by default. */
  ptyAntiIdleEnabled: boolean
  /** Pause PTY anti-idle keep-alive after this many idle minutes (`0` = never pause). */
  keepaliveMaxIdleMins: number
}

export type SshModeId = 'network-read-only' | 'read-only' | 'full'

export type BuiltinFilterKindDto = 'allow-command' | 'allow-pipe' | 'config-prompt'

export interface BuiltinFilterRuleDto {
  id: string
  preset: string
  vendor_label: string
  pattern: string
  kind: BuiltinFilterKindDto
  description: string
}

export interface NetworkFilterConfigDto {
  enabled_presets: string[]
  disabled_builtin_ids: string[]
  extra_allow_commands: string[]
  extra_allow_pipes: string[]
  block_config_prompts: boolean
}

/** Persistent local-only MCP connector settings (`mcp-settings.json`). */
export interface McpSettingsDto {
  enabled: boolean
  local_only: boolean
  allow_write: boolean
  allow_ssh: boolean
  ssh_mode: SshModeId
  network_filters: NetworkFilterConfigDto
  custom_deny_patterns: string[]
  allowed_vaults: string[]
  allowed_folders: string[]
  allowed_tags: string[]
  allowed_connections: string[]
}

export interface NoticeDto {
  message: string
  tone: ToneId
  details?: string
}

export type NotificationTone = 'info' | 'success' | 'warning' | 'error'

export interface NotificationItem {
  id: string
  tone: NotificationTone
  message: string
  details?: string
  timestampMs: number
  read: boolean
}

export interface TourStepDto {
  title: string
  body: string
}

export interface TourDto {
  open: boolean
  step: number
  steps: TourStepDto[]
}

export interface AppSnapshot {
  vaults: VaultDto[]
  activeVault: ActiveVaultDto
  folders: FolderDto[]
  vaultFolderTrees: VaultFolderTreeDto[]
  connections: ConnectionDto[]
  totalConnections: number
  discovered: DiscoveredDto[]
  tags: TagDto[]
  selection: SelectionDto
  inspector: InspectorDto
  identities: IdentitiesDto
  providers: ProvidersDto
  settings: SettingsDto
  notice: NoticeDto
  notifications: NotificationItem[]
  probingConnectionId: string | null
  /** Login name of the user running the shell, for prefilled usernames. */
  currentOsUser: string | null
  tour: TourDto
}

export interface SaveConnectionInput {
  id?: string | null
  name: string
  protocol: ProtocolId
  host: string
  port?: number | null
  username?: string | null
  folderId?: string | null
  /** Vault to save into; switches vaults first when it differs from active. */
  vaultRoot?: string | null
  tags: string[]
  authMethod?: string | null
  identityId?: string | null
  secretRef?: string | null
  jumpHost?: string | null
  identityFile?: string | null
  loggingEnabled: boolean
  serialConfig?: SerialConfigDto | null
  rdpClient?: string | null
  proxyCommand?: string | null
  initScript?: string | null
  sshTunnels?: SshTunnelDto[] | null
  sshKeepaliveSecs?: number | null
  ptyAntiIdle?: 'inherit' | 'true' | 'false' | null
  keepaliveMaxIdleMins?: number | null
  sshForwardAgent?: boolean
}

export interface QuickConnectInput {
  protocol: 'ssh' | 'rdp' | 'vnc'
  host: string
  port?: number | null
  username?: string | null
  saveToVault?: boolean
  name?: string | null
}

export interface SaveIdentityInput {
  id?: string | null
  name: string
  authMethod?: string | null
  shareBindings: boolean
  username?: string | null
  secretRef?: string | null
  identityFile?: string | null
  personal: boolean
}

export type BulkSshProbeScope =
  | { kind: 'vault'; vaultRoot: string; label: string }
  | { kind: 'folder'; folderId: string; label: string }

export interface BulkSshProbeTargetDto {
  connectionId: string
  name: string
  host: string
  port: number | null
  folderName: string | null
  currentTier: string | null
  resolveError: string | null
}

export interface BulkSshProbePlanDto {
  vaultRoot: string
  targets: BulkSshProbeTargetDto[]
}

export interface BulkSshProbeResultDto {
  connectionId: string
  host: string
  port: number
  tier: string
  kexAlgorithms: string
  ciphers: string
  warnings: string[]
}

export interface ApplyBulkSshProbeItemInput {
  connectionId: string
  tier: string
}

export interface SettingsPatchInput {
  themePreset?: string
  fontFamily?: string
  fontSize?: number
  customBg?: string
  customText?: string
  preferredTerminal?: string
  logLayout?: LogLayoutId
  recordCast?: boolean
  defaultLogging?: boolean
  storeRaw?: boolean
  storeClean?: boolean
  filenameTemplate?: string
  redactSecrets?: boolean
  passwordManager?: string
  gitSyncMode?: GitSyncModeId
  gitAutoPullMins?: number
  autoLockMins?: number
  locale?: string
  autoCheckUpdates?: boolean
  notifyUpdateFailures?: boolean
  updateDelayHours?: number
  updateChannel?: UpdateChannelId
  skippedUpdateVersion?: string | null
  sshKeepaliveIntervalSecs?: number
  ptyAntiIdleEnabled?: boolean
  keepaliveMaxIdleMins?: number
}

export type AiProviderId = 'pi' | 'claude' | 'codex' | 'gemini' | 'opencode' | 'ollama'

export type AiExecutionPolicyId =
  | 'suggest-only'
  | 'auto-read-only-strict'
  | 'auto-read-only-general'
  | 'auto-approve'

export type DeviceProfileId =
  | 'auto'
  | 'linux'
  | 'network-device'
  | 'cisco-arista'
  | 'huawei-h3c'
  | 'juniper-junos'
  | 'mikrotik-router-os'
  | 'forti-os-pan-os'

export type CommandGuardVerdictId = 'read-only' | 'needs-approval' | 'blocked-by-deny-list'

export interface HostAiTerminalOverrideDto {
  policy: AiExecutionPolicyId | null
  deviceProfile: DeviceProfileId
}

export interface AiTerminalSettingsDto {
  provider: AiProviderId
  binaryOverride: string | null
  model: string | null
  thinking: string | null
  defaultPolicy: AiExecutionPolicyId
  maxAutoSteps: number
  includeTerminalContextByDefault: boolean
  perHostOverrides: Record<string, HostAiTerminalOverrideDto>
}

export interface AiProviderStatusDto {
  id: AiProviderId
  label: string
  binary: string
  installed: boolean
  resolvedPath: string | null
  hint: string
}

export interface AiTerminalSettingsBundleDto {
  settings: AiTerminalSettingsDto
  providers: AiProviderStatusDto[]
}

export interface TerminalSessionInfoDto {
  sessionId: string
  title: string
  kind: 'local' | 'ssh'
  connectionId: string | null
  hostLabel: string | null
  policy: AiExecutionPolicyId
  deviceProfile: DeviceProfileId
  inConfigMode: boolean
  keepaliveIntervalSecs: number
  keepaliveMaxIdleMins: number
  keepalivePausedIdle: boolean
  exited: boolean
  exitCode: number | null
}

export interface ClassifiedCommandSuggestionDto {
  command: string
  explanation: string
  verdict: CommandGuardVerdictId
  autoRunnable: boolean
  guardReason: string
}

export type TerminalEventDto =
  | {
      event: 'output'
      sessionId: string
      data: string
    }
  | {
      event: 'status'
      sessionId: string
      exited: boolean
      exitCode: number | null
      inConfigMode: boolean
      keepaliveActive: boolean
      keepalivePausedIdle: boolean
      idleSecs: number
    }
  | {
      event: 'ai-update'
      sessionId: string
      runId: string
      kind: 'thinking' | 'step-auto' | 'suggestions' | 'done' | 'error'
      summary: string | null
      command: string | null
      output: string | null
      suggestions: ClassifiedCommandSuggestionDto[]
      stepNumber: number | null
      error: string | null
    }
