/**
 * Typed IPC bridge.
 *
 * In the Tauri shell every call is a real `invoke<AppSnapshot>` against
 * `ipc.rs`; in a plain browser (Vite dev server, headless Chromium preview) the
 * same commands are served by the stateful mock so the UI stays fully live. The
 * mock is loaded dynamically and only in development builds, so it is never
 * bundled into production output.
 */

import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import type {
  AiExecutionPolicyId,
  AiTerminalSettingsBundleDto,
  AiTerminalSettingsDto,
  ApplyBulkSshProbeItemInput,
  BuiltinFilterRuleDto,
  AppSnapshot,
  DeviceProfileId,
  DiscoveredDto,
  BulkSshProbePlanDto,
  BulkSshProbeResultDto,
  DnsLookupResultDto,
  ExternalUpdateStatusDto,
  GitAuthMode,
  GitRemoteTestResult,
  InstallInfoDto,
  GitSyncModeId,
  LaunchSerialPortInput,
  LogReadPageDto,
  LogSearchMatchDto,
  ManifestSignatureStatusDto,
  McpSettingsDto,
  NotificationTone,
  PackageManagerUpgradeDto,
  PingSampleDto,
  ProtocolFilterId,
  QuickConnectInput,
  SaveConnectionInput,
  SaveIdentityInput,
  SaveSerialPortToVaultInput,
  SecretCatalogItemDto,
  SerialPortDto,
  SettingsPatchInput,
  TcpCheckResultDto,
  TerminalEventDto,
  TerminalSessionInfoDto,
  TracerouteResultDto,
  UpdateCheckDto,
  VaultRecipientDto,
} from './types'

export function isTauri(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window
}

export async function subscribeTerminalEvents(
  listener: (event: TerminalEventDto) => void,
): Promise<() => void> {
  if (isTauri()) {
    return listen<TerminalEventDto>('terminal:event', event => {
      listener(event.payload)
    })
  }
  if (import.meta.env.DEV) {
    const { subscribeMockTerminalEvents } = await import('./mockApi')
    return subscribeMockTerminalEvents(listener)
  }
  return () => {}
}

async function send<T = AppSnapshot>(
  command: string,
  args?: Record<string, unknown>,
): Promise<T> {
  if (isTauri()) {
    return invoke<T>(command, args)
  }
  if (import.meta.env.DEV) {
    const { mockInvoke } = await import('./mockApi')
    return mockInvoke(command, args) as Promise<T>
  }
  throw new Error('Pylora desktop IPC bridge unavailable')
}

/**
 * Promises returned by commands that change the vault on disk.
 *
 * Every vault edit is committed by the Rust side, so the shell only has to know
 * which calls to follow with an automatic `gitSyncNow` — the mutation is tagged
 * here instead of being repeated at each call site.
 */
const vaultMutations = new WeakSet<Promise<AppSnapshot>>()

function mutation(command: string, args?: Record<string, unknown>): Promise<AppSnapshot> {
  const promise = send(command, args)
  vaultMutations.add(promise)
  return promise
}

/** Whether this promise changed vault content and therefore needs a sync. */
export function isVaultMutation(promise: Promise<AppSnapshot>): boolean {
  return vaultMutations.has(promise)
}

/** Whether the active vault has a Git remote to sync against. */
export function hasGitRemote(snapshot: AppSnapshot): boolean {
  const remote = snapshot.activeVault.gitRemote.trim()
  return remote !== '' && remote !== 'No remote configured'
}

const unlockListeners = new Set<(unlocking: boolean) => void>()
let activeUnlocks = 0

export function subscribeUnlocking(listener: (unlocking: boolean) => void): () => void {
  unlockListeners.add(listener)
  listener(activeUnlocks > 0)
  return () => {
    unlockListeners.delete(listener)
  }
}

function trackUnlock<T>(promise: Promise<T>): Promise<T> {
  activeUnlocks += 1
  if (activeUnlocks === 1) {
    for (const listener of unlockListeners) listener(true)
  }
  return promise.finally(() => {
    activeUnlocks = Math.max(0, activeUnlocks - 1)
    if (activeUnlocks === 0) {
      for (const listener of unlockListeners) listener(false)
    }
  })
}

export const api = {
  getSnapshot: () => send('get_snapshot'),

  recordNotification: (tone: NotificationTone, message: string, details?: string) =>
    send('record_notification', { tone, message, details: details ?? null }),

  markNotificationsRead: () => send('mark_notifications_read'),

  clearNotifications: () => send('clear_notifications'),

  dismissNotification: (id: string) => send('dismiss_notification', { id }),

  probeProviders: () => send('probe_providers'),

  unlockSecretProvider: (scheme: string) => send<void>('unlock_secret_provider', { scheme }),

  setSearch: (query: string) => send('set_search', { query }),

  setProtocolFilter: (filter: ProtocolFilterId) => send('set_protocol_filter', { filter }),

  selectVault: (root: string) => send('select_vault', { root }),

  toggleVaultExpanded: (root: string) => send('toggle_vault_expanded', { root }),

  selectFolder: (folderId: string | null) => send('select_folder', { folderId }),

  toggleFolderExpanded: (folderId: string) => send('toggle_folder_expanded', { folderId }),

  selectDiscoveredFolder: () => send('select_discovered_folder'),

  refreshDiscovered: () => send<AppSnapshot>('refresh_discovered'),

  toggleTag: (tag: string, multi: boolean) => send('toggle_tag', { tag, multi }),

  clearFilters: () => send('clear_filters'),

  selectConnection: (id: string) => send('select_connection', { id }),

  selectDiscovered: (index: number) => send('select_discovered', { index }),

  launchConnection: (
    id: string,
    forceNew = false,
    runtimeOverrides?: Record<string, string>,
  ) =>
    send('launch_connection', {
      id,
      forceNew,
      runtimeOverrides:
        runtimeOverrides && Object.keys(runtimeOverrides).length > 0
          ? runtimeOverrides
          : null,
    }),

  launchSftp: (id: string, runtimeOverrides?: Record<string, string>) =>
    send('launch_sftp', {
      id,
      runtimeOverrides:
        runtimeOverrides && Object.keys(runtimeOverrides).length > 0
          ? runtimeOverrides
          : null,
    }),

  duplicateConnection: (id: string) => mutation('duplicate_connection', { id }),

  quickConnect: (input: QuickConnectInput) => {
    const args = {
      protocol: input.protocol,
      host: input.host,
      port: input.port ?? null,
      username: input.username ?? null,
      saveToVault: input.saveToVault ?? false,
      name: input.name ?? null,
    }
    return input.saveToVault ? mutation('quick_connect', args) : send('quick_connect', args)
  },

  launchDiscovered: (index: number) => send('launch_discovered', { index }),

  importDiscovered: (index: number) => mutation('import_discovered', { index }),

  probeSshCiphers: (id: string) => mutation('probe_ssh_ciphers', { id }),

  prepareBulkSshProbe: (vaultRoot?: string | null, folderId?: string | null) =>
    send<BulkSshProbePlanDto>('prepare_bulk_ssh_probe', {
      vaultRoot: vaultRoot ?? null,
      folderId: folderId ?? null,
    }),

  probeSshCiphersDryRun: (connectionId: string) =>
    send<BulkSshProbeResultDto>('probe_ssh_ciphers_dry_run', { connectionId }),

  applyBulkSshProbes: (vaultRoot: string, items: ApplyBulkSshProbeItemInput[]) =>
    mutation('apply_bulk_ssh_probes', { vaultRoot, items }),

  saveConnection: (payload: SaveConnectionInput) => mutation('save_connection', { payload }),

  deleteConnection: (id: string) => mutation('delete_connection', { id }),

  bulkDeleteConnections: (connectionIds: string[]) =>
    mutation('bulk_delete_connections', { connectionIds }),

  bulkMoveConnections: (connectionIds: string[], folderId: string | null) =>
    mutation('bulk_move_connections', { connectionIds, folderId }),

  bulkTagConnections: (connectionIds: string[], addTags: string[], removeTags: string[]) =>
    mutation('bulk_tag_connections', { connectionIds, addTags, removeTags }),

  approveConnectionCommand: (connectionId: string, expectedDigest: string) =>
    mutation('approve_connection_command', { connectionId, expectedDigest }),

  listSerialPorts: (args: { includeInactive?: boolean } = {}) =>
    send<SerialPortDto[]>('list_serial_ports', {
      includeInactive: args.includeInactive ?? false,
    }),

  netPingOnce: (target: string, seq: number, timeoutMs?: number | null) =>
    send<PingSampleDto>('net_ping_once', {
      target,
      seq,
      timeoutMs: timeoutMs ?? null,
    }),

  netTraceroute: (target: string, maxHops?: number | null, timeoutMs?: number | null) =>
    send<TracerouteResultDto>('net_traceroute', {
      target,
      maxHops: maxHops ?? null,
      timeoutMs: timeoutMs ?? null,
    }),

  netTcpPortCheck: (host: string, port: number, timeoutMs?: number | null) =>
    send<TcpCheckResultDto>('net_tcp_port_check', {
      host,
      port,
      timeoutMs: timeoutMs ?? null,
    }),

  netDnsLookup: (host: string) => send<DnsLookupResultDto>('net_dns_lookup', { host }),

  launchSerialPort: (input: LaunchSerialPortInput) =>
    send<AppSnapshot>('launch_serial_port', {
      device: input.device,
      baudRate: input.baudRate,
      dataBits: input.dataBits,
      parity: input.parity,
      stopBits: input.stopBits,
      flowControl: input.flowControl,
      recordSession: input.recordSession ?? true,
    }),

  saveSerialPortToVault: (input: SaveSerialPortToVaultInput) =>
    mutation('save_serial_port_to_vault', {
      name: input.name,
      folderId: input.folderId,
      device: input.device,
      baudRate: input.baudRate,
      dataBits: input.dataBits,
      parity: input.parity,
      stopBits: input.stopBits,
      flowControl: input.flowControl,
    }),

  createFolder: (name: string, parentId: string | null) =>
    mutation('create_folder', { name, parentId }),

  moveFolder: (id: string, up: boolean) => mutation('move_folder', { id, up }),

  reorderFolder: (draggedId: string, targetId: string) =>
    mutation('reorder_folder', { draggedId, targetId }),

  moveFolderToParent: (folderId: string, parentId: string | null) =>
    mutation('move_folder_to_parent', { folderId, parentId }),

  deleteFolder: (id: string) => mutation('delete_folder', { id }),

  createVault: (
    name: string,
    encrypt: boolean,
    password: string | null,
    rememberInKeychain = true,
  ) => send('create_vault', { name, encrypt, password, rememberInKeychain }),

  cloneVault: (name: string, url: string) => send('clone_vault', { name, url }),

  unlockVault: (password: string, rememberInKeychain = true) =>
    trackUnlock(send('unlock_vault', { password, rememberInKeychain })),

  unlockVaultFromKeychain: () => trackUnlock(send('unlock_vault_from_keychain')),

  unlockVaultWithRecipient: (secretKeyJson: string) =>
    trackUnlock(send('unlock_vault_with_recipient', { secretKeyJson })),

  listVaultRecipients: () => send<VaultRecipientDto[]>('list_vault_recipients', {}),

  addVaultRecipient: (recipientId: string, publicKeyJson: string) =>
    mutation('add_vault_recipient', { recipientId, publicKeyJson }),

  removeVaultRecipient: (
    recipientId: string,
    rotateVmk = false,
    passphrase: string | null = null,
  ) => mutation('remove_vault_recipient', { recipientId, rotateVmk, passphrase }),

  verifyVaultSignature: () =>
    send<ManifestSignatureStatusDto>('verify_vault_signature', {}),

  lockVault: () => send('lock_vault'),

  encryptVault: (password: string, rememberInKeychain = true) =>
    mutation('encrypt_vault', { password, rememberInKeychain }),

  forgetVaultPassphrase: () => send('forget_vault_passphrase'),

  gitRefresh: () => send('git_refresh'),

  gitPull: () => send('git_pull'),

  gitPush: () => send('git_push'),

  /** Pull, then push — one background round trip. */
  gitSyncNow: () => send('git_sync_now'),

  gitCommitAll: (message: string | null) => send('git_commit_all', { message }),

  gitSetScope: (scope: 'selected-connection' | 'entire-vault') => send('git_set_scope', { scope }),

  gitInspectCommit: (hash: string) => send('git_inspect_commit', { hash }),

  gitRevertCommit: (hash: string) => mutation('git_revert_commit', { hash }),

  gitRestoreVaultToCommit: (hash: string) =>
    mutation('git_restore_vault_to_commit', { hash }),

  gitRestoreConnectionToCommit: (id: string, hash: string) =>
    mutation('git_restore_connection_to_commit', { id, hash }),

  setGitRemote: (url: string) => send('set_git_remote', { url }),

  updateVaultGitSync: (patch: { gitSyncMode?: GitSyncModeId; gitAutoPullMins?: number }) =>
    send('update_vault_git_sync', {
      gitSyncMode: patch.gitSyncMode ?? null,
      gitAutoPullMins: patch.gitAutoPullMins ?? null,
    }),

  setVaultGitAuth: (auth: {
    mode: GitAuthMode
    identityFile?: string | null
    personalIdentityId?: string | null
    sshAgentRef?: string | null
  }) =>
    send('set_vault_git_auth', {
      mode: auth.mode,
      identityFile: auth.identityFile ?? null,
      personalIdentityId: auth.personalIdentityId ?? null,
      sshAgentRef: auth.sshAgentRef ?? null,
    }),

  testGitRemote: (params: {
    url: string
    identityFile?: string | null
    personalIdentityId?: string | null
  }) =>
    send<GitRemoteTestResult>('test_git_remote', {
      url: params.url,
      identityFile: params.identityFile ?? null,
      personalIdentityId: params.personalIdentityId ?? null,
    }),

  removeGitRemote: () => send('remove_git_remote'),

  connectGitRemote: (url: string, pushInitial: boolean) =>
    send('connect_git_remote', { url, pushInitial }),

  // Personal identities live in the owner-only local store, not in the vault,
  // so only shared writes commit and trigger a sync.
  saveIdentity: (payload: SaveIdentityInput) =>
    payload.personal
      ? send('save_identity', { payload })
      : mutation('save_identity', { payload }),

  deleteIdentity: (id: string, personal: boolean) =>
    personal
      ? send('delete_identity', { id, personal })
      : mutation('delete_identity', { id, personal }),

  linkVaultIdentity: (vaultIdentityId: string, personalIdentityId: string | null) =>
    send('link_vault_identity', { vaultIdentityId, personalIdentityId }),

  approveSecretHost: (connectionId: string, secretRef: string, host: string) =>
    send('approve_secret_host', { connectionId, secretRef, host }),

  openSessionLog: (sessionId: string, artifact: 'log' | 'raw' | 'cast') =>
    send('open_session_log', { sessionId, artifact }),

  readSessionLog: (sessionId: string, offsetLines?: number, maxLines?: number) =>
    send<LogReadPageDto>('read_session_log', {
      sessionId,
      offsetLines: offsetLines ?? null,
      maxLines: maxLines ?? null,
    }),

  searchSessionLogs: (
    query: string,
    caseSensitive?: boolean,
    maxMatches?: number,
    connectionId?: string,
  ) =>
    send<LogSearchMatchDto[]>('search_session_logs', {
      query,
      caseSensitive: caseSensitive ?? null,
      maxMatches: maxMatches ?? null,
      connectionId: connectionId ?? null,
    }),

  listDiscoveredContainers: () => send<DiscoveredDto[]>('list_discovered_containers'),

  openLogsFolder: (sessionId?: string) =>
    send('open_logs_folder', { sessionId: sessionId ?? null }),

  refreshSessions: () => send('refresh_sessions'),

  updateSettings: (patch: SettingsPatchInput) => send('update_settings', { patch }),

  getMcpSettings: () => send<McpSettingsDto>('get_mcp_settings'),

  saveMcpSettings: (settings: McpSettingsDto) =>
    send<McpSettingsDto>('save_mcp_settings', { settings }),

  getMcpBuiltinFilters: () =>
    send<BuiltinFilterRuleDto[]>('get_mcp_builtin_filters'),

  getAiTerminalSettings: () =>
    send<AiTerminalSettingsBundleDto>('get_ai_terminal_settings'),

  saveAiTerminalSettings: (settings: AiTerminalSettingsDto) =>
    send<AiTerminalSettingsBundleDto>('save_ai_terminal_settings', { settings }),

  terminalOpenLocal: (cols?: number, rows?: number) =>
    send<TerminalSessionInfoDto>('terminal_open_local', {
      cols: cols ?? null,
      rows: rows ?? null,
    }),

  terminalOpenSsh: (
    connectionId: string,
    cols?: number,
    rows?: number,
    runtimeOverrides?: Record<string, string>,
  ) =>
    send<TerminalSessionInfoDto>('terminal_open_ssh', {
      connectionId,
      cols: cols ?? null,
      rows: rows ?? null,
      runtimeOverrides:
        runtimeOverrides && Object.keys(runtimeOverrides).length > 0
          ? runtimeOverrides
          : null,
    }),

  terminalListSessions: () =>
    send<TerminalSessionInfoDto[]>('terminal_list_sessions'),

  terminalWrite: (sessionId: string, data: string) =>
    send<void>('terminal_write', { sessionId, data }),

  terminalResize: (sessionId: string, cols: number, rows: number) =>
    send<void>('terminal_resize', { sessionId, cols, rows }),

  terminalClose: (sessionId: string) =>
    send<void>('terminal_close', { sessionId }),

  terminalUpdateSessionPolicy: (
    sessionId: string,
    policy: AiExecutionPolicyId,
    deviceProfile: DeviceProfileId,
    persistForHost = false,
  ) =>
    send<TerminalSessionInfoDto>('terminal_update_session_policy', {
      sessionId,
      policy,
      deviceProfile,
      persistForHost,
    }),

  terminalAiPrompt: (sessionId: string, prompt: string, includeContext = true) =>
    send<{ runId: string }>('terminal_ai_prompt', {
      sessionId,
      prompt,
      includeContext,
    }),

  terminalAiCancel: (sessionId: string) =>
    send<void>('terminal_ai_cancel', { sessionId }),

  getInstallInfo: () => send<InstallInfoDto>('get_install_info'),

  runPackageManagerUpgrade: () =>
    send<PackageManagerUpgradeDto>('run_package_manager_upgrade'),

  checkExternalUpdate: () => send<ExternalUpdateStatusDto>('check_external_update'),

  restartApp: () => send<void>('restart_app'),

  checkForUpdates: () => send<UpdateCheckDto>('check_for_updates'),

  installVerifiedUpdate: (expectedVersion: string) =>
    send<void>('install_verified_update', { expectedVersion }),

  skipUpdateVersion: (version: string | null) =>
    send<AppSnapshot>('skip_update_version', { version }),

  tourAction: (action: 'open' | 'next' | 'prev' | 'dismiss') => send('tour_action', { action }),

  /**
   * Live catalog of one secret provider.
   *
   * Returns metadata and reference URIs only — the provider never hands a
   * secret value to the webview.
   */
  listSecretItems: async (scheme: string): Promise<SecretCatalogItemDto[]> => {
    if (isTauri()) {
      return invoke<SecretCatalogItemDto[]>('list_secret_items', { scheme })
    }
    if (import.meta.env.DEV) {
      const { mockListSecretItems } = await import('./mockApi')
      return mockListSecretItems(scheme)
    }
    throw new Error('Pylora desktop IPC bridge unavailable')
  },

}
