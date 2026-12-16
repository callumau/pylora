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
import type {
  ApplyBulkSshProbeItemInput,
  AppSnapshot,
  BulkSshProbePlanDto,
  BulkSshProbeResultDto,
  GitAuthMode,
  GitRemoteTestResult,
  GitSyncModeId,
  ProtocolFilterId,
  SaveConnectionInput,
  SaveIdentityInput,
  SecretCatalogItemDto,
  SettingsPatchInput,
} from './types'

export function isTauri(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window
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

  probeProviders: () => send('probe_providers'),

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

  launchConnection: (id: string, forceNew = false) =>
    send('launch_connection', { id, forceNew }),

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

  openLogsFolder: () => send('open_logs_folder'),

  refreshSessions: () => send('refresh_sessions'),

  updateSettings: (patch: SettingsPatchInput) => send('update_settings', { patch }),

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
