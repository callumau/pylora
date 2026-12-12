/**
 * Typed IPC bridge.
 *
 * In the Tauri shell every call is a real `invoke<AppSnapshot>` against
 * `ipc.rs`; in a plain browser (Vite dev server, headless Chromium preview) the
 * same commands are served by the stateful mock so the UI stays fully live.
 */

import { invoke } from '@tauri-apps/api/core'
import { mockInvoke, mockListSecretItems } from './mockApi'
import type {
  AppSnapshot,
  ProtocolFilterId,
  SaveConnectionInput,
  SaveIdentityInput,
  SecretCatalogItemDto,
  SettingsPatchInput,
} from './types'

export function isTauri(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window
}

async function send(command: string, args?: Record<string, unknown>): Promise<AppSnapshot> {
  if (isTauri()) {
    return invoke<AppSnapshot>(command, args)
  }
  return mockInvoke(command, args)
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

  toggleTag: (tag: string, multi: boolean) => send('toggle_tag', { tag, multi }),

  clearFilters: () => send('clear_filters'),

  selectConnection: (id: string) => send('select_connection', { id }),

  selectDiscovered: (index: number) => send('select_discovered', { index }),

  launchConnection: (id: string) => send('launch_connection', { id }),

  launchDiscovered: (index: number) => send('launch_discovered', { index }),

  importDiscovered: (index: number) => mutation('import_discovered', { index }),

  probeSshCiphers: (id: string) => mutation('probe_ssh_ciphers', { id }),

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
    send('unlock_vault', { password, rememberInKeychain }),

  unlockVaultFromKeychain: () => send('unlock_vault_from_keychain'),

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

  saveLocalOverride: (connectionId: string, username: string | null, identityId: string | null) =>
    send('save_local_override', { connectionId, username, identityId }),

  clearLocalOverride: (connectionId: string) => send('clear_local_override', { connectionId }),

  approveSecretHost: (connectionId: string, secretRef: string, host: string) =>
    send('approve_secret_host', { connectionId, secretRef, host }),

  openSessionLog: (sessionId: string, artifact: 'log' | 'raw' | 'cast') =>
    send('open_session_log', { sessionId, artifact }),

  openLogsFolder: () => send('open_logs_folder'),

  updateSettings: (patch: SettingsPatchInput) => send('update_settings', { patch }),

  tourAction: (action: 'open' | 'next' | 'prev' | 'dismiss') => send('tour_action', { action }),

  /**
   * Live catalog of one secret provider.
   *
   * Returns metadata and reference URIs only — the provider never hands a
   * secret value to the webview.
   */
  listSecretItems: (scheme: string): Promise<SecretCatalogItemDto[]> => {
    if (isTauri()) {
      return invoke<SecretCatalogItemDto[]>('list_secret_items', { scheme })
    }
    return mockListSecretItems(scheme)
  },

}
