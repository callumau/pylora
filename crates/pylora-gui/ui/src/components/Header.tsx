import { DropdownMenu, Popover } from '@/components/primitives'
import {
  Bell,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Download,
  FileTerminal,
  GitBranch,
  History,
  KeyRound,
  Layers3,
  Loader2,
  Lock,
  Plus,
  RefreshCw,
  Search,
  Settings,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Unlock,
  X,
  Zap,
} from 'lucide-react'
import { type RefObject, useEffect, useMemo, useState } from 'react'
import { api } from '@/lib/api'
import {
  cn,
  formatNotificationFullTime,
  formatNotificationTime,
  toneClass,
  toneDotClass,
} from '@/lib/utils'
import { useWorkspace } from '@/lib/workspace'
import {
  Button,
  IconButton,
  Kbd,
  menuContentClass,
  menuItemClass,
  menuLabelClass,
  menuSeparatorClass,
} from '@/components/ui'

function formatAutoLockCountdown(remainingSecs: number): string {
  const totalSecs = Math.max(0, Math.ceil(remainingSecs))
  const minutes = Math.floor(totalSecs / 60)
  const seconds = totalSecs % 60
  return `${String(minutes).padStart(2, '0')}:${String(seconds).padStart(2, '0')}`
}

/**
 * Isolated leaf countdown so the 1-second auto-lock label never re-renders
 * `App`, `Header`, or the workspace tree, and pauses ticks while hidden.
 */
function AutoLockCountdown({
  autoLockMins,
  lastActivityRef,
}: {
  autoLockMins: number
  lastActivityRef: RefObject<number>
}) {
  const computeRemaining = () => {
    const deadline = lastActivityRef.current + autoLockMins * 60_000
    return Math.max(0, Math.ceil((deadline - Date.now()) / 1000))
  }
  const [remainingSecs, setRemainingSecs] = useState<number>(computeRemaining)

  useEffect(() => {
    const update = () => {
      if (document.hidden) return
      setRemainingSecs(computeRemaining())
    }
    update()
    const timer = window.setInterval(update, 1000)
    document.addEventListener('visibilitychange', update)
    window.addEventListener('focus', update)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', update)
      window.removeEventListener('focus', update)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoLockMins, lastActivityRef])

  const formatted = formatAutoLockCountdown(remainingSecs)
  return (
    <>
      <span className="hidden xl:inline">Unlocked · {formatted}</span>
      <span className="mono xl:hidden">{formatted}</span>
    </>
  )
}

export default function Header({
  autoLockLastActivityRef,
}: {
  autoLockLastActivityRef?: RefObject<number>
}) {
  const {
    snapshot,
    run,
    openPalette,
    openQuickConnect,
    openConnectionEditor,
    openVaultModal,
    openSettings,
    updateState,
    openUpdateModal,
    externalUpdate,
    externalUpdateDismissed,
    restartApp,
    notify,
  } = useWorkspace()
  const availableUpdate =
    updateState?.status === 'available' && updateState.available && !updateState.available.skipped
      ? updateState.available
      : null
  const vault = snapshot.activeVault
  const providers = snapshot.providers
  const notifications = snapshot.notifications
  const unreadCount = useMemo(
    () => notifications.reduce((count, item) => count + (item.read ? 0 : 1), 0),
    [notifications],
  )
  const notificationsSubtitle =
    vault.encrypted && !vault.locked
      ? 'Encrypted locally with your vault key'
      : vault.encrypted && vault.locked
        ? 'Unlock vault to view encrypted history'
        : 'Stored locally for this vault'
  const [expandedNotifications, setExpandedNotifications] = useState<Set<string>>(() => new Set())
  const toggleNotificationExpanded = (id: string) => {
    setExpandedNotifications(current => {
      const next = new Set(current)
      if (next.has(id)) {
        next.delete(id)
      } else {
        next.add(id)
      }
      return next
    })
  }
  const { activeProviders, unconfiguredProviders, providersButtonTone } = useMemo(() => {
    const referencedSchemes = new Set<string>()
    const addSecretScheme = (secretRef: string | null | undefined) => {
      if (!secretRef || !secretRef.includes('://')) return
      referencedSchemes.add(`${secretRef.split('://')[0].toLowerCase()}://`)
    }
    for (const connection of snapshot.connections) {
      addSecretScheme(connection.secretRef)
      addSecretScheme(connection.pendingSecretRef)
    }
    for (const identity of snapshot.identities.vaultIdentities) {
      addSecretScheme(identity.secretRef)
      addSecretScheme(identity.resolvedSecretRef)
    }
    for (const identity of snapshot.identities.personalIdentities) {
      addSecretScheme(identity.secretRef)
      addSecretScheme(identity.resolvedSecretRef)
    }
    const passwordManager = snapshot.settings.passwordManager
    if (passwordManager !== 'auto') {
      const passwordManagerSchemes: Record<string, string> = {
        keychain: 'keychain://',
        'one-password': 'op://',
        bitwarden: 'bw://',
        keepassxc: 'keepassxc://',
        pass: 'pass://',
        keeper: 'keeper://',
        'proton-pass': 'protonpass://',
        dashlane: 'dashlane://',
        doppler: 'doppler://',
        infisical: 'infisical://',
      }
      const scheme =
        passwordManagerSchemes[passwordManager] ??
        providers.items.find(provider => provider.id === passwordManager)?.scheme
      if (scheme) referencedSchemes.add(scheme.toLowerCase())
    }
    const isActiveProvider = (provider: (typeof providers.items)[number]) =>
      provider.tone === 'success' ||
      provider.tone === 'warning' ||
      referencedSchemes.has(provider.scheme.toLowerCase())
    const active = providers.items.filter(isActiveProvider)
    const unconfigured = providers.items.filter(provider => !isActiveProvider(provider))
    const referenced = providers.items.filter(provider =>
      referencedSchemes.has(provider.scheme.toLowerCase()),
    )
    const tone = referenced.some(provider => provider.tone === 'error')
      ? 'error'
      : referenced.some(provider => provider.tone === 'warning')
        ? 'warning'
        : providers.passwordManagerTone
    return {
      activeProviders: active,
      unconfiguredProviders: unconfigured,
      providersButtonTone: tone,
    }
  }, [snapshot.connections, snapshot.identities, snapshot.settings.passwordManager, providers])
  // Collapsed by default when anything is active; expanded when the popover
  // would otherwise be blank. An explicit toggle wins until reopened.
  const [inactiveOverride, setInactiveOverride] = useState<boolean | null>(null)
  const inactiveExpanded = inactiveOverride ?? activeProviders.length === 0
  const [unlockingScheme, setUnlockingScheme] = useState<string | null>(null)

  const unlockProvider = async (providerId: string, providerName: string) => {
    if (unlockingScheme) return
    setUnlockingScheme(providerId)
    try {
      if (providerId === 'op') {
        notify('Approve the 1Password prompt to sign in…')
        await api.unlockSecretProvider('op')
        await run(api.probeProviders())
        notify('1Password signed in', 'success')
      } else {
        await api.unlockSecretProvider(providerId)
        notify(`Opened ${providerName} unlock in your terminal`, 'success')
      }
    } catch (cause: unknown) {
      notify(cause instanceof Error ? cause.message : String(cause), 'error')
    } finally {
      setUnlockingScheme(null)
    }
  }

  const providerCard = (provider: (typeof providers.items)[number]) => (
    <div
      key={provider.id}
      className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-surface)]/50 px-3 py-2.5"
    >
      <div className="flex items-center justify-between gap-2">
        <span className="flex min-w-0 items-center gap-2">
          <span
            className={cn('h-[7px] w-[7px] shrink-0 rounded-full', toneDotClass(provider.tone))}
          />
          <span className="truncate text-[13px] font-semibold text-[var(--text-primary)]">
            {provider.name}
          </span>
        </span>
        <span className="flex shrink-0 items-center gap-1.5">
          {provider.label.trim().toLowerCase() === 'locked' &&
          (provider.id === 'op' || provider.id === 'bw') ? (
            <Button
              variant="secondary"
              size="xs"
              className="h-6 shrink-0 px-2 text-[11px]"
              title={
                provider.id === 'op'
                  ? 'Sign in with the 1Password desktop app'
                  : `Open ${provider.name} unlock in your terminal`
              }
              disabled={unlockingScheme !== null}
              onClick={() => void unlockProvider(provider.id, provider.name)}
            >
              {unlockingScheme === provider.id && provider.id === 'op' ? (
                <>
                  <Loader2 size={11} className="animate-spin" />
                  Signing in…
                </>
              ) : (
                <>
                  <Unlock size={11} />
                  Unlock
                </>
              )}
            </Button>
          ) : null}
          <span className="mono shrink-0 rounded bg-[var(--bg-canvas)] px-1.5 py-0.5 text-[11px] text-[var(--text-muted)]">
            {provider.scheme}
          </span>
        </span>
      </div>
      <p className="mt-1 text-[12px] leading-snug text-[var(--text-muted)]">
        {provider.detail || provider.label}
      </p>
    </div>
  )
  const lockTone = vault.lockTone === 'success' ? 'success' : 'warning'
  const lockLabel = vault.locked
    ? 'Locked · Unlock'
    : vault.encrypted
      ? 'Unlocked · Encrypted'
      : 'Plaintext · Encrypt'
  const lockIcon = vault.locked ? (
    <Lock size={14} />
  ) : vault.encrypted ? (
    <ShieldCheck size={14} />
  ) : (
    <ShieldAlert size={14} />
  )

  return (
    <header className="flex h-[52px] shrink-0 items-center gap-3 border-b border-[var(--border-color)] bg-[var(--bg-panel)] px-3">
      <div className="flex min-w-0 items-center gap-2">
        <span
          className="flex h-[27px] w-[27px] shrink-0 items-center justify-center rounded-[7px] bg-[var(--accent)] text-[var(--accent-fg)] shadow-sm"
          aria-hidden
        >
          <Layers3 size={16} strokeWidth={2.1} />
        </span>
        <DropdownMenu.Root>
          <DropdownMenu.Trigger asChild>
            <button
              type="button"
              aria-label="Switch vault"
              className="focus-ring group flex h-9 min-w-0 items-center gap-2 rounded-md px-2 text-left transition-colors hover:bg-[var(--bg-hover)] data-[state=open]:bg-[var(--bg-hover)]"
            >
              <span className="flex min-w-0 flex-col justify-center leading-tight">
                <span className="truncate text-[13px] font-semibold tracking-tight">
                  {vault.name}
                </span>
                <span className="flex items-center gap-1.5 text-[10.5px] font-medium text-[var(--text-muted)]">
                  <GitBranch size={10} />
                  <span className="mono">{vault.branch}</span>
                  <span className="opacity-50">·</span>
                  <span className={cn('flex items-center gap-1', toneClass(vault.lockTone))}>
                    {vault.locked ? <Lock size={9} /> : <Unlock size={9} />}
                    {vault.encrypted ? 'encrypted' : 'plaintext'}
                  </span>
                </span>
              </span>
              <ChevronDown
                size={13}
                className="shrink-0 text-[var(--text-muted)] transition-transform group-data-[state=open]:rotate-180"
              />
            </button>
          </DropdownMenu.Trigger>
          <DropdownMenu.Portal>
            <DropdownMenu.Content
              align="start"
              sideOffset={6}
              className={cn(menuContentClass, 'min-w-[280px]')}
            >
              <DropdownMenu.Label className={menuLabelClass}>Vaults</DropdownMenu.Label>
              {snapshot.vaults.map(vaultRow => (
                <DropdownMenu.Item
                  key={vaultRow.root}
                  className={menuItemClass}
                  onSelect={() => {
                    // Selecting the active vault also resets the folder and
                    // discovered filters, so a click always shows every entry.
                    void run(api.selectVault(vaultRow.root))
                  }}
                >
                  <GitBranch
                    size={15}
                    className={vaultRow.active ? 'text-[var(--accent)]' : 'text-[var(--text-muted)]'}
                  />
                  <span className="min-w-0 flex-1 truncate">{vaultRow.name}</span>
                  <span className="mono text-[10.5px] text-[var(--text-muted)]">
                    {vaultRow.branch}
                  </span>
                  {vaultRow.encrypted ? (
                    <Lock size={12} className="text-[var(--text-muted)]" />
                  ) : null}
                  {vaultRow.active ? <Check size={14} className="text-[var(--accent)]" /> : null}
                </DropdownMenu.Item>
              ))}
              <DropdownMenu.Separator className={menuSeparatorClass} />
              <DropdownMenu.Item
                className={menuItemClass}
                onSelect={() => openVaultModal('create-vault')}
              >
                <Plus size={15} className="text-[var(--text-muted)]" />
                New Vault…
              </DropdownMenu.Item>
              <DropdownMenu.Item
                className={menuItemClass}
                onSelect={() => openVaultModal('clone-vault')}
              >
                <Download size={15} className="text-[var(--text-muted)]" />
                Clone Git Vault…
              </DropdownMenu.Item>
              <DropdownMenu.Item
                className={menuItemClass}
                onSelect={() => openVaultModal('vault-settings')}
              >
                <Settings2 size={15} className="text-[var(--text-muted)]" />
                Vault Settings
              </DropdownMenu.Item>
              <DropdownMenu.Separator className={menuSeparatorClass} />
              <DropdownMenu.Item
                className={menuItemClass}
                onSelect={() => openVaultModal('vault-git')}
              >
                <History size={15} className="text-[var(--text-muted)]" />
                Git History…
              </DropdownMenu.Item>
              <DropdownMenu.Item
                className={menuItemClass}
                onSelect={() => openVaultModal('vault-logs')}
              >
                <FileTerminal size={15} className="text-[var(--text-muted)]" />
                Session Logs…
              </DropdownMenu.Item>
            </DropdownMenu.Content>
          </DropdownMenu.Portal>
        </DropdownMenu.Root>
      </div>

      <div className="flex min-w-0 flex-1 justify-center px-2">
        <button
          type="button"
          onClick={openPalette}
          className="focus-ring hidden h-9 w-full max-w-[420px] items-center gap-2.5 rounded-md border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-3 text-left text-[13px] text-[var(--text-secondary)] transition-colors hover:border-[var(--accent-border)] hover:bg-[var(--bg-surface)] lg:flex"
        >
          <Search size={15} className="shrink-0" />
          <span className="min-w-0 flex-1 truncate">Search connections, folders, actions…</span>
          <Kbd>Ctrl K</Kbd>
        </button>
        {/* Below `lg` the wide search bar is hidden, so the palette keeps a
            clickable entry point at every window size. */}
        <IconButton
          variant="secondary"
          size="sm"
          className="lg:hidden"
          label="Quick search (Ctrl+K)"
          onClick={openPalette}
        >
          <Search size={15} />
        </IconButton>
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        <Button
          variant="secondary"
          size="sm"
          onClick={openQuickConnect}
          title="Quick Connect (ad-hoc SSH, RDP or VNC)"
        >
          <Zap size={14} className="text-[var(--accent)]" />
          <span className="hidden xl:inline">Quick Connect</span>
        </Button>

        <Button
          variant="primary"
          size="sm"
          onClick={() => openConnectionEditor(null)}
          title="Add a new SSH, RDP, VNC or Serial connection to the active vault"
        >
          <Plus size={15} />
          New
        </Button>

        <button
          type="button"
          onClick={() => {
            if (vault.locked) {
              if (vault.hasKeychainPassphrase) {
                void (async () => {
                  const result = await run(api.unlockVaultFromKeychain())
                  if (!result) openVaultModal('unlock')
                })()
              } else {
                openVaultModal('unlock')
              }
            } else if (vault.encrypted) {
              void run(api.lockVault())
            } else {
              openVaultModal('encrypt')
            }
          }}
          title={
            vault.locked && vault.hasKeychainPassphrase
              ? 'Click to unlock with system keychain'
              : lockLabel
          }
          className={cn(
            'focus-ring inline-flex h-8 items-center gap-1.5 rounded-md border bg-[var(--surface-button)] px-2.5 text-[12px] font-medium text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)]',
            lockTone === 'success'
              ? 'border-[var(--green-border)]'
              : 'border-[var(--amber-border)]',
          )}
        >
          <span className={lockTone === 'success' ? 'text-[var(--green)]' : 'text-[var(--amber)]'}>
            {lockIcon}
          </span>
          {vault.encrypted &&
          !vault.locked &&
          snapshot.settings.autoLockMins > 0 &&
          autoLockLastActivityRef ? (
            <AutoLockCountdown
              autoLockMins={snapshot.settings.autoLockMins}
              lastActivityRef={autoLockLastActivityRef}
            />
          ) : (
            <>
              <span className="hidden xl:inline">{lockLabel}</span>
              <span className="xl:hidden">
                {vault.locked ? 'Locked' : vault.encrypted ? 'Encrypted' : 'Plaintext'}
              </span>
            </>
          )}
        </button>

        {availableUpdate ? (
          <button
            type="button"
            onClick={openUpdateModal}
            title={`View update v${availableUpdate.version.replace(/^v/, '')} changelog and install`}
            className="focus-ring inline-flex h-8 shrink-0 items-center gap-1.5 rounded-md border border-[var(--accent-border)] bg-[var(--accent-tint)] px-2.5 text-[12px] font-medium text-[var(--tone-accent-fg)] transition-colors hover:bg-[var(--accent)] hover:text-[var(--accent-fg)]"
          >
            <Download size={13} />
            <span className="hidden sm:inline">
              Update v{availableUpdate.version.replace(/^v/, '')}
            </span>
            <span className="sm:hidden">v{availableUpdate.version.replace(/^v/, '')}</span>
          </button>
        ) : null}

        {externalUpdate?.updatedOnDisk && externalUpdateDismissed ? (
          <button
            type="button"
            onClick={() => void restartApp()}
            title="Restart Pylora to apply the installed update"
            className="focus-ring inline-flex h-8 shrink-0 items-center gap-1.5 rounded-full border border-[var(--green-border)] bg-[var(--green-tint)] px-2.5 text-[12px] font-medium text-[var(--tone-green-fg)] transition-colors hover:brightness-110"
          >
            <RefreshCw size={12} />
            Restart to apply
          </button>
        ) : null}

        <Popover.Root>
          <Popover.Trigger asChild>
            <button
              type="button"
              aria-label="Notifications"
              title="Notifications"
              className="focus-ring relative inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[var(--border-strong)] bg-[var(--surface-button)] text-[var(--text-primary)] transition-colors hover:border-[var(--accent-border)] hover:bg-[var(--bg-hover)] data-[state=open]:bg-[var(--bg-hover)]"
            >
              <Bell size={15} />
              {unreadCount > 0 ? (
                <span className="absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-[var(--accent)] px-1 text-[9px] font-semibold leading-none text-[var(--accent-fg)]">
                  {unreadCount > 99 ? '99+' : unreadCount}
                </span>
              ) : null}
            </button>
          </Popover.Trigger>
          <Popover.Portal>
            <Popover.Content
              align="end"
              sideOffset={8}
              className="animate-content z-[80] w-[380px] max-w-[calc(100vw-2rem)] rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-4 shadow-[var(--shadow-panel)] outline-none"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <p className="text-[12.5px] font-semibold">Notifications</p>
                  <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
                    {notificationsSubtitle}
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  {unreadCount > 0 ? (
                    <Button
                      variant="ghost"
                      size="xs"
                      onClick={() => void run(api.markNotificationsRead())}
                    >
                      Mark read
                    </Button>
                  ) : null}
                  {notifications.length > 0 ? (
                    <Button
                      variant="ghost"
                      size="xs"
                      onClick={() => void run(api.clearNotifications())}
                    >
                      Clear
                    </Button>
                  ) : null}
                </div>
              </div>
              <div className="mt-3 max-h-[380px] space-y-2 overflow-y-auto">
                {vault.encrypted && vault.locked ? (
                  <p className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-surface)]/50 px-3 py-4 text-center text-[12px] leading-snug text-[var(--text-muted)]">
                    Unlock the vault to view its notification history.
                  </p>
                ) : notifications.length === 0 ? (
                  <p className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-surface)]/50 px-3 py-4 text-center text-[12px] leading-snug text-[var(--text-muted)]">
                    No notifications yet.
                  </p>
                ) : (
                  notifications.map(item => {
                    const expanded = expandedNotifications.has(item.id)
                    return (
                      <div
                        key={item.id}
                        className={cn(
                          'rounded-lg border border-[var(--border-color)] bg-[var(--bg-surface)]/50 px-3 py-2.5',
                          !item.read && 'border-[var(--accent-border)]',
                        )}
                      >
                        <div className="flex items-start gap-2">
                          <span
                            className={cn(
                              'mt-1.5 h-[7px] w-[7px] shrink-0 rounded-full',
                              item.tone === 'info'
                                ? 'bg-[var(--text-muted)]'
                                : toneDotClass(item.tone),
                            )}
                          />
                          <div className="min-w-0 flex-1">
                            <div className="flex items-start justify-between gap-2">
                              <p className="min-w-0 flex-1 break-words text-[12px] leading-snug text-[var(--text-primary)]">
                                {item.message}
                              </p>
                              <div className="flex shrink-0 items-center gap-1">
                                {!item.read ? (
                                  <span
                                    aria-label="Unread"
                                    className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--accent)]"
                                  />
                                ) : null}
                                <button
                                  type="button"
                                  aria-label="Remove notification"
                                  title="Remove notification"
                                  onClick={() => {
                                    setExpandedNotifications(current => {
                                      if (!current.has(item.id)) return current
                                      const next = new Set(current)
                                      next.delete(item.id)
                                      return next
                                    })
                                    void run(api.dismissNotification(item.id))
                                  }}
                                  className="focus-ring inline-flex h-5 w-5 shrink-0 items-center justify-center rounded text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
                                >
                                  <X size={12} />
                                </button>
                              </div>
                            </div>
                            <div className="mt-1 flex items-center justify-between gap-2">
                              <span
                                className="mono text-[10.5px] text-[var(--text-muted)]"
                                title={formatNotificationFullTime(item.timestampMs)}
                              >
                                {formatNotificationTime(item.timestampMs)}
                              </span>
                              {item.details ? (
                                <button
                                  type="button"
                                  aria-expanded={expanded}
                                  onClick={() => toggleNotificationExpanded(item.id)}
                                  className="focus-ring inline-flex items-center gap-1 rounded text-[11px] font-medium text-[var(--text-muted)] transition-colors hover:text-[var(--text-primary)]"
                                >
                                  {expanded ? <ChevronUp size={11} /> : <ChevronDown size={11} />}
                                  {expanded ? 'Hide details' : 'Details'}
                                </button>
                              ) : null}
                            </div>
                            {expanded && item.details ? (
                              <div className="mt-2 whitespace-pre-wrap break-words rounded-md border border-[var(--border-color)] bg-[var(--bg-panel)]/70 px-2.5 py-2 text-[11.5px] leading-relaxed text-[var(--text-secondary)]">
                                {item.details}
                              </div>
                            ) : null}
                          </div>
                        </div>
                      </div>
                    )
                  })
                )}
              </div>
            </Popover.Content>
          </Popover.Portal>
        </Popover.Root>

        <Popover.Root
          onOpenChange={open => {
            if (open) setInactiveOverride(null)
          }}
        >
          <Popover.Trigger asChild>
            <button
              type="button"
              className="focus-ring inline-flex h-8 items-center gap-2 rounded-md border border-[var(--border-strong)] bg-[var(--surface-button)] px-2.5 text-[12px] font-medium text-[var(--text-primary)] transition-colors hover:border-[var(--accent-border)] hover:bg-[var(--bg-hover)] data-[state=open]:bg-[var(--bg-hover)]"
            >
              <span
                className={cn(
                  'h-[7px] w-[7px] rounded-full',
                  toneDotClass(providersButtonTone),
                )}
              />
              <span className="hidden md:inline">Providers</span>
              <KeyRound size={13} className="text-[var(--text-secondary)]" />
            </button>
          </Popover.Trigger>
          <Popover.Portal>
            <Popover.Content
              align="end"
              sideOffset={8}
              className="animate-content z-[80] w-[400px] max-w-[calc(100vw-2rem)] rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-4 shadow-[var(--shadow-panel)] outline-none"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <p className="text-[12.5px] font-semibold">Secret providers</p>
                  <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
                    References resolve at launch — secret values never reach this window.
                  </p>
                </div>
                <Button
                  variant="ghost"
                  size="xs"
                  className="shrink-0"
                  onClick={() => void run(api.probeProviders())}
                  title="Probe providers again"
                >
                  <RefreshCw size={13} />
                  Refresh
                </Button>
              </div>
              <div className="mt-3 space-y-2">
                {activeProviders.map(providerCard)}
                {unconfiguredProviders.length > 0 ? (
                  <>
                    {activeProviders.length > 0 ? (
                      <button
                        type="button"
                        aria-expanded={inactiveExpanded}
                        onClick={() => setInactiveOverride(!inactiveExpanded)}
                        className="focus-ring flex h-8 w-full items-center gap-1.5 rounded-sm px-1 text-left transition-colors hover:bg-[var(--bg-hover)]"
                      >
                        {inactiveExpanded ? (
                          <ChevronDown size={14} className="shrink-0 text-[var(--text-muted)]" />
                        ) : (
                          <ChevronRight size={14} className="shrink-0 text-[var(--text-muted)]" />
                        )}
                        <span className="text-[12px] font-medium text-[var(--text-secondary)]">
                          Unconfigured ({unconfiguredProviders.length})
                        </span>
                      </button>
                    ) : null}
                    {inactiveExpanded ? unconfiguredProviders.map(providerCard) : null}
                  </>
                ) : null}
              </div>
              <div className="mt-3 border-t border-[var(--border-color)] pt-2">
                <Popover.Close asChild>
                  <button
                    type="button"
                    onClick={() => openSettings('providers')}
                    className="focus-ring flex h-8 w-full items-center gap-2.5 rounded-sm px-2 text-[12.5px] text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
                  >
                    <Settings2 size={14} />
                    Password Manager settings
                  </button>
                </Popover.Close>
              </div>
            </Popover.Content>
          </Popover.Portal>
        </Popover.Root>

        <IconButton variant="secondary" label="Settings" onClick={() => openSettings('appearance')}>
          <Settings size={16} />
        </IconButton>
      </div>
    </header>
  )
}
