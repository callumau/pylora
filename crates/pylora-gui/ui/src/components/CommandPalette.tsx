import { Dialog } from '@/components/primitives'
import {
  Activity,
  Download,
  FileTerminal,
  Folder,
  GitBranch,
  History,
  KeyRound,
  LockKeyhole,
  Plus,
  Radar,
  RefreshCcw,
  Search,
  Settings,
  ShieldCheck,
  Sparkles,
  Terminal,
  Zap,
} from 'lucide-react'
import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { api } from '@/lib/api'
import { cn, fuzzyScore } from '@/lib/utils'
import { useWorkspace } from '@/lib/workspace'
import { Kbd } from '@/components/ui'

interface PaletteEntry {
  id: string
  group: 'Connections' | 'Folders' | 'Actions'
  title: string
  subtitle?: string
  icon: ReactNode
  haystack: string
  action: () => void
}

export default function CommandPalette({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const {
    snapshot,
    run,
    notify,
    launchConnection,
    openQuickConnect,
    openLocalTerminal,
    openConnectionEditor,
    openSettings,
    openVaultModal,
    openIdentities,
    openTour,
    openInspectorTab,
    openUtilities,
    showConnectionCatalog,
  } = useWorkspace()
  const [query, setQuery] = useState('')
  const [active, setActive] = useState(0)

  useEffect(() => {
    if (open) {
      setQuery('')
      setActive(0)
    }
  }, [open])

  const entries = useMemo<PaletteEntry[]>(() => {
    const connectionEntries: PaletteEntry[] = snapshot.connections.map(connection => ({
      id: `connection:${connection.id}`,
      group: 'Connections',
      title: connection.name,
      subtitle: `${connection.host}:${connection.port} · ${connection.folderPath}`,
      icon: <Terminal size={15} />,
      haystack: `${connection.name} ${connection.host} ${connection.folderPath} ${connection.tags.join(' ')}`,
      action: () => {
        void launchConnection(connection.id)
      },
    }))

    const runWithToast = (promise: Promise<typeof snapshot>) => {
      void run(promise).then(result => {
        if (result?.notice.message) {
          notify(result.notice.message, result.notice.tone)
        }
      })
    }

    const hasSelectedConnection =
      !snapshot.selection.showDiscoveredFolder &&
      snapshot.connections.some(c => c.id === snapshot.selection.connectionId)

    const folderEntries: PaletteEntry[] = snapshot.folders.map(folder => ({
      id: `folder:${folder.id}`,
      group: 'Folders',
      title: folder.name,
      subtitle: `${folder.count} connection${folder.count === 1 ? '' : 's'}`,
      icon: <Folder size={15} />,
      haystack: folder.name,
      action: () => {
        showConnectionCatalog()
        void run(api.selectFolder(folder.id))
      },
    }))

    const actionEntries: PaletteEntry[] = [
      {
        id: 'action:quick-connect',
        group: 'Actions',
        title: 'Quick Connect…',
        subtitle: 'Launch an ad-hoc SSH, RDP or VNC session without saving first',
        icon: <Zap size={15} />,
        haystack: 'quick connect ad hoc instant launch ssh rdp vnc',
        action: () => openQuickConnect(),
      },
      {
        id: 'action:ai-terminal',
        group: 'Actions',
        title: 'Open AI-Assisted Terminal (Local)',
        subtitle: 'Interactive local shell with pi.dev / AI co-pilot command approval',
        icon: <Sparkles size={15} />,
        haystack: 'ai assisted terminal local shell pi dev copilot assistant',
        action: () => openLocalTerminal(),
      },
      {
        id: 'action:new-connection',
        group: 'Actions',
        title: 'New Connection…',
        subtitle: 'Add an SSH, RDP or VNC target to this vault',
        icon: <Plus size={15} />,
        haystack: 'new connection add create ssh rdp vnc',
        action: () => openConnectionEditor(null),
      },
      {
        id: 'action:settings',
        group: 'Actions',
        title: 'Settings',
        subtitle: 'Appearance, terminal, logging and providers',
        icon: <Settings size={15} />,
        haystack: 'settings preferences appearance terminal logging providers',
        action: () => openSettings('appearance'),
      },
      {
        id: 'action:lock',
        group: 'Actions',
        title: snapshot.activeVault.locked
          ? 'Unlock Vault…'
          : snapshot.activeVault.encrypted
            ? 'Lock Vault'
            : 'Encrypt Vault…',
        subtitle: snapshot.activeVault.locked
          ? 'Enter the vault password'
          : snapshot.activeVault.encrypted
            ? 'Lock the vault and clear its key from memory'
            : 'Encrypt every vault file at rest',
        icon: <LockKeyhole size={15} />,
        haystack: 'lock unlock encrypt vault password encryption',
        action: () => {
          if (snapshot.activeVault.locked) {
            if (snapshot.activeVault.hasKeychainPassphrase) {
              void (async () => {
                const result = await run(api.unlockVaultFromKeychain())
                if (!result) openVaultModal('unlock')
              })()
            } else {
              openVaultModal('unlock')
            }
          } else if (snapshot.activeVault.encrypted) runWithToast(api.lockVault())
          else openVaultModal('encrypt')
        },
      },
      {
        id: 'action:git-pull',
        group: 'Actions',
        title: 'Git Pull',
        subtitle: `Fetch and fast-forward origin/${snapshot.activeVault.branch}`,
        icon: <Download size={15} />,
        haystack: 'git pull fetch sync origin',
        action: () => {
          runWithToast(api.gitPull())
        },
      },
      {
        id: 'action:git-push',
        group: 'Actions',
        title: 'Git Push',
        subtitle: `Push ${snapshot.activeVault.branch} to origin`,
        icon: <GitBranch size={15} />,
        haystack: 'git push sync origin',
        action: () => {
          runWithToast(api.gitPush())
        },
      },
      {
        id: 'action:git-sync',
        group: 'Actions',
        title: 'Git Sync Now',
        subtitle: 'Pull origin, then push every local commit',
        icon: <RefreshCcw size={15} />,
        haystack: 'git sync now pull push origin refresh',
        action: () => {
          runWithToast(api.gitSyncNow())
        },
      },
      {
        id: 'action:git-history',
        group: 'Actions',
        title: 'Git History',
        subtitle: hasSelectedConnection
          ? 'Open the inspector Git tab for the selected connection'
          : 'Open vault Git history',
        icon: <History size={15} />,
        haystack: 'git history commits diff revert',
        action: () => {
          if (hasSelectedConnection) {
            openInspectorTab('git')
          } else {
            openVaultModal('vault-git')
          }
        },
      },
      {
        id: 'action:network-utilities',
        group: 'Actions',
        title: 'Network Utilities',
        subtitle: 'Continuous ping, traceroute, TCP port and DNS checks',
        icon: <Activity size={15} />,
        haystack: 'network utilities ping traceroute port dns diagnostics connectivity',
        action: () => openUtilities(),
      },
      {
        id: 'action:identities',
        group: 'Actions',
        title: 'Identities…',
        subtitle: snapshot.identities.summary,
        icon: <KeyRound size={15} />,
        haystack: 'identities personal vault keys ssh agent',
        action: () => openIdentities(),
      },
      {
        id: 'action:probe',
        group: 'Actions',
        title: 'Probe Secret Providers',
        subtitle: 'Refresh password manager, keychain and SSH agent status',
        icon: <ShieldCheck size={15} />,
        haystack: 'probe providers secrets onepassword keychain ssh agent refresh',
        action: () => {
          runWithToast(api.probeProviders())
        },
      },
      {
        id: 'action:vault-settings',
        group: 'Actions',
        title: 'Vault Settings…',
        subtitle: 'Git remote and encryption at rest',
        icon: <ShieldCheck size={15} />,
        haystack: 'vault settings git remote encrypt',
        action: () => openVaultModal('vault-settings'),
      },
      {
        id: 'action:vault-git',
        group: 'Actions',
        title: 'Vault Git History…',
        subtitle: 'Every vault commit with its diff and revert action',
        icon: <History size={15} />,
        haystack: 'vault git history commits diff revert audit',
        action: () => openVaultModal('vault-git'),
      },
      {
        id: 'action:vault-logs',
        group: 'Actions',
        title: 'Vault Session Logs…',
        subtitle: 'Raw captures, readable transcripts and replay files',
        icon: <FileTerminal size={15} />,
        haystack: 'vault session logs recordings transcripts replay audit',
        action: () => openVaultModal('vault-logs'),
      },
      {
        id: 'action:new-vault',
        group: 'Actions',
        title: 'New Vault…',
        subtitle: 'Create a Git-backed vault',
        icon: <Plus size={15} />,
        haystack: 'new vault create',
        action: () => openVaultModal('create-vault'),
      },
      {
        id: 'action:clone-vault',
        group: 'Actions',
        title: 'Clone Git Vault…',
        subtitle: 'Mount a shared vault from a Git remote',
        icon: <Download size={15} />,
        haystack: 'clone git vault remote',
        action: () => openVaultModal('clone-vault'),
      },
      {
        id: 'action:tour',
        group: 'Actions',
        title: 'Welcome Guide',
        subtitle: 'Replay the five-step Pylora tour',
        icon: <Sparkles size={15} />,
        haystack: 'welcome tour guide help onboarding',
        action: () => openTour(),
      },
      {
        id: 'action:discover-containers',
        group: 'Actions',
        title: 'Discover Containers',
        subtitle: 'Scan Docker, Podman, Kubernetes and WSL targets',
        icon: <Radar size={15} />,
        haystack: 'discover containers docker podman kubernetes k8s wsl pods',
        action: () => {
          void api
            .listDiscoveredContainers()
            .then(devices => {
              notify(
                devices.length > 0
                  ? `Discovered ${devices.length} container / WSL target${devices.length === 1 ? '' : 's'}`
                  : 'No containers or WSL targets discovered',
                devices.length > 0 ? 'success' : 'info',
              )
            })
            .catch(error => {
              notify(
                `Container discovery failed: ${error instanceof Error ? error.message : String(error)}`,
                'error',
              )
            })
        },
      },
      {
        id: 'action:discovered',
        group: 'Actions',
        title: 'Discovered SSH Hosts',
        subtitle: `${snapshot.discovered.length} host(s) from ~/.ssh/config`,
        icon: <Radar size={15} />,
        haystack: 'discovered ssh config hosts import',
        action: () => {
          showConnectionCatalog()
          void run(api.selectDiscoveredFolder())
        },
      },
    ]

    const all = [...connectionEntries, ...folderEntries, ...actionEntries]
    if (!query.trim()) {
      return [...connectionEntries.slice(0, 6), ...actionEntries]
    }
    return all
      .map(entry => ({ entry, score: fuzzyScore(query, `${entry.title} ${entry.haystack}`) }))
      .filter(row => row.score >= 0)
      .sort((left, right) => right.score - left.score)
      .slice(0, 30)
      .map(row => row.entry)
  }, [
    snapshot,
    query,
    run,
    notify,
    launchConnection,
    openQuickConnect,
    openLocalTerminal,
    openConnectionEditor,
    openSettings,
    openVaultModal,
    openIdentities,
    openTour,
    openInspectorTab,
    openUtilities,
    showConnectionCatalog,
  ])

  useEffect(() => {
    setActive(0)
  }, [query])

  useEffect(() => {
    const element = document.getElementById(`palette-entry-${active}`)
    element?.scrollIntoView({ block: 'nearest' })
  }, [active])

  const execute = (entry: PaletteEntry | undefined) => {
    if (!entry) return
    onOpenChange(false)
    // Defer the action until after Radix Dialog finishes closing so opening
    // another Dialog (e.g. Vault Git History, Settings, New Connection) does
    // not race with the palette's focus/pointer-events cleanup.
    window.setTimeout(() => {
      entry.action()
    }, 0)
  }

  let lastGroup: PaletteEntry['group'] | null = null

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="animate-overlay fixed inset-0 z-[75] bg-black/60" />
        {/* Flexbox offset instead of `left-1/2 -translate-x-1/2`: transforms on a
            WebKitGTK layer make the palette render blurry. */}
        <div className="pointer-events-none fixed inset-0 z-[76] flex items-start justify-center px-4 pt-[11vh]">
          <Dialog.Content
            className="animate-content pointer-events-auto relative flex max-h-[70vh] w-full max-w-[620px] flex-col overflow-hidden rounded-xl border border-[var(--border-color)] bg-[var(--bg-panel)] shadow-[var(--shadow-panel)] focus:outline-none"
            aria-describedby={undefined}
          >
          <Dialog.Title className="sr-only">Command palette</Dialog.Title>
          <div className="flex h-12 shrink-0 items-center gap-2.5 border-b border-[var(--border-color)] px-4">
            <Search size={16} className="shrink-0 text-[var(--text-muted)]" />
            <input
              autoFocus
              value={query}
              onChange={event => setQuery(event.target.value)}
              onKeyDown={event => {
                if (event.key === 'ArrowDown') {
                  event.preventDefault()
                  setActive(index => Math.min(index + 1, entries.length - 1))
                } else if (event.key === 'ArrowUp') {
                  event.preventDefault()
                  setActive(index => Math.max(index - 1, 0))
                } else if (event.key === 'Enter') {
                  event.preventDefault()
                  execute(entries[active])
                }
              }}
              placeholder="Search connections, folders, actions…"
              className="h-full min-w-0 flex-1 bg-transparent text-[14px] text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)]"
            />
            <Kbd>Esc</Kbd>
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto p-1.5">
            {entries.length > 0 ? (
              entries.map((entry, index) => {
                const showGroup = entry.group !== lastGroup
                lastGroup = entry.group
                return (
                  <div key={entry.id}>
                    {showGroup ? (
                      <p className="px-2.5 pb-1 pt-2 text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                        {entry.group}
                      </p>
                    ) : null}
                    <button
                      id={`palette-entry-${index}`}
                      type="button"
                      onMouseEnter={() => setActive(index)}
                      onClick={() => execute(entry)}
                      className={cn(
                        'flex h-10 w-full items-center gap-2.5 rounded-md px-2.5 text-left transition-colors',
                        active === index
                          ? 'bg-[var(--bg-surface)] text-[var(--text-primary)]'
                          : 'text-[var(--text-primary)] hover:bg-[var(--bg-hover)]',
                      )}
                    >
                      <span
                        className={cn(
                          'flex h-6 w-6 shrink-0 items-center justify-center rounded border',
                          active === index
                            ? 'border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--accent)]'
                            : 'border-[var(--border-color)] text-[var(--text-muted)]',
                        )}
                      >
                        {entry.icon}
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-[12.5px] font-medium">{entry.title}</span>
                        {entry.subtitle ? (
                          <span className="mono block truncate text-[10px] text-[var(--text-muted)]">
                            {entry.subtitle}
                          </span>
                        ) : null}
                      </span>
                      {active === index ? <Kbd>↵</Kbd> : null}
                    </button>
                  </div>
                )
              })
            ) : (
              <div className="flex flex-col items-center gap-1.5 px-4 py-10 text-center">
                <Search size={20} className="text-[var(--text-muted)]" />
                <p className="text-[12.5px] font-medium">No matches</p>
                <p className="text-[11.5px] text-[var(--text-muted)]">
                  Try a hostname, folder name, tag or an action.
                </p>
              </div>
            )}
          </div>
          <div className="flex h-8 shrink-0 items-center gap-3 border-t border-[var(--border-color)] px-3 text-[10px] text-[var(--text-muted)]">
            <span className="flex items-center gap-1">
              <Kbd>↑</Kbd>
              <Kbd>↓</Kbd>
              navigate
            </span>
            <span className="flex items-center gap-1">
              <Kbd>↵</Kbd>
              run
            </span>
            <span className="ml-auto">Launching hands off to your external terminal or native client.</span>
          </div>
          </Dialog.Content>
        </div>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
