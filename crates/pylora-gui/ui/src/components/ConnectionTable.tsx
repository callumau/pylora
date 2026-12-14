import * as ContextMenu from '@radix-ui/react-context-menu'
import * as DropdownMenu from '@radix-ui/react-dropdown-menu'
import {
  ArrowDownToLine,
  Filter,
  History,
  ListFilter,
  Lock,
  Monitor,
  MonitorPlay,
  MoreHorizontal,
  Network,
  Pencil,
  Play,
  Plus,
  Radar,
  SearchX,
  Terminal,
  Trash2,
  X,
} from 'lucide-react'
import { useEffect, useRef } from 'react'
import { api } from '@/lib/api'
import type { ConnectionDto, ProtocolFilterId } from '@/lib/types'
import { cn, protocolTint } from '@/lib/utils'
import { useWorkspace } from '@/lib/workspace'
import {
  Button,
  IconButton,
  menuContentClass,
  menuDangerClass,
  menuItemClass,
  menuSeparatorClass,
  Tooltip,
} from '@/components/ui'

const FILTERS: { id: ProtocolFilterId; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'ssh', label: 'SSH' },
  { id: 'rdp', label: 'RDP' },
  { id: 'vnc', label: 'VNC' },
]

function ProtocolIcon({ protocol, size = 15 }: { protocol: string; size?: number }) {
  if (protocol === 'RDP') return <Monitor size={size} />
  if (protocol === 'VNC') return <MonitorPlay size={size} />
  return <Terminal size={size} />
}

function ProtocolPill({ protocol }: { protocol: string }) {
  return (
    <span
      className={cn(
        'inline-flex h-5 items-center rounded border px-1.5 text-[10.5px] font-semibold uppercase tracking-wider',
        protocolTint(protocol),
      )}
    >
      {protocol}
    </span>
  )
}

function folderLabel(
  folders: { id: string; name: string; parentId: string | null }[],
  folderId: string,
): string {
  const names: string[] = []
  const seen = new Set<string>()
  let cursor: string | null = folderId
  while (cursor && !seen.has(cursor)) {
    seen.add(cursor)
    const folder = folders.find(row => row.id === cursor)
    if (!folder) break
    names.push(folder.name)
    cursor = folder.parentId
  }
  return names.length > 0 ? names.reverse().join(' / ') : 'All Connections'
}

export default function ConnectionTable() {
  const {
    snapshot,
    run,
    launchConnection,
    launchDiscovered,
    openConnectionEditor,
    openInspectorTab,
    openVaultModal,
    confirm,
  } = useWorkspace()
  const tableRef = useRef<HTMLDivElement>(null)
  const selection = snapshot.selection
  const filtersActive =
    selection.folderFilter !== null ||
    selection.protocolFilter !== 'all' ||
    selection.searchQuery.trim() !== '' ||
    snapshot.tags.some(tag => tag.active)

  useEffect(() => {
    const row = tableRef.current?.querySelector<HTMLElement>('[data-row-selected="true"]')
    row?.scrollIntoView({ block: 'nearest' })
  }, [selection.connectionId, selection.discoveredIndex, selection.showDiscoveredFolder])

  const title = selection.showDiscoveredFolder
    ? 'Discovered (SSH)'
    : selection.folderFilter
      ? folderLabel(snapshot.folders, selection.folderFilter)
      : 'All Connections'

  const connectionActions = (connection: ConnectionDto) => (
    <>
      <DropdownMenu.Item
        className={menuItemClass}
        onSelect={() => {
          void launchConnection(connection.id, true)
        }}
      >
        <Terminal size={15} className="text-[var(--text-muted)]" />
        Open New Session
      </DropdownMenu.Item>
      <DropdownMenu.Item
        className={menuItemClass}
        disabled={snapshot.activeVault.locked}
        onSelect={() => openConnectionEditor(connection)}
      >
        <Pencil size={15} className="text-[var(--text-muted)]" />
        Edit Connection
      </DropdownMenu.Item>
      <DropdownMenu.Item
        className={menuItemClass}
        disabled={connection.protocol !== 'SSH'}
        onSelect={() => {
          void run(api.probeSshCiphers(connection.id))
        }}
      >
        <Radar size={15} className="text-[var(--text-muted)]" />
        Probe SSH Ciphers
      </DropdownMenu.Item>
      <DropdownMenu.Item
        className={menuItemClass}
        onSelect={() => {
          void run(api.selectConnection(connection.id))
          openInspectorTab('git')
        }}
      >
        <History size={15} className="text-[var(--text-muted)]" />
        Git History
      </DropdownMenu.Item>
      <DropdownMenu.Separator className={menuSeparatorClass} />
      <DropdownMenu.Item
        className={menuDangerClass}
        onSelect={() =>
          confirm({
            title: `Delete connection '${connection.name}'?`,
            description:
              'The canonical JSON entity is removed from this vault and the deletion is committed to Git. Local overlay bindings for it are dropped as well.',
            confirmLabel: 'Delete connection',
            tone: 'danger',
            action: async () => {
              await run(api.deleteConnection(connection.id))
            },
          })
        }
      >
        <Trash2 size={15} />
        Delete Connection
      </DropdownMenu.Item>
    </>
  )

  const rowMenu = (connection: ConnectionDto) => (
    <ContextMenu.Portal>
      <ContextMenu.Content className={menuContentClass}>
        <ContextMenu.Item
          className={menuItemClass}
          onSelect={() => {
            void launchConnection(connection.id)
          }}
        >
          <Play size={15} className="text-[var(--text-muted)]" />
          Launch
        </ContextMenu.Item>
        <ContextMenu.Item
          className={menuItemClass}
          onSelect={() => {
            void launchConnection(connection.id, true)
          }}
        >
          <Terminal size={15} className="text-[var(--text-muted)]" />
          Open New Session
        </ContextMenu.Item>
        <ContextMenu.Item
          className={menuItemClass}
          disabled={snapshot.activeVault.locked}
          onSelect={() => openConnectionEditor(connection)}
        >
          <Pencil size={15} className="text-[var(--text-muted)]" />
          Edit Connection
        </ContextMenu.Item>
        <ContextMenu.Item
          className={menuItemClass}
          disabled={connection.protocol !== 'SSH'}
          onSelect={() => {
            void run(api.probeSshCiphers(connection.id))
          }}
        >
          <Radar size={15} className="text-[var(--text-muted)]" />
          Probe SSH Ciphers
        </ContextMenu.Item>
        <ContextMenu.Item
          className={menuItemClass}
          onSelect={() => {
            void run(api.selectConnection(connection.id))
            openInspectorTab('git')
          }}
        >
          <History size={15} className="text-[var(--text-muted)]" />
          Git History
        </ContextMenu.Item>
        <ContextMenu.Separator className={menuSeparatorClass} />
        <ContextMenu.Item
          className={menuDangerClass}
          onSelect={() =>
            confirm({
              title: `Delete connection '${connection.name}'?`,
              description:
                'The canonical JSON entity is removed from this vault and the deletion is committed to Git. Local overlay bindings for it are dropped as well.',
              confirmLabel: 'Delete connection',
              tone: 'danger',
              action: async () => {
                await run(api.deleteConnection(connection.id))
              },
            })
          }
        >
          <Trash2 size={15} />
          Delete Connection
        </ContextMenu.Item>
      </ContextMenu.Content>
    </ContextMenu.Portal>
  )

  return (
    <section className="flex min-w-0 flex-1 flex-col bg-[var(--bg-canvas)]">
      <div className="flex h-11 shrink-0 items-center gap-3 border-b border-[var(--border-color)] px-4">
        <div className="flex min-w-0 items-center gap-2">
          {selection.showDiscoveredFolder ? (
            <Radar size={15} className="text-[var(--accent)]" />
          ) : (
            <ListFilter size={15} className="text-[var(--text-muted)]" />
          )}
          <h1 className="truncate text-[13px] font-semibold tracking-tight">{title}</h1>
          <span className="mono shrink-0 rounded border border-[var(--border-color)] bg-[var(--bg-panel)] px-1.5 py-px text-[10.5px] text-[var(--text-muted)]">
            {selection.showDiscoveredFolder ? snapshot.discovered.length : snapshot.connections.length}
            {!selection.showDiscoveredFolder && snapshot.totalConnections !== snapshot.connections.length
              ? ` / ${snapshot.totalConnections}`
              : ''}
          </span>
        </div>

        <div className="ml-auto flex shrink-0 items-center gap-2">
          {filtersActive ? (
            <Button
              variant="ghost"
              size="xs"
              onClick={() => {
                void run(api.clearFilters())
              }}
              title="Clear folder, tag, protocol and search filters"
            >
              <X size={12} />
              Clear filters
            </Button>
          ) : null}
          {selection.showDiscoveredFolder ? null : (
            <div className="flex items-center gap-0.5 rounded-md border border-[var(--border-color)] bg-[var(--bg-panel)] p-0.5">
              {FILTERS.map(filter => {
              const active = selection.protocolFilter === filter.id
              return (
                <button
                  key={filter.id}
                  type="button"
                  onClick={() => {
                    void run(api.setProtocolFilter(filter.id))
                  }}
                  className={cn(
                    'focus-ring inline-flex h-6 items-center rounded px-2 text-[11px] font-medium transition-colors',
                    active
                      ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-sm'
                      : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]',
                  )}
                >
                  {filter.label}
                </button>
              )
              })}
            </div>
          )}
        </div>
      </div>

      {snapshot.activeVault.locked ? (
        <div className="flex shrink-0 items-center gap-2 border-b border-[var(--amber-border)] bg-[var(--amber-tint)] px-4 py-1.5 text-[11.5px] text-[var(--amber)]">
          <Lock size={13} />
          <span className="min-w-0 flex-1 truncate">
            Vault is locked — hosts and launch argv are masked until you unlock it.
          </span>
          <button
            type="button"
            className="font-semibold underline-offset-2 hover:underline"
            onClick={() => {
              if (snapshot.activeVault.hasKeychainPassphrase) {
                void (async () => {
                  const result = await run(api.unlockVaultFromKeychain())
                  if (!result) openVaultModal('unlock')
                })()
              } else {
                openVaultModal('unlock')
              }
            }}
          >
            Unlock vault
          </button>
        </div>
      ) : null}

      <div ref={tableRef} className="table-shell min-h-0 flex-1 overflow-auto">
        {selection.showDiscoveredFolder ? (
          snapshot.discovered.length > 0 ? (
            <table className="w-full table-fixed border-collapse text-left">
              <thead className="sticky top-0 z-10 bg-[var(--bg-panel)]">
                <tr className="h-9 border-b border-[var(--border-color)] text-[11px] uppercase tracking-wider text-[var(--text-secondary)]">
                  <th className="w-[22%] pl-4 pr-3 font-semibold">Host</th>
                  <th className="w-[25%] px-3 font-semibold">Endpoint</th>
                  <th className="w-[10%] px-3 font-semibold">User</th>
                  <th className="w-[16%] px-3 font-semibold">Source</th>
                  <th className="w-[172px] pr-4 text-right font-semibold">Actions</th>
                </tr>
              </thead>
              <tbody>
                {snapshot.discovered.map(host => {
                  const selected = selection.discoveredIndex === host.index
                  return (
                    <tr
                      key={`${host.source}-${host.index}`}
                      data-row-selected={selected}
                      onClick={event => {
                        // A double click fires two `click`s first; keep the
                        // second one from racing the launch.
                        if (event.detail >= 2) return
                        if (selection.discoveredIndex === host.index) return
                        void run(api.selectDiscovered(host.index))
                      }}
                      onContextMenu={() => {
                        if (selection.discoveredIndex !== host.index) {
                          void run(api.selectDiscovered(host.index))
                        }
                      }}
                      onDoubleClick={event => {
                        event.stopPropagation()
                        void launchDiscovered(host.index)
                      }}
                      className={cn(
                        'group h-11 cursor-default select-none border-b border-[var(--border-color)]/60 transition-colors',
                        selected ? 'bg-[var(--accent-tint)]' : 'hover:bg-[var(--bg-hover)]',
                      )}
                    >
                      <td className="pl-4 pr-3">
                        <div className="flex min-w-0 items-center gap-2">
                          <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded border border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--accent)]">
                            <Terminal size={13} />
                          </span>
                          <span className="truncate text-[13.5px] font-semibold">{host.name}</span>
                        </div>
                      </td>
                      <td className="px-3">
                        <span className="mono block truncate text-[12.5px] font-medium text-[var(--text-primary)]">
                          {host.host}
                          <span className="text-[var(--text-muted)]">:{host.port}</span>
                        </span>
                      </td>
                      <td className="mono px-3 text-[12px] font-medium text-[var(--text-primary)]">
                        {host.username ?? '—'}
                      </td>
                      <td className="mono px-3 text-[11.5px] text-[var(--text-muted)]">{host.source}</td>
                      <td className="pr-4">
                        <div className="flex items-center justify-end gap-1.5">
                          <Button
                            variant="secondary"
                            size="xs"
                            onClick={event => {
                              event.stopPropagation()
                              void run(api.importDiscovered(host.index))
                            }}
                            title="Import into the active vault"
                          >
                            <ArrowDownToLine size={12} />
                            Import
                          </Button>
                          <Button
                            variant="primary"
                            size="xs"
                            onClick={event => {
                              event.stopPropagation()
                              void launchDiscovered(host.index)
                            }}
                          >
                            <Play size={12} />
                            Launch
                          </Button>
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          ) : (
            <div className="flex h-full flex-col items-center justify-center gap-3 px-6 text-center">
              <span className="flex h-11 w-11 items-center justify-center rounded-xl bg-[var(--bg-surface)] text-[var(--text-muted)]">
                <Radar size={21} />
              </span>
              <div>
                <p className="text-[13.5px] font-semibold">No SSH hosts discovered</p>
                <p className="mt-1 max-w-sm text-[12px] leading-relaxed text-[var(--text-muted)]">
                  Pylora reads host aliases from <span className="mono">~/.ssh/config</span>. Add an
                  entry there and reopen this folder.
                </p>
              </div>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => {
                  void run(api.clearFilters())
                }}
              >
                Show all connections
              </Button>
            </div>
          )
        ) : snapshot.connections.length > 0 ? (
          <table className="w-full table-fixed border-collapse text-left">
            <thead className="sticky top-0 z-10 bg-[var(--bg-panel)]">
              <tr className="h-9 border-b border-[var(--border-color)] text-[11px] uppercase tracking-wider text-[var(--text-secondary)]">
                <th className="col-name w-[20%] pl-4 pr-3 font-semibold">Name</th>
                <th className="col-protocol w-[68px] px-3 font-semibold">Protocol</th>
                <th className="col-host w-[27%] px-3 font-semibold">Host</th>
                <th className="col-user w-[12%] px-3 font-semibold">User / Override</th>
                <th className="col-tags w-[14%] px-3 font-semibold">Tags</th>
                <th className="w-[132px] pr-4 text-right font-semibold">Actions</th>
              </tr>
            </thead>
            <tbody>
              {snapshot.connections.map(connection => {
                const selected = selection.connectionId === connection.id
                return (
                  <ContextMenu.Root key={connection.id}>
                    <ContextMenu.Trigger asChild>
                      <tr
                        data-row-selected={selected}
                        onClick={event => {
                          // A double click fires two `click`s first; keep the
                          // second one from racing the launch.
                          if (event.detail >= 2) return
                          if (selected) return
                          void run(api.selectConnection(connection.id))
                        }}
                        onContextMenu={() => {
                          if (!selected) void run(api.selectConnection(connection.id))
                        }}
                        onDoubleClick={event => {
                          event.stopPropagation()
                          void launchConnection(connection.id, event.shiftKey)
                        }}
                        className={cn(
                          'group h-11 cursor-default select-none border-b border-[var(--border-color)]/60 transition-colors',
                          selected ? 'bg-[var(--accent-tint)]' : 'hover:bg-[var(--bg-hover)]',
                        )}
                      >
                        <td className="col-name pl-4 pr-3">
                          <div className="flex min-w-0 items-center gap-1.5">
                            <span
                              className={cn(
                                'flex h-6 w-6 shrink-0 items-center justify-center rounded border',
                                protocolTint(connection.protocol),
                              )}
                            >
                              <ProtocolIcon protocol={connection.protocol} size={13} />
                            </span>
                            <div className="min-w-0">
                              <p
                                className="truncate text-[13.5px] font-semibold leading-tight"
                                title={connection.name}
                              >
                                {connection.name}
                              </p>
                              <p
                                className="truncate text-[11.5px] leading-tight text-[var(--text-muted)]"
                                title={connection.folderPath}
                              >
                                {connection.folderPath}
                              </p>
                            </div>
                          </div>
                        </td>
                        <td className="col-protocol px-3">
                          <ProtocolPill protocol={connection.protocol} />
                        </td>
                        <td className="col-host px-3">
                          <span
                            className="mono block truncate text-[12.5px] font-medium text-[var(--text-primary)]"
                            title={`${connection.host}:${connection.port}`}
                          >
                            {connection.host}
                            <span className="text-[var(--text-muted)]">:{connection.port}</span>
                          </span>
                        </td>
                        <td className="col-user px-3">
                          <div className="flex min-w-0 items-center gap-1.5">
                            <span className="mono truncate text-[12.5px] font-medium text-[var(--text-primary)]">
                              {connection.resolvedUsername ?? '—'}
                            </span>
                            {connection.hasLocalOverride && !snapshot.activeVault.locked ? (
                              <Tooltip label="Local override active (0600, never pushed to Git)">
                                <span className="flex h-2 w-2 shrink-0 items-center justify-center">
                                  <span className="h-1.5 w-1.5 rounded-full bg-[var(--green)]" />
                                </span>
                              </Tooltip>
                            ) : null}
                          </div>
                        </td>
                        <td className="col-tags px-3">
                          <div className="flex min-w-0 items-center gap-1 overflow-hidden">
                            {connection.tags.slice(0, 2).map(tag => (
                              <span
                                key={tag}
                                className="inline-flex h-[18px] max-w-[64px] items-center truncate rounded border border-[var(--border-color)] bg-[var(--bg-panel)] px-1 text-[10.5px] text-[var(--text-muted)]"
                              >
                                {tag}
                              </span>
                            ))}
                            {connection.tags.length > 2 ? (
                              <span
                                className="text-[11px] text-[var(--text-muted)]"
                                title={connection.tags.join(', ')}
                              >
                                +{connection.tags.length - 2}
                              </span>
                            ) : null}
                          </div>
                        </td>
                        <td className="pr-4">
                          <div
                            className={cn(
                              'flex items-center justify-end gap-1.5 transition-opacity',
                              selected ? 'opacity-100' : 'opacity-0 group-hover:opacity-100',
                            )}
                          >
                            <Button
                              variant="subtle"
                              size="xs"
                              onClick={event => {
                                event.stopPropagation()
                                void launchConnection(connection.id, event.shiftKey)
                              }}
                              title="Launch (focuses existing session; Shift+Click for new)"
                            >
                              <Play size={12} />
                              Launch
                            </Button>
                            <DropdownMenu.Root>
                              <DropdownMenu.Trigger asChild>
                                <IconButton
                                  size="xs"
                                  label="Connection actions"
                                  onClick={event => event.stopPropagation()}
                                >
                                  <MoreHorizontal size={15} />
                                </IconButton>
                              </DropdownMenu.Trigger>
                              <DropdownMenu.Portal>
                                <DropdownMenu.Content
                                  align="end"
                                  sideOffset={4}
                                  className={menuContentClass}
                                >
                                  {connectionActions(connection)}
                                </DropdownMenu.Content>
                              </DropdownMenu.Portal>
                            </DropdownMenu.Root>
                          </div>
                        </td>
                      </tr>
                    </ContextMenu.Trigger>
                    {rowMenu(connection)}
                  </ContextMenu.Root>
                )
              })}
            </tbody>
          </table>
        ) : (
          <div className="flex h-full flex-col items-center justify-center gap-3 px-6 text-center">
            <span className="flex h-11 w-11 items-center justify-center rounded-xl bg-[var(--bg-surface)] text-[var(--text-muted)]">
              {filtersActive ? <SearchX size={21} /> : <Network size={21} />}
            </span>
            <div>
              <p className="text-[13.5px] font-semibold">
                {filtersActive ? 'No connections match' : 'This vault is empty'}
              </p>
              <p className="mt-1 max-w-sm text-[12px] leading-relaxed text-[var(--text-muted)]">
                {filtersActive
                  ? 'Adjust the folder, tag, protocol or search filters to see more of the catalog.'
                  : 'Add your first SSH, RDP or VNC connection. It becomes one canonical JSON file in this Git vault.'}
              </p>
            </div>
            <div className="flex items-center gap-2">
              {filtersActive ? (
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    void run(api.clearFilters())
                  }}
                >
                  <Filter size={13} />
                  Clear filters
                </Button>
              ) : null}
              <Button
                variant="primary"
                size="sm"
                onClick={() => openConnectionEditor(null, selection.folderFilter)}
              >
                <Plus size={14} />
                New connection
              </Button>
            </div>
          </div>
        )}
      </div>
    </section>
  )
}
