import { ContextMenu, DropdownMenu } from '@/components/primitives'
import {
  ArrowDownToLine,
  ChevronDown,
  Copy,
  Filter,
  FolderInput,
  FolderUp,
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
  Sparkles,
  Tag,
  Terminal,
  Trash2,
  Usb,
  X,
} from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { api } from '@/lib/api'
import type { ConnectionDto, ProtocolFilterId } from '@/lib/types'
import { cn, protocolTint } from '@/lib/utils'
import { useWorkspace } from '@/lib/workspace'
import { useI18n } from '@/i18n'
import {
  Button,
  Field,
  IconButton,
  inputClass,
  menuContentClass,
  menuDangerClass,
  menuItemClass,
  menuSeparatorClass,
  Select,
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
  if (protocol === 'Serial') return <Usb size={size} />
  return <Terminal size={size} />
}

function serialParams(connection: ConnectionDto): string | null {
  if (connection.protocol !== 'Serial' || !connection.serialConfig) return null
  const cfg = connection.serialConfig
  const parity = cfg.parity === 'odd' ? 'O' : cfg.parity === 'even' ? 'E' : 'N'
  return `${cfg.baudRate} ${cfg.dataBits}${parity}${cfg.stopBits}`
}

function splitTags(raw: string): string[] {
  return [
    ...new Set(
      raw
        .split(',')
        .map(tag => tag.trim())
        .filter(Boolean),
    ),
  ]
}

function ProtocolPill({ protocol }: { protocol: string }) {
  return (
    <span
      className={cn(
        'inline-flex h-5 items-center rounded border px-1.5 text-[11px] font-semibold uppercase tracking-wider',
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
    runCaptured,
    notify,
    launchConnection,
    launchDiscovered,
    openAiSshTerminal,
    openConnectionEditor,
    openInspectorTab,
    openVaultModal,
    confirm,
  } = useWorkspace()
  const { t } = useI18n()
  const tableRef = useRef<HTMLDivElement>(null)
  const selectAllRef = useRef<HTMLInputElement>(null)
  const [checkedIds, setCheckedIds] = useState<Set<string>>(new Set())
  const [bulkPanel, setBulkPanel] = useState<'move' | 'tags' | null>(null)
  const [moveFolderId, setMoveFolderId] = useState('')
  const [addTags, setAddTags] = useState('')
  const [removeTags, setRemoveTags] = useState('')
  const [bulkBusy, setBulkBusy] = useState(false)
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

  useEffect(() => {
    const visible = new Set(snapshot.connections.map(connection => connection.id))
    setCheckedIds(current => {
      const next = new Set([...current].filter(id => visible.has(id)))
      return next.size === current.size ? current : next
    })
  }, [snapshot.connections])

  const selectedIds = [...checkedIds]
  const selectedCount = selectedIds.length
  const allVisibleSelected =
    snapshot.connections.length > 0 && selectedCount === snapshot.connections.length
  const someVisibleSelected = selectedCount > 0 && !allVisibleSelected

  useEffect(() => {
    if (selectAllRef.current) selectAllRef.current.indeterminate = someVisibleSelected
  }, [someVisibleSelected])

  const toggleConnectionChecked = (id: string, checked: boolean) => {
    setCheckedIds(current => {
      const next = new Set(current)
      if (checked) next.add(id)
      else next.delete(id)
      return next
    })
  }

  const toggleSelectAll = (checked: boolean) => {
    setCheckedIds(checked ? new Set(snapshot.connections.map(c => c.id)) : new Set())
    if (!checked) setBulkPanel(null)
  }

  const clearSelection = () => {
    setCheckedIds(new Set())
    setBulkPanel(null)
  }

  const applyBulkMove = async () => {
    if (selectedCount === 0) return
    setBulkBusy(true)
    try {
      const next = await run(
        api.bulkMoveConnections(selectedIds, moveFolderId || null),
      )
      if (next) {
        setMoveFolderId('')
        clearSelection()
      }
    } finally {
      setBulkBusy(false)
    }
  }

  const applyBulkTags = async () => {
    if (selectedCount === 0) return
    const add = splitTags(addTags)
    const remove = splitTags(removeTags)
    if (add.length === 0 && remove.length === 0) return
    setBulkBusy(true)
    try {
      const next = await run(api.bulkTagConnections(selectedIds, add, remove))
      if (next) {
        setAddTags('')
        setRemoveTags('')
        clearSelection()
      }
    } finally {
      setBulkBusy(false)
    }
  }

  const confirmBulkDelete = () => {
    if (selectedCount === 0) return
    const ids = [...selectedIds]
    confirm({
      title: t('bulk.deleteTitle', { count: ids.length }),
      description: t('bulk.deleteDescription'),
      confirmLabel: t('bulk.deleteConfirm', { count: ids.length }),
      tone: 'danger',
      action: async () => {
        const next = await run(api.bulkDeleteConnections(ids))
        if (next) clearSelection()
      },
    })
  }

  const folderOptions = [
    { value: '', label: t('serial.rootFolder') },
    ...snapshot.folders.map(folder => ({
      value: folder.id,
      label: `${'  '.repeat(folder.depth)}${folder.name}`,
    })),
  ]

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
      {connection.protocol === 'SSH' ? (
        <>
          <DropdownMenu.Item
            className={menuItemClass}
            disabled={snapshot.activeVault.locked}
            onSelect={() => openAiSshTerminal(connection.id)}
          >
            <Sparkles size={15} className="text-[var(--accent)]" />
            AI-Assisted Terminal
          </DropdownMenu.Item>
          <DropdownMenu.Item
            className={menuItemClass}
            disabled={snapshot.activeVault.locked}
            onSelect={() => {
              void run(api.launchSftp(connection.id))
            }}
          >
            <FolderUp size={15} className="text-[var(--text-muted)]" />
            Open SFTP Session
          </DropdownMenu.Item>
        </>
      ) : null}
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
        disabled={snapshot.activeVault.locked}
        onSelect={() => {
          void run(api.duplicateConnection(connection.id))
        }}
      >
        <Copy size={15} className="text-[var(--text-muted)]" />
        Duplicate Connection
      </DropdownMenu.Item>
      <DropdownMenu.Item
        className={menuItemClass}
        disabled={connection.protocol !== 'SSH'}
        onSelect={() => {
          void (async () => {
            const outcome = await runCaptured(api.probeSshCiphers(connection.id))
            if (outcome.error) notify(outcome.error, 'error')
            else if (outcome.snapshot?.notice.message) {
              notify(outcome.snapshot.notice.message, outcome.snapshot.notice.tone)
            }
          })()
        }}
      >
        <Radar size={15} className="text-[var(--text-muted)]" />
        Review SSH security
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
              'The connection file is removed from this vault and the deletion is committed to Git. Local overrides for it are dropped too.',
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
        {connection.protocol === 'SSH' ? (
          <>
            <ContextMenu.Item
              className={menuItemClass}
              disabled={snapshot.activeVault.locked}
              onSelect={() => openAiSshTerminal(connection.id)}
            >
              <Sparkles size={15} className="text-[var(--accent)]" />
              AI-Assisted Terminal
            </ContextMenu.Item>
            <ContextMenu.Item
              className={menuItemClass}
              disabled={snapshot.activeVault.locked}
              onSelect={() => {
                void run(api.launchSftp(connection.id))
              }}
            >
              <FolderUp size={15} className="text-[var(--text-muted)]" />
              Open SFTP Session
            </ContextMenu.Item>
          </>
        ) : null}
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
          disabled={snapshot.activeVault.locked}
          onSelect={() => {
            void run(api.duplicateConnection(connection.id))
          }}
        >
          <Copy size={15} className="text-[var(--text-muted)]" />
          Duplicate Connection
        </ContextMenu.Item>
        <ContextMenu.Item
          className={menuItemClass}
          disabled={connection.protocol !== 'SSH'}
          onSelect={() => {
            void (async () => {
              const outcome = await runCaptured(api.probeSshCiphers(connection.id))
              if (outcome.error) notify(outcome.error, 'error')
              else if (outcome.snapshot?.notice.message) {
                notify(outcome.snapshot.notice.message, outcome.snapshot.notice.tone)
              }
            })()
          }}
        >
          <Radar size={15} className="text-[var(--text-muted)]" />
          Review SSH security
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
                'The connection file is removed from this vault and the deletion is committed to Git. Local overrides for it are dropped too.',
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
          <span className="mono shrink-0 rounded border border-[var(--border-color)] bg-[var(--bg-panel)] px-1.5 py-px text-[11px] text-[var(--text-muted)]">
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
            Vault is locked — hosts and launch commands are hidden until you unlock it.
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

      {selectedCount > 0 && !selection.showDiscoveredFolder ? (
        <div className="shrink-0 border-b border-[var(--border-color)] bg-[var(--bg-panel)] px-4 py-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[12px] font-semibold text-[var(--text-primary)]">
              {t('bulk.selected', { count: selectedCount })}
            </span>
            <Button
              variant={bulkPanel === 'move' ? 'subtle' : 'secondary'}
              size="xs"
              disabled={bulkBusy}
              onClick={() => setBulkPanel(current => (current === 'move' ? null : 'move'))}
            >
              <FolderInput size={12} />
              {t('bulk.move')}
            </Button>
            <Button
              variant={bulkPanel === 'tags' ? 'subtle' : 'secondary'}
              size="xs"
              disabled={bulkBusy}
              onClick={() => setBulkPanel(current => (current === 'tags' ? null : 'tags'))}
            >
              <Tag size={12} />
              {t('bulk.tags')}
            </Button>
            <Button
              variant="ghost"
              size="xs"
              className="text-[var(--red)] hover:bg-[var(--red-tint)]"
              disabled={bulkBusy}
              onClick={confirmBulkDelete}
            >
              <Trash2 size={12} />
              {t('bulk.delete')}
            </Button>
            <Button
              variant="ghost"
              size="xs"
              className="ml-auto"
              disabled={bulkBusy}
              onClick={clearSelection}
            >
              <X size={12} />
              {t('bulk.clearSelection')}
            </Button>
          </div>

          {bulkPanel === 'move' ? (
            <div className="mt-2 flex flex-wrap items-end gap-2 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] p-2.5">
              <div className="min-w-[200px] flex-1">
                <Field label={t('bulk.moveFolder')} htmlFor="bulk-move-folder">
                  <Select
                    id="bulk-move-folder"
                    value={moveFolderId}
                    onValueChange={setMoveFolderId}
                    options={folderOptions}
                  />
                </Field>
              </div>
              <Button
                variant="primary"
                size="sm"
                disabled={bulkBusy}
                onClick={() => void applyBulkMove()}
              >
                {t('bulk.moveApply')}
              </Button>
            </div>
          ) : null}

          {bulkPanel === 'tags' ? (
            <div className="mt-2 flex flex-wrap items-end gap-2 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] p-2.5">
              <div className="min-w-[160px] flex-1">
                <Field label={t('bulk.addTags')} htmlFor="bulk-add-tags">
                  <input
                    id="bulk-add-tags"
                    value={addTags}
                    onChange={event => setAddTags(event.target.value)}
                    placeholder={t('bulk.tagsPlaceholder')}
                    className={inputClass}
                    spellCheck={false}
                  />
                </Field>
              </div>
              <div className="min-w-[160px] flex-1">
                <Field label={t('bulk.removeTags')} htmlFor="bulk-remove-tags">
                  <input
                    id="bulk-remove-tags"
                    value={removeTags}
                    onChange={event => setRemoveTags(event.target.value)}
                    placeholder={t('bulk.tagsPlaceholder')}
                    className={inputClass}
                    spellCheck={false}
                  />
                </Field>
              </div>
              <Button
                variant="primary"
                size="sm"
                disabled={bulkBusy || (addTags.trim() === '' && removeTags.trim() === '')}
                onClick={() => void applyBulkTags()}
              >
                {t('bulk.tagsApply')}
              </Button>
            </div>
          ) : null}
        </div>
      ) : null}

      <div ref={tableRef} className="table-shell min-h-0 flex-1 overflow-auto">
        {selection.showDiscoveredFolder ? (
          snapshot.discovered.length > 0 ? (
            <table className="w-full table-fixed border-collapse text-left">
              <thead className="sticky top-0 z-10 bg-[var(--bg-panel)]">
                <tr className="h-9 border-b border-[var(--border-color)] text-[11.5px] uppercase tracking-wider text-[var(--text-secondary)]">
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
                          <span className="truncate text-[13.5px] font-semibold" title={host.name}>
                            {host.name}
                          </span>
                        </div>
                      </td>
                      <td className="px-3">
                        <span
                          className="mono block truncate text-[12.5px] font-medium text-[var(--text-primary)]"
                          title={`${host.host}:${host.port}`}
                        >
                          {host.host}
                          <span className="text-[var(--text-muted)]">:{host.port}</span>
                        </span>
                      </td>
                      <td
                        className="mono truncate px-3 text-[12px] font-medium text-[var(--text-primary)]"
                        title={host.username ?? undefined}
                      >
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
              <tr className="h-9 border-b border-[var(--border-color)] text-[11.5px] uppercase tracking-wider text-[var(--text-secondary)]">
                <th className="w-9 pl-3 pr-0">
                  <input
                    ref={selectAllRef}
                    type="checkbox"
                    checked={allVisibleSelected}
                    onChange={event => toggleSelectAll(event.target.checked)}
                    aria-label={t('table.selectAll')}
                    className="h-3.5 w-3.5 cursor-pointer accent-[var(--accent)]"
                  />
                </th>
                <th className="col-name w-[20%] pl-2 pr-3 font-semibold">Name</th>
                <th className="col-protocol w-[82px] px-3 font-semibold">Protocol</th>
                <th className="col-host w-[25%] px-3 font-semibold">Host</th>
                <th className="col-user w-[12%] px-3 font-semibold">User / Override</th>
                <th className="col-tags w-[14%] px-3 font-semibold">Tags</th>
                <th className="w-[152px] pr-4 text-right font-semibold">Actions</th>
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
                          'group h-11 cursor-default select-none border-b border-[var(--border-color)]/60 transition-colors [content-visibility:auto] [contain-intrinsic-size:auto_44px]',
                          selected ? 'bg-[var(--accent-tint)]' : 'hover:bg-[var(--bg-hover)]',
                        )}
                      >
                        <td className="pl-3 pr-0">
                          <input
                            type="checkbox"
                            checked={checkedIds.has(connection.id)}
                            onChange={event =>
                              toggleConnectionChecked(connection.id, event.target.checked)
                            }
                            onClick={event => event.stopPropagation()}
                            onDoubleClick={event => event.stopPropagation()}
                            aria-label={t('table.selectRow', { name: connection.name })}
                            className="h-3.5 w-3.5 cursor-pointer accent-[var(--accent)]"
                          />
                        </td>
                        <td className="col-name pl-2 pr-3">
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
                          {serialParams(connection) ? (
                            <span
                              className="mono block truncate text-[12.5px] font-medium text-[var(--text-primary)]"
                              title={`${connection.serialConfig?.device ?? connection.host} · ${serialParams(connection)}`}
                            >
                              {connection.serialConfig?.device ?? connection.host}{' '}
                              <span className="text-[var(--text-muted)]">
                                {serialParams(connection)}
                              </span>
                            </span>
                          ) : (
                            <span
                              className="mono block truncate text-[12.5px] font-medium text-[var(--text-primary)]"
                              title={`${connection.host}:${connection.port}`}
                            >
                              {connection.host}
                              <span className="text-[var(--text-muted)]">:{connection.port}</span>
                            </span>
                          )}
                        </td>
                        <td className="col-user px-3">
                          <div className="flex min-w-0 items-center gap-1.5">
                            <span
                              className="mono truncate text-[12.5px] font-medium text-[var(--text-primary)]"
                              title={connection.resolvedUsername ?? undefined}
                            >
                              {connection.resolvedUsername ?? '—'}
                            </span>
                            {connection.hasLocalOverride && !snapshot.activeVault.locked ? (
                              <Tooltip label="Local override active (saved only on this machine, never pushed to Git)">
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
                                title={tag}
                                className="inline-flex h-[18px] max-w-[64px] items-center truncate rounded border border-[var(--border-color)] bg-[var(--bg-panel)] px-1 text-[11px] text-[var(--text-muted)]"
                              >
                                {tag}
                              </span>
                            ))}
                            {connection.tags.length > 2 ? (
                              <span
                                className="text-[11.5px] text-[var(--text-muted)]"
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
                            {connection.protocol === 'SSH' ? (
                              <div className="inline-flex items-center">
                                <Button
                                  variant="subtle"
                                  size="xs"
                                  className="rounded-r-none border-r-0"
                                  onClick={event => {
                                    event.stopPropagation()
                                    void launchConnection(connection.id, event.shiftKey)
                                  }}
                                  title="Launch in external terminal (Shift+Click for new)"
                                >
                                  <Play size={12} />
                                  Launch
                                </Button>
                                <DropdownMenu.Root>
                                  <DropdownMenu.Trigger asChild>
                                    <button
                                      type="button"
                                      aria-label={`Launch options for ${connection.name}`}
                                      title="Launch options (AI-Assisted Terminal, New Session, SFTP)"
                                      onClick={event => event.stopPropagation()}
                                      className="focus-ring inline-flex h-7 items-center justify-center rounded-r border border-[var(--border-color)] bg-[var(--bg-surface)] px-1 text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
                                    >
                                      <ChevronDown size={12} />
                                    </button>
                                  </DropdownMenu.Trigger>
                                  <DropdownMenu.Portal>
                                    <DropdownMenu.Content
                                      align="end"
                                      sideOffset={4}
                                      className={menuContentClass}
                                    >
                                      <DropdownMenu.Item
                                        className={menuItemClass}
                                        disabled={snapshot.activeVault.locked}
                                        onSelect={() => openAiSshTerminal(connection.id)}
                                      >
                                        <Sparkles size={14} className="text-[var(--accent)]" />
                                        AI-Assisted Terminal
                                      </DropdownMenu.Item>
                                      <DropdownMenu.Item
                                        className={menuItemClass}
                                        onSelect={() => {
                                          void launchConnection(connection.id, true)
                                        }}
                                      >
                                        <Terminal size={14} className="text-[var(--text-muted)]" />
                                        Open New Session
                                      </DropdownMenu.Item>
                                      <DropdownMenu.Item
                                        className={menuItemClass}
                                        disabled={snapshot.activeVault.locked}
                                        onSelect={() => {
                                          void run(api.launchSftp(connection.id))
                                        }}
                                      >
                                        <FolderUp size={14} className="text-[var(--text-muted)]" />
                                        Open SFTP Session
                                      </DropdownMenu.Item>
                                    </DropdownMenu.Content>
                                  </DropdownMenu.Portal>
                                </DropdownMenu.Root>
                              </div>
                            ) : (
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
                            )}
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
                  ? 'Adjust the folder, tag, protocol or search filters to see more of the catalogue.'
                  : 'Add your first SSH, RDP, VNC or Serial connection. It becomes one file in this Git vault.'}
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
