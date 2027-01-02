import { ContextMenu } from '@/components/primitives'
import {
  Activity,
  Check,
  Container,
  ChevronDown,
  ChevronRight,
  CornerDownRight,
  FileTerminal,
  Folder,
  FolderOpen,
  FolderPlus,
  GitBranch,
  History,
  KeyRound,
  Lock,
  LockKeyhole,
  MoveDown,
  MoveUp,
  Plus,
  Radar,
  Search,
  ShieldCheck,
  Sparkles,
  Tag,
  Trash2,
  TriangleAlert,
  Unlock,
  Usb,
  X,
} from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { api } from '@/lib/api'
import type { FolderDto, VaultDto } from '@/lib/types'
import { cn, toneDotClass } from '@/lib/utils'
import { useWorkspace } from '@/lib/workspace'
import { useI18n } from '@/i18n'
import {
  Tooltip,
  menuContentClass,
  menuDangerClass,
  menuItemClass,
  menuLabelClass,
  menuSeparatorClass,
} from '@/components/ui'

function InlineFolderInput({
  depth,
  placeholder,
  onSubmit,
  onCancel,
}: {
  depth: number
  placeholder: string
  onSubmit: (name: string) => void
  onCancel: () => void
}) {
  const [value, setValue] = useState('')

  const commit = () => {
    const name = value.trim()
    if (name) onSubmit(name)
  }

  return (
    <div className="flex items-center gap-1.5 pr-1" style={{ paddingLeft: 8 + depth * 14 }}>
      <CornerDownRight size={12} className="shrink-0 text-[var(--accent)]" />
      <div className="flex h-8 min-w-0 flex-1 items-center gap-1.5 border-l-2 border-[var(--accent)]/60 pl-1.5">
        <FolderPlus size={13} className="shrink-0 text-[var(--accent)]" />
        <input
          autoFocus
          value={value}
          onChange={event => setValue(event.target.value)}
          onKeyDown={event => {
            if (event.key === 'Enter') {
              event.preventDefault()
              commit()
            } else if (event.key === 'Escape') {
              event.preventDefault()
              onCancel()
            }
          }}
          // Losing focus with a typed name must not throw the name away.
          onBlur={() => {
            if (value.trim() === '') onCancel()
          }}
          placeholder={placeholder}
          aria-label={placeholder}
          className="h-7 min-w-0 flex-1 rounded border border-[var(--accent-border)] bg-[var(--bg-canvas)] px-2 text-[12.5px] text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)]"
        />
        <button
          type="button"
          // Keep focus in the input so the save runs before any blur-cancel.
          onMouseDown={event => event.preventDefault()}
          onClick={commit}
          disabled={value.trim() === ''}
          className="rounded text-[var(--accent)] hover:text-[var(--text-primary)] disabled:opacity-40"
          aria-label="Save new folder"
        >
          <Check size={13} />
        </button>
        <button
          type="button"
          onClick={onCancel}
          className="text-[var(--text-muted)] hover:text-[var(--text-primary)]"
          aria-label="Cancel new folder"
        >
          <X size={13} />
        </button>
      </div>
    </div>
  )
}

/** Where the dragged folder would land: before a sibling, inside a folder, or at the vault root. */
type DropIntent =
  | { kind: 'before'; folderId: string }
  | { kind: 'inside'; folderId: string }
  | { kind: 'root' }

/**
 * Whether `candidateId` sits inside `ancestorId`'s subtree.
 *
 * Walks the candidate's parent chain, so a folder can never be dropped onto
 * itself or one of its own descendants. Cycles stop the walk.
 */
function isDescendant(folders: FolderDto[], candidateId: string, ancestorId: string): boolean {
  const byId = new Map(folders.map(folder => [folder.id, folder]))
  const seen = new Set<string>()
  let cursor = byId.get(candidateId)?.parentId ?? null
  while (cursor !== null && !seen.has(cursor)) {
    if (cursor === ancestorId) return true
    seen.add(cursor)
    cursor = byId.get(cursor)?.parentId ?? null
  }
  return false
}

export default function Navigator({ width, focusSignal }: { width: number; focusSignal: number }) {
  const {
    snapshot,
    run,
    openConnectionEditor,
    openIdentities,
    openVaultModal,
    openBulkSshProbe,
    confirm,
    mainPane,
    openLocalTerminal,
    openSerialPorts,
    openUtilities,
    openContainers,
    showConnectionCatalog,
  } = useWorkspace()
  const { t } = useI18n()
  const [query, setQuery] = useState(snapshot.selection.searchQuery)
  const [treeExpanded, setTreeExpanded] = useState(true)
  const [tagsExpanded, setTagsExpanded] = useState(true)
  const [newFolderParent, setNewFolderParent] = useState<string | null | undefined>(undefined)
  const [draggedFolderId, setDraggedFolderId] = useState<string | null>(null)
  const [dropIntent, setDropIntent] = useState<DropIntent | null>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const searchDebounceRef = useRef<number | null>(null)

  useEffect(() => {
    return () => {
      if (searchDebounceRef.current !== null) {
        window.clearTimeout(searchDebounceRef.current)
      }
    }
  }, [])

  useEffect(() => {
    if (document.activeElement !== inputRef.current) {
      setQuery(snapshot.selection.searchQuery)
    }
  }, [snapshot.selection.searchQuery])

  useEffect(() => {
    if (focusSignal > 0) {
      inputRef.current?.focus()
      inputRef.current?.select()
    }
  }, [focusSignal])

  const updateSearch = (value: string) => {
    setQuery(value)
    if (searchDebounceRef.current !== null) {
      window.clearTimeout(searchDebounceRef.current)
      searchDebounceRef.current = null
    }
    if (value === '') {
      void run(api.setSearch(''))
      return
    }
    searchDebounceRef.current = window.setTimeout(() => {
      searchDebounceRef.current = null
      void run(api.setSearch(value))
    }, 140)
  }

  const clearDrag = () => {
    setDraggedFolderId(null)
    setDropIntent(null)
  }

  /**
   * Drop intent for a folder row, or `null` when the row is not a legal target.
   *
   * Siblings reorder only in the row's top 25%; anywhere else the drop lands
   * inside the folder. Self and descendant rows are never legal targets.
   */
  const folderDropIntent = (
    folder: FolderDto,
    draggedId: string | null,
    clientY: number,
    rect: DOMRect,
  ): DropIntent | null => {
    if (
      !draggedId ||
      draggedId === folder.id ||
      isDescendant(snapshot.folders, folder.id, draggedId)
    ) {
      return null
    }
    const dragged = snapshot.folders.find(row => row.id === draggedId)
    if (!dragged) return null
    if (
      dragged.parentId === folder.parentId &&
      rect.height > 0 &&
      (clientY - rect.top) / rect.height < 0.25
    ) {
      return { kind: 'before', folderId: folder.id }
    }
    return { kind: 'inside', folderId: folder.id }
  }

  const unboundVaultIdentities = snapshot.identities.vaultIdentities.filter(
    identity => !identity.shareBindings && !identity.linkedPersonalIdentityId,
  ).length

  const unlockFromKeychain = async () => {
    const result = await run(api.unlockVaultFromKeychain())
    if (!result) openVaultModal('unlock')
  }

  const startNewFolder = (parentId: string | null) => {
    setTreeExpanded(true)
    // A subfolder inside a collapsed parent would be invisible: expand it first
    // so the inline name field renders directly under the folder it lands in.
    if (parentId !== null) {
      const parent = snapshot.folders.find(folder => folder.id === parentId)
      if (parent?.hasChildren && !parent.expanded) {
        void run(api.toggleFolderExpanded(parentId))
      }
    }
    setNewFolderParent(parentId)
  }

  const vaultAccounts = (vault: VaultDto) => (
    <div className="flex items-center gap-1.5 text-[10.5px] text-[var(--text-muted)]">
      <GitBranch size={10} />
      <span className="mono">{vault.branch}</span>
      {vault.encrypted ? <Lock size={10} /> : null}
      {vault.active ? (
        <span className="rounded border border-[var(--border-color)] px-1 text-[9.5px]">
          {vault.connectionCount}
        </span>
      ) : null}
    </div>
  )

  const vaultMenu = (vault: VaultDto) => (
    <ContextMenu.Portal>
      <ContextMenu.Content className={menuContentClass}>
        <ContextMenu.Label className={menuLabelClass}>{vault.name}</ContextMenu.Label>
        <ContextMenu.Item
          className={menuItemClass}
          onSelect={() => {
            setTreeExpanded(true)
            if (!vault.active) {
              void run(api.selectVault(vault.root)).then(result => {
                if (result) startNewFolder(null)
              })
            } else {
              startNewFolder(null)
            }
          }}
        >
          <FolderPlus size={15} className="text-[var(--text-muted)]" />
          New Folder
        </ContextMenu.Item>
        <ContextMenu.Item
          className={menuItemClass}
          onSelect={() =>
            openBulkSshProbe({ kind: 'vault', vaultRoot: vault.root, label: vault.name })
          }
        >
          <Radar size={15} className="text-[var(--text-muted)]" />
          Review SSH security…
        </ContextMenu.Item>
        <ContextMenu.Item
          className={menuItemClass}
          onSelect={() => {
            if (!vault.active) {
              void run(api.selectVault(vault.root)).then(result => {
                if (result) openVaultModal('vault-settings')
              })
            } else {
              openVaultModal('vault-settings')
            }
          }}
        >
          <ShieldCheck size={15} className="text-[var(--text-muted)]" />
          Vault Settings
        </ContextMenu.Item>
        <ContextMenu.Item
          className={menuItemClass}
          onSelect={() => {
            if (!vault.active) {
              void run(api.selectVault(vault.root)).then(result => {
                if (result) openVaultModal('vault-git')
              })
            } else {
              openVaultModal('vault-git')
            }
          }}
        >
          <History size={15} className="text-[var(--text-muted)]" />
          Git History…
        </ContextMenu.Item>
        <ContextMenu.Item
          className={menuItemClass}
          onSelect={() => {
            if (!vault.active) {
              void run(api.selectVault(vault.root)).then(result => {
                if (result) openVaultModal('vault-logs')
              })
            } else {
              openVaultModal('vault-logs')
            }
          }}
        >
          <FileTerminal size={15} className="text-[var(--text-muted)]" />
          Session Logs…
        </ContextMenu.Item>
        <ContextMenu.Separator className={menuSeparatorClass} />
        <ContextMenu.Item
          className={menuItemClass}
          onSelect={() => {
            if (!vault.active) {
              void run(api.selectVault(vault.root)).then(async result => {
                if (!result) return
                if (result.activeVault.locked && result.activeVault.hasKeychainPassphrase) {
                  await unlockFromKeychain()
                } else if (vault.encrypted) openVaultModal('unlock')
                else openVaultModal('encrypt')
              })
            } else if (snapshot.activeVault.locked) {
              if (snapshot.activeVault.hasKeychainPassphrase) {
                void unlockFromKeychain()
              } else {
                openVaultModal('unlock')
              }
            } else if (vault.encrypted) {
              void run(api.lockVault())
            } else {
              openVaultModal('encrypt')
            }
          }}
        >
          <LockKeyhole size={15} className="text-[var(--text-muted)]" />
          {vault.active && snapshot.activeVault.locked
            ? 'Unlock Vault…'
            : vault.encrypted
              ? 'Lock Vault'
              : 'Encrypt Vault'}
        </ContextMenu.Item>
      </ContextMenu.Content>
    </ContextMenu.Portal>
  )

  const folderMenu = (folder: FolderDto) => (
    <ContextMenu.Portal>
      <ContextMenu.Content className={menuContentClass}>
        <ContextMenu.Label className={menuLabelClass}>{folder.name}</ContextMenu.Label>
        <ContextMenu.Item className={menuItemClass} onSelect={() => startNewFolder(folder.id)}>
          <FolderPlus size={15} className="text-[var(--text-muted)]" />
          New Subfolder
        </ContextMenu.Item>
        <ContextMenu.Item
          className={menuItemClass}
          onSelect={() => openConnectionEditor(null, folder.id)}
        >
          <Plus size={15} className="text-[var(--text-muted)]" />
          New Connection Here
        </ContextMenu.Item>
        <ContextMenu.Item
          className={menuItemClass}
          onSelect={() =>
            openBulkSshProbe({ kind: 'folder', folderId: folder.id, label: folder.name })
          }
        >
          <Radar size={15} className="text-[var(--text-muted)]" />
          Review SSH security…
        </ContextMenu.Item>
        <ContextMenu.Item
          className={menuItemClass}
          onSelect={() => {
            void run(api.moveFolder(folder.id, true))
          }}
        >
          <MoveUp size={15} className="text-[var(--text-muted)]" />
          Move Up
        </ContextMenu.Item>
        <ContextMenu.Item
          className={menuItemClass}
          onSelect={() => {
            void run(api.moveFolder(folder.id, false))
          }}
        >
          <MoveDown size={15} className="text-[var(--text-muted)]" />
          Move Down
        </ContextMenu.Item>
        <ContextMenu.Separator className={menuSeparatorClass} />
        <ContextMenu.Item
          className={menuDangerClass}
          onSelect={() =>
            confirm({
              title: `Delete folder '${folder.name}'?`,
              description:
                'Connections and subfolders are moved to the parent folder. The removal is committed to this vault.',
              confirmLabel: 'Delete folder',
              tone: 'danger',
              action: async () => {
                await run(api.deleteFolder(folder.id))
              },
            })
          }
        >
          <Trash2 size={15} />
          Delete Folder
        </ContextMenu.Item>
      </ContextMenu.Content>
    </ContextMenu.Portal>
  )

  return (
    <aside
      className="flex min-h-0 shrink-0 flex-col border-r border-[var(--border-color)] bg-[var(--bg-panel)]"
      style={{ width }}
    >
      <div className="shrink-0 px-2.5 pb-2 pt-2.5">
        <div className="relative">
          <Search
            size={14}
            className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)]"
          />
          <input
            ref={inputRef}
            value={query}
            onChange={event => updateSearch(event.target.value)}
            onKeyDown={event => {
              if (event.key === 'Escape') {
                updateSearch('')
                event.currentTarget.blur()
              } else if (event.key === 'Enter') {
                event.currentTarget.blur()
              }
            }}
            placeholder="Search connections…"
            aria-label="Search connections"
            className="h-9 w-full rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] pl-8 pr-8 text-[13px] text-[var(--text-primary)] outline-none transition-colors placeholder:text-[var(--text-muted)] focus:border-[var(--accent)]"
          />
          {query ? (
            <button
              type="button"
              onClick={() => {
                updateSearch('')
                inputRef.current?.focus()
              }}
              className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
              aria-label="Clear search"
            >
              <X size={13} />
            </button>
          ) : (
            <span className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 text-[10px] font-medium text-[var(--text-muted)]">
              Ctrl F
            </span>
          )}
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto px-1.5 pb-3">
        <div className="mb-0.5 flex h-7 items-center justify-between pl-1 pr-0.5">
          <button
            type="button"
            onClick={() => setTreeExpanded(expanded => !expanded)}
            className="flex min-w-0 items-center gap-1.5 rounded px-1 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          >
            {treeExpanded ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
            {t('nav.vaults')}
          </button>
        </div>

        {treeExpanded
          ? snapshot.vaults.map(vault => {
              const vaultSelected =
                vault.active &&
                !snapshot.selection.folderFilter &&
                !snapshot.selection.showDiscoveredFolder
              return (
              <div key={vault.root}>
                <ContextMenu.Root>
                  <ContextMenu.Trigger asChild>
                    <div
                      role="treeitem"
                      aria-selected={vaultSelected}
                      aria-label={`Open vault ${vault.name}`}
                      tabIndex={0}
                      data-no-table-nav
                      className={cn(
                        'group flex h-8 cursor-pointer items-center gap-1 rounded-md pr-1.5 transition-colors focus-ring',
                        vaultSelected
                          ? 'bg-[var(--accent-tint)] text-[var(--text-primary)]'
                          : 'text-[var(--text-primary)] hover:bg-[var(--bg-hover)]',
                        vault.active &&
                          dropIntent?.kind === 'root' &&
                          'ring-2 ring-[var(--accent)] bg-[var(--accent-tint)]',
                      )}
                      onDragOver={event => {
                        if (!vault.active) return
                        const dragged = snapshot.folders.find(row => row.id === draggedFolderId)
                        // Only a subfolder can move back to the vault root.
                        if (!dragged || dragged.parentId === null) return
                        event.preventDefault()
                        event.dataTransfer.dropEffect = 'move'
                        setDropIntent({ kind: 'root' })
                      }}
                      onDragLeave={event => {
                        if (
                          event.relatedTarget instanceof Node &&
                          event.currentTarget.contains(event.relatedTarget)
                        ) {
                          return
                        }
                        setDropIntent(current => (current?.kind === 'root' ? null : current))
                      }}
                      onDrop={event => {
                        if (!vault.active) return
                        event.preventDefault()
                        const draggedId =
                          draggedFolderId || event.dataTransfer.getData('text/plain')
                        const dragged = snapshot.folders.find(row => row.id === draggedId)
                        clearDrag()
                        if (!dragged || dragged.parentId === null) return
                        void run(api.moveFolderToParent(dragged.id, null))
                      }}
                      onClick={() => {
                        showConnectionCatalog()
                        void run(api.selectVault(vault.root))
                      }}
                      onKeyDown={event => {
                        if (event.key === 'Enter' || event.key === ' ') {
                          event.preventDefault()
                          void run(api.selectVault(vault.root))
                        }
                      }}
                    >
                      <button
                        type="button"
                        onClick={event => {
                          event.stopPropagation()
                          void run(api.toggleVaultExpanded(vault.root))
                        }}
                        className="ml-0.5 flex h-6 w-5 shrink-0 items-center justify-center rounded text-[var(--text-muted)] hover:bg-[var(--bg-hover)]"
                        aria-label={vault.expanded ? 'Collapse vault' : 'Expand vault'}
                      >
                        {vault.expanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                      </button>
                      {vault.encrypted ? (
                        <Lock
                          size={14}
                          className={vault.active ? 'text-[var(--accent)]' : 'text-[var(--text-muted)]'}
                        />
                      ) : (
                        <Unlock size={14} className="text-[var(--text-muted)]" />
                      )}
                      <span className="min-w-0 flex-1 truncate text-[13px] font-medium">
                        {vault.name}
                      </span>
                      <span className="hidden w-5 group-hover:block">
                        <button
                          type="button"
                          onClick={event => {
                            event.stopPropagation()
                            if (vault.active) {
                              startNewFolder(null)
                            } else {
                              void run(api.selectVault(vault.root)).then(result => {
                                if (result) startNewFolder(null)
                              })
                            }
                          }}
                          className="flex h-5 w-5 items-center justify-center rounded text-[var(--text-muted)] hover:bg-[var(--bg-active)] hover:text-[var(--text-primary)]"
                          aria-label={`New folder in ${vault.name}`}
                          title="New folder in vault root"
                        >
                          <Plus size={13} />
                        </button>
                      </span>
                      {vaultAccounts(vault)}
                      <span className="w-1.5">
                        {vault.active ? (
                          <span
                            className={cn(
                              'block h-1.5 w-1.5 rounded-full',
                              toneDotClass(
                                vault.encrypted ? 'success' : 'warning',
                              ),
                            )}
                          />
                        ) : null}
                      </span>
                    </div>
                  </ContextMenu.Trigger>
                  {vaultMenu(vault)}
                </ContextMenu.Root>

                {vault.active && vault.expanded
                  ? snapshot.folders.map(folder => (
                      <div key={folder.id}>
                        <ContextMenu.Root>
                          <ContextMenu.Trigger asChild>
                            <div
                              role="treeitem"
                              aria-selected={
                                snapshot.selection.folderFilter === folder.id &&
                                !snapshot.selection.showDiscoveredFolder
                              }
                              aria-label={`Open folder ${folder.name}`}
                              tabIndex={0}
                              data-no-table-nav
                              draggable
                              onDragStart={event => {
                                setDraggedFolderId(folder.id)
                                event.dataTransfer.effectAllowed = 'move'
                                event.dataTransfer.setData('text/plain', folder.id)
                              }}
                              onDragEnd={clearDrag}
                              onDragOver={event => {
                                const intent = folderDropIntent(
                                  folder,
                                  draggedFolderId,
                                  event.clientY,
                                  event.currentTarget.getBoundingClientRect(),
                                )
                                if (!intent) return
                                event.preventDefault()
                                event.dataTransfer.dropEffect = 'move'
                                setDropIntent(intent)
                              }}
                              onDragLeave={event => {
                                if (
                                  event.relatedTarget instanceof Node &&
                                  event.currentTarget.contains(event.relatedTarget)
                                ) {
                                  return
                                }
                                setDropIntent(current =>
                                  current !== null &&
                                  current.kind !== 'root' &&
                                  current.folderId === folder.id
                                    ? null
                                    : current,
                                )
                              }}
                              onDrop={event => {
                                event.preventDefault()
                                const draggedId =
                                  draggedFolderId || event.dataTransfer.getData('text/plain')
                                // The tracked intent drives the drop; recompute
                                // it from this event if it has not landed yet.
                                const intent =
                                  dropIntent !== null &&
                                  dropIntent.kind !== 'root' &&
                                  dropIntent.folderId === folder.id
                                    ? dropIntent
                                    : folderDropIntent(
                                        folder,
                                        draggedId || null,
                                        event.clientY,
                                        event.currentTarget.getBoundingClientRect(),
                                      )
                                clearDrag()
                                if (!draggedId || draggedId === folder.id || !intent) return
                                if (intent.kind === 'before') {
                                  void run(api.reorderFolder(draggedId, folder.id))
                                } else {
                                  void run(api.moveFolderToParent(draggedId, folder.id))
                                }
                              }}
                              className={cn(
                                'group relative flex h-8 cursor-pointer items-center gap-1 rounded-md pr-1 transition-colors focus-ring',
                                snapshot.selection.folderFilter === folder.id &&
                                  !snapshot.selection.showDiscoveredFolder
                                  ? 'bg-[var(--bg-active)] text-[var(--text-primary)]'
                                  : 'text-[var(--text-primary)] hover:bg-[var(--bg-hover)]',
                                dropIntent !== null &&
                                  dropIntent.kind === 'before' &&
                                  dropIntent.folderId === folder.id &&
                                  'border-t-2 border-[var(--accent)]',
                                dropIntent !== null &&
                                  dropIntent.kind === 'inside' &&
                                  dropIntent.folderId === folder.id &&
                                  'ring-2 ring-[var(--accent)] bg-[var(--accent-tint)]',
                                draggedFolderId === folder.id && 'opacity-50',
                              )}
                              style={{ paddingLeft: 24 + folder.depth * 14 }}
                              onClick={() => {
                                showConnectionCatalog()
                                void run(api.selectFolder(folder.id))
                              }}
                              onKeyDown={event => {
                                if (event.key === 'Enter' || event.key === ' ') {
                                  event.preventDefault()
                                  void run(api.selectFolder(folder.id))
                                }
                              }}
                            >
                              {folder.hasChildren ? (
                                <button
                                  type="button"
                                  onClick={event => {
                                    event.stopPropagation()
                                    void run(api.toggleFolderExpanded(folder.id))
                                  }}
                                  className="-ml-0.5 flex h-6 w-4 shrink-0 items-center justify-center rounded text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                                  aria-label={folder.expanded ? 'Collapse folder' : 'Expand folder'}
                                >
                                  {folder.expanded ? (
                                    <ChevronDown size={12} />
                                  ) : (
                                    <ChevronRight size={12} />
                                  )}
                                </button>
                              ) : (
                                <span className="w-4 shrink-0" />
                              )}
                              {folder.expanded && folder.hasChildren ? (
                                <FolderOpen
                                  size={14}
                                  className={
                                    snapshot.selection.folderFilter === folder.id
                                      ? 'text-[var(--accent)]'
                                      : 'text-[var(--text-muted)]'
                                  }
                                />
                              ) : (
                                <Folder
                                  size={14}
                                  className={
                                    snapshot.selection.folderFilter === folder.id
                                      ? 'text-[var(--accent)]'
                                      : 'text-[var(--text-muted)]'
                                  }
                                />
                              )}
                              <span className="min-w-0 flex-1 truncate text-[13px] font-medium">
                                {folder.name}
                              </span>
                              <span className="mono text-[10px] text-[var(--text-muted)]">
                                {folder.count}
                              </span>
                              <span className="hidden w-5 group-hover:block">
                                <button
                                  type="button"
                                  onClick={event => {
                                    event.stopPropagation()
                                    startNewFolder(folder.id)
                                  }}
                                  className="flex h-5 w-5 items-center justify-center rounded text-[var(--text-muted)] hover:bg-[var(--bg-active)] hover:text-[var(--text-primary)]"
                                  aria-label={`New subfolder in ${folder.name}`}
                                  title="New subfolder"
                                >
                                  <Plus size={13} />
                                </button>
                              </span>
                            </div>
                          </ContextMenu.Trigger>
                          {folderMenu(folder)}
                        </ContextMenu.Root>
                        {newFolderParent === folder.id ? (
                          <InlineFolderInput
                            depth={folder.depth + 1}
                            placeholder={`Subfolder in ${folder.name}…`}
                            onSubmit={name => {
                              void run(api.createFolder(name, folder.id))
                              setNewFolderParent(undefined)
                            }}
                            onCancel={() => setNewFolderParent(undefined)}
                          />
                        ) : null}
                      </div>
                    ))
                  : null}

                {vault.active && newFolderParent === null ? (
                  <InlineFolderInput
                    depth={0}
                    placeholder={`New folder in ${vault.name}…`}
                    onSubmit={name => {
                      void run(api.createFolder(name, null))
                      setNewFolderParent(undefined)
                    }}
                    onCancel={() => setNewFolderParent(undefined)}
                  />
                ) : null}
              </div>
              )
            })
          : null}

        <div className="my-2 h-px bg-[var(--border-color)]" />

        <button
          type="button"
          aria-label="Discovered SSH hosts"
          onClick={() => {
            showConnectionCatalog()
            void run(api.selectDiscoveredFolder())
          }}
          className={cn(
            'flex h-8 w-full items-center gap-2 rounded-md px-2 text-left text-[13px] font-medium transition-colors',
            snapshot.selection.showDiscoveredFolder
              ? 'bg-[var(--accent-tint)] text-[var(--text-primary)]'
              : 'text-[var(--text-primary)] hover:bg-[var(--bg-hover)]',
          )}
        >
          <Radar
            size={14}
            className={
              snapshot.selection.showDiscoveredFolder
                ? 'text-[var(--accent)]'
                : 'text-[var(--text-muted)]'
            }
          />
          <span className="min-w-0 flex-1 truncate">Discovered (SSH)</span>
          <span className="mono rounded border border-[var(--border-color)] px-1 text-[10px] text-[var(--text-muted)]">
            {snapshot.discovered.length}
          </span>
        </button>

        <button
          type="button"
          aria-label="Open identities"
          onClick={openIdentities}
          className="flex h-8 w-full items-center gap-2 rounded-md px-2 text-left text-[13px] font-medium text-[var(--text-primary)] transition-colors hover:bg-[var(--bg-hover)]"
        >
          <KeyRound size={14} className="text-[var(--text-muted)]" />
          <span className="min-w-0 flex-1 truncate">Identities</span>
          {unboundVaultIdentities > 0 ? (
            <Tooltip
              label={`${unboundVaultIdentities} vault ${unboundVaultIdentities === 1 ? 'identity needs' : 'identities need'} a local identity link`}
            >
              <span
                className="inline-flex shrink-0"
                title={`${unboundVaultIdentities} vault ${unboundVaultIdentities === 1 ? 'identity needs' : 'identities need'} a local identity link`}
              >
                <TriangleAlert size={12} className="text-[var(--amber)]" />
              </span>
            </Tooltip>
          ) : null}
          <span className="mono rounded border border-[var(--border-color)] px-1 text-[10px] text-[var(--text-muted)]">
            {snapshot.identities.personalIdentities.length + snapshot.identities.vaultIdentities.length}
          </span>
        </button>

        <div className="my-2 h-px bg-[var(--border-color)]" />

        <div className="mb-0.5 flex h-7 items-center pl-1">
          <button
            type="button"
            onClick={() => setTagsExpanded(expanded => !expanded)}
            className="flex items-center gap-1.5 rounded px-1 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          >
            {tagsExpanded ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
            <Tag size={11} />
            Tags
            <span className="font-normal normal-case tracking-normal">({snapshot.tags.length})</span>
          </button>
        </div>
        {tagsExpanded ? (
          snapshot.tags.length > 0 ? (
            <div className="flex flex-wrap gap-1.5 px-1 pb-1">
              {snapshot.tags.map(tag => (
                <button
                  key={tag.name}
                  type="button"
                  onClick={event => {
                    void run(api.toggleTag(tag.name, event.metaKey || event.ctrlKey))
                  }}
                  title="Click to filter · Ctrl/Cmd-click to multi-select"
                  className={cn(
                    'inline-flex h-[22px] items-center gap-1 rounded-full border px-2 text-[11px] font-medium transition-colors',
                    tag.active
                      ? 'border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--accent)]'
                      : 'border-[var(--border-color)] bg-[var(--bg-canvas)] text-[var(--text-muted)] hover:border-[var(--accent-border)] hover:text-[var(--text-primary)]',
                  )}
                >
                  {tag.name}
                  <span
                    className={cn(
                      'text-[9.5px]',
                      tag.active ? 'text-[var(--accent)]' : 'text-[var(--text-muted)]',
                    )}
                  >
                    {tag.count}
                  </span>
                </button>
              ))}
            </div>
          ) : (
            <p className="px-2 py-1 text-[11px] text-[var(--text-muted)]">No tags in this vault.</p>
          )
        ) : null}
      </div>

      <div className="shrink-0 border-t border-[var(--border-color)] px-1.5 py-2">
        <div className="mb-0.5 flex h-6 items-center gap-1.5 pl-2 text-[11px] font-semibold uppercase tracking-wider text-[var(--text-secondary)]">
          {t('nav.local')}
        </div>
        <div className="space-y-0.5">
          <button
            type="button"
            aria-label="AI Terminal"
            aria-current={mainPane === 'terminal' ? 'page' : undefined}
            onClick={openLocalTerminal}
            className={cn(
              'flex h-8 w-full items-center gap-2 rounded-md px-2 text-left text-[13px] font-medium transition-colors focus-ring',
              mainPane === 'terminal'
                ? 'bg-[var(--accent-tint)] text-[var(--text-primary)]'
                : 'text-[var(--text-primary)] hover:bg-[var(--bg-hover)]',
            )}
          >
            <Sparkles
              size={14}
              className={
                mainPane === 'terminal'
                  ? 'text-[var(--accent)]'
                  : 'text-[var(--text-muted)]'
              }
            />
            <span className="min-w-0 flex-1 truncate">AI Terminal</span>
          </button>
          <button
            type="button"
            aria-label={t('nav.serialPorts')}
            aria-current={mainPane === 'serial-ports' ? 'page' : undefined}
            onClick={openSerialPorts}
            className={cn(
              'flex h-8 w-full items-center gap-2 rounded-md px-2 text-left text-[13px] font-medium transition-colors focus-ring',
              mainPane === 'serial-ports'
                ? 'bg-[var(--accent-tint)] text-[var(--text-primary)]'
                : 'text-[var(--text-primary)] hover:bg-[var(--bg-hover)]',
            )}
          >
            <Usb
              size={14}
              className={
                mainPane === 'serial-ports'
                  ? 'text-[var(--accent)]'
                  : 'text-[var(--text-muted)]'
              }
            />
            <span className="min-w-0 flex-1 truncate">{t('nav.serialPorts')}</span>
          </button>
          <button
            type="button"
            aria-label={t('nav.networkUtilities')}
            aria-current={mainPane === 'utilities' ? 'page' : undefined}
            onClick={() => openUtilities()}
            className={cn(
              'flex h-8 w-full items-center gap-2 rounded-md px-2 text-left text-[13px] font-medium transition-colors focus-ring',
              mainPane === 'utilities'
                ? 'bg-[var(--accent-tint)] text-[var(--text-primary)]'
                : 'text-[var(--text-primary)] hover:bg-[var(--bg-hover)]',
            )}
          >
            <Activity
              size={14}
              className={
                mainPane === 'utilities'
                  ? 'text-[var(--accent)]'
                  : 'text-[var(--text-muted)]'
              }
            />
            <span className="min-w-0 flex-1 truncate">{t('nav.networkUtilities')}</span>
          </button>
          <button
            type="button"
            aria-label={t('nav.containers')}
            aria-current={mainPane === 'containers' ? 'page' : undefined}
            onClick={openContainers}
            className={cn(
              'flex h-8 w-full items-center gap-2 rounded-md px-2 text-left text-[13px] font-medium transition-colors focus-ring',
              mainPane === 'containers'
                ? 'bg-[var(--accent-tint)] text-[var(--text-primary)]'
                : 'text-[var(--text-primary)] hover:bg-[var(--bg-hover)]',
            )}
          >
            <Container
              size={14}
              className={
                mainPane === 'containers'
                  ? 'text-[var(--accent)]'
                  : 'text-[var(--text-muted)]'
              }
            />
            <span className="min-w-0 flex-1 truncate">{t('nav.containers')}</span>
          </button>
        </div>
      </div>
    </aside>
  )
}
