import { Check, ChevronDown, CornerDownRight, Folder, GitBranch, Lock } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import type { VaultFolderTreeDto } from '@/lib/types'
import { cn } from '@/lib/utils'
import { inputClass } from '@/components/ui'

export interface VaultFolderSelection {
  vaultRoot: string
  folderId: string | null
}

export interface VaultFolderPickerProps {
  value: VaultFolderSelection
  onChange: (next: VaultFolderSelection) => void
  vaultTrees: VaultFolderTreeDto[]
  disabled?: boolean
  id?: string
}

/** Full `Vault / Folder / Subfolder` path for the trigger label. */
function selectedLabel(value: VaultFolderSelection, vaultTrees: VaultFolderTreeDto[]): string {
  const tree =
    vaultTrees.find(row => row.vaultRoot === value.vaultRoot) ??
    vaultTrees.find(row => row.active) ??
    vaultTrees[0]
  if (!tree) return 'Vault root'
  if (!value.folderId) return `${tree.vaultName} (Vault root)`
  const names: string[] = []
  const seen = new Set<string>()
  let cursor: string | null = value.folderId
  while (cursor && !seen.has(cursor)) {
    seen.add(cursor)
    const folder = tree.folders.find(row => row.id === cursor)
    if (!folder) break
    names.push(folder.name)
    cursor = folder.parentId
  }
  if (names.length === 0) return tree.vaultName
  return `${tree.vaultName} / ${names.reverse().join(' / ')}`
}

/**
 * Standard placement picker: every vault and its complete nested folder
 * tree, regardless of navigator collapse state. Rendered inline (no Portal)
 * so it never fights the surrounding Dialog's focus trap.
 */
export default function VaultFolderPicker({
  value,
  onChange,
  vaultTrees,
  disabled,
  id,
}: VaultFolderPickerProps) {
  const [open, setOpen] = useState(false)
  const rootRef = useRef<HTMLDivElement>(null)
  const triggerRef = useRef<HTMLButtonElement>(null)
  const [menuStyle, setMenuStyle] = useState<{
    top: number
    left: number
    width: number
    maxHeight: number
  } | null>(null)

  useEffect(() => {
    if (!open) return
    const onPointerDown = (event: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(event.target as Node)) {
        setOpen(false)
      }
    }
    document.addEventListener('mousedown', onPointerDown)
    return () => document.removeEventListener('mousedown', onPointerDown)
  }, [open])

  useEffect(() => {
    if (!open) return
    const updatePosition = () => {
      const trigger = triggerRef.current
      if (!trigger) return
      const rect = trigger.getBoundingClientRect()
      const gap = 6
      const viewportPadding = 12
      const spaceBelow = window.innerHeight - rect.bottom - gap - viewportPadding
      const spaceAbove = rect.top - gap - viewportPadding
      let top: number
      let maxHeight: number
      if (spaceBelow >= 180 || spaceBelow >= spaceAbove) {
        top = rect.bottom + gap
        maxHeight = Math.max(120, Math.min(340, spaceBelow))
      } else {
        maxHeight = Math.max(120, Math.min(340, spaceAbove))
        top = Math.max(viewportPadding, rect.top - gap - maxHeight)
      }
      setMenuStyle({ top, left: rect.left, width: rect.width, maxHeight })
    }
    updatePosition()
    window.addEventListener('resize', updatePosition)
    window.addEventListener('scroll', updatePosition, { capture: true })
    return () => {
      window.removeEventListener('resize', updatePosition)
      window.removeEventListener('scroll', updatePosition, { capture: true })
    }
  }, [open])

  const pick = (vaultRoot: string, folderId: string | null) => {
    onChange({ vaultRoot, folderId })
    setOpen(false)
  }

  const selectedTree =
    vaultTrees.find(row => row.vaultRoot === value.vaultRoot) ??
    vaultTrees.find(row => row.active) ??
    vaultTrees[0]
  const triggerLocked = Boolean(selectedTree?.locked && !selectedTree.active)

  return (
    <div
      ref={rootRef}
      className="relative"
      onKeyDown={event => {
        if (event.key === 'Escape') setOpen(false)
      }}
    >
      <button
        ref={triggerRef}
        id={id}
        type="button"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen(current => !current)}
        className={cn(
          inputClass,
          'flex cursor-pointer items-center gap-2 text-left disabled:cursor-not-allowed',
        )}
      >
        {triggerLocked ? (
          <Lock size={13} className="shrink-0 text-[var(--text-muted)]" />
        ) : (
          <GitBranch size={13} className="shrink-0 text-[var(--text-muted)]" />
        )}
        <span className="min-w-0 flex-1 truncate">
          {selectedLabel(value, vaultTrees)}
        </span>
        <ChevronDown
          size={14}
          className={cn(
            'shrink-0 text-[var(--text-muted)] transition-transform',
            open && 'rotate-180',
          )}
        />
      </button>

      {open ? (
        <div
          role="listbox"
          aria-label="Vault and folder"
          style={menuStyle ?? undefined}
          className="animate-content fixed z-[80] overflow-y-auto rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-1.5 shadow-[var(--shadow-panel)]"
        >
          {vaultTrees.length === 0 ? (
            <p className="px-2.5 py-2 text-[12px] text-[var(--text-muted)]">
              No vaults available
            </p>
          ) : null}
          {vaultTrees.map((tree, treeIndex) => {
            const rootDisabled = tree.locked && !tree.active
            const rootSelected = value.vaultRoot === tree.vaultRoot && value.folderId === null
            return (
              <div
                key={tree.vaultRoot}
                className={cn(treeIndex > 0 && 'mt-1.5 border-t border-[var(--border-color)] pt-1.5')}
              >
                <button
                  type="button"
                  role="option"
                  aria-selected={rootSelected}
                  disabled={disabled || rootDisabled}
                  onClick={() => pick(tree.vaultRoot, null)}
                  className={cn(
                    'focus-ring flex h-8 w-full items-center gap-2 rounded-sm px-2.5 text-left text-[13px] outline-none transition-colors hover:bg-[var(--bg-hover)] disabled:pointer-events-none disabled:opacity-50',
                    rootSelected && 'bg-[var(--bg-hover)]',
                  )}
                >
                  {tree.locked ? (
                    <Lock size={14} className="shrink-0 text-[var(--text-muted)]" />
                  ) : (
                    <GitBranch
                      size={14}
                      className={cn(
                        'shrink-0',
                        tree.active ? 'text-[var(--accent)]' : 'text-[var(--text-muted)]',
                      )}
                    />
                  )}
                  <span className="min-w-0 flex-1 truncate font-medium">{tree.vaultName}</span>
                  {rootDisabled ? (
                    <span className="shrink-0 text-[11px] text-[var(--text-muted)]">
                      Locked — unlock to place here
                    </span>
                  ) : (
                    <>
                      <span className="mono shrink-0 text-[10.5px] text-[var(--text-muted)]">
                        {tree.branch}
                      </span>
                      <span className="shrink-0 rounded border border-[var(--border-color)] bg-[var(--bg-hover)] px-1 text-[10px] font-medium leading-[16px] text-[var(--text-muted)]">
                        Root
                      </span>
                    </>
                  )}
                  {rootSelected ? (
                    <Check size={14} className="shrink-0 text-[var(--accent)]" />
                  ) : null}
                </button>

                {!rootDisabled
                  ? tree.folders.map(folder => {
                      const selected =
                        value.vaultRoot === tree.vaultRoot && value.folderId === folder.id
                      return (
                        <button
                          key={folder.id}
                          type="button"
                          role="option"
                          aria-selected={selected}
                          disabled={disabled}
                          onClick={() => pick(tree.vaultRoot, folder.id)}
                          style={{ paddingLeft: 12 + folder.depth * 18 }}
                          className={cn(
                            'focus-ring relative flex h-8 w-full items-center gap-1.5 rounded-sm pr-2.5 text-left text-[13px] outline-none transition-colors hover:bg-[var(--bg-hover)] disabled:pointer-events-none disabled:opacity-50',
                            selected && 'bg-[var(--bg-hover)]',
                          )}
                        >
                          {folder.depth > 0 ? (
                            <span
                              aria-hidden
                              className="absolute top-0 bottom-0 w-px bg-[var(--border-color)]"
                              style={{ left: 12 + (folder.depth - 1) * 18 + 9 }}
                            />
                          ) : null}
                          {folder.depth > 0 ? (
                            <CornerDownRight
                              size={13}
                              className="shrink-0 text-[var(--text-muted)]"
                            />
                          ) : null}
                          <Folder
                            size={14}
                            className={cn(
                              'shrink-0',
                              selected
                                ? 'text-[var(--accent)]'
                                : 'text-[var(--text-muted)]',
                            )}
                          />
                          <span className="min-w-0 flex-1 truncate">{folder.name}</span>
                          {selected ? (
                            <Check size={14} className="shrink-0 text-[var(--accent)]" />
                          ) : null}
                        </button>
                      )
                    })
                  : null}
              </div>
            )
          })}
        </div>
      ) : null}
    </div>
  )
}
