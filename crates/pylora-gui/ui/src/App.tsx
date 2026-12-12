import { useCallback, useEffect, useRef, useState } from 'react'
import { Loader2, TriangleAlert } from 'lucide-react'
import { api, hasGitRemote, isVaultMutation } from '@/lib/api'
import type {
  AppSnapshot,
  ConnectionDto,
  NoticeDto,
  SettingsDto,
  ThemePaletteDto,
  ToneId,
} from '@/lib/types'
import { cn, contrastForeground, contrastRatio, ensureContrast, isLightColor, luminance } from '@/lib/utils'
import {
  WorkspaceContext,
  type ConfirmOptions,
  type InspectorTabId,
  type RunOutcome,
  type SettingsSectionId,
  type VaultModalKind,
  type WorkspaceValue,
} from '@/lib/workspace'
import { Button, TooltipProvider } from '@/components/ui'
import Header from '@/components/Header'
import Navigator from '@/components/Navigator'
import ConnectionTable from '@/components/ConnectionTable'
import Inspector from '@/components/Inspector'
import StatusBar from '@/components/StatusBar'
import CommandPalette from '@/components/CommandPalette'
import ConnectionModal, { type ConnectionEditorState } from '@/components/ConnectionModal'
import VaultModals, { ConfirmDialog } from '@/components/VaultModals'
import IdentitiesModal from '@/components/IdentitiesModal'
import SettingsView from '@/components/SettingsView'
import TourModal from '@/components/TourModal'

const MIN_SIDEBAR = 200
const MAX_SIDEBAR = 420
const MIN_INSPECTOR = 300
const MAX_INSPECTOR = 620

/** Primary text floor for bundled presets (WCAG AAA body text is 7:1). */
const MIN_TEXT_CONTRAST = 7.5
/** Muted text floor: comfortably above the 4.5:1 AA minimum. */
const MIN_MUTED_CONTRAST = 5.2

function lowestContrast(hex: string, surfaces: string[]): number {
  return Math.min(...surfaces.map(surface => contrastRatio(luminance(hex), luminance(surface))))
}

/**
 * Harden a text colour on every surface it is painted over.
 *
 * Text sits on both the canvas and the panel, so a tone is only accepted once
 * it clears `minRatio` on all of them: the first blend that does wins, and the
 * `targetHex` extreme is the last-resort guarantee.
 */
function ensureContrastOnSurfaces(
  fgHex: string,
  surfaces: string[],
  targetHex: string,
  minRatio: number,
): string {
  const candidates = surfaces.map(surface => ensureContrast(fgHex, surface, targetHex, minRatio))
  const passing = candidates.find(
    candidate => lowestContrast(candidate, surfaces) >= minRatio,
  )
  return passing ?? targetHex
}

function applyThemePalette(settings: SettingsDto): void {
  const palette: ThemePaletteDto = settings.activePalette
  const root = document.documentElement
  const surfaces = [palette.canvas, palette.panel]
  // A few bundled presets ship washed-out primaries (Solarized Dark's #93a1a1
  // on #073642 is only 5.1:1), so presets are lifted toward the theme's
  // readable extreme. An explicit user text colour is respected as-is.
  const primaryText =
    settings.customText === null
      ? ensureContrastOnSurfaces(
          palette.text,
          surfaces,
          isLightColor(palette.canvas) ? '#0d1117' : '#f0f6fc',
          MIN_TEXT_CONTRAST,
        )
      : palette.text
  const variables: Record<string, string> = {
    '--bg-canvas': palette.canvas,
    '--bg-panel': palette.panel,
    '--bg-surface': palette.surface,
    '--border-color': palette.border,
    '--text-primary': primaryText,
    '--text-muted': ensureContrastOnSurfaces(
      palette.muted,
      surfaces,
      primaryText,
      MIN_MUTED_CONTRAST,
    ),
    '--accent': palette.accent,
    '--green': palette.green,
    '--amber': palette.amber,
    '--red': palette.red,
  }
  for (const [name, value] of Object.entries(variables)) {
    root.style.setProperty(name, value)
  }
  root.style.setProperty('--accent-fg', contrastForeground(palette.accent))
  root.style.setProperty('--danger-fg', contrastForeground(palette.red))
  root.style.setProperty('--green-fg', contrastForeground(palette.green))
  // Derived accessible tokens, mixed from the active palette so every theme
  // keeps legible secondary text, crisp control borders and readable badges.
  const derived: Record<string, string> = {
    '--text-secondary': 'color-mix(in srgb, var(--text-primary) 88%, var(--text-muted))',
    '--border-strong': 'color-mix(in srgb, var(--text-primary) 22%, var(--border-color))',
    '--surface-button': 'color-mix(in srgb, var(--bg-surface) 88%, var(--text-primary) 6%)',
    '--tone-green-fg': 'color-mix(in srgb, var(--green) 78%, var(--text-primary))',
    '--tone-amber-fg': 'color-mix(in srgb, var(--amber) 78%, var(--text-primary))',
    '--tone-red-fg': 'color-mix(in srgb, var(--red) 80%, var(--text-primary))',
    '--tone-accent-fg': 'color-mix(in srgb, var(--accent) 80%, var(--text-primary))',
  }
  for (const [name, value] of Object.entries(derived)) {
    root.style.setProperty(name, value)
  }
  root.style.setProperty('--font-size', `${settings.fontSize}px`)
  if (settings.fontFamily) {
    root.style.setProperty(
      '--font-ui',
      `"${settings.fontFamily}", "Inter", "Noto Sans", "Ubuntu", system-ui, -apple-system, "Segoe UI", sans-serif`,
    )
  } else {
    root.style.removeProperty('--font-ui')
  }
  root.dataset.theme = isLightColor(palette.canvas) ? 'light' : 'dark'
}

function Splitter({ onDrag, label }: { onDrag: (deltaX: number) => void; label: string }) {
  const [dragging, setDragging] = useState(false)
  const lastX = useRef(0)
  const dragRef = useRef(onDrag)
  dragRef.current = onDrag

  useEffect(() => {
    if (!dragging) return
    const move = (event: PointerEvent) => {
      const delta = event.clientX - lastX.current
      lastX.current = event.clientX
      dragRef.current(delta)
    }
    const stop = () => setDragging(false)
    window.addEventListener('pointermove', move)
    window.addEventListener('pointerup', stop, { once: true })
    window.addEventListener('pointercancel', stop, { once: true })
    const previousCursor = document.body.style.cursor
    const previousSelect = document.body.style.userSelect
    document.body.style.cursor = 'col-resize'
    document.body.style.userSelect = 'none'
    return () => {
      window.removeEventListener('pointermove', move)
      window.removeEventListener('pointerup', stop)
      window.removeEventListener('pointercancel', stop)
      document.body.style.cursor = previousCursor
      document.body.style.userSelect = previousSelect
    }
  }, [dragging])

  return (
    <div
      role="separator"
      aria-orientation="vertical"
      aria-label={label}
      onPointerDown={event => {
        lastX.current = event.clientX
        setDragging(true)
        event.preventDefault()
      }}
      className="group relative z-20 -mx-[2px] w-[5px] shrink-0 cursor-col-resize touch-none select-none"
    >
      <span
        className={cn(
          'absolute inset-y-0 left-1/2 w-px -translate-x-1/2 transition-colors',
          dragging
            ? 'bg-[var(--accent)]'
            : 'bg-transparent group-hover:bg-[var(--border-color)]',
        )}
      />
    </div>
  )
}

export default function App() {
  const [snapshot, setSnapshot] = useState<AppSnapshot | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [pending, setPending] = useState(0)
  const [localNotice, setLocalNotice] = useState<NoticeDto | null>(null)
  const [sidebarWidth, setSidebarWidth] = useState(256)
  const [inspectorWidth, setInspectorWidth] = useState(380)
  const [viewportWidth, setViewportWidth] = useState(() =>
    typeof window === 'undefined' ? 1400 : window.innerWidth,
  )
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [identitiesOpen, setIdentitiesOpen] = useState(false)
  const [connectionEditor, setConnectionEditor] = useState<ConnectionEditorState | null>(null)
  const [vaultModal, setVaultModal] = useState<VaultModalKind | null>(null)
  const [confirmState, setConfirmState] = useState<ConfirmOptions | null>(null)
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [settingsSection, setSettingsSection] = useState<SettingsSectionId>('appearance')
  const [inspectorTab, setInspectorTab] = useState<InspectorTabId>('details')
  const [focusSearchSignal, setFocusSearchSignal] = useState(0)
  const noticeTimer = useRef<number | null>(null)
  const snapshotRef = useRef<AppSnapshot | null>(null)
  /** Bumped by every action so a late background sync cannot overwrite it. */
  const runSeq = useRef(0)

  snapshotRef.current = snapshot

  useEffect(() => {
    const onResize = () => setViewportWidth(window.innerWidth)
    window.addEventListener('resize', onResize)
    return () => window.removeEventListener('resize', onResize)
  }, [])

  useEffect(() => {
    let cancelled = false
    api
      .getSnapshot()
      .then(next => {
        if (cancelled) return
        setSnapshot(next)
        // Probe the secret backends in the background: an absent or locked
        // provider must never block the first render or raise an error toast.
        api
          .probeProviders()
          .then(probed => {
            if (!cancelled) setSnapshot(probed)
          })
          .catch(() => undefined)
      })
      .catch((error: unknown) => {
        if (!cancelled) setLoadError(error instanceof Error ? error.message : String(error))
      })
    return () => {
      cancelled = true
    }
  }, [])

  useEffect(() => {
    if (!snapshot) return
    applyThemePalette(snapshot.settings)
  }, [snapshot])

  useEffect(() => {
    return () => {
      if (noticeTimer.current !== null) window.clearTimeout(noticeTimer.current)
    }
  }, [])

  const notify = useCallback((message: string, tone: ToneId = 'idle') => {
    setLocalNotice({ message, tone })
    if (noticeTimer.current !== null) window.clearTimeout(noticeTimer.current)
    noticeTimer.current = window.setTimeout(() => setLocalNotice(null), 6000)
  }, [])

  const run = useCallback(
    async (promise: Promise<AppSnapshot>): Promise<AppSnapshot | null> => {
      const mutatesVault = isVaultMutation(promise)
      const sequence = ++runSeq.current
      setPending(count => count + 1)
      try {
        const next = await promise
        setSnapshot(next)
        setLocalNotice(null)
        if (noticeTimer.current !== null) {
          window.clearTimeout(noticeTimer.current)
          noticeTimer.current = null
        }
        // Instant mode: every vault edit is already committed locally, so pull
        // and push it right away. Failures land in the status notice, never in
        // a modal that would block the edit the user just made. The result is
        // only applied when no newer action followed: a later snapshot is
        // always fresher than a sync that started earlier.
        if (mutatesVault && next.settings.gitSyncMode === 'instant' && hasGitRemote(next)) {
          void api
            .gitSyncNow()
            .then(synced => {
              if (runSeq.current === sequence) setSnapshot(synced)
            })
            .catch(() => undefined)
        }
        return next
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        notify(message, 'error')
        return null
      } finally {
        setPending(count => Math.max(0, count - 1))
      }
    },
    [notify],
  )

  // Periodic background pull: refreshes the catalog when a teammate pushed, and
  // stays silent when the host is offline.
  const autoPullMins = snapshot?.settings.gitAutoPullMins ?? 0
  const canAutoPull = snapshot !== null && hasGitRemote(snapshot)
  useEffect(() => {
    if (autoPullMins <= 0 || !canAutoPull) return
    const timer = window.setInterval(() => {
      const sequence = runSeq.current
      void api
        .gitPull()
        .then(next => {
          if (runSeq.current === sequence) setSnapshot(next)
        })
        .catch(() => undefined)
    }, autoPullMins * 60_000)
    return () => window.clearInterval(timer)
  }, [autoPullMins, canAutoPull])

  /**
   * Runs an action and keeps the exact failure message.
   *
   * `run` resolves a rejection to `null` after showing the status toast, so the
   * same promise is observed here as well: dialogs need the precise backend
   * text inline, next to the field that caused it.
   */
  const runCaptured = useCallback(
    async (promise: Promise<AppSnapshot>): Promise<RunOutcome> => {
      const settled = promise.then(
        () => null,
        (cause: unknown) => (cause instanceof Error ? cause.message : String(cause)),
      )
      const next = await run(promise)
      const rejection = await settled
      const noticeError = next && next.notice.tone === 'error' ? next.notice.message : null
      return { snapshot: next, error: rejection ?? noticeError }
    },
    [run],
  )

  const openConnectionEditor = useCallback(
    (connection?: ConnectionDto | null, folderId?: string | null) => {
      setConnectionEditor({
        connection: connection ?? null,
        folderId: folderId ?? snapshotRef.current?.selection.folderFilter ?? null,
      })
    },
    [],
  )

  const openSettings = useCallback((section: SettingsSectionId = 'appearance') => {
    setSettingsSection(section)
    setSettingsOpen(true)
  }, [])

  const modalOpen =
    paletteOpen ||
    identitiesOpen ||
    connectionEditor !== null ||
    vaultModal !== null ||
    confirmState !== null ||
    settingsOpen ||
    Boolean(snapshot?.tour.open)

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      const target = event.target
      const inField =
        target instanceof HTMLElement &&
        target.closest('input, textarea, select, [contenteditable="true"]') !== null

      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setPaletteOpen(open => !open)
        return
      }
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'f') {
        if (modalOpen) return
        event.preventDefault()
        setFocusSearchSignal(signal => signal + 1)
        return
      }
      if (modalOpen || inField) return
      if (typeof document !== 'undefined' && document.querySelector('[role="menu"]')) return
      if (target instanceof HTMLElement && target.closest('[data-no-table-nav]')) return
      const current = snapshotRef.current
      if (!current) return

      if (event.key === 'Enter') {
        if (
          target instanceof HTMLElement &&
          target.closest('button, a, [role="menuitem"], [role="tab"]')
        ) {
          return
        }
        if (current.selection.showDiscoveredFolder) {
          if (current.selection.discoveredIndex !== null) {
            event.preventDefault()
            void run(api.launchDiscovered(current.selection.discoveredIndex))
          }
          return
        }
        const selected = current.connections.find(
          connection => connection.id === current.selection.connectionId,
        )
        if (selected) {
          event.preventDefault()
          void run(api.launchConnection(selected.id))
        }
        return
      }

      const forward = event.key === 'j' || event.key === 'ArrowDown'
      const backward = event.key === 'k' || event.key === 'ArrowUp'
      if (!forward && !backward) return
      event.preventDefault()

      if (current.selection.showDiscoveredFolder) {
        const list = current.discovered
        if (list.length === 0) return
        const index = Math.max(
          0,
          list.findIndex(host => host.index === current.selection.discoveredIndex),
        )
        const nextIndex = forward ? Math.min(index + 1, list.length - 1) : Math.max(index - 1, 0)
        void run(api.selectDiscovered(nextIndex))
        return
      }

      const list = current.connections
      if (list.length === 0) return
      const index = Math.max(
        0,
        list.findIndex(connection => connection.id === current.selection.connectionId),
      )
      const nextIndex = forward ? Math.min(index + 1, list.length - 1) : Math.max(index - 1, 0)
      const next = list[nextIndex]
      if (next && next.id !== current.selection.connectionId) {
        void run(api.selectConnection(next.id))
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [modalOpen, run])

  if (loadError) {
    return (
      <div className="flex h-full flex-col items-center justify-center gap-3 bg-[var(--bg-canvas)] px-6 text-center">
        <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-[var(--red-tint)] text-[var(--red)]">
          <TriangleAlert size={20} />
        </span>
        <h1 className="text-[15px] font-semibold">Pylora could not start</h1>
        <p className="max-w-md text-[12.5px] text-[var(--text-muted)]">{loadError}</p>
        <Button variant="secondary" onClick={() => window.location.reload()}>
          Reload window
        </Button>
      </div>
    )
  }

  if (!snapshot) {
    return (
      <div className="flex h-full items-center justify-center gap-3 bg-[var(--bg-canvas)] text-[var(--text-muted)]">
        <Loader2 size={18} className="animate-spin text-[var(--accent)]" />
        <span className="text-[13px]">Loading vault catalog…</span>
      </div>
    )
  }

  const notice: NoticeDto = localNotice ?? snapshot.notice
  const effectiveSidebar = Math.min(
    sidebarWidth,
    Math.max(MIN_SIDEBAR, viewportWidth - MIN_INSPECTOR - 460),
  )
  const effectiveInspector = Math.min(
    inspectorWidth,
    Math.max(MIN_INSPECTOR, viewportWidth - effectiveSidebar - 460),
  )

  const workspace: WorkspaceValue = {
    snapshot,
    busy: pending > 0,
    run,
    runCaptured,
    notify,
    openPalette: () => setPaletteOpen(true),
    openConnectionEditor,
    openIdentities: () => setIdentitiesOpen(true),
    openSettings,
    openVaultModal: kind => setVaultModal(kind),
    openTour: () => {
      void run(api.tourAction('open'))
    },
    confirm: options => setConfirmState(options),
    inspectorTab,
    openInspectorTab: setInspectorTab,
  }

  return (
    <TooltipProvider>
      <WorkspaceContext.Provider value={workspace}>
        <div className="flex h-full min-h-0 flex-col overflow-hidden bg-[var(--bg-canvas)] text-[var(--text-primary)]">
          <Header />
          <div className="flex min-h-0 flex-1">
            <Navigator width={effectiveSidebar} focusSignal={focusSearchSignal} />
            <Splitter
              label="Resize navigator"
              onDrag={delta => {
                setSidebarWidth(width =>
                  Math.min(MAX_SIDEBAR, Math.max(MIN_SIDEBAR, width + delta)),
                )
              }}
            />
            {settingsOpen ? (
              <>
                <SettingsView
                  section={settingsSection}
                  onSectionChange={setSettingsSection}
                  onClose={() => setSettingsOpen(false)}
                />
              </>
            ) : (
              <>
                <ConnectionTable />
                <Splitter
                  label="Resize inspector"
                  onDrag={delta => {
                    setInspectorWidth(width =>
                      Math.min(MAX_INSPECTOR, Math.max(MIN_INSPECTOR, width - delta)),
                    )
                  }}
                />
                <Inspector width={effectiveInspector} />
              </>
            )}
          </div>
          <StatusBar notice={notice} busy={pending > 0} />
          <CommandPalette open={paletteOpen} onOpenChange={setPaletteOpen} />
          <ConnectionModal editor={connectionEditor} onClose={() => setConnectionEditor(null)} />
          <VaultModals modal={vaultModal} onClose={() => setVaultModal(null)} />
          <ConfirmDialog options={confirmState} onClose={() => setConfirmState(null)} />
          <IdentitiesModal open={identitiesOpen} onOpenChange={setIdentitiesOpen} />
          <TourModal />
        </div>
      </WorkspaceContext.Provider>
    </TooltipProvider>
  )
}
